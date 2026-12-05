#!/usr/bin/env python3
"""Offline nonempty generated binding-producer integration, using candidate bytes.

Real helper IPC, nftables, systemd journal provenance, VLAN placement and Kea
queries are exercised. The accounting service emits synthetic events, directory
proposals are synthetic and leases are seeded before Kea starts. This does not
qualify RADIUS authentication, LDAP, DHCP packets, translators or any image.
"""

from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, TypeVar

if TYPE_CHECKING:
    import pwd
    from collections.abc import Callable, Iterator

    from tests.native.policy.policy_guard_links_systemd import LinkFixture
    from tests.native.policy.policy_service_graph_native import ServiceGraph


sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
sys.path.insert(1, str(ROOT / 'tests'))
import tests.native.policy.policy_observer_component_native as base
from lanrith.compiler import render as config
from lanrith.compiler.policy import policy_agent
from lanrith.compiler.translation import tun_policy
from lanrith.contracts.release.release import canonical, require
from lanrith.runtime.policy import policy_runtime
from tests.native.dhcp.kea_control_systemd_native import stage as stage_kea
from tests.support.policy import profile_fixture
from tests.support.radius.declarations import declaration

_Result = TypeVar('_Result')

OBSERVER_UID = 1801
FIXTURE_SUBNET_ID = 22
FIXTURE_VLAN_ID = 22


MAC = '02:00:00:00:22:79'
IP = '192.168.22.120'
COLLECTOR = 'router-policy-collector'


def sha(path: Path) -> str:
    """Return the SHA-256 digest of the selected binding component."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wait(predicate: Callable[[], _Result], seconds: int = 45) -> _Result:
    """Wait for the binding fixture's first nonempty result."""
    end = time.monotonic() + seconds
    while True:
        value = predicate()
        if value:
            return value
        require(time.monotonic() < end, 'Nonempty binding fixture deadline expired.')
        time.sleep(0.2)


def snapshot() -> dict:
    """Build a synthetic placement and access snapshot for the binding collector."""
    placement = {'schema_version': 1, 'kind': 'placement', 'vlan_role': 'devices'}
    access = {
        'schema_version': 1,
        'kind': 'access',
        'vlan_role': 'devices',
        'temporary': False,
        'rules': [
            {
                'id': 'https',
                'direction': 'from_device',
                'peer': {'addresses': ['10.244.0.50/32']},
                'protocol': 'tcp',
                'destination_ports': [443],
                'reason': 'synthetic offline integration',
            }
        ],
    }
    return {
        'schema_version': 1,
        'directory': {
            'observed_at': datetime.now(UTC).isoformat(),
            'complete': True,
            'groups': [
                {
                    'id': 'placement',
                    'name': 'Synthetic devices',
                    'is_network': True,
                    'policy': json.dumps(placement),
                },
                {
                    'id': 'access',
                    'name': 'Synthetic HTTPS',
                    'is_network': True,
                    'policy': json.dumps(access),
                },
            ],
            'devices': [
                {
                    'id': 'synthetic-device',
                    'mac': MAC,
                    'active': True,
                    'group_ids': ['placement', 'access'],
                }
            ],
        },
    }


ACCOUNTING = r"""import json, time

start = int(time.time())
while True:
    now = int(time.time())
    duration = now - start
    value = {
        'received_at': now,
        'mac': '020000002279',
        'nas_source': '192.168.10.40',
        'nas_reported_ipv4': '192.168.10.40',
        'nas_port': '5',
        'nas_port_type': 'Ethernet',
        'nas_port_id_hex': '65746835',
        'session_id_hex': '6e61746976652d66697874757265',
        'status': 'Start' if duration == 0 else 'Interim-Update',
        'event_time': '',
        'delay_seconds': '0',
        'session_seconds': str(duration),
        'ipv4': '192.168.22.120',
        'ipv6_addresses': '',
        'ipv6_prefixes': '',
        'interface_id': '',
        'vlan_reported_hex': '3232',
    }
    print('radius-policy-accounting-v1 ' + json.dumps(value, separators=(',', ':')), flush=True)
    time.sleep(10)
"""


class BindingProfile(NamedTuple):
    """Configuration and guest network setup for the selected binding profile."""

    configure: Callable[[dict], dict] | None = None
    prepare_interfaces: Callable[[dict], list] | None = None
    prepare_ruleset: Callable[[dict, dict], str] | None = None
    after_profile: Callable[[dict, dict, dict, dict], None] | None = None
    access_backend: str = 'legacy'
    service_graph: ServiceGraph | LinkFixture | None = None


class BindingObservation(NamedTuple):
    """Source observations, retained state and admission checks for this qualification."""

    observer: dict | None = None
    observe_stage: Callable[[str, dict, dict], None] | None = None
    retained_allocations: dict | None = None
    snapshot_provider: Callable[[], dict] | None = None
    admission_test: Callable[[], None] | None = None

    def record_stage(self, name: str, value: dict, files: dict) -> None:
        """Deliver the current evidence to the companion observing this stage."""
        if self.observe_stage is not None:
            self.observe_stage(name, value, files)


_BINDING_PROFILE_DEFAULTS = BindingProfile()


_BINDING_OBSERVATION_DEFAULTS = BindingObservation()


def _install_binding_collector(
    profile: BindingProfile, candidate: Path, collector_sha: str
) -> tuple[dict, dict]:
    sources = {
        name: sha(ROOT / name)
        for name in (
            *base.SOURCE_FILES,
            'tests/native/dhcp/kea_listeners.py',
            'lanrith/runtime/dhcp/kea_observer.py',
            'tests/native/policy/policy_bindings_component_native.py',
            'tests/unit/compiler/radius/test_radius.py',
            'tests/support/radius/declarations.py',
        )
    }
    if profile.service_graph is not None:
        sources['tests/native/policy/policy_service_graph_native.py'] = sha(
            ROOT / 'tests/native/policy/policy_service_graph_native.py'
        )
    require(
        isinstance(collector_sha, str)
        and re.fullmatch('[0-9a-f]{64}', collector_sha)
        and sha(candidate / COLLECTOR) == collector_sha
        and not (Path('/usr/bin') / COLLECTOR).exists(),
        'Candidate collector hash differs.',
    )
    component = base.candidate(candidate)
    shutil.copyfile(candidate / COLLECTOR, Path('/usr/bin') / COLLECTOR)
    (Path('/usr/bin') / COLLECTOR).chmod(0o755)
    return sources, component


def _prepare_observer_accounts(observer: dict | None) -> tuple[dict, dict]:
    observer = dict(base.OBSERVER if observer is None else observer)
    require(
        observer['uid'] == observer['gid'] == OBSERVER_UID, 'Fixture observer identity differs.'
    )
    for uid, name in (
        (1701, 'router-policy-reader'),
        (1702, 'router-policy-operator'),
        (1801, observer['user']),
    ):
        base.run(
            'useradd',
            '--uid',
            str(uid),
            '--user-group',
            '--no-create-home',
            '--shell',
            '/usr/sbin/nologin',
            name,
        )
    value = declaration()
    return observer, value


def _configure_binding_network(
    profile: BindingProfile, value: dict, observation: BindingObservation, observer: dict
) -> tuple[dict, dict, list, Path]:
    if profile.configure is not None:
        value = profile.configure(value)
    value['networks']['devices']['dhcp4']['id'] = 22
    value = config.normalize(value)
    interfaces = (
        base.prepare_interfaces(value)
        if profile.prepare_interfaces is None
        else profile.prepare_interfaces(copy.deepcopy(value))
    )
    for network in value['networks'].values():
        for address in network['addresses']:
            base.run(
                'ip',
                'address',
                'add',
                address,
                'dev',
                network['name'],
                *(['nodad'] if ':' in address else []),
            )
    files = config.render(
        value,
        retained_allocations=copy.deepcopy(observation.retained_allocations),
        access_backend=profile.access_backend,
    )
    files.update(
        policy_agent.render(value, observer=observer, access_backend=profile.access_backend)
    )
    if profile.access_backend == 'tun':
        labels = Path('/etc/xtables/connlabel.conf')
        labels.parent.mkdir(parents=True, exist_ok=True)
        labels.write_text(files['etc/xtables/connlabel.conf'])
    library = Path('/usr/lib/lanrith/lanrith')
    require(not library.exists(), 'Runtime library exists.')
    library.mkdir(parents=True)
    return value, files, interfaces, library


def _prepare_binding_contract(
    library: Path, files: dict, profile: BindingProfile, value: dict
) -> tuple[dict, str]:
    for name in (
        '__init__.py',
        'contracts/release/release.py',
        'runtime/records.py',
        'runtime/policy/policy_runtime.py',
    ):
        (library / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / 'lanrith' / name, library / name)
    wrapper = library.parent / 'policy-runtime'
    wrapper.write_text(
        '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0,"/usr/lib/lanrith")\n'
        'from lanrith.runtime.policy.policy_runtime import main\nsys.exit(main())\n'
    )
    wrapper.chmod(0o755)
    ruleset = (
        files['etc/nftables.conf']
        if profile.prepare_ruleset is None
        else profile.prepare_ruleset(copy.deepcopy(value), dict(files))
    )
    require(
        isinstance(ruleset, str) and 0 < len(ruleset.encode()) <= 8 * 1024 * 1024,
        'Companion native ruleset is missing or oversized.',
    )
    contract = json.loads(files['etc/router-policy-agent/runtime/runtime.json'])
    require(
        contract['binding_collector']['subnet_id'] == FIXTURE_SUBNET_ID,
        'Generated DHCP scope differs.',
    )
    policy_runtime.CONTRACT.parent.mkdir(parents=True, exist_ok=True)
    policy_runtime.CONTRACT.write_bytes(canonical(contract))
    policy_runtime.CONTRACT.chmod(0o600)
    for path in (
        policy_runtime.ROOT,
        policy_runtime.CONFIG,
        policy_runtime.GENERATION,
        policy_runtime.BINDINGS,
        policy_runtime.COLLECTOR,
        Path(contract['state_directory']),
        Path(contract['profile_directory']),
    ):
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.chmod(0o700)
    return contract, ruleset


def _compile_binding_profile(
    contract: dict,
    observation: BindingObservation,
    profile: BindingProfile,
    ruleset: str,
    value: dict,
) -> dict:
    with tempfile.TemporaryDirectory(prefix='nonempty-profile.') as temporary:
        work = Path(temporary)
        (work / 'base.nft').write_text(ruleset)
        base.run('nft', '-f', str(work / 'base.nft'))
        compiler_flags = []
        numeric = []
        if profile.access_backend == 'tun':
            guards = work / 'egress.nft'
            guards.write_text(tun_policy.identity_egress(value))
            base.run('nft', '-f', str(guards))
            compiler_flags = ['-backend', 'tun', '-guards', str(guards)]
            numeric = ['-n']
        (work / 'baseline.json').write_bytes(
            canonical(policy_agent.baseline(value, observation.retained_allocations))
        )
        (work / 'ruleset.json').write_bytes(
            base.run('nft', '-j', *numeric, 'list', 'ruleset').stdout
        )
        destination = work / 'profile'
        destination.mkdir(mode=0o700)
        base.run(
            '/usr/bin/router-policy-profile',
            '-baseline',
            str(work / 'baseline.json'),
            '-ruleset',
            str(work / 'ruleset.json'),
            '-output-directory',
            str(destination),
            *compiler_flags,
        )
        metadata = json.loads((destination / 'router-profile-metadata.json').read_bytes())
        profile_bytes = (destination / 'router-profile.json').read_bytes().removesuffix(b'\n')
        require(
            hashlib.sha256(profile_bytes).hexdigest() == metadata['profile_sha256'],
            'Profile digest differs.',
        )
        parent = Path(contract['profile_directory'])
        (parent / 'profile.json').write_bytes(profile_bytes)
        (parent / 'profile.json').chmod(0o400)
        shutil.copyfile(destination / 'router-guards.nft', parent / 'guards.nft')
        (parent / 'guards.nft').chmod(0o400)
        if profile.access_backend != 'tun':
            base.run('nft', '-f', str(parent / 'guards.nft'))
        else:
            # Same native observation input produced by image finalization,
            # captured before any publisher can change the runtime set data.
            observed = Path('/usr/share/lanrith/policy-program.json')
            observed.parent.mkdir(parents=True, exist_ok=True)
            observed.write_bytes(
                canonical(
                    {
                        'schema_version': 1,
                        'backend': 'tun',
                        'program_sha256': metadata['floor_sha256'],
                        'objects': [
                            row
                            for row in json.loads((work / 'ruleset.json').read_bytes())['nftables']
                            if 'metainfo' not in row
                        ],
                    }
                )
            )
            observed.chmod(0o444)
            observed.with_name('policy-profile-metadata.json').write_bytes(canonical(metadata))
            observed.with_name('policy-profile-metadata.json').chmod(0o444)
    return metadata


def _install_binding_units(
    profile: BindingProfile, files: dict
) -> tuple[pwd.struct_passwd, tuple, Path]:
    if profile.service_graph is None:
        base.run(
            '/usr/bin/router-policy-helper',
            '-config-directory',
            str(policy_runtime.CONFIG),
            '-initialize-state',
        )
    units = Path('/run/systemd/system')
    names = (
        base.HELPER,
        *base.SOCKETS,
        *base.DEPENDENCIES,
        'kea-dhcp4-server.service',
        'lanrith-kea-leases.service',
        'freeradius.service',
    )
    for name in (base.HELPER, base.DEPENDENCIES[1]):
        (units / name).write_text(files['usr/lib/systemd/system/' + name])
    for name in base.SOCKETS:
        shutil.copyfile(ROOT / 'mkosi/base/mkosi.extra/usr/lib/systemd/system' / name, units / name)
    (units / base.DEPENDENCIES[0]).write_text(
        '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n'
    )
    (units / base.DEPENDENCIES[2]).write_text(
        '[Service]\nType=exec\nExecStart=/usr/bin/sleep 600\n'
    )
    accounting = Path('/run/synthetic-accounting.py')
    accounting.write_text(ACCOUNTING)
    accounting.chmod(0o644)
    (units / 'freeradius.service').write_text(
        '[Service]\nType=exec\nUser=freerad\nGroup=freerad\n'
        'ExecStart=/usr/bin/python3 -I /run/synthetic-accounting.py\nSyslogIdentifier=freeradius\n'
        'StandardOutput=journal\nStandardError=journal\nNoNewPrivileges=yes\n'
        'CapabilityBoundingSet=\n'
    )
    account = stage_kea(files)
    return account, names, units


def _stage_binding_lease(files: dict, units: Path, account: pwd.struct_passwd) -> str:
    group = Path('/run/sysusers.d/80-lanrith-kea.conf')
    group.parent.mkdir(exist_ok=True)
    group.write_text(files['usr/lib/sysusers.d/80-lanrith-kea.conf'])
    base.run('systemd-sysusers', str(group))
    bindings_dropin = 'lanrith-policy-bindings.service.d/65-lanrith-kea.conf'
    (units / bindings_dropin).parent.mkdir(exist_ok=True)
    (units / bindings_dropin).write_text(files['etc/systemd/system/' + bindings_dropin])
    state = Path('/var/lib/kea')
    state.mkdir(exist_ok=True)
    os.chown(state, account.pw_uid, account.pw_gid)
    state.chmod(0o750)
    expiry = int(time.time()) + 600
    lease = {
        'address': IP,
        'hwaddr': MAC,
        'client_id': '',
        'valid_lifetime': '3600',
        'expire': str(expiry),
        'subnet_id': '22',
        'fqdn_fwd': '0',
        'fqdn_rev': '0',
        'hostname': 'synthetic-binding',
        'state': '0',
        'user_context': '',
    }
    path = state / 'kea-leases4.csv'
    with path.open('w') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(lease), lineterminator='\n')
        writer.writeheader()
        writer.writerow(lease)
    os.chown(path, account.pw_uid, account.pw_gid)
    path.chmod(0o600)
    return bindings_dropin


def _check_deny_only_enrollment(
    submit: Callable, bindings: Callable, contract: dict, checks: list
) -> bytes:
    base.run('systemctl', 'start', 'kea-dhcp4-server.service')
    base.run('systemctl', 'start', 'lanrith-kea-leases.service')
    base.run('systemctl', 'start', base.HELPER, timeout=110)
    pid = base.run('systemctl', 'show', '--property=MainPID', '--value', base.HELPER).stdout.strip()
    initial = submit()
    require(
        initial.get('status') == 'applied' and initial['grant_count'] == 0,
        'First directory enrollment must be deny-only without ownership evidence: '
        + json.dumps(
            {
                'receipt': initial,
                'binding': bindings(),
                'status': base.request(
                    base.STATUS,
                    {'schema_version': 1, 'operation': 'status'},
                    client=base.ObserverClient(uid=1702, gid=1702),
                ),
            },
            sort_keys=True,
        ),
    )
    require(
        policy_runtime.cohort(contract) == [MAC],
        'Actual helper did not persist the enrolled cohort.',
    )
    checks.append('directory-enrollment-persists-nonempty-cohort-without-ownership-or-permission')
    return pid


def _check_initial_grant(
    bindings: Callable, checks: list, submit: Callable, observe: Callable, observed: dict
) -> None:
    wait(lambda: bindings()['complete'] and bindings()['records'])
    first = bindings()
    (record,) = first['records']
    (address,) = record['addresses']
    require(
        record['mac'] == MAC
        and record['interface'] == 'lan.22'
        and record['vlan'] == FIXTURE_VLAN_ID
        and address['ip'] == IP
        and address['source'] == 'kea_dhcp4',
        'Actual collected binding differs.',
    )
    checks.append('generated-producer-joins-real-journal-kea-and-vlan-placement')
    applied = submit()
    require(
        applied.get('status') == 'applied' and applied['grant_count'] > 0,
        'Fresh independent ownership and directory evidence did not admit the exact grant: '
        + json.dumps(
            {
                'receipt': applied,
                'status': base.request(
                    base.STATUS,
                    {'schema_version': 1, 'operation': 'status'},
                    client=base.ObserverClient(uid=1702, gid=1702),
                ),
            },
            sort_keys=True,
        ),
    )
    grant = observe()['snapshot']
    require(grant['complete'] and grant['total'] > 0, 'Actual nonempty policy observation missing.')
    observed.update(binding=first, grant_snapshot=grant)
    checks.append('fresh-directory-and-collected-ownership-produce-nonempty-enforcing-observation')


def _check_kea_withdrawal(
    bindings: Callable, metadata: dict, pid: bytes, observed: dict, checks: list
) -> None:
    negative_markers = []
    for _ in range(12):
        time.sleep(1)
        negative = bindings()
        if not negative['complete']:
            require(
                negative['schema_version'] == 1
                and negative['generation']
                and negative['observed_at'] != '0001-01-01T00:00:00Z'
                and negative['records'] == [],
                'Native collector emitted a malformed incomplete envelope.',
            )
            metadata = json.loads(
                os.getxattr(
                    policy_runtime.BINDINGS / 'bindings.json', policy_runtime.STATUS_ATTRIBUTE
                )
            )
            if metadata['outcome'] in ('collector', 'lease', 'budget'):
                negative_markers.append(negative)
        require(
            base.run(
                'systemctl', 'show', '--property=MainPID', '--value', base.HELPER
            ).stdout.strip()
            == pid
            and base.run(
                'systemctl', 'show', '--property=NRestarts', '--value', base.HELPER
            ).stdout.strip()
            == b'0',
            'A stalled source or collector negative publication restarted the enforcing helper.',
        )
    require(negative_markers, 'Collector failure did not publish a diagnosed withdrawal.')
    observed['collector_negative_markers'] = negative_markers
    checks.append(
        'native-collector-negative-marker-retains-loader-contract-through-source-deadline'
    )
    checks.append('kea-source-loss-invalidates-complete-export-and-denies-directory-request')


def _check_recovered_bindings(bindings: Callable, pid: bytes) -> None:
    wait(lambda: bindings()['complete'] and bindings()['records'])
    require(
        base.run('systemctl', 'show', '--property=MainPID', '--value', base.HELPER).stdout.strip()
        == pid,
        'Evidence source recovery restarted the enforcing helper.',
    )
    status = base.request(
        base.STATUS,
        {'schema_version': 1, 'operation': 'status'},
        client=base.ObserverClient(uid=1702, gid=1702),
    )['reply']
    require(
        status['report']['permit_state'] == 'sealed',
        'Recovered ownership restored a cached directory grant.',
    )


def _record_binding_diagnostic(bindings: Callable, output: Path, failure: BaseException) -> None:
    try:
        diagnostic = {
            'result': 'failure-diagnostic-only',
            'bindings': bindings(),
            'links': json.loads(base.run('ip', '-d', '-j', 'link').stdout),
        }
        output.with_suffix('.failure.json').write_bytes(canonical(diagnostic))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        failure.add_note(f'Binding diagnostic unavailable: {type(error).__name__}')
    raw = base.run(
        'journalctl',
        '--no-pager',
        '-n',
        '80',
        '-u',
        base.HELPER,
        '-u',
        base.DEPENDENCIES[0],
        '-u',
        base.DEPENDENCIES[1],
        '-u',
        base.DEPENDENCIES[2],
        '-u',
        'lanrith-policy-guards.service',
        '-u',
        'kea-dhcp4-server.service',
        check=False,
    ).stdout
    sys.stderr.buffer.write(raw[-16000:])  # Only isolated synthetic data.


def _stop_binding_units(names: tuple, units: Path, bindings_dropin: str, interfaces: list) -> None:
    base.run('systemctl', 'stop', *names, check=False)
    for name in names:
        (units / name).unlink(missing_ok=True)
    shutil.rmtree((units / bindings_dropin).parent)
    base.run('systemctl', 'daemon-reload')
    base.run('nft', 'flush', 'ruleset')
    for name in reversed(interfaces):
        base.run('ip', 'link', 'delete', name)


def _check_binding_environment(output: Path) -> None:
    require(
        os.geteuid() == 0
        and Path('/proc/1/comm').read_text().strip() == 'systemd'
        and Path('/run/.containerenv').exists()
        and not Path('/usr/share/lanrith/installed.json').exists(),
        'Require an uninitialized disposable systemd container.',
    )
    require(
        {row['ifname'] for row in json.loads(base.run('ip', '-j', 'link').stdout)} == {'lo'}
        and not output.exists()
        and output.is_absolute()
        and output.parent.is_dir(),
        'Fixture topology/output exists.',
    )


def _prepare_binding_runtime(
    contract: dict, files: dict, metadata: dict, profile: BindingProfile, value: dict
) -> None:
    if profile.after_profile is not None:
        profile.after_profile(
            copy.deepcopy(value), dict(files), copy.deepcopy(contract), dict(metadata)
        )
    profile_fixture.publish_runtime(contract, metadata, 'c' * 64)
    policy_runtime.empty_bindings()


def _binding_proposal_client(
    observation: BindingObservation, profile: BindingProfile, contract: dict
) -> Callable:
    proposal = snapshot if observation.snapshot_provider is None else observation.snapshot_provider

    def submit() -> dict:
        if profile.service_graph is not None:
            return profile.service_graph.submit()
        return base.request(
            base.PROPOSAL,
            proposal(),
            client=base.ObserverClient(
                uid=1701, gid=1701, response_timeout=12 if contract['translation_manifests'] else 7
            ),
        ).get('reply', {})

    return submit


def _record_service_graph_result(candidate: Path, profile: BindingProfile, result: dict) -> None:
    if profile.service_graph is not None:
        result.update(
            test='offline-generated-policy-service-graph',
            reader_sha256=sha(candidate / 'router-policy-reader'),
            limits=[
                (
                    'synthetic TLS directory and accounting service; real reader/helper/collector '
                    'and bootstrap units'
                ),
                'real Kea seeded lease; no DHCP packets or RADIUS authentication',
                (
                    'development component bytes; no release admission, full image boot or '
                    'hardware acceptance'
                ),
            ],
        )


def _check_initial_withdrawal(bindings: Callable, submit: Callable) -> None:
    wait(lambda: not bindings()['complete'])
    denied = submit()
    require(
        denied.get('status') == 'rejected', 'Missing Kea evidence admitted a directory request.'
    )


@contextmanager
def _paused_kea() -> Iterator[None]:
    paused = int(
        base.run(
            'systemctl', 'show', '--property=MainPID', '--value', 'kea-dhcp4-server.service'
        ).stdout
    )
    os.kill(paused, signal.SIGSTOP)
    try:
        yield
    finally:
        os.kill(paused, signal.SIGCONT)


def qualify(
    candidate: Path,
    collector_sha: str,
    output: Path,
    *,
    profile: BindingProfile = _BINDING_PROFILE_DEFAULTS,
    observation: BindingObservation = _BINDING_OBSERVATION_DEFAULTS,
) -> None:
    """Exercise the candidate binding collector and write its native qualification evidence."""
    _check_binding_environment(output)
    observer = observation.observer

    sources, component = _install_binding_collector(profile, candidate, collector_sha)
    # Trusted companion fixtures can observe the same lifecycle through their
    # own admitted-style reader. These hooks are Python-only test composition;
    # no runtime command, directory input or CLI option can select executable code.
    # A companion may supply a disposable packet topology and the final native
    # ruleset after its own extension wiring. The same finalization compiler then
    # binds that ruleset; the normalized baseline is never replaced by the hook.
    observer, value = _prepare_observer_accounts(observer)
    value, files, interfaces, library = _configure_binding_network(
        profile, value, observation, observer
    )
    contract, ruleset = _prepare_binding_contract(library, files, profile, value)
    metadata = _compile_binding_profile(contract, observation, profile, ruleset, value)
    # A trusted companion may now install/start generated service dependencies
    # using the actual completed profile. No runtime CLI or source intent can
    # select this hook, and the baseline, floor and guard artifacts stay pinned.
    _prepare_binding_runtime(contract, files, metadata, profile, value)
    account, names, units = _install_binding_units(profile, files)
    bindings_dropin = _stage_binding_lease(files, units, account)
    if profile.service_graph is not None:
        profile.service_graph.install(candidate, contract, files, metadata, units)
    checks, observed = [], {}

    def bindings() -> dict:
        return json.loads((policy_runtime.BINDINGS / 'bindings.json').read_bytes())

    # Include two seconds for proposal delivery and the reply around the
    # selected helper's five- or ten-second authenticated request deadline.
    # Both providers are trusted Python-only fixture inputs. Retained maps use
    # the real compiler/baseline contract; directory proposals still enter the
    # same authenticated reader socket and independently checked source path.
    submit = _binding_proposal_client(observation, profile, contract)

    def observe() -> dict:
        return base.request(policy_runtime.OBSERVATIONS, base.OBSERVE).get('reply', {})

    try:
        base.run('systemctl', 'daemon-reload')
        base.run('systemctl', 'start', 'systemd-journald.service')
        # The base boot dependencies are deliberately not an image boot test.
        pid = _check_deny_only_enrollment(submit, bindings, contract, checks)
        _check_initial_grant(bindings, checks, submit, observe, observed)
        observation.record_stage('applied', value, files)
        if observation.admission_test is not None:
            # The companion owns its post-admission assertions and result.
            # The same finally block shuts down the graph and removes its links.
            observation.admission_test()
            return
        # Pause the real daemon while preserving its dependency state. An
        # explicit unit stop would also stop its Requires= dependents.
        with _paused_kea():
            _check_initial_withdrawal(bindings, submit)
            # A source query can consume its full deadline. Keep it stalled long
            # enough to cover helper supervision and the staged collector's final outcome.
            _check_kea_withdrawal(bindings, metadata, pid, observed, checks)
            observation.record_stage('incomplete', value, files)

        _check_recovered_bindings(bindings, pid)
        observation.record_stage('bindings-recovered', value, files)
        require(
            submit().get('grant_count', 0) > 0,
            'Fresh directory confirmation did not restore permission.',
        )
        observation.record_stage('directory-reconfirmed', value, files)
        checks.append(
            'recovered-producer-needs-fresh-directory-confirmation-without-helper-restart'
        )
        if profile.service_graph is not None:
            profile.service_graph.qualify(checks, observed, observe, bindings)
    except BaseException as failure:
        _record_binding_diagnostic(bindings, output, failure)
        raise
    finally:
        if profile.service_graph is not None:
            profile.service_graph.close()
        _stop_binding_units(names, units, bindings_dropin, interfaces)
    require(
        sources == {name: sha(ROOT / name) for name in sources}
        and sha(candidate / COLLECTOR) == collector_sha,
        'Source or candidate collector changed during qualification.',
    )
    result = {
        'schema': 1,
        'result': 'pass',
        'test': 'offline-nonempty-generated-policy-bindings',
        'access_backend': profile.access_backend,
        'assessed_at': datetime.now(UTC).isoformat(),
        'checks': checks,
        'observed': observed,
        'component': component,
        'collector_sha256': collector_sha,
        'source_sha256': sources,
        'external_network': False,
        'private_image_qualified': False,
        'selected_pinned_component_qualified': False,
        'limits': [
            'synthetic two-network topology, directory proposals and accounting service',
            (
                'real Kea serves a lease seeded before startup; no DHCP packets or RADIUS/LDAP '
                'authentication'
            ),
            'development component bytes only; no release/package admission',
            (
                'no application packets, translators, complete image boot, upgrade/fallback or '
                'physical acceptance'
            ),
        ],
    }
    _record_service_graph_result(candidate, profile, result)
    with output.open('xb') as stream:
        stream.write(canonical(result))
    sys.stdout.write(json.dumps({'result': 'pass', 'checks': len(checks)}) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--collector-sha256', required=True)
    parser.add_argument('--result', type=Path, required=True)
    parser.add_argument('--access-backend', choices=('legacy', 'tun'), default='legacy')
    args = parser.parse_args()
    qualify(
        args.candidate,
        args.collector_sha256,
        args.result,
        profile=BindingProfile(access_backend=args.access_backend),
    )
