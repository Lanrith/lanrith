#!/usr/bin/python3
"""Verify persistent identities and the actual final boot transaction."""

import hashlib
import inspect
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path


def check_chrony(root: Path | str) -> None:
    """Check the installed daemon and parse its configuration with the required syscall filter."""
    chronyd = ['/usr/sbin/chroot', str(root), '/usr/sbin/chronyd']
    version = subprocess.run(
        [*chronyd, '-v'], check=True, capture_output=True, text=True, timeout=10
    )
    if '+SCFILTER' not in version.stdout.split():
        msg = 'The assembled chronyd must support the required level-one syscall filter.'
        raise ValueError(msg)
    subprocess.run(
        [*chronyd, '-F', '1', '-p', '-f', '/etc/chrony/chrony.conf'],
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        timeout=10,
    )


def enabled_socket_units(root: Path) -> list:
    """Verify vendor boot sockets explicitly, including their service pairing."""
    names = set()
    for prefix in ('etc/systemd/system', 'run/systemd/system', 'usr/lib/systemd/system'):
        for activation in ('sockets.target.wants', 'sockets.target.requires'):
            names.update(path.name for path in (root / prefix / activation).glob('*.socket'))
    result = []
    for name in sorted(names):
        overrides = [
            root / prefix / name for prefix in ('etc/systemd/system', 'run/systemd/system')
        ]
        override = next((path for path in overrides if path.exists() or path.is_symlink()), None)
        if (
            override is not None
            and override.is_symlink()
            and override.readlink() == Path('/dev/null')
        ):
            continue
        result.append(name)
    return result


def _remove_obsolete_units(root: Path, unselected: tuple[str, ...] = ()) -> None:
    for prefix in ('usr/lib/systemd/system', 'etc/systemd/system'):
        system = root / prefix
        for pattern in (
            *unselected,
            'lanrith-credential-*.service',
            'lanrith-credentials.socket',
            'lanrith-credentials@.service',
            'lanrith-extension-credential-*.service',
            'lanrith-extension-credential-*.socket',
            'lanrith-slot-initialization.service',
            'lanrith-recovery-key.service',
            'lanrith-factory-failure-console@.service',
            'lanrith-grow-var.service',
            'lanrith-network-base.service',
            'lanrith-oob-address.service',
            'lanrith-oob-readiness.service',
            'lanrith-boot-health.service',
            'boot-complete.target.d/10-lanrith-health.conf',
            'systemd-repart.service.d/10-factory-boundary.conf',
            'lanrith-radius-runtime.service',
            'lanrith-routing-credentials.service',
            '*.service.d/50-lanrith-credentials.conf',
        ):
            for directory in (system, *system.glob('*.wants'), *system.glob('*.requires')):
                if directory.is_symlink():
                    continue
                for path in directory.glob(pattern):
                    if path.parent.resolve() != path.parent:
                        msg = 'Unexpected symlink in the inherited unit directory.'
                        raise ValueError(msg)
                    path.unlink()


def remove_obsolete_helpers(root: Path) -> None:
    """Drop launchers inherited from base images for retired or unselected services."""
    login = root / 'usr/lib/lanrith'
    if (root / 'etc/ssh/ssh_host_ed25519_key').is_file():
        (login / 'ensure-ssh-host-key').unlink(missing_ok=True)
    if not (root / 'usr/lib/systemd/system/lanrith-serial-idle-watchdog.service').is_file():
        for helper in ('verify-serial-passphrase', 'serial-idle-watchdog'):
            (login / helper).unlink(missing_ok=True)

    for name in ('lanrith-credentials', 'lanrith-extension-credentials'):
        (root / 'usr/bin' / name).unlink(missing_ok=True)
    inactive_translators = tuple(
        f'lanrith-{name}.service'
        for name in ('nat46', 'nat64', 'nat64-internal')
        if not (root / f'usr/share/lanrith/{name}.json').is_file()
    )
    _remove_obsolete_units(root, inactive_translators)

    for name in (
        'configure-nat46',
        'configure-nat64',
        'configure-nat64-internal',
        'disk-layout',
        'grow-var',
        'grow-var-or-defer',
        'hold-factory-failure-console',
        'run-recovery-key-console',
        'enroll-recovery-key',
        'verify-boot-health',
        'verify-host-hardening',
        'verify-oob-readiness',
        'activate-oob-address',
        'headscale-frr-runtime',
        'routing-runtime',
        'radius-runtime',
        'snmp-runtime',
        'verify-journal-flush',
        'verify-kea-sockets',
        'wait-for-kea-interfaces',
        'verify-ssh-listeners',
        'bind-runtime',
        'bind_runtime.py',
        'credential_runtime.py',
        'snmp_service.py',
        'snmp_credentials.py',
        'systemd_service.py',
    ):
        path = root / 'usr/lib/lanrith' / name
        if path.is_symlink():
            path.unlink()
        elif path.exists():
            if not path.is_file():
                msg = 'Obsolete runtime path is not a regular file.'
                raise ValueError(msg)
            path.unlink()


def _remove_inactive_profile_units(root: Path, modules: list[str], *, vpp: bool = False) -> None:
    legacy_units = []
    if not vpp:
        legacy_units.extend(
            (
                'lanrith-service-namespace.service',
                'lanrith-unbound-network.service',
                'lanrith-chrony-network.service',
                'lanrith-unbound-private.service',
                'lanrith-vpp-service-attachment.service',
                'lanrith-prometheus-node-exporter.service',
            )
        )
        for name in (
            'configure-vpp-service-attachment',
            'enable-unbound-network',
            'disable-unbound-network',
            'enable-chrony-network',
            'disable-chrony-network',
        ):
            (root / 'usr/lib/lanrith' / name).unlink(missing_ok=True)
    if 'runtime/hardware/hardware.py' not in modules:
        legacy_units.append('lanrith-vpp-device.service')
    if 'runtime/host_access/serial_idle_watchdog.py' not in modules:
        legacy_units.append('lanrith-serial-idle-watchdog.service')
    if 'runtime/policy/policy_runtime.py' not in modules:
        legacy_units.extend(
            ('lanrith-policy-*.service', 'lanrith-policy-*.socket', 'lanrith-policy-*.timer')
        )
    _remove_obsolete_units(root, tuple(legacy_units))


def remove_vpp_hugepage_default(root: Path) -> None:
    """Remove the package sysctl that would override the boot-time huge-page allocation."""
    path = root / 'etc/sysctl.d/80-vpp.conf'
    if path.is_symlink():
        msg = 'Unexpected VPP sysctl symlink.'
        raise ValueError(msg)
    if path.exists():
        before = path.read_text()
        after = ''.join(
            line
            for line in before.splitlines(keepends=True)
            if not re.match(r'^\s*-?vm[./]nr_hugepages\s*=', line)
        )
        if after != before:
            path.write_text(after)


def _policy_capability(root: Path, name: str) -> None:
    marker = root / 'usr/share/router-policy-agent' / name
    expected = (name + '\n').encode()
    if not marker.exists():
        msg = f'Dynamic WAN policy requires an authenticated policy package with {name}.'
        raise ValueError(msg)

    info = marker.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
        or info.st_size != len(expected)
        or marker.read_bytes() != expected
    ):
        msg = 'Unsafe policy component capability marker.'
        raise ValueError(msg)


def policy_compiler_dependencies(root: Path) -> None:
    """Allow Debian's versioned interpreter link within the image's bin directory."""
    if (root / 'usr/share/lanrith/wan.json').is_file():
        _policy_capability(root, 'live-wan-v2')
        _policy_capability(root, 'ipv6-ownership-v1')

    for relative in ('usr/bin/router-policy-profile', 'usr/sbin/nft', 'usr/bin/python3'):
        path = root / relative
        if relative == 'usr/bin/python3' and path.is_symlink():
            target = path.readlink()
            if not re.fullmatch(r'python3\.[0-9]+', target.as_posix()):
                msg = 'Policy profile interpreter link is unsafe.'
                raise ValueError(msg)
            path = path.parent / target
        if not path.is_file() or path.is_symlink():
            raise ValueError('Policy profile compiler dependency is unavailable: ' + relative)


def finalize_binding_worker(root: Path) -> None:
    """Select the collector interface actually shipped in the authenticated package."""
    marker = root / 'usr/share/router-policy-agent/binding-worker-v1'
    system = root / 'etc/systemd/system'
    current = system / 'lanrith-policy-bindings.service.d/65-lanrith-kea.conf'
    if not current.is_file() or not marker.exists():
        return
    supported_marker = b'binding-worker-v1\n'
    info = marker.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
        or info.st_size != len(supported_marker)
        or marker.read_bytes() != supported_marker
    ):
        msg = 'Binding worker capability has unsafe metadata or unsupported contents.'
        raise ValueError(msg)
    vendor = root / 'usr/lib/systemd/system'
    (vendor / 'lanrith-policy-evidence.socket').write_text(
        '[Unit]\nDescription=Accept a private policy ownership evidence request\n'
        '[Socket]\nListenStream=/run/lanrith-policy-evidence.sock\nSocketMode=0600\n'
        'Accept=yes\nMaxConnections=1\nRemoveOnStop=yes\n'
    )
    (vendor / 'lanrith-policy-evidence@.service').write_text(
        '[Unit]\nDescription=Collect local accounting, lease and placement evidence\n'
        '[Service]\nType=exec\nUser=lanrith-policy-evidence\nGroup=lanrith-policy-evidence\n'
        'SupplementaryGroups=systemd-journal\nUMask=0077\n'
        'ExecStart=/usr/bin/router-policy-collector -binding-worker\n'
        'StandardInput=socket\nStandardOutput=socket\nStandardError=journal\n'
        'RuntimeDirectory=lanrith-policy-evidence\nRuntimeDirectoryMode=0700\n'
        'RuntimeDirectoryPreserve=yes\nRuntimeMaxSec=32s\nTimeoutStopSec=1s\n'
        'CapabilityBoundingSet=\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n'
        'PrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n'
        'ProtectKernelLogs=yes\nProtectControlGroups=yes\nRestrictNamespaces=yes\n'
        'RestrictAddressFamilies=AF_UNIX AF_NETLINK\nIPAddressDeny=any\n'
        'InaccessiblePaths=-/run/kea -/run/lanrith-policy -/run/router-policy-reader '
        '-/var/lib/lanrith -/run/router-policy-ipc\nMemoryMax=128M\nMemorySwapMax=0\nTasksMax=32\n'
    )
    identity = root / 'usr/lib/sysusers.d/80-lanrith-policy-evidence.conf'
    identity.write_text(
        'u lanrith-policy-evidence - "Policy accounting evidence" /nonexistent /usr/sbin/nologin\n'
    )
    # The image's /etc may be immutable at boot. Provision the evidence
    # account while the image still permits writes to its account database.
    subprocess.run(
        [
            '/usr/sbin/chroot',
            str(root),
            '/usr/bin/systemd-sysusers',
            '/usr/lib/sysusers.d/80-lanrith-policy-evidence.conf',
        ],
        check=True,
        stdin=subprocess.DEVNULL,
        timeout=30,
    )
    worker = system / 'lanrith-policy-evidence@.service.d'
    worker.mkdir(exist_ok=True)
    current.replace(worker / current.name)
    current.with_name('70-lanrith-worker.conf').write_text(
        '[Unit]\nRequires=lanrith-policy-evidence.socket\nAfter=lanrith-policy-evidence.socket\n'
        '[Service]\nExecStart=\nExecStart=/usr/lib/lanrith/policy-runtime bindings-worker-loop\n'
        'SupplementaryGroups=\nRestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX\n'
        'InaccessiblePaths=-/run/kea -/run/lanrith-kea-leases -/run/lanrith-policy-evidence '
        '-/var/log/journal -/run/log/journal -/run/router-policy-reader -/run/router-policy-ipc\n'
    )


_ADDITIVE_BUILD = r"""
import json, pathlib, subprocess

def command(*args):
    return subprocess.run(args, check=True, capture_output=True, stdin=0, timeout=30).stdout

config = '/etc/router-policy-agent/agent-v1.json'
directory = '/etc/router-policy-agent/reader-v1.json'
rules = '/etc/nftables.conf'
extension = '/usr/share/lanrith/policy-v3.nft'
checker = '/usr/bin/router-policy-check'
compiler = '/usr/bin/router-policy-profile'
site = json.loads(pathlib.Path('/usr/share/lanrith/policy-evidence-v1.json').read_bytes())
installation = json.loads(pathlib.Path(config).read_bytes())['installation']
result = json.loads(command(checker, 'config', config))
reader = json.loads(command(checker, 'provider', directory))
if (reader['authority'] != installation['directory_authority'] or
        site['owner_revision'] != installation['owner_revision'] or
        site['topology'] != installation['topology']):
    raise ValueError('Inconsistent owner inputs.')
if result['mode']=='enforce':
    source = '/usr/lib/lanrith-build/additive-preview.json'
    reviewed = json.loads(command(checker, 'preview', source))
    migration = installation['migration']
    prior = json.loads(pathlib.Path(source).read_bytes())
    shadow = {key:value for key,value in installation.items() if key!='migration'}
    if (reviewed['preview_sha256'] != migration['preview_sha256'] or
            reviewed['owner_revision'] != installation['owner_revision'] or
            reviewed['inventory']['previous_image'] != migration['previous_image'] or
            reviewed['missing_selectors'] or reviewed['unsupported_paths'] or
            prior['config'] != {'schema':1,'mode':'shadow','installation':shadow}):
        raise ValueError('Unreviewed migration or incomplete path evidence.')
elif result['mode']=='shadow':
    command('/usr/sbin/nft', '-c', '-f', rules)
    rules = '/usr/lib/lanrith-build/additive-shadow.nft'
else:
    raise ValueError('Unknown policy image mode.')
flags = []
for interface in site['interfaces']:
    command('/usr/sbin/ip','link','add','dev',interface,'type','dummy')
    flags.extend(['--interface', interface])
command('/usr/sbin/nft','-f',rules)
command('/usr/sbin/nft','-f',extension)
observation = json.loads(command(compiler,'inspect'))
inputs = ['--config',config,'--ruleset',rules,'--extension',extension]
compiled = command(compiler,'compile',*inputs,*flags,'--kernel-sha256',observation['kernel_sha256'])
path = pathlib.Path('/etc/router-policy-agent/profile-v1.json')
with path.open('xb') as stream:
    stream.write(compiled)
checked = command(compiler,'verify',*inputs,'--profile',path)
if checked != compiled:
    raise ValueError('Offline profile verification failed.')
"""


def _private_policy_files(root: Path) -> None:
    groups = {
        fields[0]: int(fields[2])
        for row in (root / 'etc/group').read_text().splitlines()
        if (fields := row.split(':')) and fields[2:3]
    }
    directory = root / 'etc/router-policy-agent'
    if (
        directory.resolve() != directory
        or not directory.is_dir()
        or not groups['router-policy-ipc']
    ):
        msg = 'Unsafe policy configuration directory or missing worker group.'
        raise ValueError(msg)

    for relative, group in (
        ('etc/router-policy-agent/reader-v1.json', 'router-policy-reader'),
        ('etc/router-policy-agent/agent-v1.json', 'router-policy-ipc'),
        ('etc/router-policy-agent/profile-v1.json', 'router-policy-helper'),
        ('etc/nftables.conf', 'router-policy-helper'),
    ):
        path = root / relative
        if (
            path.resolve() != path
            or not path.is_file()
            or not groups[group]
            or path.stat().st_nlink != 1
        ):
            raise ValueError
        os.chown(path, 0, groups[group])
        path.chmod(0o640)

    # The overlay starts root-only. Allow the workers to traverse the directory
    # after each file has its own reader group, without granting a directory listing.
    os.chown(directory, 0, groups['router-policy-ipc'])
    directory.chmod(0o710)


def verify_policy_access(root: Path) -> None:
    """Open the finalized inputs with the packaged checker under the service accounts."""
    for role in ('reader', 'collector', 'reconcile', 'helper'):
        user = 'router-policy-' + role
        checks = [('config', 'agent-v1.json')]
        if role == 'reader':
            checks.append(('provider', 'reader-v1.json'))
        for action, name in checks:
            subprocess.run(
                [
                    '/usr/sbin/chroot',
                    f'--userspec={user}:router-policy-ipc',
                    '--groups=router-policy-reader' if role == 'reader' else '--groups=',
                    str(root),
                    '/usr/bin/router-policy-check',
                    action,
                    '/etc/router-policy-agent/' + name,
                ],
                check=True,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=30,
            )


def finalize_additive(root: Path) -> None:
    """Pin a clean installation in a new network namespace, never on the running router."""
    site = root / 'usr/share/lanrith/policy-evidence-v1.json'
    marker = root / 'usr/share/router-policy-agent/additive-v1'
    previous = root / 'usr/lib/lanrith-build/policy-baseline.json'
    if marker.exists() and previous.exists():
        msg = 'Legacy delegation must be reviewed before selecting the Rust component.'
        raise ValueError(msg)
    groups = '/usr/lib/sysusers.d/lanrith-evidence.conf'
    if (root / groups.lstrip('/')).is_file():
        accounts = [groups]
        if site.is_file():
            accounts.extend(
                [
                    '/usr/lib/sysusers.d/75-router-policy.conf',
                    '/usr/lib/sysusers.d/85-lanrith-additive.conf',
                ]
            )
        subprocess.run(
            ['/usr/sbin/chroot', str(root), '/usr/bin/systemd-sysusers', *accounts],
            check=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
        )
    if not site.is_file():
        return
    _policy_capability(root, 'additive-v1')
    _directory_authorities(root, json.loads(site.read_bytes()))
    preview = root / 'usr/lib/lanrith-build/additive-preview.json'
    if preview.exists():
        preview.chmod(0o600)
    try:
        subprocess.run(
            [
                '/usr/bin/unshare',
                '--net',
                '--fork',
                '--',
                '/usr/sbin/chroot',
                str(root),
                '/usr/bin/python3',
                '-I',
                '-S',
                '-c',
                _ADDITIVE_BUILD,
            ],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=90,
            env={'PATH': '/usr/sbin:/usr/bin'},
        )
    except subprocess.CalledProcessError:
        msg = 'Isolated policy validation or installation verification failed.'
        raise ValueError(msg) from None
    finally:
        preview.unlink(missing_ok=True)
        (root / 'usr/lib/lanrith-build/additive-shadow.nft').unlink(missing_ok=True)
    # The runtime boundary rejects even an empty build directory. Preserve
    # unexpected inputs and fail the build instead of deleting them.
    preview.parent.rmdir()
    _private_policy_files(root)
    verify_policy_access(root)


def finalize_policy(root: Path) -> None:
    """Compile and consume the policy baseline inside an isolated netns."""
    source = root / 'usr/lib/lanrith-build/policy-baseline.json'
    if not source.exists() and not source.is_symlink():
        return
    info = source.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        msg = 'Build-only policy compiler input has unsafe metadata.'
        raise ValueError(msg)
    policy_compiler_dependencies(root)
    finalize_binding_worker(root)
    scratch = root / 'run/lanrith-policy-build'
    if scratch.exists() or scratch.is_symlink():
        msg = 'Policy profile scratch path already exists.'
        raise ValueError(msg)
    scratch.mkdir(mode=0o700)
    _compile_policy_in_namespace(root)
    _install_policy_profile(root, scratch)
    if (root / 'usr/lib/systemd/system' / r'run-lanrith\x2dpolicy-config.mount').is_file():
        finalize_policy_inputs(root)
        make_policy_seed(root, scratch)

    shutil.rmtree(scratch)
    shutil.rmtree(root / 'usr/lib/lanrith-build')


def make_policy_seed(root: Path, scratch: Path) -> None:
    """Let the image's pinned helper produce the exact first-install records."""
    config = scratch / 'initial-config'
    config.mkdir(mode=0o700)
    state = scratch / 'initial-state'
    state.mkdir(mode=0o700)
    helper = json.loads((root / 'etc/router-policy-agent/config/helper.json').read_bytes())
    helper['state_directory'] = '/' + str(state.relative_to(root))
    with (config / 'helper.json').open('x') as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(helper, stream)
    proc = root / 'proc'
    proc.mkdir(exist_ok=True)
    subprocess.run(
        [
            '/usr/bin/unshare',
            '--mount',
            '--pid',
            '--fork',
            '--propagation=private',
            '--mount-proc=' + str(proc),
            '/usr/sbin/chroot',
            str(root),
            '/usr/bin/router-policy-helper',
            '-config-directory',
            '/' + str(config.relative_to(root)),
            '-initialize-state',
        ],
        check=True,
        timeout=30,
    )
    if {p.name for p in state.iterdir()} != {'.lock', 'state.json', 'ownership-epoch.json'}:
        msg = 'Native helper produced an unexpected first-install inventory.'
        raise ValueError(msg)
    target = root / 'usr/share/lanrith/provisioning/policy-store'
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(state, target)


def finalize_policy_inputs(root: Path) -> None:
    """Resolve service UIDs, compiler pins and translation hashes in the final image."""
    base = root / 'etc/router-policy-agent'
    contract = json.loads((base / 'runtime/runtime.json').read_bytes())
    profile = json.loads((root / contract['profile_metadata'].lstrip('/')).read_bytes())
    users = {
        fields[0]: (int(fields[2]), int(fields[3]))
        for row in (root / 'etc/passwd').read_text().splitlines()
        if (fields := row.split(':'))[3:4]
    }
    reader, operator = (
        users[name][0] for name in ('router-policy-reader', 'router-policy-operator')
    )
    if not reader or not operator or reader == operator:
        msg = 'Policy reader and operator require distinct service identities.'
        raise ValueError(msg)
    entries = [
        {
            'kind': row['kind'],
            'manifest': row['manifest'],
            'sha256': hashlib.sha256((root / row['manifest'].lstrip('/')).read_bytes()).hexdigest(),
        }
        for row in contract['translation_manifests']
    ]
    encoded = json.dumps(
        {'schema_version': 1, 'translations': entries}, sort_keys=True, separators=(',', ':')
    ).encode()
    generation = {
        'schema_version': 1,
        'sequence': 1,
        'ready': True,
        'floor_hash': profile['floor_sha256'],
        'mapping_hash': hashlib.sha256(encoded).hexdigest(),
    }
    helper = {
        'schema_version': 1,
        'mode': 'enforce',
        'backend': 'tun',
        'profile': {
            'directory': contract['profile_directory'],
            'sha256': profile['profile_sha256'],
        },
        'generation_directory': contract['generation_directory'],
        'state_directory': contract['state_directory'],
        'nft_executable': contract['nft_executable'],
        'conntrack_executable': '/usr/sbin/conntrack',
        'reader_uid': reader,
        'operator_uid': operator,
        'request_timeout_ms': 10000 if entries else 5000,
        'request_socket': '/run/router-policy-ipc/requests.sock',
        'status_socket': '/run/router-policy-ipc/status.sock',
        'expected_generation': generation,
    }
    if observer := contract.get('observer'):
        if observer['uid'] in (0, reader, operator) or users.get(observer['user']) != (
            observer['uid'],
            observer['gid'],
        ):
            msg = 'Policy observation identity differs from the image account.'
            raise ValueError(msg)
        helper.update(
            observer_uid=observer['uid'],
            observations_socket='/run/lanrith-policy-observations/observations.sock',
        )
    for path, data in (
        (base / 'config/helper.json', helper),
        (base / 'generation/generation.json', generation),
    ):
        path.parent.mkdir(mode=0o700)
        with path.open('x') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(json.dumps(data, sort_keys=True, separators=(',', ':')) + '\n')
    rules = base / 'profile/load-guards.nft'
    with rules.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o400)
        stream.write(b'add table netdev lanrith_identity\nflush table netdev lanrith_identity\n')
        stream.write((base / 'profile/guards.nft').read_bytes())


def verify_reader(directory: dict, configuration: bytes) -> None:
    """Check the compiled directory mapping with the native consumer at build time."""
    subprocess.run(
        ['/usr/bin/router-policy-reader', '-check-config', '-check-bind-dn', directory['bind_dn']],
        input=configuration,
        timeout=10,
        check=True,
    )


def _compile_policy_in_namespace(root: Path) -> None:
    program = (
        'import subprocess\n'
        + inspect.getsource(verify_reader)
        + r"""
import json, pathlib, subprocess, sys
sys.path.insert(0, '/usr/lib/lanrith')
contract = json.loads(pathlib.Path('/etc/router-policy-agent/runtime/runtime.json').read_bytes())
directory = contract['directory']
if 'mapping' in directory or 'search_mode' in directory:
    reader = pathlib.Path('/etc/router-policy-agent/reader/reader.json')
    verify_reader(directory, reader.read_bytes())
root = pathlib.Path('/run/lanrith-policy-build')
backend = pathlib.Path('/usr/lib/lanrith-build/policy-backend')
selected = backend.read_text().strip()
if selected != 'tun':
    raise ValueError('Image finalization requires the supported TUN backend.')
interfaces = pathlib.Path('/usr/lib/lanrith-build/policy-interfaces.json')
for interface in json.loads(interfaces.read_text()):
    subprocess.run(['/usr/sbin/ip', 'link', 'add', 'dev', interface, 'type', 'dummy'], check=True)
extra = ['-guards', '/usr/lib/lanrith-build/policy-egress.nft']
# Loading and listing share this disposable namespace; numeric identifiers keep
# the immutable program pin independent of the builder's account database.
# The outer process already supplies /dev/null as fd 0. The unfinished image
# has no mounted /dev; inherit that descriptor instead of opening it in chroot.
subprocess.run(['/usr/sbin/nft', '-f', '/etc/nftables.conf'],
    check=True, stdin=0, capture_output=True)
subprocess.run(['/usr/sbin/nft', '-f', '/usr/lib/lanrith-build/policy-egress.nft'], check=True)
listing = subprocess.run(['/usr/sbin/nft', '-j', '-n', 'list', 'ruleset'],
    check=True, stdin=0, capture_output=True).stdout
(root/'ruleset.json').write_bytes(listing)
(root/'output').mkdir(mode=0o700)
subprocess.run(['/usr/bin/router-policy-profile', '-backend', selected,
    '-baseline', '/usr/lib/lanrith-build/policy-baseline.json',
    '-ruleset', '/run/lanrith-policy-build/ruleset.json',
    '-output-directory', '/run/lanrith-policy-build/output']+extra,
    check=True, stdin=0)
"""
    )
    result = subprocess.run(
        [
            '/usr/bin/unshare',
            '--net',
            '--fork',
            '--',
            '/usr/sbin/chroot',
            str(root),
            '/usr/bin/python3',
            '-I',
            '-S',
            '-c',
            program,
        ],
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        env={'PATH': '/usr/sbin:/usr/bin'},
    )
    if result.returncode:
        msg = 'Policy profile compilation failed in its isolated namespace.'
        raise ValueError(msg)


def _install_policy_profile(root: Path, scratch: Path) -> None:
    output = scratch / 'output'
    expected = {'router-profile.json', 'router-guards.nft', 'router-profile-metadata.json'}
    if {path.name for path in output.iterdir()} != expected:
        msg = 'Policy profile compiler emitted an unexpected artifact set.'
        raise ValueError(msg)
    metadata = json.loads((output / 'router-profile-metadata.json').read_text())
    if (
        set(metadata) != {'schema_version', 'profile_sha256', 'floor_sha256', 'guards_sha256'}
        or metadata['schema_version'] != 1
    ):
        msg = 'Policy profile metadata is malformed.'
        raise ValueError(msg)
    profile = (output / 'router-profile.json').read_bytes()
    if not profile.endswith(b'\n') or profile.endswith(b'\n\n'):
        msg = 'Policy profile compiler emitted an ambiguous record terminator.'
        raise ValueError(msg)
    profile = profile[:-1]
    guards = (output / 'router-guards.nft').read_bytes()
    for data, key in ((profile, 'profile_sha256'), (guards, 'guards_sha256')):
        if hashlib.sha256(data).hexdigest() != metadata[key]:
            msg = 'Policy profile artifact differs from its compiler pin.'
            raise ValueError(msg)
    destination = root / 'etc/router-policy-agent/profile'
    if destination.exists() or destination.is_symlink():
        msg = 'Policy runtime profile destination already exists.'
        raise ValueError(msg)
    destination.mkdir(mode=0o700, parents=True)
    (destination / 'profile.json').write_bytes(profile)
    (destination / 'profile.json').chmod(0o400)
    (output / 'router-guards.nft').replace(destination / 'guards.nft')
    (destination / 'guards.nft').chmod(0o400)
    (output / 'router-profile.json').unlink()
    public = root / 'usr/share/lanrith/policy-profile-metadata.json'
    if public.exists() or public.is_symlink():
        msg = 'Policy profile metadata destination already exists.'
        raise ValueError(msg)
    (output / 'router-profile-metadata.json').replace(public)
    public.chmod(0o444)
    # Independent readers consume the image's compiled native objects. Never
    # give them the delegation model or let them learn a baseline at runtime.
    observed = root / 'usr/share/lanrith/policy-program.json'
    if observed.exists() or observed.is_symlink():
        msg = 'Native policy observation destination already exists.'
        raise ValueError(msg)
    listing = json.loads((scratch / 'ruleset.json').read_bytes())
    observed.write_text(
        json.dumps(
            {
                'schema_version': 1,
                'backend': 'tun',
                'program_sha256': metadata['floor_sha256'],
                'objects': [row for row in listing['nftables'] if 'metainfo' not in row],
            },
            sort_keys=True,
            separators=(',', ':'),
        )
        + '\n'
    )
    observed.chmod(0o444)


def directory_trust_metadata(authority: bytes) -> dict[str, int]:
    """Inspect the final public trust bundle once, before signing the image."""
    text = authority.decode('ascii')
    blocks = re.findall(
        r'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n', text
    )
    if (
        len(authority) > MAX_TRUST_BYTES
        or not 1 <= len(blocks) <= MAX_TRUST_CERTIFICATES
        or ''.join(blocks) != text
    ):
        msg = 'Invalid directory trust bundle.'
        raise ValueError(msg)
    result = {}
    for block in blocks:
        parsed = subprocess.run(
            ['/usr/bin/openssl', 'x509', '-noout', '-enddate'],
            input=block.encode('ascii'),
            capture_output=True,
            timeout=3,
            env={'LC_ALL': 'C'},
            check=False,
        )
        if parsed.returncode or not parsed.stdout.startswith(b'notAfter='):
            msg = 'Invalid directory trust certificate.'
            raise ValueError(msg)
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(block)).hexdigest()
        result[fingerprint] = int(
            ssl.cert_time_to_seconds(parsed.stdout[9:].decode('ascii').strip())
        )
    return result


MAX_TRUST_BYTES = 64 * 1024
MAX_TRUST_CERTIFICATES = 16


def directory_metrics(anchors: dict[str, int], endpoints: int) -> str:
    """Publish directory inventory from the signed certificate bundle and pinned addresses."""
    return (
        f'lanrith_router_directory_tls_endpoints_total {endpoints}\n'
        'lanrith_router_metrics_query_success{collector="directory_trust"} 1\n'
        + ''.join(
            'lanrith_router_directory_trust_certificate_not_after_seconds'
            f'{{sha256="{fingerprint}"}} {expiry}\n'
            for fingerprint, expiry in sorted(anchors.items())
        )
    )


def _directory_authorities(root: Path, manifest: dict) -> dict[str, int]:
    ca = root / manifest['ca_file'].lstrip('/')
    if ca.resolve() != ca or not ca.is_file():
        msg = 'Directory observer trust bundle is missing or unsafe.'
        raise ValueError(msg)
    return directory_trust_metadata(ca.read_bytes())


def _finalize_directory(root: Path, formats: set[str]) -> None:
    placement = root / 'usr/share/lanrith/radius-placement.json'
    if placement.is_file():
        _directory_authorities(root, json.loads(placement.read_bytes()))
    if (root / 'etc/router-policy-agent/reader-v1.json').is_file():
        return
    if 'directory-password' in formats and (
        not placement.is_file() or (root / 'etc/router-policy-agent/runtime/runtime.json').is_file()
    ):
        _finalize_reader(root)


def finalize_private_configs(root: Path) -> None:
    """Set target service ownership using only the assembled image's group registry."""
    catalog = root / 'usr/share/lanrith/credentials.json'
    entries = json.loads(catalog.read_bytes())['credentials'] if catalog.is_file() else []
    formats = {entry['format'] for entry in entries}
    if (root / 'etc/frr/frr.conf').is_file():
        formats.add('bgp-token')
    manifest = root / 'usr/share/lanrith/directory-health.json'
    if manifest.is_file():
        directory = json.loads(manifest.read_bytes())
        metadata = _directory_authorities(root, directory)
        textfiles = manifest.parent / 'metrics'
        textfiles.mkdir(exist_ok=True)
        (textfiles / 'directory.prom').write_text(
            directory_metrics(metadata, len(directory['addresses']))
        )
    if not formats:
        return
    groups = {
        fields[0]: int(fields[2])
        for row in (root / 'etc/group').read_text().splitlines()
        if (fields := row.split(':')) and fields[2:3]
    }
    for kind, relative, group in (
        ('tsig-base64', 'etc/bind/lanrith-keys.conf', 'bind'),
        ('bgp-token', 'etc/frr/frr.conf', 'frr'),
        ('radius-secret', 'etc/freeradius/3.0/proxy.conf', 'freerad'),
    ):
        if kind in formats:
            path = root / relative
            if path.resolve() != path or not path.is_file():
                msg = 'Private native configuration is missing or unsafe.'
                raise ValueError(msg)
            os.chown(path, 0, groups[group])
            path.chmod(0o640)

    _finalize_directory(root, formats)


def _finalize_reader(root: Path) -> None:
    reader = root / 'etc/router-policy-agent/reader'
    config = json.loads((root / 'etc/router-policy-agent/runtime/runtime.json').read_bytes())
    ca = root / config['directory']['ca_file'].lstrip('/')
    if ca.resolve() != ca or not ca.is_file() or reader.resolve() != reader:
        msg = 'Private directory reader trust material is missing or unsafe.'
        raise ValueError(msg)
    (account,) = [
        fields
        for line in (root / 'etc/passwd').read_text().splitlines()
        if (fields := line.split(':'))[0] == 'router-policy-reader'
    ]
    uid, gid = int(account[2]), int(account[3])
    if not uid or not gid:
        msg = 'Directory reader requires a dedicated account.'
        raise ValueError(msg)
    with (reader / 'ca.pem').open('xb') as stream:
        stream.write(ca.read_bytes())
    for path in (
        reader,
        *(reader / name for name in ('reader.json', 'credentials.json', 'ca.pem')),
    ):
        if path.resolve() != path:
            msg = 'Unsafe directory reader configuration.'
            raise ValueError(msg)
        os.chown(path, uid, gid)
        path.chmod(0o700 if path == reader else 0o600)


_PARSER_MOUNTS = """
root=$1
shift
mount -t tmpfs -o mode=0755 tmpfs "$root/dev"
for dev in null zero random urandom; do
    touch "$root/dev/$dev"
    mount --bind "/dev/$dev" "$root/dev/$dev"
done
mount -t tmpfs -o mode=0755 tmpfs "$root/run"
mount -t proc -o ro,nosuid,nodev,noexec proc "$root/proc"
exec chroot "$root" "$@"
"""

_PARSER_COMMANDS = """
import json, pathlib, subprocess, sys
for name in ('named', 'kea', 'freeradius', 'frr'):
    pathlib.Path('/run', name).mkdir()
for args in json.loads(sys.argv[1]):
    if args[0] == '/usr/sbin/kea-dhcp4':
        config = json.loads(pathlib.Path(args[-1]).read_bytes())['Dhcp4']
        for iface in config['interfaces-config']['interfaces']:
            link = ['/usr/sbin/ip', 'link', 'add', 'dev', iface, 'type', 'dummy']
            subprocess.run(link, check=True)
    # Parser diagnostics can echo a credential-bearing line.
    result = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    if result.returncode:
        sys.exit(f'{args[0]} rejected the assembled configuration (exit {result.returncode}).')
"""


def verify_compiled_files(root: Path, expected: dict[str, str], *, owner: int = 0) -> None:
    """Verify immutable files in the merged root against their compiled hashes."""
    prefix = 'usr/share/lanrith/sysupdate/'
    definitions = {name.removeprefix(prefix) for name in expected if name.startswith(prefix)}
    if definitions and {entry.name for entry in (root / prefix).iterdir()} != definitions:
        msg = 'Sysupdate definition directory differs from the compiled transfer set.'
        raise ValueError(msg)

    for name, digest in expected.items():
        path = root / name
        info = path.lstat()
        if (
            path.resolve() != path
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid != owner
            or info.st_nlink != 1
            or info.st_mode & 0o022
        ):
            msg = f'Unsafe compiled file in final image: {name}'
            raise ValueError(msg)
        with path.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != digest:
                msg = f'Compiled file changed: {name}'
                raise ValueError(msg)


def _verify_service_configuration(root: Path) -> None:
    health_units = json.loads((root / 'usr/share/lanrith/health.json').read_bytes())['units']
    validators = {
        'frr.service': ['/usr/bin/vtysh', '-C', '-f', '/etc/frr/frr.conf'],
        'freeradius.service': ['/usr/sbin/freeradius', '-Cx'],
        'kea-dhcp4-server.service': ['/usr/sbin/kea-dhcp4', '-t', '/etc/kea/kea-dhcp4.conf'],
        'named.service': ['/usr/bin/named-checkconf', '/etc/bind/named.conf'],
    }
    commands = [args for unit, args in validators.items() if unit in health_units]
    if 'named.service' in health_units:
        commands.extend(
            ['/usr/bin/named-checkzone', zone.name[3:], '/' + str(zone.relative_to(root))]
            for zone in sorted((root / 'usr/share/lanrith/zones').glob('db.*'))
        )
    if commands:
        # BIND opens random devices at startup. Kea resolves named links even in
        # parser mode. All mounts, interfaces and daemon scratch data die here.
        subprocess.run(
            [
                '/usr/bin/unshare',
                '--mount',
                '--pid',
                '--net',
                '--fork',
                '--propagation',
                'private',
                '/bin/sh',
                '-eu',
                '-c',
                _PARSER_MOUNTS,
                'validate-service-files',
                str(root),
                '/usr/bin/python3',
                '-I',
                '-S',
                '-c',
                _PARSER_COMMANDS,
                json.dumps(commands),
            ],
            check=True,
            stdin=subprocess.DEVNULL,
            timeout=90,
        )
    if 'chrony.service' in health_units:
        check_chrony(root)
    if 'unbound.service' in health_units:
        control = subprocess.run(
            ['/usr/sbin/chroot', str(root), '/usr/sbin/unbound-checkconf', '-o', 'control-enable'],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if control.stdout.strip() != 'no':
            msg = 'The assembled Unbound configuration must disable administrative control.'
            raise ValueError(msg)


def _brand_os_release(root: Path, installed: dict) -> None:
    os_release = root / 'usr/lib/os-release'
    lines = os_release.read_text().splitlines()
    image_id = installed['image_id']
    sequence = str(installed['deployment_sequence'])
    platform_version = installed['platform_version']

    # systemd-boot reads the title and image version from the UKI's .osrel section.
    branding = {
        'NAME': 'Lanrith',
        'PRETTY_NAME': f'{image_id} deployment-{sequence} (Lanrith {platform_version})',
        'ID': 'lanrith',
        'ID_LIKE': 'debian',
        'VERSION': platform_version,
        'VERSION_ID': platform_version,
        'IMAGE_ID': image_id,
        'IMAGE_VERSION': sequence,
        'LANRITH_DEPLOYMENT_SEQUENCE': sequence,
    }
    lines = [line for line in lines if line.partition('=')[0] not in branding]
    os_release.write_text(
        '\n'.join(lines + [key + '=' + json.dumps(value) for key, value in branding.items()]) + '\n'
    )


def _rename_admin_account(root: Path, username: str) -> None:
    if any(
        line.split(':')[0] == username for line in (root / 'etc/passwd').read_text().splitlines()
    ):
        msg = 'Administrator account conflicts with a reserved service identity.'
        raise ValueError(msg)

    for name in ('passwd', 'shadow', 'group', 'gshadow'):
        path = root / 'etc' / name
        if not path.is_file():
            continue
        lines = []
        for line in path.read_text().splitlines():
            fields = line.split(':')
            if fields[0] == 'admin':
                fields[0] = username
                if name == 'passwd':
                    fields[5] = '/home/' + username
            if name in ('group', 'gshadow'):
                fields[-1] = ','.join(
                    username if member == 'admin' else member for member in fields[-1].split(',')
                )
            lines.append(':'.join(fields))
        path.write_text('\n'.join(lines) + '\n')


def _rename_sysusers_admin(root: Path, username: str) -> None:
    for path in (root / 'usr/lib/sysusers.d').glob('*.conf'):
        lines = []
        for line in path.read_text().splitlines():
            fields = line.split()
            if len(fields) > 1 and fields[0] in ('u', 'g', 'm') and fields[1] == 'admin':
                fields[1] = username
                lines.append(' '.join(fields))
            else:
                lines.append(line)
        path.write_text('\n'.join(lines) + '\n')


def _verify_accounts(root: Path, username: str, avahi_clients: list[str]) -> None:
    users = {
        row[0]: {'uid': int(row[2]), 'gid': int(row[3])}
        for line in (root / 'etc/passwd').read_text().splitlines()
        if line and (row := line.split(':'))
    }
    for client in avahi_clients:
        if (
            client not in users
            or sum(entry['uid'] == users[client]['uid'] for entry in users.values()) != 1
        ):
            msg = 'A selected local Avahi client needs a distinct installed Unix account.'
            raise ValueError(msg)
    expected = json.loads((root / 'usr/share/lanrith/service-identities.json').read_text())
    for name, identity in expected.items():
        account = username if name == 'admin' else name
        if users.get(account) != identity:
            msg = 'A persistent service identity changed during assembly.'
            raise ValueError(msg)
    home = root / 'home' / username
    ssh = home / '.ssh'
    authorized = ssh / 'authorized_keys'
    if home.is_symlink() or ssh.is_symlink() or authorized.is_symlink() or not authorized.is_file():
        msg = 'Administrator SSH identity has an unsafe final path.'
        raise ValueError(msg)
    for path, mode in ((home, 0o700), (ssh, 0o700), (authorized, 0o600)):
        path.chmod(mode)
        os.chown(path, users[username]['uid'], users[username]['gid'])

    _verify_integration_accounts(root, username, users)


def _verify_integration_accounts(root: Path, username: str, users: dict) -> None:
    integration_identities = root / 'usr/share/lanrith/integration-identities.json'
    if not integration_identities.exists():
        return

    extra = json.loads(integration_identities.read_text())
    groups = {
        row[0]: {'gid': int(row[2]), 'members': set(filter(None, row[3].split(',')))}
        for line in (root / 'etc/group').read_text().splitlines()
        if line and (row := line.split(':'))
    }
    for item in extra['users']:
        if users.get(item['name']) != {key: item[key] for key in ('uid', 'gid')}:
            msg = 'An integration service identity changed during assembly.'
            raise ValueError(msg)
    for item in extra['groups']:
        members = {username if name == 'admin' else name for name in item.get('members', [])}
        if groups.get(item['name']) != {'gid': item['gid'], 'members': members}:
            msg = 'An integration service group changed during assembly.'
            raise ValueError(msg)


def _verify_boot_transaction(root: Path, installed: dict) -> None:
    # An older admitted base can still carry the previous vendor activation link.
    for location in ('usr/lib', 'etc'):
        link = (
            root
            / location
            / 'systemd/system/boot-complete.target.requires/systemd-boot-check-no-failures.service'
        )
        if link.is_symlink():
            link.unlink()
    for parent, unit in (
        ('boot-complete.target.requires', 'lanrith-health.service'),
        ('multi-user.target.wants', 'lanrith-observation.service'),
    ):
        link = root / 'usr/lib/systemd/system' / parent / unit
        if not link.is_symlink() or link.readlink() != Path('/usr/lib/systemd/system') / unit:
            msg = 'Final assembly lost a required boot-acceptance activation.'
            raise ValueError(msg)
    required = [
        'default.target',
        'multi-user.target',
        'boot-complete.target',
        'lanrith-health.service',
        'lanrith-observation.service',
    ]
    required.extend(installed['integration_health_units'])
    if (root / 'usr/share/lanrith/policy-evidence-v1.json').is_file():
        system = root / 'usr/lib/systemd/system'
        required.extend(entry.name for entry in system.glob('router-policy-*') if entry.is_file())
        timer = system / 'multi-user.target.wants/router-policy-start.timer'
        if not timer.is_symlink() or timer.readlink() != Path(
            '/usr/lib/systemd/system/router-policy-start.timer'
        ):
            msg = 'The optional policy start timer is missing.'
            raise ValueError(msg)
    # Verifying a target alone can miss a broken socket's implicit service link.
    # Include each unmasked boot socket so that pairing errors fail before VM boot.
    required.extend(enabled_socket_units(root))
    with tempfile.TemporaryDirectory(prefix='boot-transaction.', dir=root / 'run') as temporary:
        fixture = Path(temporary)
        fixture.chmod(0o755)
        (fixture / 'var.mount').write_text(
            '[Mount]\nWhat=/dev/mapper/state\nWhere=/var\nType=ext4\n'
        )
        result = subprocess.run(
            [
                '/usr/bin/systemd-analyze',
                '--root',
                str(root),
                '--man=no',
                'verify',
                '--',
                *required,
            ],
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            env={
                'PATH': '/usr/sbin:/usr/bin',
                'SYSTEMD_LOG_TARGET': 'console',
                'SYSTEMD_LOG_LEVEL': 'warning',
                'SYSTEMD_UNIT_PATH': '/run/'
                + fixture.name
                + ':/etc/systemd/system:/usr/lib/systemd/system',
            },
        )
        if result.returncode or result.stderr.strip():
            # Ordering-cycle warnings can have exit status zero and still drop a required job.
            raise ValueError('Final native boot transaction failed: ' + result.stderr.strip())


def finalize_fancontrol(root: Path) -> None:
    """Keep only the qualified native controller, or omit software cooling entirely."""
    for name in (
        'usr/lib/systemd/system/lanrith-fancontrol.service',
        'usr/lib/sysusers.d/80-lanrith-fancontrol.conf',
        'usr/share/lanrith/fancontrol.json',
        'usr/lib/systemd/system/multi-user.target.wants/lanrith-fancontrol.service',
        'etc/systemd/system/lanrith-fancontrol.service',
        'usr/sbin/pwmconfig',
        'etc/init.d/fancontrol',
    ):
        (root / name).unlink(missing_ok=True)
    if (root / 'etc/fancontrol').is_file():
        check = subprocess.run(
            ['/usr/sbin/chroot', str(root), '/usr/sbin/fancontrol', '--check'],
            check=False,
            capture_output=True,
            timeout=10,
        )
        if check.returncode or not (root / 'usr/lib/systemd/system/fancontrol.service').is_file():
            msg = 'The selected board requires the native fancontrol package and configuration.'
            raise ValueError(msg)
    else:
        for name in (
            'usr/sbin/fancontrol',
            'usr/lib/systemd/system/fancontrol.service',
            'usr/lib/systemd/system-sleep/fancontrol',
        ):
            (root / name).unlink(missing_ok=True)


def finalize_chrony_exporter(root: Path) -> None:
    """Install the native tracking exporter only on NTP observation profiles."""
    exporter = root / 'usr/bin/prometheus-chrony-exporter'
    if (root / 'usr/lib/systemd/system/lanrith-chrony-exporter.service').is_file():
        if not exporter.is_file() or not os.access(exporter, os.X_OK):
            msg = 'NTP observation requires the packaged Chrony exporter in the base image.'
            raise ValueError(msg)
    else:
        exporter.unlink(missing_ok=True)
    for suffix in ('service', 'timer'):
        (root / ('usr/lib/systemd/system/lanrith-ntp-health.' + suffix)).unlink(missing_ok=True)


def install_vpp_network(root: Path, render: Callable[[str], dict]) -> bool:
    """Resolve externally supplied link identities while assembling the signed image."""
    hardware = root / 'usr/share/lanrith/hardware.json'
    profile = root / 'etc/lanrith/integrations/network-profile.sh'
    if (
        not hardware.is_file()
        or not json.loads(hardware.read_bytes()).get('acceleration')
        or not profile.is_file()
    ):
        return False

    files = render(profile.read_text())
    default = root / 'usr/share/lanrith/service-plane.json'
    if default.is_file():
        plane = json.loads(files['usr/share/lanrith/vpp-service-plane.json'])
        if plane['namespace'] == json.loads(default.read_bytes())['namespace']:
            msg = 'The VPP and default service namespaces must be distinct.'
            raise ValueError(msg)
    for name, contents in files.items():
        dest = root / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open('x') as stream:
            stream.write(contents)
    return True


def _network_inventory(
    root: Path, inventory: tuple[list[str], list[str]]
) -> tuple[list[str], list[str]]:
    runtime_files, omitted = inventory
    if any(
        (root / 'usr/share/lanrith' / name).is_file()
        for name in ('service-plane.json', 'vpp-service-plane.json')
    ):
        return inventory

    unused = {'service_runtime.py', 'runtime/network/service_runtime.py'}
    if 'runtime/network/wan_runtime.py' not in runtime_files:
        unused.add('runtime/network/__init__.py')
    return sorted(set(runtime_files) - unused), sorted(set(omitted) | unused)


def finalize_image(
    verify_runtime: Callable[[Path, set[str]], None],
    apply_root_access: Callable[[Path, str, str], None],
    inventory: tuple[list[str], list[str]],
    root_access: str,
    avahi_clients: list[str],
) -> None:
    """Finalize the device's identity and verify the installed boot transaction."""
    root = Path(os.environ['BUILDROOT']).resolve()
    root.chmod(0o755)
    remove_obsolete_helpers(root)
    (root / 'usr/lib/tmpfiles.d/76-router-policy-enrollment.conf').unlink(missing_ok=True)
    (root / 'usr/lib/systemd/system/lanrith-dns-migrate.service').unlink(missing_ok=True)
    library = root / 'usr/lib/lanrith/lanrith'
    runtime_files, omitted = _network_inventory(root, inventory)
    _remove_inactive_profile_units(
        root, runtime_files, vpp=(root / 'usr/share/lanrith/vpp-service-plane.json').is_file()
    )
    for command, module in (
        ('serial-idle-watchdog', 'runtime/host_access/serial_idle_watchdog.py'),
        ('verify-serial-passphrase', 'runtime/host_access/verify_serial_passphrase.py'),
        ('ensure-ssh-host-key', 'runtime/host_access/ensure_ssh_host_key.py'),
        ('router-network-status', 'runtime/hardware/hardware_diagnostics.py'),
        ('bind-vpp-device', 'runtime/hardware/hardware.py'),
        ('verify-vpp-device', 'runtime/hardware/hardware.py'),
        ('network-checks.sh', 'runtime/hardware/hardware.py'),
        ('service_namespace.py', 'runtime/network/service_namespace.py'),
        ('initialize-service-namespace', 'runtime/network/service_namespace.py'),
        ('remove-service-namespace', 'runtime/network/service_namespace.py'),
        ('fancontrol-runtime', 'runtime/fancontrol/fancontrol_runtime.py'),
        ('logs-runtime', 'runtime/logs/logs_runtime.py'),
        ('router-metrics', 'runtime/metrics/router_metrics_runtime.py'),
        ('ntp-health', 'runtime/ntp/ntp_health_runtime.py'),
        ('directory-health', 'runtime/directory/directory_runtime.py'),
        ('radius-admission', 'runtime/radius/admission.py'),
        ('radius-placement', 'runtime/directory/placement.py'),
        ('policy-facts', 'runtime/policy/facts.py'),
        ('policy-status', 'runtime/policy/status.py'),
        ('policy-runtime', 'runtime/policy/policy_runtime.py'),
    ):
        if module not in runtime_files:
            (library.parent / command).unlink(missing_ok=True)
    for relative in omitted:
        path = library / relative
        if path.parent.resolve() != path.parent:
            msg = 'Unexpected symlink in the inherited runtime package.'
            raise ValueError(msg)
        path.unlink(missing_ok=True)

    operator_status = root / 'usr/bin/router-policy-operator-status'
    adapter = 'runtime/policy/status.py'
    if adapter in runtime_files and operator_status.is_symlink():
        if (
            operator_status.readlink() != Path('router-policy-status')
            or not operator_status.is_file()
        ):
            msg = 'The packaged operator status command does not resolve to the admitted client.'
            raise ValueError(msg)
        (library / adapter).unlink()
        runtime_files = [name for name in runtime_files if name != adapter]
        launcher = library.parent / 'policy-status'
        launcher.unlink()
        launcher.symlink_to('../../bin/router-policy-operator-status')

    finalize_chrony_exporter(root)
    finalize_fancontrol(root)
    remove_vpp_hugepage_default(root)
    finalize_additive(root)
    finalize_policy(root)

    verify_runtime(root, set(runtime_files))
    finalize_private_configs(root)
    _verify_service_configuration(root)
    administration = json.loads((root / 'usr/share/lanrith/administration.json').read_text())
    installed = json.loads((root / 'usr/share/lanrith/installed.json').read_text())
    _brand_os_release(root, installed)

    username = administration['username']
    if username != 'admin':
        _rename_admin_account(root, username)
        _rename_sysusers_admin(root, username)
    apply_root_access(root, username, root_access)
    _verify_accounts(root, username, avahi_clients)

    _verify_boot_transaction(root, installed)
    sys.stdout.write('Final identities and native boot transaction verified.\n')
