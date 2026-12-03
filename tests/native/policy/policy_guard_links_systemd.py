#!/usr/bin/env python3
"""Exercise policy link arrival, loss and networkd restarts in an offline PID 1 guest."""

import argparse
import ctypes
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
sys.path.insert(1, str(ROOT / 'tests'))
import tests.native.policy.policy_bindings_component_native as bindings_test
import tests.native.policy.policy_observer_component_native as base
from lanrith.runtime.firewall import firewall_activation as firewall
from lanrith.runtime.policy import policy_runtime
from tests.support.checks import check_fixture

MIN_GUARD_TIMEOUT_SECONDS = 43
MAX_GUARD_TIMEOUT_SECONDS = 60


GUARDS = 'lanrith-policy-guards.service'
BOOTSTRAP = base.DEPENDENCIES[0]
TIMER = 'lanrith-policy-guard-retry.timer'
NETWORKD = 'systemd-networkd.service'
LATE = 'test-wan'


def systemctl(*args: str | Path, check: bool = True) -> str:
    """Run a policy fixture systemctl command and return its trimmed output."""
    return base.run('systemctl', *args, check=check, timeout=70).stdout.decode().strip()


def active(unit: str) -> bool:
    """Return whether the requested policy service is active."""
    return systemctl('is-active', unit, check=False) == 'active'


def wait_for_helper(previous_guard: str | None = None) -> None:
    """Wait for the helper to run with the expected service invocation."""

    # The link job has a 45-second deadline. After arrival, the notify-type
    # helper gets its own startup budget for clock and kernel initialization.
    def ready() -> bool:
        return active(base.HELPER) and (
            previous_guard is None
            or previous_guard != systemctl('show', '-p', 'InvocationID', '--value', GUARDS)
        )

    started = time.monotonic()
    bindings_test.wait(ready, seconds=200)
    sys.stdout.write(f'Helper ready after {time.monotonic() - started:.2f} seconds\n')
    sys.stdout.flush()


def elements(name: str) -> list:
    """Read the elements of a named set from the installed firewall table."""
    rows = json.loads(base.run('nft', '-j', '-n', 'list', 'set', 'inet', 'lanrith', name).stdout)
    return next(row['set'].get('elem', []) for row in rows['nftables'] if 'set' in row)


def grants() -> list:
    """Collect active policy grants from both address families."""
    return [entry for family in (4, 6) for entry in elements('tp_grants' + str(family))]


def arrive() -> None:
    """Bring up the late-arriving fixture interface and wait for device events to settle."""
    base.run('ip', 'link', 'add', LATE, 'type', 'dummy')
    base.run('ip', 'link', 'set', LATE, 'up')
    base.run('udevadm', 'settle')


def repeated_events() -> None:
    """Trigger repeated change events on the fixture interface."""
    for _ in range(3):
        base.run('udevadm', 'trigger', '--action=change', '/sys/class/net/' + LATE)
    base.run('udevadm', 'settle')


def configure(value: dict) -> dict:
    """Configure the late interface and declare the device network's permitted uplink access."""
    value['hardware']['interfaces']['wan']['name'] = LATE
    value['groups'] = {}
    value['access']['rules'] = [{'action': 'allow', 'from': 'devices', 'to': 'uplink'}]
    return value


def _check_missing_guard_device() -> None:
    device = (
        base.run(
            'systemd-escape', '--path', '--suffix=device', '/sys/subsystem/net/devices/' + LATE
        )
        .stdout.strip()
        .decode()
    )
    waiting = time.monotonic()
    result = base.run('systemctl', 'start', base.HELPER, check=False, timeout=65)
    check_fixture(
        MIN_GUARD_TIMEOUT_SECONDS < time.monotonic() - waiting < MAX_GUARD_TIMEOUT_SECONDS
    )
    check_fixture(
        result.returncode
        and not active(GUARDS)
        and not active(BOOTSTRAP)
        and not active(base.HELPER)
    )
    journal = base.run('journalctl', '--no-pager', '-b', '-u', device, '-o', 'cat').stdout
    if not (b'timed out' in journal.lower() and LATE.encode() in journal):
        raise AssertionError(journal)
    check_fixture(not (elements('tp_started') or policy_runtime.ENROLLMENT.exists()))
    base.run('ip', 'link', 'add', 'unlisted', 'type', 'dummy')
    base.run('udevadm', 'settle')
    check_fixture(not (active(TIMER) or active(GUARDS) or elements('tp_started')))


class LinkFixture:
    """Observe link guards across service activation and networkd restarts."""

    def install(
        self, _candidate: Path, contract: dict, files: dict, _metadata: dict, units: Path
    ) -> None:
        """Install the candidate and exercise guard activation with the late interface."""
        self.contract = contract
        policy_runtime.ENROLLMENT.parent.mkdir(mode=0o700, parents=True)
        check_fixture(Path(contract['profile_metadata']).is_file())
        # The synthetic reader submits over its authenticated socket only when
        # this test requests it. No directory refresh can renew a prior grant.
        for name, data in files.items():
            prefix = 'usr/lib/systemd/system/'
            unit = name.removeprefix(prefix)
            if name.startswith(prefix) and (
                unit.startswith(
                    ('sys-subsystem-net-devices-', GUARDS, 'lanrith-policy-guard-retry.')
                )
                or unit == BOOTSTRAP
            ):
                path = units / unit
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(data)
        for name in (
            firewall.FLOOR,
            firewall.FORWARDING,
            firewall.HARDENING,
            '/etc/nftables.conf',
            '/usr/lib/systemd/system/lanrith-firewall-floor.service',
            '/etc/systemd/system/systemd-networkd.service.d/60-lanrith-firewall-floor.conf',
            '/etc/systemd/system/nftables.service.d/60-lanrith-activation.conf',
        ):
            path = Path(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(files[name.lstrip('/')])
        shutil.copyfile(
            ROOT / 'lanrith/runtime/firewall/firewall_activation.py',
            '/usr/lib/lanrith/lanrith/firewall_activation.py',
        )
        # The fixture owns test interface addressing. Keep the daemon running
        # with no address changes when testing its process lifetime.
        path = Path('/run/systemd/network/01-fixture.network')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('[Match]\nName=*\n[Link]\nUnmanaged=yes\n')
        gate = Path('/run/allow-test-networkd')
        gate.touch()
        start = units / (NETWORKD + '.d') / '10-fixture.conf'
        start.parent.mkdir(exist_ok=True)
        start.write_text(f'[Service]\nExecStartPre=/usr/bin/test -f {gate}\nRestart=no\n')
        base.run('ip', 'link', 'delete', LATE)
        base.run('udevadm', 'settle')
        systemctl('log-target', 'journal-or-kmsg')
        systemctl('log-level', 'info')
        systemctl('daemon-reload')
        systemctl('start', NETWORKD, 'nftables.service')
        check_fixture(not (elements('tp_started') or grants()))
        _check_missing_guard_device()

        # All interfaces can exist even if their manager fails startup.
        gate.unlink()
        base.run('systemctl', 'restart', NETWORKD, check=False)
        arrive()
        bindings_test.wait(
            lambda: systemctl('is-failed', GUARDS, check=False) == 'failed', seconds=20
        )
        check_fixture(not (active(NETWORKD) or active(BOOTSTRAP) or active(base.HELPER)))
        check_fixture(not (elements('tp_started') or policy_runtime.ENROLLMENT.exists()))

        base.run('ip', 'link', 'delete', LATE)
        base.run('udevadm', 'settle')
        gate.touch()
        systemctl('reset-failed', NETWORKD, 'systemd-networkd.socket')
        systemctl('start', NETWORKD)
        # No manual policy start is allowed between this event and readiness.
        arrive()
        wait_for_helper()
        check_fixture(active(GUARDS) and active(BOOTSTRAP) and policy_runtime.ENROLLMENT.is_file())
        policy_runtime.verify_guard_hooks(contract)
        check_fixture(elements('tp_started') and not grants())
        sys.stdout.write(
            'PASS late signed link, failed manager, unrelated link and boot admission\n'
        )
        sys.stdout.flush()

    def submit(self) -> dict:
        """Submit a synthetic binding proposal as the fixture's policy client."""
        return base.request(
            base.PROPOSAL,
            bindings_test.snapshot(),
            client=base.ObserverClient(uid=1701, gid=1701, response_timeout=7),
        )['reply']

    def networkd_restart(self) -> None:
        """Verify that restarting networkd preserves guard invocations and installed policy."""
        units = (GUARDS, BOOTSTRAP, base.DEPENDENCIES[1], base.HELPER)

        def invocations() -> dict:
            return {u: systemctl('show', '-p', 'InvocationID', '--value', u) for u in units}

        def program() -> list[dict]:
            rows = json.loads(base.run('nft', '-j', '-n', '-t', 'list', 'ruleset').stdout)[
                'nftables'
            ]
            # Terse listings exclude mutable set elements. Counter values can
            # increase from guest traffic while their rules and handles persist.
            for row in rows:
                for expression in row.get('rule', {}).get('expr', []):
                    if 'counter' in expression and isinstance(expression['counter'], dict):
                        expression['counter'] = {}
            return rows

        original = invocations()
        installed = program()
        check_fixture(
            base.run('systemctl', 'reload', 'nftables.service', check=False).returncode != 0
        )
        old = systemctl('show', '-p', 'MainPID', '--value', NETWORKD)
        repeated_events()
        systemctl('restart', NETWORKD)
        check_fixture(old != systemctl('show', '-p', 'MainPID', '--value', NETWORKD))
        check_fixture(
            all(active(u) for u in units) and invocations() == original and installed == program()
        )
        policy_runtime.verify_guard_hooks(self.contract)

    def observed(self, stage: str, _value: dict, _files: dict) -> None:
        """Check active grants and handle the observed stage of the binding lifecycle."""
        if stage == 'applied':
            before = {str(item['elem']['val']): item['elem']['expires'] for item in grants()}

            def snapshot() -> dict:
                return base.request(policy_runtime.OBSERVATIONS, base.OBSERVE)['reply']['snapshot']

            issued = snapshot()
            check_fixture(before and issued['grants'])
            self.networkd_restart()
            after = {str(item['elem']['val']): item['elem']['expires'] for item in grants()}
            check_fixture(
                after.keys() == before.keys() and all(0 < after[k] < before[k] for k in before)
            )
            retained = snapshot()
            check_fixture(
                issued['generation'] == retained['generation']
                and issued['grants'] == retained['grants']
            )
            sys.stdout.write(
                'PASS authenticated grant deadline across events and networkd restart '
                f'{min(before.values())!s} {min(after.values())!s} seconds remaining\n'
            )
            sys.stdout.flush()

    def qualify(self) -> None:
        """Verify that interface events preserve the identity of the installed guard program."""
        check_fixture(grants())
        bindings_test.wait(lambda: not grants(), seconds=100)
        self.networkd_restart()
        check_fixture(not grants() and policy_runtime.cohort(self.contract) == [bindings_test.MAC])
        sys.stdout.write('PASS expired grant and classified history across networkd restart\n')
        sys.stdout.flush()
        # Replacing the same name creates a different ifindex. Let systemd
        # stop the old graph, close the startup set and install its new hook.
        base.run('ip', 'link', 'delete', LATE)
        bindings_test.wait(
            lambda: systemctl('show', '-p', 'ActiveState', '--value', GUARDS) == 'inactive'
        )
        check_fixture(not (active(base.HELPER) or elements('tp_started')))
        arrive()
        wait_for_helper()
        policy_runtime.verify_guard_hooks(self.contract)
        check_fixture(elements('tp_started') and not grants())
        check_fixture(policy_runtime.cohort(self.contract) == [bindings_test.MAC])
        before = systemctl('show', '-p', 'InvocationID', '--value', GUARDS)
        base.run('ip', 'link', 'delete', LATE)
        arrive()
        wait_for_helper(previous_guard=before)
        policy_runtime.verify_guard_hooks(self.contract)
        check_fixture(elements('tp_started') and not grants())
        sys.stdout.write(
            'PASS both settled and rapid device replacement restore coverage without replay\n'
        )
        sys.stdout.flush()

        base.run('ip', 'link', 'delete', LATE)
        bindings_test.wait(
            lambda: systemctl('show', '-p', 'ActiveState', '--value', GUARDS) == 'inactive'
        )
        pinned = Path(self.contract['profile_directory']) / 'guards.nft'
        pinned.write_bytes(pinned.read_bytes() + b'# synthetic pin mismatch\n')
        arrive()
        bindings_test.wait(lambda: systemctl('is-failed', GUARDS, check=False) == 'failed')
        check_fixture(
            not active(BOOTSTRAP)
            and not active(base.HELPER)
            and not elements('tp_started')
            and not grants()
        )
        sys.stdout.write('PASS a link event cannot replace the pinned guard program\n')
        sys.stdout.flush()

    def close(self) -> None:
        """Restore the late interface for subsequent fixture cleanup."""
        # The enclosing fixture removes every originally created link.
        if not Path('/sys/class/net', LATE).exists():
            arrive()


def main(candidate: Path) -> None:
    """Exercise the policy link guards through interface changes and a networkd restart."""
    check_fixture(os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd')
    check_fixture(
        Path('/usr/bin/lanrith-fixture-run').is_file()
        and not Path('/usr/share/lanrith/installed.json').exists()
    )
    check_fixture(
        [row['ifname'] for row in json.loads(base.run('ip', '-j', 'link').stdout)] == ['lo']
    )
    # Reuse the component graph's isolated fixture checks and private mount.
    Path('/run/.containerenv').touch()
    base.run('mount', '--bind', '/var', '/var')
    base.run('sysctl', '-w', 'net.core.wmem_max=16777216', 'net.core.rmem_max=16777216')
    timex = (ctypes.c_long * 64)()
    timex[0] = 0x1C
    check_fixture(ctypes.CDLL(None, use_errno=True).adjtimex(ctypes.byref(timex)) == 0)
    for path in map(
        Path,
        (
            '/usr/sbin/conntrack',
            '/usr/lib/x86_64-linux-gnu/libnetfilter_conntrack.so.3',
            '/usr/lib/x86_64-linux-gnu/libnfnetlink.so.0',
        ),
    ):
        if not path.exists():
            shutil.copy2(Path('/opt/fixture-platform') / path.relative_to('/'), path)
    pin = json.loads((ROOT / 'build-inputs.json').read_bytes())['component_releases'][
        'router-policy-agent'
    ]
    check_fixture(
        json.loads((candidate / 'candidate.json').read_bytes())['source_commit']
        == pin['source_commit']
    )
    graph = LinkFixture()
    try:
        bindings_test.qualify(
            candidate,
            bindings_test.sha(candidate / 'router-policy-collector'),
            Path('/run/guard-result.json'),
            profile=bindings_test.BindingProfile(
                access_backend='tun', configure=configure, service_graph=graph
            ),
            observation=bindings_test.BindingObservation(
                observe_stage=graph.observed, admission_test=graph.qualify
            ),
        )
    except BaseException:
        subprocess.run(
            ['/usr/bin/journalctl', '--no-pager', '-n', '70', '-o', 'short-monotonic'], check=False
        )
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', type=Path)
    main(parser.parse_args().candidate)
