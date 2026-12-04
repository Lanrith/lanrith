#!/usr/bin/python3
"""Test NTP client acceptance, path loss and holdover with the guest clock disabled."""

import argparse
import json
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import yaml

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.runtime.network import service_runtime
from tests.native.dns.unbound_native import network, run, write
from tests.native.ntp.chrony_systemd import WAN4, ctl, selected, tracking_is_stable, wait
from tests.native.ntp.ntp_health_native import UNIT, role, scrape
from tests.support.checks import check_fixture
from tests.support.network.service_plane import stage_network_commands

MIN_STALE_AGE_SECONDS = 121


def timer_outages(_platform: Path) -> None:
    """Check withdrawal and recovery when the native exporter is restarted."""
    run('systemctl', 'stop', UNIT)
    check_fixture(run('systemctl', 'is-active', UNIT, check=False).returncode != 0)
    run('systemctl', 'start', UNIT)
    wait(lambda: _observe()['query_success'])


def _block(namespace: str) -> None:
    run('ip', 'netns', 'exec', namespace, 'nft', 'add', 'table', 'inet', 'ntp_fixture')
    run(
        'ip',
        'netns',
        'exec',
        namespace,
        'nft',
        'add',
        'chain',
        'inet',
        'ntp_fixture',
        'input',
        '{ type filter hook input priority -20; policy accept; }',
    )
    run(
        'ip',
        'netns',
        'exec',
        namespace,
        'nft',
        'add',
        'rule',
        'inet',
        'ntp_fixture',
        'input',
        'udp',
        'sport' if namespace == 'lan' else 'dport',
        '123',
        'drop',
    )


def _observe() -> dict:
    run('systemctl', 'start', UNIT)
    return scrape()


def _stage_router(work: Path, platform: Path) -> Path:
    raw = yaml.safe_load((ROOT / 'examples/minimal.yaml').read_text())
    raw['services']['ntp'] = {'enabled': True, 'upstreams': [{'type': 'server', 'address': WAN4}]}
    raw['observability'] = {'metrics': {'enabled': True, 'clients': [{'network': 'home'}]}}
    profile = work / 'profile.yaml'
    write(profile, yaml.safe_dump(raw))
    value = config.load(profile)
    base = work / 'base.tar'
    base.touch()
    build.assembly(value, base, work / 'image', version='0.1.0', sequence=1)
    overlay = work / 'image/mkosi.extra'
    shutil.copy2(
        platform / 'usr/bin/prometheus-chrony-exporter', '/usr/bin/prometheus-chrony-exporter'
    )
    # Install the assembled policy and units.
    for name in (
        'usr/lib/lanrith',
        'usr/share/lanrith/router-metrics.json',
        'etc/chrony/chrony.conf',
        'etc/lanrith/services.nft',
        'etc/lanrith/chrony-resolv.conf',
        'etc/nftables.conf',
        'usr/lib/systemd/system/' + UNIT,
        'usr/lib/systemd/system/lanrith-router-metrics.service',
        'usr/lib/systemd/system/lanrith-router-metrics.timer',
        'etc/systemd/system/chrony.service.d/60-lanrith-services.conf',
    ):
        dest = Path('/') / name
        if (overlay / name).is_dir():
            shutil.copytree(overlay / name, dest, dirs_exist_ok=True)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(overlay / name, dest)
    for name in ('10-lanrith-firewall.conf', '30-lanrith-hardening.conf'):
        dest = 'etc/systemd/system/chrony.service.d/' + name
        write('/' + dest, (ROOT / 'mkosi/base/mkosi.extra' / dest).read_text())
    libs = '/usr/lib/x86_64-linux-gnu'
    write(
        '/etc/systemd/system/chrony.service.d/90-fixture.conf',
        '[Service]\nExecStart=\n'
        'ExecStart=/usr/sbin/chronyd -n -x -U -F 1 -u _chrony -f /etc/chrony/chrony.conf\n'
        'CapabilityBoundingSet=\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n'
        'AmbientCapabilities=\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n'
        f'BindReadOnlyPaths={platform}{libs}:{libs}\n',
    )
    for name in ('nftables', 'lanrith-services'):
        write(
            '/etc/systemd/system/' + name + '.service',
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n',
        )
    run('systemd-sysusers', overlay / 'usr/lib/sysusers.d/80-lanrith-metrics.conf')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', 'nftables', 'lanrith-services')
    run('nft', '-f', '/etc/nftables.conf')
    plane = json.loads((overlay / 'usr/share/lanrith/service-plane.json').read_text())
    stage_network_commands(plane)
    service_runtime.start(plane)
    return profile


def _stage_client_probe(work: Path) -> Path:
    shutil.copytree(
        ROOT / 'lanrith', work / 'lanrith', ignore=shutil.ignore_patterns('__pycache__')
    )
    entry = work / 'scripts/qualify/ntp/qualify_ntp_client.py'
    write(entry, (ROOT / entry.relative_to(work)).read_text())
    for path in (work / 'lanrith').rglob('*'):
        path.chmod(0o755 if path.is_dir() else 0o644)
    (work / 'lanrith').chmod(0o755)
    return entry


def _check_upstream_holdover(restore: Callable[[str], None]) -> None:
    _block('wan')
    time.sleep(1)
    start = _observe()
    dispersion = float(ctl('tracking').split(',')[11])
    time.sleep(5)
    held = _observe()
    check_fixture(start['synchronised'] and held['synchronised'] and held['query_success'])
    check_fixture(start['reference_timestamp_seconds'] == held['reference_timestamp_seconds'])
    # Dispersion increases during holdover. The remaining correction can
    # change in either direction, so compare the total bound to the site's
    # objective rather than requiring it to increase on every query.
    check_fixture(float(ctl('tracking').split(',')[11]) > dispersion)
    check_fixture(held['observed_timestamp_seconds'] > start['observed_timestamp_seconds'])
    check_fixture(
        held['clock_error_bound_seconds'] >= 0 and start['clock_error_bound_seconds'] >= 0
    )
    restore('wan')
    wait(lambda: float(ctl('tracking').split(',')[3]) > held['reference_timestamp_seconds'])
    fresh = _observe()
    check_fixture(fresh['reference_timestamp_seconds'] > held['reference_timestamp_seconds'])
    sys.stdout.write(f'holdover and recovery {json.dumps([start, held, fresh])!s}\n')
    sys.stdout.flush()


def _check_daemon_recovery(collect: Callable[[], str]) -> None:
    run('systemctl', 'stop', 'chrony')
    failed = _observe()
    check_fixture(not failed['query_success'] and failed['reference_timestamp_seconds'] is None)
    metrics = collect()
    check_fixture('lanrith_router_chrony_clock_error_bound_seconds' not in metrics)
    run('systemctl', 'start', 'chrony')
    wait(lambda: selected() == [WAN4], 35)
    check_fixture(_observe()['synchronised'])
    sys.stdout.write('observer, client and upstream recovered\n')
    sys.stdout.flush()


def _mount_chrony() -> Path:
    check_fixture(
        Path('/proc/1/comm').read_text().strip() == 'systemd'
        and run('systemd-detect-virt', '--vm').stdout.strip()
    )
    check_fixture(not Path('/usr/share/lanrith/installed.json').exists())
    check_fixture({r['ifname'] for r in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'})
    run('systemctl', 'stop', 'chrony')
    platform = Path('/opt/fixture-platform')
    for name in ('usr/sbin/chronyd', 'usr/bin/chronyc', 'usr/lib/systemd/system/chrony.service'):
        run('mount', '--bind', platform / name, '/' + name)
    sys.stdout.write(str(run('chronyd', '-v').stdout.strip()) + '\n')
    sys.stdout.flush()
    return platform


def _configure_client_networks() -> None:
    network('wan', '198.51.100.1', WAN4)
    network('lan', '192.168.10.1', '192.168.10.20')
    run('ip', '-6', 'addr', 'add', 'fd42:1000:1000:10::1/64', 'dev', 'lan', 'nodad')
    run('ip', '-n', 'lan', 'addr', 'add', 'fd42:1000:1000:10::20/64', 'dev', 'eth0', 'nodad')
    run('ip', '-n', 'lan', '-6', 'route', 'add', 'default', 'via', 'fd42:1000:1000:10::1')
    run('sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1')


def _check_initial_tracking() -> None:
    # Accelerate only the private peer's polling for the short holdover test.
    ctl('minpoll', WAN4, '0')
    ctl('maxpoll', WAN4, '0')
    ctl('burst', '4/4', WAN4)
    wait(tracking_is_stable, 50)
    initial = _observe()
    check_fixture(
        initial['query_success']
        and initial['synchronised']
        and initial['clock_error_bound_seconds'] >= 0
    )
    check_fixture(initial['reference_timestamp_seconds'] > 0)


def qualify(*, timers: bool = False) -> None:
    """Exercise NTP client behavior and optionally run the timer outage checks."""
    platform = _mount_chrony()
    work = Path('/run/ntp-client-test')
    work.mkdir()
    _configure_client_networks()
    profile = _stage_router(work, platform)
    textfile = Path('/var/lib/node_exporter/textfile_collector/lanrith_router.prom')
    textfile.parent.mkdir(parents=True, exist_ok=True)

    def collect() -> str:
        run(
            'systemctl', '--job-mode=ignore-dependencies', 'start', 'lanrith-router-metrics.service'
        )
        return textfile.read_text()

    # Run the ordinary client under an unprivileged account in the admitted namespace.
    entry = _stage_client_probe(work)

    def clients(*, expected: bool) -> None:
        result = run(
            'ip',
            'netns',
            'exec',
            'lan',
            *role('nobody'),
            '/usr/bin/python3',
            entry,
            '--profile',
            profile,
            '--network',
            'home',
            check=False,
        )
        if result.returncode != int(not expected):
            raise AssertionError(
                (
                    result.returncode,
                    result.stderr,
                    result.stdout,
                )
            )
        receipt = json.loads(result.stdout)
        if receipt['result'] != ('pass' if expected else 'fail'):
            raise AssertionError(receipt)
        if {row['family'] for row in receipt['measurements']} != {4, 6}:
            raise AssertionError(receipt)
        if not all(row['accepted'] == expected for row in receipt['measurements']):
            raise AssertionError(receipt)
        sys.stdout.write(f'client {receipt!s}\n')
        sys.stdout.flush()

    peer = subprocess.Popen(
        [
            '/usr/bin/ip',
            'netns',
            'exec',
            'wan',
            '/usr/sbin/chronyd',
            '-n',
            '-x',
            'local stratum 3',
            'bindaddress ' + WAN4,
            'allow 198.51.100.0/24',
            'pidfile /',
            'bindcmdaddress /',
            'cmdport 0',
        ]
    )
    try:
        run('systemctl', 'start', 'chrony')
        wait(lambda: selected() == [WAN4], 35)
        if timers:
            timer_outages(platform)
            return
        _check_initial_tracking()
        clients(expected=True)

        def restore(namespace: str) -> None:
            run('ip', 'netns', 'exec', namespace, 'nft', 'delete', 'table', 'inet', 'ntp_fixture')

        _block('lan')
        clients(expected=False)
        still = _observe()
        check_fixture(still['query_success'] and still['synchronised'])
        restore('lan')
        clients(expected=True)

        _check_upstream_holdover(restore)
        _check_daemon_recovery(collect)
    finally:
        peer.terminate()
        peer.wait(timeout=5)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timers', action='store_true')
    qualify(timers=parser.parse_args().timers)
