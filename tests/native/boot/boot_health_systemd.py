#!/usr/bin/python3
"""Exercise promotion's compiled local checks on a disposable systemd VM with no NIC."""

import json
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.runtime.network import service_runtime
from lanrith.runtime.update import operations as runtime
from tests.native.boot import boot_health
from tests.native.dhcp.kea_control_systemd_native import stage as stage_kea
from tests.native.dns.unbound_native import network, run, write
from tests.native.host_access.ssh_listeners_systemd import stage as stage_ssh
from tests.support.checks import check_fixture
from tests.support.dns.authoritative import declaration
from tests.support.network.service_plane import stage_network_commands

HEALTH = 'lanrith-health.service'
TARGET = 'boot-complete.target'


def gate() -> None:
    """Run the installed boot health plan against the guest services."""
    plan = json.loads(Path('/usr/share/lanrith/health.json').read_bytes())
    boot_health.check(plan)


def _start(expected: str | None = None) -> None:
    result = run('systemctl', 'start', TARGET, check=False)
    if expected is None:
        if result.returncode:
            raise AssertionError(
                result.stderr
                + run(
                    'journalctl',
                    '-b',
                    '-u',
                    HEALTH,
                    '-u',
                    'named',
                    '-u',
                    'unbound',
                    '-u',
                    'kea-dhcp4-server',
                    '-u',
                    'chrony',
                    '-u',
                    'ssh',
                    '-n',
                    '80',
                    '-o',
                    'cat',
                ).stdout
            )
        check_fixture(run('systemctl', 'is-active', TARGET).stdout.strip() == 'active')
    else:
        check_fixture(
            result.returncode != 0 and run('systemctl', 'is-active', TARGET, check=False).returncode
        )
        journal = run('journalctl', '-b', '-u', HEALTH, '-n', '22', '-o', 'cat').stdout
        if expected not in journal:
            raise AssertionError(journal)
        run('systemctl', 'reset-failed', HEALTH)


def _observer() -> None:
    check_fixture(run('systemctl', 'start', 'fixture-observer', check=False).returncode)
    check_fixture('fixture-observer.service' in run('systemctl', '--failed', '--no-legend').stdout)


def _install_target_units(files: dict, units: Path, plan: dict, overlay: Path) -> None:
    write('/usr/share/lanrith/health.json', json.dumps(plan))
    write(units / HEALTH, (overlay / 'usr/lib/systemd/system' / HEALTH).read_text())
    write(
        units / (HEALTH + '.d/fixture.conf'),
        '[Service]\nExecStart=\nExecStart=/usr/bin/python3 '
        + str(Path(__file__).resolve())
        + ' --gate\n',
    )
    (units / (TARGET + '.requires')).mkdir(exist_ok=True)
    (units / (TARGET + '.requires') / HEALTH).symlink_to('../' + HEALTH)
    for name in ('systemd-networkd', 'nftables', 'lanrith-services', 'lanrith-recovery-key'):
        write(
            units / (name + '.service'),
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n',
        )
    write(units / 'fixture-observer.service', '[Service]\nType=oneshot\nExecStart=/bin/false\n')
    write(
        units / 'named.service',
        '[Service]\nType=notify\nNetworkNamespacePath=/run/netns/lanrith-services\n'
        'ExecStart=/usr/sbin/named -f -n 1 -u bind -c /etc/bind/named.conf\n',
    )
    write(
        units / 'unbound.service',
        '[Service]\nType=notify\nNetworkNamespacePath=/run/netns/lanrith-services\n'
        'ExecStart=/usr/sbin/unbound -d -p -c /etc/unbound/unbound.conf\n',
    )
    stage_ssh(files)
    write(
        units / 'lanrith-ssh-host-key.service',
        '[Service]\nType=oneshot\nRemainAfterExit=yes\n'
        'ExecStart=/usr/bin/test -s /var/lib/lanrith/ssh-host-keys/ssh_host_ed25519_key\n',
    )


def _install_dns_and_ntp(files: dict, units: Path) -> tuple[Path, str, str]:
    write('/etc/lanrith/chrony-resolv.conf', files['etc/lanrith/chrony-resolv.conf'])
    write('/etc/chrony/chrony.conf', files['etc/chrony/chrony.conf'])
    write(
        units / 'chrony.service',
        '[Service]\nType=exec\nUser=_chrony\nGroup=_chrony\n'
        'RuntimeDirectory=chrony\nRuntimeDirectoryMode=0750\nStateDirectory=chrony\n'
        'AmbientCapabilities=CAP_NET_BIND_SERVICE\n'
        'NetworkNamespacePath=/run/netns/lanrith-services\n'
        'BindReadOnlyPaths=/etc/lanrith/chrony-resolv.conf:/etc/resolv.conf\n'
        'ExecStart=/usr/sbin/chronyd -x -n -U -u _chrony -f /etc/chrony/chrony.conf\n',
    )
    Path('/run/named').mkdir(exist_ok=True)
    shutil.chown('/run/named', 'bind', 'bind')
    for name in ('etc/nftables.conf', 'etc/lanrith/services.nft', 'etc/bind/named.conf'):
        write('/' + name, files[name])
    write('/etc/unbound/unbound.conf', files['etc/unbound/unbound.conf.d/lanrith.conf'])
    Path('/etc/resolv.conf').unlink(missing_ok=True)
    write('/etc/resolv.conf', files['etc/resolv.conf'])
    zone = Path('/var/cache/bind/db.home.arpa')
    for name, body in files.items():
        if name.startswith('usr/share/lanrith/zones/db.'):
            write('/var/cache/bind/' + Path(name).name, body)
    desired = zone.read_text()
    dynamic = 'kept IN TXT "operator data"\n'
    zone.write_text(desired + dynamic)
    return zone, desired, dynamic


def _start_network(files: dict, plan: dict) -> str:
    network('lan', '192.168.10.1', '192.168.10.20')
    # The carrier is local and the declared gateway has no peer. Only its FIB entry can be required.
    run('ip', 'link', 'add', 'wan', 'type', 'dummy')
    run('ip', 'address', 'add', '198.51.100.2/24', 'dev', 'wan')
    run('ip', 'link', 'set', 'wan', 'up')
    run('ip', 'route', 'add', 'default', 'via', '198.51.100.1', 'dev', 'wan')
    lan6 = next(a for a in plan['interfaces'][0]['addresses'] if ':' in a)
    run('ip', '-6', 'address', 'add', lan6, 'dev', 'lan', 'nodad')
    run('ip', 'route', 'add', '192.0.2.0/24', 'dev', 'lan')
    run('nft', '-f', '/etc/nftables.conf')
    stage_network_commands(json.loads(files['usr/share/lanrith/service-plane.json']))
    service_runtime.start(json.loads(files['usr/share/lanrith/service-plane.json']))
    run('systemctl', 'daemon-reload')
    return lan6


def _stop_target() -> None:
    run('systemctl', 'stop', TARGET)


def _check_routes_and_sockets(zone: Path, desired: str, dynamic: str, lan6: str) -> None:
    _observer()
    _start()
    check_fixture(
        run('systemctl', 'show', '-P', 'ActiveState', HEALTH).stdout.strip() == 'inactive'
    )
    _stop_target()
    run('systemctl', 'reset-failed', 'fixture-observer.service')
    _start()
    _observer()
    check_fixture(run('systemctl', 'is-active', TARGET).stdout.strip() == 'active')
    _stop_target()
    run('systemctl', 'reset-failed', 'fixture-observer.service')
    run('ip', 'route', 'del', '192.0.2.0/24', 'dev', 'lan')
    _start('route 192.0.2.0/24')
    _observer()
    _start('route 192.0.2.0/24')
    run('ip', 'route', 'add', '192.0.2.0/24', 'dev', 'lan')
    run('ip', 'route', 'replace', 'default', 'via', '198.51.100.3', 'dev', 'wan')
    _start('route 0.0.0.0/0 on wan')
    run('ip', 'route', 'replace', 'default', 'via', '198.51.100.1', 'dev', 'wan')
    zone.write_text(
        ''.join(
            line
            for line in desired.splitlines(keepends=True)
            if not line.startswith('dns IN AAAA ')
        )
        + dynamic
    )
    run('systemctl', 'restart', 'named')
    _start('authoritative DNS answer for dns.home.arpa. AAAA')
    zone.write_text(desired + dynamic)
    run('systemctl', 'restart', 'named')
    # Replace the interface under an active daemon. Its raw socket no longer serves the new ifindex.
    run('ip', 'link', 'del', 'lan')
    run('ip', 'netns', 'del', 'lan')
    network('lan', '192.168.10.1', '192.168.10.20')
    run('ip', '-6', 'address', 'add', lan6, 'dev', 'lan', 'nodad')
    run('ip', 'route', 'add', '192.0.2.0/24', 'dev', 'lan')
    _start('Kea scope listeners')
    run('systemctl', 'restart', 'kea-dhcp4-server')
    check_fixture(run('systemctl', 'is-active', TARGET, check=False).returncode)


def _check_ssh_listener(lan6: str, ssh_config: str, ssh_snippet: str) -> None:
    runtime.complete_target()
    check_fixture(run('systemctl', 'is-active', TARGET).stdout.strip() == 'active')
    _stop_target()
    ssh_listener = 'ListenAddress ' + lan6.partition('/')[0] + '\n'
    check_fixture(ssh_listener in ssh_config)
    write(ssh_snippet, ssh_config.replace(ssh_listener, ''))
    run('systemctl', 'restart', 'ssh.service')
    _start('SSH management listeners')
    write(ssh_snippet, ssh_config)
    run('systemctl', 'restart', 'ssh.service')


def _check_resolvers(files: dict, plan: dict, value: dict) -> None:
    resolver = Path('/etc/resolv.conf')
    resolver.write_text('nameserver 192.0.2.254\n')
    _start('Host DNS resolver differs')
    resolver.write_text(files['etc/resolv.conf'])
    _start()
    check_fixture(
        run('dig', '+short', '+tries=1', '+time=2', 'kept.home.arpa.', 'TXT').stdout.strip()
        == '"operator data"'
    )
    _stop_target()
    unbound = Path('/etc/unbound/unbound.conf')
    original = unbound.read_text()
    endpoint = plan['dns']['listeners'][1]
    entry = '  interface: ' + endpoint + '\n'
    check_fixture(entry in original)
    unbound.write_text(original.replace(entry, ''))
    run('systemctl', 'restart', 'unbound')
    _start('Unbound tcp listener ' + endpoint)
    unbound.write_text(original)
    run('systemctl', 'restart', 'unbound')
    private_resolver = Path('/etc/lanrith/chrony-resolv.conf')
    private_resolver.write_text('nameserver 192.0.2.254\n')
    _start('NTP client resolver differs')
    private_resolver.write_text(files['etc/lanrith/chrony-resolv.conf'])
    _start()
    # Both upstream families disabled: the private BIND route remains local.
    value['uplink'] = {'interface': 'wan', 'ipv4': 'disabled', 'ipv6': 'disabled'}
    isolated = config.render(value)
    unbound.write_text(isolated['etc/unbound/unbound.conf.d/lanrith.conf'])
    run('systemctl', 'restart', 'unbound')
    isolated_dns = json.loads(isolated['usr/share/lanrith/health.json'])['dns']
    boot_health.check_dns(isolated_dns, lambda args, _label: run(*args).stdout)
    unbound.write_text(original)
    run('systemctl', 'restart', 'unbound')


def qualify() -> None:
    """Check which service and network failures prevent the guest from accepting a boot."""
    check_fixture(os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd')
    check_fixture(run('systemd-detect-virt', '--vm').stdout.strip())
    check_fixture(not Path('/usr/share/lanrith/installed.json').exists())
    check_fixture({row['ifname'] for row in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'})
    value = declaration()
    value['uplink'] = {
        'interface': 'wan',
        'ipv4': {'address': '198.51.100.2/24', 'gateway': '198.51.100.1'},
        'ipv6': 'disabled',
    }
    value['services']['ntp'] = {'enabled': True, 'upstreams': ['offline-peer.home.arpa']}
    value['administration']['serial'] = {'enabled': False}
    authority = value['services']['dns']['authoritative']
    del authority['writers']
    authority['zones']['home.arpa']['persistent'] = True
    value['routing'] = {
        'static_routes': [{'to': '192.0.2.0/24', 'network': 'home', 'on_link': True}]
    }
    files = config.render(value)
    root = Path('/run/boot-health-fixture')
    root.mkdir()
    base = root / 'base.tar'
    base.write_bytes(b'synthetic')
    build.assembly(config.normalize(value), base, root / 'assembly', version='0.1.0', sequence=2)
    overlay = root / 'assembly/mkosi.extra'
    units = Path('/etc/systemd/system')
    plan = json.loads(files['usr/share/lanrith/health.json'])
    _install_target_units(files, units, plan, overlay)
    ssh_snippet = '/etc/ssh/sshd_config.d/00-lanrith.conf'
    ssh_config = files[ssh_snippet[1:]]
    zone, desired, dynamic = _install_dns_and_ntp(files, units)
    account = stage_kea(files)
    Path('/var/lib/kea').mkdir(exist_ok=True)
    os.chown('/var/lib/kea', account.pw_uid, account.pw_gid)
    lan6 = _start_network(files, plan)

    _check_routes_and_sockets(zone, desired, dynamic, lan6)
    # Promotion must requeue a target whose first dependency job failed.
    _check_ssh_listener(lan6, ssh_config, ssh_snippet)
    _check_resolvers(files, plan, value)
    # Staging reuses this generated oneshot while the original target is already active.
    run('ip', 'route', 'del', '192.0.2.0/24', 'dev', 'lan')
    check_fixture(run('systemctl', 'start', HEALTH, check=False).returncode)
    sys.stdout.write(
        'passed offline SSH, Kea, authoritative and host DNS, Chrony DNS, route and advisory '
        'timing checks\n'
    )
    sys.stdout.flush()


if __name__ == '__main__':
    if sys.argv[1:] == ['--gate']:
        gate()
    else:
        qualify()
