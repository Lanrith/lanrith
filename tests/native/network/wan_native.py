"""Exercise the compiled WAN on isolated Linux links in a disposable Debian systemd guest."""

import argparse
import ipaddress as ip
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from lanrith.build import credential_image, runtime_files
from lanrith.compiler import render
from tests.native.network import wan_services
from tests.native.network.networkd_native import addresses, namespaced, run
from tests.support.checks import check_fixture
from tests.support.network.intent import minimal
from tests.support.network.wan import six_lans

IPV6 = 6
STATE = Path('/run/lanrith-wan/state.json')
OPTIONS = Path('/usr/lib/lanrith/credentials/native/pppoe-options')
CLONED = '02:00:00:00:02:03'
UPSTREAM = '2001:db8:100:1::1'
LOCAL = 'fd42:1234:5678:1001::1'
PPPOE = ('pppoe', 'pppoe-dhcp', 'pppoe-1500', 'pppoe-static', 'pppoe-ipv6', 'six-lans')
IPV6_ONLY = ('ipv6', 'single', 'short', 'pppoe-ipv6')
IPV4_ONLY = ('ipv4', 'pppoe-1500')
FIXED = ('static', 'pppoe-static')
DELEGATIONS = {
    'pppoe': (48, 0x1001),
    'pppoe-ipv6': (60, 1),
    'six-lans': (48, 0x1001),
    'pppoe-dhcp': (56, 0x11),
    'dhcp': (56, 0x11),
    'ipv6': (60, 1),
    'single': (64, 0),
    'short': (56, 0x11),
}
CASES = (*DELEGATIONS, *IPV4_ONLY, *FIXED)
FIREWALL = Path('/etc/systemd/system/lanrith-host-firewall.service')
CREDENTIALS = {'isp_user': b'synthetic-isp-login', 'isp_pass': b'pass #test"\\end'}


def configure_pppoe(case: str, value: dict) -> None:
    """Select negotiated or fixed IPv4 and synthetic PAP inputs for the guest."""
    wan = value['uplink']
    port = value['hardware']['interfaces']['wan']
    if case == 'pppoe-static':
        wan['ipv4']['address'] = '192.0.2.10/32'
    elif case not in IPV6_ONLY:
        wan.pop('ipv4')
    wan['pppoe'] = {
        'username_credential': 'isp_user',
        'password_credential': 'isp_pass',
    }
    value.setdefault('credentials', {}).update(
        {name: {'file': '/private/' + name} for name in CREDENTIALS}
    )
    if case == 'pppoe-1500':
        port['mtu'] = 1508
        wan.update(mtu=1500, mru=1500)


def configuration(case: str) -> dict:
    """Keep the ULA fixed across different DHCPv6 provider geometries."""
    if case == 'six-lans':
        value = six_lans()
        value['uplink']['prefix_delegation'] = {'expected_prefix': '2001:db8:200::/48'}
    else:
        value = minimal()
        value['networks']['home']['ipv6'] = {'subnet_id': 0x1001}
    wan = value['uplink']
    port = value['hardware']['interfaces']['wan']
    port['name'] = 'ethwan'
    wan.update(mac_address=CLONED, vlan=101, upload_mbps=100)
    if case in DELEGATIONS and case != 'six-lans':
        length, identifier = DELEGATIONS[case]
        wan['prefix_delegation'] = {'hint': length}
        value['networks']['home']['ipv6']['gua_subnet_id'] = identifier
        wan['ipv6'] = 'dhcp' if case in ('dhcp', 'pppoe-dhcp', 'ipv6') else 'ra'
    if case == 'pppoe':
        value['networks']['home']['ntp_intercept'] = True
    if case == 'pppoe-dhcp':
        wan['dhcpv6_duid'] = 'uuid'
    if case in IPV6_ONLY:
        wan.update(ipv4='disabled', masquerade=False)
        value['services'] = {'ntp': {'enabled': False}}
        wan['required_for_online'] = case == 'single'
    if case in IPV4_ONLY:
        wan['ipv6'] = 'disabled'
    if case in FIXED:
        wan['ipv4'] = {'address': '192.0.2.10/24', 'gateway': '192.0.2.1'}
        wan['ipv6'] = {'address': '2001:db8:100:1::2/64', 'gateway': UPSTREAM}
        wan['downstream_prefix'] = '2001:db8:200::/48'
    if case in PPPOE:
        configure_pppoe(case, value)
    return render.normalize(value)


def install(value: dict) -> None:
    """Install only the network files, private PPP slot and required monitor modules."""
    selected = (
        'etc/systemd/network/',
        'etc/systemd/networkd.conf.d/',
        'usr/lib/systemd/system/lanrith-pppoe',
        'usr/lib/modules-load.d/',
        'etc/nftables.conf',
        'etc/lanrith/service-network/',
        'etc/lanrith/services.nft',
        'usr/share/lanrith/service-plane.json',
        'usr/share/lanrith/wan',
        'usr/lib/systemd/system/lanrith-wan',
        'usr/lib/tmpfiles.d/lanrith-wan',
    )
    files = render.render(value)
    for name, content in files.items():
        if name.startswith(selected):
            path = Path('/') / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text(content)
    if 'pppoe' in value['uplink']:
        # This guest runs no directory daemons. Materialize just the two PPP
        # credentials using the same references as the standalone PPPoE case.
        credentials = configuration('pppoe') if 'identity' in value else value
        credential_image.install(Path('/'), credentials, CREDENTIALS, {})
        check_fixture(OPTIONS.stat().st_mode & 0o077 == 0)
        run('modprobe', 'pppoe')
    if 'usr/share/lanrith/wan.json' in files:
        library = Path('/usr/lib/lanrith/lanrith')
        worker = 'runtime/network/wan_runtime.py'
        runtime_files.install_modules(
            library, ('contracts/network/wan.py', 'runtime/metrics/query.py', worker)
        )
        runtime_files.install_commands(library, (worker,))
        run('systemd-tmpfiles', '--create', '/usr/lib/tmpfiles.d/lanrith-wan.conf')

    if 'identity' in value:
        run('useradd', '-Mr', 'router-policy-reader')
        Path('/run/guards.nft').write_text(files['usr/lib/lanrith-build/policy-egress.nft'])
    FIREWALL.write_text(
        '[Service]\nType=oneshot\nRemainAfterExit=yes\n'
        'ExecStart=/usr/sbin/nft -f /etc/nftables.conf\n'
    )
    run('systemctl', 'daemon-reload')
    run('systemctl', 'stop', 'systemd-networkd.service', 'systemd-networkd.socket')
    run('udevadm', 'control', '--reload')


def links() -> None:
    """Connect a test subscriber and provider to separate virtual Ethernet links."""
    for namespace in ('isp', 'subscriber'):
        run('ip', 'netns', 'add', namespace)
        run('ip', '-n', namespace, 'link', 'set', 'lo', 'up')
    for name, address, peer, namespace in (
        ('port', '02:00:00:00:01:01', 'wanpeer', 'isp'),
        ('port2', '02:00:00:00:01:02', 'eth0', 'subscriber'),
    ):
        run(
            'ip',
            'link',
            'add',
            name,
            'address',
            address,
            'type',
            'veth',
            'peer',
            'name',
            peer,
            'netns',
            namespace,
        )
        run('ip', '-n', namespace, 'link', 'set', peer, 'up')

    run('ip', '-n', 'isp', 'link', 'set', 'wanpeer', 'mtu', '1508')
    run(
        'ip',
        '-n',
        'isp',
        'link',
        'add',
        'link',
        'wanpeer',
        'name',
        'provider',
        'type',
        'vlan',
        'id',
        '101',
    )
    run('ip', '-n', 'isp', 'link', 'set', 'provider', 'up')
    run('udevadm', 'settle')
    check_fixture(Path('/sys/class/net/ethwan/address').read_text().strip() == CLONED)
    run('ip', 'link', 'set', 'ethwan', 'up')
    run('sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1')


def provider(unit: str, *args: str) -> None:
    """Run the peer daemons only in the ISP namespace."""
    run(
        'systemd-run',
        '--quiet',
        '--collect',
        '--unit',
        unit,
        '/usr/sbin/ip',
        'netns',
        'exec',
        'isp',
        *args,
    )


def ppp_peer(case: str) -> None:
    """Require real PAP authentication before IPCP and IPv6CP can complete."""
    secret = Path('/etc/ppp/pap-secrets')
    secret.write_text('synthetic-isp-login * "pass #test\\"\\\\end" *\n')
    secret.chmod(0o600)
    mtu = '1500' if case == 'pppoe-1500' else '1492'
    Path('/etc/ppp/pppoe-server-options').write_text(
        'require-pap\nrefuse-chap\nrefuse-mschap\nrefuse-mschap-v2\nrefuse-eap\n'
        'lcp-echo-interval 3\nlcp-echo-failure 3\nnoipdefault\n'
        f'mtu {mtu}\nmru {mtu}\n'
        + ('noipv6\n' if case == 'pppoe-1500' else '+ipv6\nipv6 ::1,::2\n')
    )
    provider(
        'test-ppp',
        'pppoe-server',
        '-F',
        '-I',
        'provider',
        '-L',
        '192.0.2.1',
        '-R',
        '192.0.2.10',
        '-N',
        '1',
    )


def ipv6_peer(case: str, interface: str, pool: str) -> None:
    """Offer independent IA_NA, prefix delegation and SLAAC service."""
    length = 60 if case == 'short' else DELEGATIONS[case][0]
    subnet = {
        'id': 1,
        'subnet': '2001:db8:100:1::/64',
        'interface': interface,
        'pools': [{'pool': '2001:db8:100:1::100-2001:db8:100:1::1ff'}],
        'pd-pools': [{'prefix': pool, 'prefix-len': length, 'delegated-len': length}],
    }
    kea = {
        'interfaces-config': {'interfaces': [interface]},
        'lease-database': {'type': 'memfile', 'persist': False},
        'preferred-lifetime': 60,
        'valid-lifetime': 90,
        'renew-timer': 25,
        'rebind-timer': 40,
        'subnet6': [subnet],
    }
    Path('/run/kea').mkdir(exist_ok=True)
    Path('/var/lib/kea').mkdir(exist_ok=True, parents=True)
    Path('/run/kea6.json').write_text(json.dumps({'Dhcp6': kea}))
    provider('test-kea', 'kea-dhcp6', '-c', '/run/kea6.json')


def upstream(case: str, interface: str) -> None:
    """Supply a next hop and the selected control plane on the effective link."""
    if case in PPPOE:
        # A point-to-point peer address is unsuitable as Kea's link-local source.
        run('ip', '-n', 'isp', '-6', 'addr', 'flush', 'dev', interface, 'scope', 'link')
    else:
        run('ip', '-n', 'isp', 'addr', 'add', '192.0.2.1/24', 'dev', interface)
        if case in ('dhcp', 'ipv4'):
            Path('/var/lib/misc').mkdir(exist_ok=True, parents=True)
            provider(
                'test-dhcp',
                'dnsmasq',
                '--no-daemon',
                '-p0',
                '--interface=provider',
                '--dhcp-range=192.0.2.20,192.0.2.24,255.255.255.0,1h',
            )
    run('ip', '-n', 'isp', 'addr', 'add', 'fe80::1/64', 'dev', interface, 'nodad')
    run('ip', '-n', 'isp', 'addr', 'add', UPSTREAM + '/64', 'dev', interface, 'nodad')
    if case in DELEGATIONS:
        ipv6_peer(case, interface, '2001:db8:200::')
        prefix = ''
        if case != 'single':
            lifetime = 'AdvPreferredLifetime 35; AdvValidLifetime 45;' if case == 'six-lans' else ''
            prefix = (
                'prefix 2001:db8:100:1::/64 { AdvOnLink on; AdvAutonomous on; ' + lifetime + ' };'
            )
        Path('/run/radvd.conf').write_text(
            f'interface {interface} {{ AdvSendAdvert on; MaxRtrAdvInterval 10; '
            'MinRtrAdvInterval 4; ' + prefix + ' };\n'
        )
        provider('test-ra', 'radvd', '-n', '-C', '/run/radvd.conf', '-p', '/run/radvd.pid')


def wait_for(probe: Callable[[], object], label: str, timeout: int = 50) -> None:
    """Bound each negotiation independently and make failures actionable."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if probe():
                return
        except (FileNotFoundError, subprocess.CalledProcessError):
            pass
        time.sleep(1)
    raise AssertionError(label)


def state() -> dict:
    """Read one atomic monitor publication."""
    return json.loads(STATE.read_bytes())


def check_duid_uuid() -> None:
    """Verify that the provider received DUID type 4 followed by a 16-byte UUID."""
    log = run('journalctl', '-b', '-u', 'test-kea.service', '--no-pager')
    check_fixture(re.search(r'duid=\[00:04(?::[0-9a-fA-F]{2}){16}\]', log) is not None)


def check_wan(case: str, interface: str) -> None:
    """Verify selected acquisition, effective link properties and active shaping."""
    wait_for(lambda: Path('/sys/class/net', interface).is_dir(), 'effective WAN')
    if case in DELEGATIONS:
        wait_for(lambda: state()['delegated'].get('lan'), 'prefix delegation')
        wait_for(lambda: IPV6 in state()['defaults'], 'IPv6 default')
        snapshot = state()
        check_fixture(snapshot['interface'] == interface)
        if case == 'single':
            check_fixture(not snapshot['ipv6'])
        elif case in ('dhcp', 'ipv6', 'pppoe-dhcp'):
            check_fixture(len(snapshot['ipv6']) == 1)
            acquired = ip.IPv6Address(snapshot['ipv6'][0])
            check_fixture(acquired in ip.IPv6Network('2001:db8:100:1::100/120'))
        else:
            check_fixture(len(snapshot['ipv6']) == 1)
            check_fixture(snapshot['ipv6'][0].startswith('2001:db8:100:1:'))
    if case in IPV6_ONLY:
        check_fixture(not any('.' in a for a in addresses(interface)))
    else:
        wait_for(
            lambda: 'dev ' + interface in run('ip', '-4', 'route', 'show', 'default'),
            'IPv4 default',
        )
    if case in PPPOE:
        if case not in IPV6_ONLY:
            check_fixture('192.0.2.10' in addresses(interface))
        check_fixture(not addresses('ethwan') and not addresses('wan-vlan101'))
        unit = 'lanrith-pppoe.service'
        log = run('journalctl', '-u', unit, '--no-pager')
        pid = run('systemctl', 'show', '--value', '-p', 'MainPID', unit).strip()
        command = Path('/proc', pid, 'cmdline').read_bytes()
        for value in CREDENTIALS.values():
            check_fixture(value not in command and value not in log.encode())
    if case in IPV4_ONLY:
        check_fixture(not any(':' in a for a in addresses(interface)))
    mtu = '1492' if case in PPPOE and case != 'pppoe-1500' else '1500'
    check_fixture(Path('/sys/class/net', interface, 'mtu').read_text().strip() == mtu, 'WAN MTU')
    wait_for(lambda: 'cake' in run('tc', 'qdisc', 'show', 'dev', interface), 'CAKE')


def advertisement() -> int:
    """Solicit the current default-router lifetime on the subscriber link."""
    probe = (
        'from tests.native.network.networkd_native import router_advertisement; '
        'router_advertisement()'
    )
    return json.loads(namespaced('subscriber', sys.executable, '-c', probe))[0]


def check_ipv4(case: str) -> None:
    """Exercise an actual masqueraded subscriber packet at full negotiated MTU."""
    run('ip', '-n', 'subscriber', 'addr', 'add', '192.168.10.20/24', 'dev', 'eth0')
    run('ip', '-n', 'subscriber', 'route', 'add', 'default', 'via', '192.168.10.1')
    payload = '1464' if case in PPPOE and case != 'pppoe-1500' else '1472'
    namespaced(
        'subscriber', 'ping', '-4', '-c', '2', '-W', '3', '-M', 'do', '-s', payload, '192.0.2.1'
    )


def check_ipv6(case: str, interface: str) -> None:
    """Send native traffic through the routed prefix and count rejected spoof attempts."""
    prefix = '2001:db8:200:1001::/64' if case in FIXED else state()['delegated']['lan'][0]
    network = ip.IPv6Network(prefix)
    wait_for(lambda: advertisement() > 0, 'online RA')
    wait_for(
        lambda: any(
            ip.IPv6Address(record['local']) in network and not record.get('tentative')
            for record in json.loads(
                namespaced('subscriber', 'ip', '-j', '-6', 'a', 'show', 'eth0')
            )[0]['addr_info']
        ),
        'subscriber SLAAC address',
    )
    source = str(network.network_address + 20)
    run('ip', '-n', 'subscriber', 'addr', 'add', source + '/64', 'dev', 'eth0', 'nodad')
    router = next(a for a in addresses(interface) if a.startswith('fe80:'))
    peer = 'ppp0' if case in PPPOE else 'provider'
    run('ip', '-n', 'isp', '-6', 'route', 'replace', prefix, 'via', router, 'dev', peer)
    namespaced('subscriber', 'ping', '-6', '-c', '2', '-W', '3', '-I', source, UPSTREAM)

    if case in DELEGATIONS:
        wan_services.verify(state(), source, router, peer, UPSTREAM)

    forged = '2001:db8:200:abcd::30'
    run('ip', '-n', 'subscriber', 'addr', 'add', forged + '/128', 'dev', 'eth0', 'nodad')
    namespaced('isp', 'nft', 'add', 'table', 'inet', 'probe')
    namespaced(
        'isp',
        'nft',
        'add',
        'chain',
        'inet',
        'probe',
        'input',
        '{ type filter hook input priority filter; }',
    )
    namespaced(
        'isp', 'nft', 'add', 'rule', 'inet', 'probe', 'input', 'ip6', 'saddr', forged, 'counter'
    )
    try:
        namespaced('subscriber', 'ping', '-6', '-c', '1', '-W', '1', '-I', forged, UPSTREAM)
    except subprocess.CalledProcessError as error:
        check_fixture(error.returncode == 1)
    else:
        msg = 'Invalid delegated source escaped the LAN.'
        raise AssertionError(msg)
    counters = namespaced('isp', 'nft', 'list', 'chain', 'inet', 'probe', 'input')
    check_fixture('counter packets 0 bytes 0' in counters)


def check_outage(case: str) -> None:
    """Keep local service while withdrawing old transit and rebuilding the link."""
    previous = state()
    _, identifier = DELEGATIONS[case]
    if case == 'single':
        run('systemctl', 'stop', 'test-kea')
    else:
        run('ip', 'link', 'set', 'ethwan', 'down')
    wait_for(lambda: not state()['delegated'], 'withdrawal', timeout=90)
    wait_for(lambda: advertisement() == 0, 'offline RA')
    check_fixture(LOCAL in addresses('lan'))
    active = run('nft', 'list', 'set', 'inet', 'lanrith', f'wan_pd_{identifier:x}')
    check_fixture('2001:db8:200:' not in active)

    if case == 'dhcp':
        run('systemctl', 'stop', 'test-kea')
        ipv6_peer(case, 'provider', '2001:db8:300::')
        run('ip', 'link', 'set', 'ethwan', 'up')
        wait_for(lambda: state()['pools'] == ['2001:db8:300::/56'], 'renumbering')
        wait_for(lambda: state()['delegated'].get('lan'), 'replacement subnet')
        check_fixture(state()['delegated']['lan'] == ['2001:db8:300:11::/64'])
        wait_for(lambda: advertisement() > 0, 'restored default')
        run('systemctl', 'stop', 'lanrith-wan.service')
        wait_for(lambda: advertisement() == 0, 'monitor shutdown')
        active = run('nft', 'list', 'set', 'inet', 'lanrith', f'wan_pd_{identifier:x}')
        check_fixture('2001:db8:300:' not in active)
        run('systemctl', 'start', 'lanrith-wan.service')
        wait_for(lambda: advertisement() > 0, 'monitor recovery')
    elif case == 'pppoe':
        run('ip', 'link', 'set', 'ethwan', 'up')
        wait_for(
            lambda: (
                Path('/sys/class/net/ppp-wan').exists() and '192.0.2.10' in addresses('ppp-wan')
            ),
            'PPP redial',
        )
        wait_for(lambda: 'dev ppp-wan' in run('ip', 'route', 'show', 'default'), 'IPCP route')
        wait_for(lambda: 'cake' in run('tc', 'qdisc', 'show', 'dev', 'ppp-wan'), 'restored CAKE')
        wait_for(lambda: state()['ifindex'] not in (0, previous['ifindex']), 'new PPP link')
    log = run('journalctl', '-u', 'lanrith-wan.service', '--no-pager')
    check_fixture('Traceback' not in log and 'Failed with result' not in log)


def check_nd_expiry(before: dict) -> None:
    """Let the ISP SLAAC address expire while Kea continues renewing the routed block."""

    def delegated_only() -> bool:
        # Check one complete publication. The networkd and kernel updates
        # arrive independently, including during DHCPv6 renewals.
        current = state()
        stable = ('ipv4', 'ifindex', 'defaults', 'pools', 'delegated', 'service_targets')
        return not current['ipv6'] and all(current[key] == before[key] for key in stable)

    run('systemctl', 'kill', '--signal=STOP', 'test-ra')
    try:
        wait_for(
            lambda: before['ipv6'][0] not in addresses('ppp-wan'),
            'independent WAN address expiry',
            timeout=75,
        )
        wait_for(delegated_only, 'renewed delegation without a WAN address', timeout=15)
        wan_services.verify_managed_clients()
    finally:
        run('systemctl', 'kill', '--signal=CONT', 'test-ra')

    wait_for(lambda: state()['generation'] == before['generation'], 'restored WAN and delegation')


def check_six_lans(value: dict) -> None:
    """Check the six real VLAN devices with the directory floor and independent ND and PD."""
    expected = {
        lan['name']: [f'2001:db8:200:{lan["gua_subnet_id"]:x}::/64']
        for lan in value['networks'].values()
    }
    wait_for(lambda: state()['ipv6'], 'independent WAN ND prefix')
    wait_for(lambda: state()['delegated'] == expected, 'all six LAN assignments')
    check_duid_uuid()
    before = state()
    check_fixture(before['delegated'] == expected)
    check_fixture(before['pools'] == ['2001:db8:200::/48'])
    check_fixture(before['ipv6'][0].startswith('2001:db8:100:1:'))
    check_fixture(before['service_targets']['2001:db8:200:fe02::10'] == wan_services.DNS)
    check_fixture(before['defaults'] == [4, 6])
    check_fixture('2001:db8:200:1022::1' in addresses('lan-vlan22'))
    run('nft', '-f', '/run/guards.nft')
    active = run('nft', 'list', 'set', 'inet', 'lanrith', 'wan_pd_1022')
    check_fixture('2001:db8:200:1022::/64' in active)
    check_nd_expiry(before)

    run('systemctl', 'stop', 'test-kea')
    wait_for(lambda: not state()['pools'], 'independent PD expiry', timeout=90)
    after = state()
    check_fixture(after['ipv6'] == before['ipv6'])
    check_fixture(after['ipv4'] == before['ipv4'])
    check_fixture(not after['delegated'] and not after['service_targets'])
    for lan in value['networks'].values():
        local = next(a.split('/')[0] for a in lan['addresses'] if ':' in a)
        check_fixture(local in addresses(lan['name']))


def check_short_lease() -> None:
    """Never reuse another LAN's /64 when a /60 cannot accommodate ID 0x11."""
    wait_for(lambda: state()['pools'] == ['2001:db8:200::/60'], 'shorter than requested lease')
    wait_for(lambda: IPV6 in state()['defaults'], 'IPv6 route on shorter lease')
    check_fixture(advertisement() == 0)
    check_fixture(not state()['delegated'])
    check_fixture(LOCAL in addresses('lan'))
    check_fixture(not any(a.startswith('2001:db8:200:') for a in addresses('lan')))
    active = run('nft', 'list', 'set', 'inet', 'lanrith', 'wan_pd_11')
    check_fixture('2001:db8:200:' not in active)


def check_traffic(case: str) -> None:
    """Test the connected subscriber and loss of the provider where applicable."""
    interface = 'ppp-wan' if case in PPPOE else 'wan-vlan101'
    check_wan(case, interface)
    if case == 'pppoe-dhcp':
        check_duid_uuid()
    if case == 'single':
        run('systemctl', 'is-active', '--quiet', 'lanrith-wan.service')
        run(
            '/usr/lib/systemd/systemd-networkd-wait-online',
            '--interface=' + interface,
            '--timeout=15',
        )
    if case == 'pppoe-static':
        wait_for(lambda: state()['ipv6'] == ['2001:db8:100:1::2'], 'static PPP IPv6')
        check_fixture(state()['ipv4'] == ['192.0.2.10'])
    if case not in IPV6_ONLY:
        check_ipv4(case)
    if case not in IPV4_ONLY:
        check_ipv6(case, interface)
    if case in DELEGATIONS:
        check_outage(case)


def main() -> None:
    """Run once in a disconnected guest with a throwaway root filesystem."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=CASES)
    case = parser.parse_args().case
    check_fixture(os.getuid() == 0 and os.environ.get('LANRITH_WAN_GUEST') == 'disposable')
    check_fixture(run('systemd-detect-virt', '--vm').strip() in ('qemu', 'kvm'))
    check_fixture({entry.name for entry in Path('/sys/class/net').iterdir()} == {'lo'})
    check_fixture(not FIREWALL.exists())
    value = configuration(case)
    install(value)
    links()
    run('systemctl', 'start', 'lanrith-host-firewall.service')
    run('systemctl', 'start', 'systemd-networkd.service')
    if case in DELEGATIONS or case == 'pppoe-static':
        run('systemctl', 'start', '--no-block', 'lanrith-wan.service')
    home = 'lan-vlan1' if case == 'six-lans' else 'lan'
    wait_for(
        lambda: Path('/sys/class/net', home).exists() and LOCAL in addresses(home),
        'LAN before upstream',
    )
    run('/usr/lib/systemd/systemd-networkd-wait-online', '--interface=' + home, '--timeout=15')
    if (case in DELEGATIONS and case != 'six-lans') or case == 'pppoe-static':
        check_fixture(advertisement() == 0)
    if case == 'single':
        status = run('systemctl', 'show', '--value', '-p', 'ActiveState', 'lanrith-wan.service')
        check_fixture(status.strip() == 'activating')
    if case in PPPOE:
        ppp_peer(case)
        run('systemctl', 'start', 'lanrith-pppoe.service')
        wait_for(lambda: 'ppp0' in namespaced('isp', 'ip', '-br', 'a'), 'PPP session')
        if case != 'pppoe-1500':
            wait_for(lambda: 'fe80:' in namespaced('isp', 'ip', 'a', 'show', 'ppp0'), 'IPv6CP')
            upstream(case, 'ppp0')
    else:
        upstream(case, 'provider')

    if case == 'six-lans':
        check_six_lans(value)
    elif case == 'short':
        check_short_lease()
    else:
        check_traffic(case)
    sys.stdout.write(f'WAN {case} passed\n')


if __name__ == '__main__':
    main()
