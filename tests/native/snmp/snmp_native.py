#!/usr/bin/env python3
"""Qualify SNMP host data, scoped polling and credential recovery offline."""

from __future__ import annotations

import argparse
import ipaddress as ip
import json
import os
import pwd
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import credential_image
from lanrith.compiler import render as config
from lanrith.compiler.snmp import snmp
from lanrith.contracts.snmp import credentials as snmp_credentials
from lanrith.runtime.network import service_runtime
from tests.native.platform.phase_b_native import ns, run
from tests.support.checks import check_fixture
from tests.support.network.intent import minimal
from tests.support.network.service_plane import stage_network_commands
from tests.support.snmp.firewall import load_slot_firewall


def _engine() -> tuple[str, int]:
    text = Path('/var/lib/snmp/snmpd.conf').read_text()
    identity = re.search(r'^oldEngineID (\S+)$', text, re.MULTILINE)
    boots = re.search(r'^engineBoots ([0-9]+)$', text, re.MULTILINE)
    check_fixture(identity and boots, 'Persistent USM engine data is missing.')
    return identity[1], int(boots[1])


class _PollScenario(NamedTuple):
    """Source identity, security level and expected result of an SNMP poll."""

    source: str = ''
    allowed: bool = True
    level: str = 'authPriv'
    oid: str = '.1.3.6.1.2.1.1.3.0'
    change: bool = False


_POLL_SCENARIO_DEFAULTS = _PollScenario()


def _poll_agent(
    work: Path,
    policy: dict,
    namespace: str,
    current: dict,
    *,
    scenario: _PollScenario = _POLL_SCENARIO_DEFAULTS,
) -> str:
    with tempfile.TemporaryDirectory(dir=work) as directory:
        path = Path(directory) / 'snmp.conf'
        path.write_text(
            'defSecurityLevel '
            + scenario.level
            + '\n'
            + 'defSecurityName '
            + current['username']
            + '\n'
            + 'defAuthType '
            + current['auth_protocol']
            + '\ndefPrivType '
            + current['priv_protocol']
            + '\n'
            + 'defAuthPassphrase "'
            + current['auth_password']
            + '"\n'
            + 'defPrivPassphrase "'
            + current['priv_password']
            + '"\n'
            + ('clientaddr ' + scenario.source + '\n' if scenario.source else '')
        )
        path.chmod(0o600)
        argv = [
            'snmpset' if scenario.change else 'snmpget',
            '-v3',
            '-r0',
            '-t1',
            '-Oqv',
            'udp6:[' + policy['server'] + ']:161',
            scenario.oid,
        ]
        if scenario.change:
            argv += ['s', 'unapproved-change']
        if namespace:
            argv = ['nsenter', '--net=/run/netns/' + namespace, '--', *argv]
        result = subprocess.run(
            argv,
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            env={
                **os.environ,
                'SNMPCONFPATH': directory,
                'SNMP_PERSISTENT_DIR': directory,
                'MIBS': '',
            },
        )
        detail = result.stderr.decode(errors='replace')[-1000:]
        for key in ('auth_password', 'priv_password'):
            detail = detail.replace(current[key], '[redacted]')
        if (result.returncode == 0) != scenario.allowed:
            msg = (
                f'Unexpected SNMP admission: namespace={namespace} '
                f'source={scenario.source} level={scenario.level} '
                f'allowed={scenario.allowed}: {detail}'
            )
            raise AssertionError(msg)
        return result.stdout


def _snmp_guest_configuration(
    args: argparse.Namespace,
) -> tuple[dict, dict, dict, dict, dict, dict]:
    Path('/').chmod(0o755)
    os.umask(0o022)
    value = minimal()
    value['uplink'] = {
        'interface': 'wan',
        'ipv4': {'address': '198.51.100.1/24', 'gateway': '198.51.100.2'},
        'ipv6': {'address': '2001:db8:100::1/64', 'gateway': '2001:db8:100::2'},
    }
    value['services'] = {
        'dns': {'enabled': args.with_core_services},
        'ntp': {'enabled': args.with_core_services},
        'dhcp4': {'enabled': False},
    }
    if args.with_core_services:
        value['services']['ntp']['upstreams'] = ['192.0.2.123']
    if args.gua:
        value['uplink']['ipv6'].update(downstream_prefix='2001:db8:100::/48', delivery='on_link')
    value['networks']['home']['ipv6'] = {'subnet_id': 16, 'ra': False, 'gua': False}
    value['hardware']['interfaces']['guest'] = {'match': {'mac': '02:00:00:00:02:01'}}
    value['networks']['guest'] = {
        'interface': 'guest',
        'ipv4': '172.20.0.0/24',
        'ipv6': {'subnet_id': 32, 'ra': False, 'gua': False},
    }
    value['routing'] = {
        'static_routes': [{'to': 'fd42:1234:5678:ffff::/64', 'network': 'home', 'on_link': True}]
    }
    value['observability'] = {
        'snmp': {
            'enabled': True,
            'username': 'synthetic-monitor',
            'credential': 'monitor_user',
            'clients': [
                {'network': 'home', 'addresses': 'fd42:1234:5678:10::2/128'},
                {'addresses': 'fd42:1234:5678:ffff::56/128'},
            ],
        }
    }
    if args.legacy_custody:
        value['runtime'] = {
            'credential_headers': {
                'monitor_user': '# Managed by a previous example router runtime.\n'
            },
        }
    value['access'] = {
        'rules': [{'action': 'allow', 'from': 'any', 'to': 'any', 'authorization': 'owner'}]
    }
    value['credentials'] = {}
    value = config.normalize(value)
    files = config.render(value)
    disabled = json.loads(json.dumps(value))
    disabled['observability']['snmp']['enabled'] = False
    disabled_files = config.render(disabled)
    policy = snmp.manifest(value)
    credential = {
        'username': policy['username'],
        'auth_protocol': 'SHA-256',
        'priv_protocol': 'AES',
        'auth_password': 'Synthetic-Authentication-Only-1',
        'priv_password': 'Synthetic-Encryption-Only-1',
    }
    plane = json.loads(files['usr/share/lanrith/service-plane.json'])
    return value, files, disabled_files, policy, credential, plane


def _install_snmp_files(files: dict) -> None:
    for name, content in files.items():
        path = Path('/') / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    run(
        'systemd-analyze',
        'verify',
        '--man=no',
        '--recursive-errors=no',
        '/usr/lib/systemd/system/snmpd.service',
        '/usr/lib/systemd/system/lanrith-services.service',
    )
    run('ip', 'link', 'set', 'lo', 'up')
    run('sysctl', '--quiet', '--write', 'net.ipv6.conf.all.forwarding=1', 'net.ipv4.ip_forward=1')


def _create_snmp_network(args: argparse.Namespace, files: dict) -> int:
    for name, addresses in (
        ('lan', ['192.168.10.1/24', 'fd42:1234:5678:10::1/64']),
        ('guest', ['172.20.0.1/24', 'fd42:1234:5678:20::1/64']),
        ('wan', ['198.51.100.1/24', '2001:db8:100::1/64']),
    ):
        run('ip', 'netns', 'add', name + '-test')
        run(
            'ip',
            'link',
            'add',
            name,
            'type',
            'veth',
            'peer',
            'name',
            'eth0',
            'netns',
            name + '-test',
        )
        run('ip', 'link', 'set', name, 'up')
        ns(name + '-test', 'ip', 'link', 'set', 'lo', 'up')
        ns(name + '-test', 'ip', 'link', 'set', 'eth0', 'up')
        for address in addresses:
            local = ip.ip_interface(address)
            flags = ['nodad'] if isinstance(local, ip.IPv6Interface) else []
            run('ip', 'address', 'add', address, 'dev', name, *flags)
            prefix = (
                48
                if args.gua and name == 'wan' and isinstance(local, ip.IPv6Interface)
                else local.network.prefixlen
            )
            ns(
                name + '-test',
                'ip',
                'address',
                'add',
                str(local.ip + 1) + '/' + str(prefix),
                'dev',
                'eth0',
                *flags,
            )
            ns(
                name + '-test',
                'ip',
                '-' + str(local.version),
                'route',
                'add',
                'default',
                'via',
                str(local.ip),
            )
    if args.gua:
        # This initramfs has no networkd. Apply the uplink proxy declarations
        # from the unit that owns them before checking actual neighbor discovery.
        uplink = files['etc/systemd/network/20-uplink.network'].splitlines()
        check_fixture('IPv6ProxyNDP=yes' in uplink)
        run('sysctl', '-qw', 'net.ipv6.conf.wan.proxy_ndp=1')
        for line in uplink:
            if line.startswith('IPv6ProxyNDPAddress='):
                run('ip', '-6', 'neigh', 'add', 'proxy', line.split('=', 1)[1], 'dev', 'wan')
    run('ip', 'link', 'add', 'hostproof0', 'type', 'veth', 'peer', 'name', 'hostproof1')
    run('ip', 'link', 'set', 'hostproof0', 'up')
    return json.loads(run('ip', '-j', 'link', 'show', 'hostproof0').stdout)[0]['ifindex']


def _prepare_snmp_routes(plane: dict) -> Path:
    for address in (
        'fd42:1234:5678:10::3/128',
        'fd42:1234:5678:ffff::56/128',
        'fd42:1234:5678:ffff::57/128',
    ):
        ns('lan-test', 'ip', '-6', 'address', 'add', address, 'dev', 'eth0', 'nodad')
    ns(
        'guest-test',
        'ip',
        '-6',
        'address',
        'add',
        'fd42:1234:5678:10::2/128',
        'dev',
        'eth0',
        'nodad',
    )
    run('ip', '-6', 'route', 'add', 'fd42:1234:5678:ffff::/64', 'dev', 'lan')
    load_slot_firewall(Path('/etc/nftables.conf'))
    stage_network_commands(plane)
    service_runtime.start(plane)
    work = Path('/run/lanrith-snmp')
    work.mkdir(mode=0o700, exist_ok=True)
    return work


def _check_agent_identity(service: _FixtureService, policy: dict, checks: list) -> None:
    status = Path('/proc', str(service.process.pid), 'status').read_text()
    account = pwd.getpwnam('Debian-snmp')
    check_fixture(
        re.search(
            r'^Uid:\s+' + (str(account.pw_uid) + r'\s+') * 3 + str(account.pw_uid) + r'$',
            status,
            re.MULTILINE,
        )
    )
    for field in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb'):
        check_fixture(
            re.search(r'^' + field + r':\s+0+$', status, re.MULTILINE),
            'Steady SNMP daemon retained capabilities.',
        )
    sockets = [
        run('ss', '-H', '-lun' + family, 'sport = :161').stdout.encode('ascii')
        for family in ('6', '4')
    ]
    snmp_credentials.listeners(*sockets, policy['server'])
    checks.append('nonroot host agent has no effective capabilities and one IPv6 listener')


def _check_host_interface(
    work: Path, policy: dict, credential: dict, index: int, checks: list
) -> None:
    _poll_agent(
        work,
        policy,
        'lan-test',
        credential,
        scenario=_PollScenario(source='fd42:1234:5678:10::2'),
    )
    _poll_agent(
        work,
        policy,
        'lan-test',
        credential,
        scenario=_PollScenario(source='fd42:1234:5678:ffff::56'),
    )
    check_fixture(
        b'hostproof0'
        in _poll_agent(
            work,
            policy,
            'lan-test',
            credential,
            scenario=_PollScenario(
                source='fd42:1234:5678:10::2', oid='.1.3.6.1.2.1.31.1.1.1.1.' + str(index)
            ),
        ),
        'SNMP reported namespace rather than host interfaces.',
    )
    checks.append('declared collectors read real host interface data')


def _check_collector_rules(
    work: Path, policy: dict, credential: dict, value: dict, checks: list
) -> None:
    pinned = '[fd42:1234:5678:10::2]:49161'
    _poll_agent(work, policy, 'lan-test', credential, scenario=_PollScenario(source=pinned))
    _poll_agent(work, policy, 'lan-test', credential, scenario=_PollScenario(source=pinned))
    restricted = json.loads(json.dumps(value))
    restricted['observability']['snmp']['clients'] = [{'addresses': 'fd42:1234:5678:ffff::56/128'}]
    Path('/run/withdrawn-snmp.nft').write_text(config.render(restricted)['etc/nftables.conf'])
    load_slot_firewall(Path('/run/withdrawn-snmp.nft'))
    Path('/run/observed-snmp.nft').write_text(
        'table inet snmp_observation {\n counter old_tuple {}\n'
        'chain seen {\n type filter hook input priority -1;policy accept;\n'
        'ip6 saddr fd42:1234:5678:10::2 udp sport 49161 udp dport 161 '
        'ct state established counter name old_tuple\n}\n}\n'
    )
    run('nft', '-f', '/run/observed-snmp.nft')
    _poll_agent(
        work,
        policy,
        'lan-test',
        credential,
        scenario=_PollScenario(source=pinned, allowed=False),
    )
    seen = json.loads(
        run('nft', '-j', 'list', 'counter', 'inet', 'snmp_observation', 'old_tuple').stdout
    )
    check_fixture(
        next(item['counter']['packets'] for item in seen['nftables'] if 'counter' in item) > 0,
        'Revocation did not exercise the confirmed original UDP tuple.',
    )
    load_slot_firewall(Path('/etc/nftables.conf'))
    _poll_agent(work, policy, 'lan-test', credential, scenario=_PollScenario(source=pinned))
    checks.append(
        'collector withdrawal rejects the confirmed UDP tuple before generic stateful admission'
    )


def _check_unconfigured_collectors(
    credential: dict, policy: dict, work: Path, args: argparse.Namespace, checks: list
) -> None:
    for namespace, source in (
        ('lan-test', 'fd42:1234:5678:10::3'),
        ('lan-test', 'fd42:1234:5678:ffff::57'),
        ('guest-test', ''),
        ('guest-test', 'fd42:1234:5678:10::2'),
        ('wan-test', ''),
    ):
        _poll_agent(
            work,
            policy,
            namespace,
            credential,
            scenario=_PollScenario(source=source, allowed=False),
        )
    if args.gua:
        neighbours = json.loads(
            ns('wan-test', 'ip', '-j', '-6', 'neighbour', 'show', policy['server']).stdout
        )
        check_fixture(
            len(neighbours) == 1 and 'lladdr' in neighbours[0],
            'Upstream service-address ND proxy did not resolve.',
        )
        checks.append('on-link provider GUA resolves upstream without granting WAN service access')
    checks.append('undeclared collector extra attachment wrong interface and WAN denied')


def _check_security_levels(credential: dict, policy: dict, work: Path, checks: list) -> None:
    for level in ('noAuthNoPriv', 'authNoPriv'):
        _poll_agent(
            work,
            policy,
            'lan-test',
            credential,
            scenario=_PollScenario(source='fd42:1234:5678:10::2', level=level, allowed=False),
        )
    _poll_agent(
        work,
        policy,
        'lan-test',
        credential,
        scenario=_PollScenario(
            source='fd42:1234:5678:10::2', change=True, oid='.1.3.6.1.2.1.1.6.0', allowed=False
        ),
    )
    checks.append('unauthenticated unencrypted and write requests denied')


def _check_disabled_snmp(plane: dict, disabled_files: dict, checks: list) -> None:
    service_runtime.stop(plane)
    check_fixture(not any('snmp' in name for name in disabled_files))
    Path('/etc/nftables.conf').write_text(disabled_files['etc/nftables.conf'])
    load_slot_firewall(Path('/etc/nftables.conf'))
    check_fixture('161' not in run('ss', '-H', '-lun').stdout)
    check_fixture(not Path('/sys/class/net/lr-services').exists())
    checks.append('disabled component removes listener service attachment and collector rules')


class _FixtureService:
    """Start the packaged daemon with the read-only configuration from the selected slot."""

    def __init__(self, policy: dict, log: Path) -> None:
        self.policy = policy
        self.log = log
        self.process = None

    def stop(self) -> None:
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=10)
            self.process = None

    def start(self) -> None:
        check_fixture(self.process is None)
        with self.log.open('ab') as output:
            self.process = subprocess.Popen(
                [
                    '/usr/sbin/snmpd',
                    '-f',
                    '-LOw',
                    '-u',
                    'Debian-snmp',
                    '-g',
                    'Debian-snmp',
                    '-c',
                    self.policy['state_directory'] + '/snmpd.conf',
                ],
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=output,
                env={**os.environ, 'MIBS': '', 'SNMP_PERSISTENT_DIR': '/var/lib/snmp'},
            )
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            check_fixture(self.process.poll() is None, 'SNMP daemon exited before readiness.')
            if self.policy['server'] in run('ss', '-H', '-lun6', 'sport = :161').stdout:
                return
            time.sleep(0.05)
        msg = 'SNMP listener did not become ready.'
        raise AssertionError(msg)


def _snmp_guest_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gua', action='store_true')
    parser.add_argument('--with-core-services', action='store_true')
    parser.add_argument('--legacy-custody', action='store_true')
    args = parser.parse_args()
    check_fixture(
        os.geteuid() == 0
        and {a['ifname'] for a in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'},
        'Refusing an existing network topology.',
    )
    return args


def _check_image_user(work: Path, policy: dict, active: dict, inactive: dict) -> None:
    _poll_agent(
        work, policy, 'lan-test', active, scenario=_PollScenario(source='fd42:1234:5678:10::2')
    )
    _poll_agent(
        work,
        policy,
        'lan-test',
        inactive,
        scenario=_PollScenario(source='fd42:1234:5678:10::2', allowed=False),
    )


def _report_agent_failure(log: Path) -> None:
    text = log.read_text() if log.exists() else ''
    for password in (
        'Synthetic-Authentication-Only-1',
        'Synthetic-Encryption-Only-1',
        'Synthetic-Authentication-Only-2',
        'Synthetic-Encryption-Only-2',
    ):
        text = text.replace(password, '[redacted]')
    sys.stdout.write(f'SNMP failure diagnostic {text[-4000:]!s}\n')
    sys.stdout.flush()


def _image_user(value: dict, policy: dict, work: Path, user: dict) -> Path:
    raw = snmp_credentials.configuration(user, policy['credential_header'])
    work.mkdir(mode=0o700)
    source = work / 'owner-input'
    source.touch(mode=0o600)
    source.write_bytes(raw)
    owner = {**value, 'credentials': {'monitor_user': {'file': str(source)}}}
    credential_image.install(work, owner, credential_image.resolve(owner, {}), {})
    return work / policy['state_directory'].lstrip('/') / 'snmpd.conf'


def main() -> None:
    """Poll the offline agent and verify collector scope and credential recovery."""
    args = _snmp_guest_arguments()
    # The kernel's empty initramfs root starts at 01777. Match the protected
    # image root and standard service umask before creating fixture state.
    value, files, disabled_files, policy, credential, plane = _snmp_guest_configuration(args)
    _install_snmp_files(files)
    index = _create_snmp_network(args, files)
    work = _prepare_snmp_routes(plane)
    run('systemd-tmpfiles', '--create', '/usr/lib/tmpfiles.d/80-lanrith-snmp.conf')
    rotated = {
        **credential,
        'auth_password': 'Synthetic-Authentication-Only-2',
        'priv_password': 'Synthetic-Encryption-Only-2',
    }
    sources = [
        _image_user(value, policy, work / slot, profile)
        for slot, profile in (('A', credential), ('B', rotated))
    ]
    destination = Path(policy['state_directory']) / 'snmpd.conf'
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination.touch(mode=0o600)
    log = work / 'daemon.log'
    service = _FixtureService(policy, log)
    previous = None
    checks = []
    for iteration, slot in enumerate((0, 1, 0)):
        run('mount', '--bind', sources[slot], destination)
        try:
            run('mount', '-o', 'remount,bind,ro', destination)
            service.start()
            active, inactive = (rotated, credential) if slot else (credential, rotated)
            _check_image_user(work, policy, active, inactive)
            if iteration == 0:
                _check_agent_identity(service, policy, checks)
                _check_host_interface(work, policy, active, index, checks)
                _check_collector_rules(work, policy, active, value, checks)
                _check_unconfigured_collectors(active, policy, work, args, checks)
                _check_security_levels(active, policy, work, checks)
        except BaseException:
            _report_agent_failure(log)
            raise
        finally:
            service.stop()
            run('umount', destination)
        current = _engine()
        if previous is not None:
            check_fixture(previous[0] == current[0] and previous[1] < current[1])
        previous = current
    checks.append('active image user can poll and inactive credentials are denied')
    checks.append('read-only A/B/A profiles retain engine identity and increase engine boots')
    _check_disabled_snmp(plane, disabled_files, checks)
    sys.stdout.write(
        json.dumps(
            {
                'result': 'pass',
                'checks': checks,
                'pid1_service_control_substituted': True,
                'provider_gua': args.gua,
                'dns_ntp_configured': args.with_core_services,
                'retained_credential_format': args.legacy_custody,
                'image_boot_qualified': False,
                'private_image_qualified': False,
            }
        )
        + '\n'
    )
    sys.stdout.flush()


if __name__ == '__main__':
    main()
