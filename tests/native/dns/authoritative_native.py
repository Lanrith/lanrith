#!/usr/bin/env python3
"""Exercise generated BIND/Unbound policy with synthetic writers and journals."""

import base64
import json
import os
import pwd
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from subprocess import Popen
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.compiler import render as config
from lanrith.compiler.dns import authoritative
from lanrith.compiler.firewall import firewall
from lanrith.compiler.network import service_plane
from lanrith.runtime.dns import dns_runtime
from lanrith.runtime.network import service_runtime
from tests.native.platform.phase_b_native import ns, run
from tests.support.checks import check_fixture
from tests.support.dns.authoritative import declaration


def _start_dns_daemon(work: Path, plane: dict, processes: list, *args: str | Path) -> Popen:
    log = work / (args[0] + '.log')
    with log.open('w') as stream:
        child = subprocess.Popen(
            ['/usr/bin/nsenter', '--net=/run/netns/' + plane['namespace'], '--', *args],
            stdout=stream,
            stderr=stream,
        )
    processes.append(child)
    time.sleep(0.5)
    if child.poll() is not None:
        raise AssertionError(log.read_text()[-3000:])
    return child


class UpdateTransport(NamedTuple):
    """Zone, transport and namespace used by a DNS update request."""

    zone: str = 'example.test'
    tcp: bool = True
    namespace: str = 'lan-test'


_UPDATE_TRANSPORT_DEFAULTS = UpdateTransport()


def _authoritative_declaration() -> tuple[dict, bool, bool]:
    value = declaration()
    del value['services']['dns']['authoritative']['writers']['first']['grants']
    value['services']['dns']['authoritative']['direct_readers'] = [
        {'network': 'home', 'addresses': '192.168.10.23'},
        {'network': 'home', 'addresses': 'fd42:1234:5678:10::20'},
    ]
    value['networks']['home']['dhcp4'] = {'enabled': False}
    value['services']['ntp'] = {'enabled': False}
    value['hardware']['interfaces']['guest'] = {
        'name': 'guest',
        'match': {'mac': '02:00:00:00:30:01'},
    }
    value['networks']['guest'] = {'interface': 'guest', 'ipv4': '172.20.30.0/24', 'dns': False}
    value['translation'] = {
        'nat46': {
            'enabled': True,
            'mappings': {
                'service-' + str(n): {
                    'ipv4': '10.255.200.' + str(n + 2),
                    'ipv6': 'fd42:1234:5678:10::' + str(n + 30),
                }
                for n in range(6)
            },
        }
    }
    dns64_enabled = '--nat64' in sys.argv
    ipv6_upstream = '--ipv6-upstream' in sys.argv
    check_fixture(not ipv6_upstream or dns64_enabled)
    if dns64_enabled:
        value['translation']['nat64'] = {'enabled': True}
        value['services']['dns']['upstreams'] = ['198.51.100.20']
        value['services']['dns']['authoritative']['zones']['example.test']['records'].update(
            {'outside': {'CNAME': 'only4.example.net.'}}
        )
        if ipv6_upstream:
            value['uplink']['ipv4'] = 'disabled'
            value['uplink']['ipv6'] = {
                'address': '2001:db8:feed::1/64',
                'gateway': '2001:db8:feed::20',
            }
            value['services']['dns']['upstreams'] = ['2001:db8:feed::20']
    records = value['services']['dns']['authoritative']['zones']['example.test']['records']
    records.update(
        {
            'service-' + str(n): {
                'A': {'alias': 'service-' + str(n)},
                'AAAA': {'alias': 'service-' + str(n)},
            }
            for n in range(6)
        }
    )
    value = config.normalize(value)
    return value, dns64_enabled, ipv6_upstream


def _install_authoritative_configuration(
    files: dict, work: Path, *, dns64_enabled: bool
) -> tuple[Path, dict]:
    for name, text in files.items():
        path = Path('/') / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    Path('/run/lanrith-dns').mkdir(mode=0o755)
    Path('/run/named').mkdir(exist_ok=True)
    Path('/var/cache/bind').mkdir(parents=True, exist_ok=True)
    bind = pwd.getpwnam('bind')
    os.chown('/var/cache/bind', bind.pw_uid, bind.pw_gid)
    credentials = work / 'credentials'
    credentials.mkdir(mode=0o700)
    for index, name in enumerate(('first', 'second')):
        secret = base64.b64encode(('synthetic-DNS-test-key-' + str(index) * 16).encode()).decode()
        path = credentials / (name + '_tsig')
        path.write_text(secret)
        path.chmod(0o600)
        (work / (name + '.key')).write_text(
            f'key "{name}-key" {{ algorithm hmac-sha256; secret "{secret}"; }};'
        )
    manifest = json.loads(files['usr/share/lanrith/authoritative.json'])
    dns_runtime.prepare(manifest, credentials, Path('/run/lanrith-dns'))
    if dns64_enabled:
        # Dynamic DNS writers can supply this value even though owner
        # seed declarations reject unspecified addresses.
        with Path('/var/cache/bind/db.example.test').open('a') as stream:
            stream.write('zero IN A 0.0.0.0\n')
    run('named-checkconf', '-z', '/etc/bind/named.conf')
    for zone in ('home.arpa', 'example.test'):
        run('named-checkzone', zone, '/usr/share/lanrith/zones/db.' + zone)
    run('unbound-checkconf', '/etc/unbound/unbound.conf.d/lanrith.conf')
    if dns64_enabled:
        run('unbound-checkconf', '/etc/unbound/unbound-private.conf')
    return credentials, manifest


def _configure_service_networks(namespaces: list, *, ipv6_upstream: bool, plane: dict) -> None:
    for name, gateway, client in (
        ('lan', '192.168.10.1/24', '192.168.10.20/24'),
        ('guest', '172.20.30.1/24', '172.20.30.20/24'),
        ('wan', '198.51.100.1/24', '198.51.100.20/24'),
    ):
        namespace = name + '-test'
        run('ip', 'netns', 'add', namespace)
        namespaces.append(namespace)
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
            namespace,
        )
        run('ip', 'addr', 'add', gateway, 'dev', name)
        run('ip', 'link', 'set', name, 'up')
        ns(namespace, 'ip', 'addr', 'add', client, 'dev', 'eth0')
        ns(namespace, 'ip', 'link', 'set', 'eth0', 'up')
        ns(namespace, 'ip', 'link', 'set', 'lo', 'up')
        ns(namespace, 'ip', 'route', 'add', 'default', 'via', gateway.split('/')[0])
    for address in ('192.168.10.21/24', '192.168.10.22/24', '192.168.10.23/24'):
        ns('lan-test', 'ip', 'addr', 'add', address, 'dev', 'eth0')
    run('ip', '-6', 'addr', 'add', 'fd42:1234:5678:10::1/64', 'dev', 'lan', 'nodad')
    ns(
        'lan-test',
        'ip',
        '-6',
        'addr',
        'add',
        'fd42:1234:5678:10::20/64',
        'dev',
        'eth0',
        'nodad',
    )
    ns('lan-test', 'ip', '-6', 'route', 'add', 'default', 'via', 'fd42:1234:5678:10::1')
    ns(
        'lan-test',
        'ip',
        '-6',
        'addr',
        'add',
        'fd42:1234:5678:10::22/64',
        'dev',
        'eth0',
        'nodad',
    )
    if '--isolated-systemd' in sys.argv:
        run('sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1')
    if ipv6_upstream:
        run('ip', '-6', 'addr', 'add', '2001:db8:feed::1/64', 'dev', 'wan', 'nodad')
        ns(
            'wan-test',
            'ip',
            '-6',
            'addr',
            'add',
            '2001:db8:feed::20/64',
            'dev',
            'eth0',
            'nodad',
        )
        ns('wan-test', 'ip', '-6', 'route', 'add', 'default', 'via', '2001:db8:feed::1')
    run('nft', '-f', '/etc/nftables.conf')
    service_runtime.start(plane)


def _start_dns64_upstream(work: Path, plane: dict, processes: list, *, ipv6_upstream: bool) -> None:
    upstream = work / 'upstream'
    upstream.mkdir()
    bind = pwd.getpwnam('bind')
    os.chown(upstream, bind.pw_uid, bind.pw_gid)
    (upstream / 'db.example.net').write_text(
        '$TTL 60\n@ IN SOA ns.example.net. hostmaster.example.net. (1 60 60 60 60)\n'
        '@ IN NS ns.example.net.\nns IN A 198.51.100.20\n'
        'only4 IN A 93.184.216.34\nnative IN AAAA 2001:4860::1\n'
        'zero IN A 0.0.0.0\nrebind IN A 192.168.1.4\n'
    )
    (upstream / 'named.conf').write_text(
        f'options {{ directory "{upstream}"; listen-on {{ 198.51.100.20; }}; '
        f'listen-on-v6 {{ {"2001:db8:feed::20" if ipv6_upstream else "none"}; }}; '
        f'pid-file "{upstream}/named.pid"; session-keyfile "{upstream}/session.key"; '
        'recursion no; dnssec-validation no; allow-query { any; }; }; controls {};\n'
        'zone "example.net" { type primary; file "db.example.net"; };\n'
    )
    stream = (work / 'upstream.log').open('w')
    processes.append(
        subprocess.Popen(
            [
                '/usr/bin/nsenter',
                '--net=/run/netns/wan-test',
                '--',
                'named',
                '-g',
                '-n',
                '1',
                '-u',
                'bind',
                '-c',
                str(upstream / 'named.conf'),
            ],
            stdout=stream,
            stderr=stream,
        )
    )
    stream.close()
    _start_dns_daemon(
        work,
        plane,
        processes,
        'setpriv',
        '--reuid=unbound',
        '--regid=unbound',
        '--clear-groups',
        'unbound',
        '-d',
        '-p',
        '-c',
        '/etc/unbound/unbound-private.conf',
    )


def _check_alias_answers(authority: list, resolver: list) -> None:
    for target in authority + resolver:
        for n in range(6):
            for kind, expected in (
                ('A', '10.255.200.' + str(n + 2)),
                ('AAAA', 'fd42:1234:5678:10::' + str(n + 30)),
            ):
                source = 'fd42:1234:5678:10::20' if ':' in target else '192.168.10.20'
                result = subprocess.run(
                    [
                        '/usr/bin/ip',
                        'netns',
                        'exec',
                        'lan-test',
                        'dig',
                        '+time=2',
                        '+tries=1',
                        '+short',
                        '-b',
                        source,
                        '@' + target,
                        f'service-{n}.example.test',
                        kind,
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                answer = result.stdout.strip()
                if answer != expected:
                    raise AssertionError((target, kind, answer))


def _check_direct_query_access(authority: list, resolver: list) -> None:
    for index, (diagnostic, ordinary) in enumerate(
        (
            ('192.168.10.23', '192.168.10.22'),
            ('fd42:1234:5678:10::20', 'fd42:1234:5678:10::22'),
        )
    ):
        for transport in ('+tcp', '+notcp'):
            for source, target, allowed in (
                (ordinary, resolver[index], True),
                (ordinary, authority[index], False),
                (diagnostic, authority[index], True),
            ):
                result = subprocess.run(
                    [
                        '/usr/bin/ip',
                        'netns',
                        'exec',
                        'lan-test',
                        'dig',
                        transport,
                        '+short',
                        '+time=1',
                        '+tries=1',
                        '-b',
                        source,
                        '@' + target,
                        'seeded.example.test.',
                        'A',
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                if (result.stdout.strip() == '192.0.2.20') != allowed:
                    raise AssertionError(
                        (
                            source,
                            target,
                            result.stdout,
                        )
                    )
                check_fixture(
                    allowed or result.returncode != 0,
                    'Direct query bypassed the firewall.',
                )


def _check_dns64_answers(resolver: list) -> None:
    for target in resolver:
        for name, expected in (
            ('seeded.example.test', 'fd42:1234:5678:fd65::c000:214'),
            ('only4.example.net', '64:ff9b::5db8:d822'),
            ('outside.example.test', '64:ff9b::5db8:d822'),
            ('native.example.net', '2001:4860::1'),
        ):
            answer = (
                ns(
                    'lan-test',
                    'dig',
                    '+time=3',
                    '+tries=1',
                    '+short',
                    '@' + target,
                    name,
                    'AAAA',
                )
                .stdout.strip()
                .splitlines()
            )
            if expected not in answer:
                raise AssertionError((target, name, answer))
        for name in ('zero.example.net', 'zero.example.test'):
            for kind in ('A', 'AAAA'):
                answer = ns(
                    'lan-test', 'dig', '+time=3', '+tries=1', '@' + target, name, kind
                ).stdout
                # DNS64's A subquery can turn the blocked zero
                # answer into NODATA for AAAA rather than NXDOMAIN.
                if not (
                    'status: NXDOMAIN' in answer or (kind == 'AAAA' and 'status: NOERROR' in answer)
                ):
                    raise AssertionError((name, kind, answer))
                if 'ANSWER: 0' not in answer:
                    raise AssertionError((name, kind, answer))
        answer = ns(
            'lan-test',
            'dig',
            '+time=3',
            '+tries=1',
            '+short',
            '@' + target,
            'rebind.example.net',
            'AAAA',
        ).stdout.strip()
        check_fixture(not (answer), ('Private address leaked through public DNS64', answer))
    check_fixture(
        ns(
            'lan-test',
            'dig',
            '+time=1',
            '+tries=1',
            '+short',
            '@' + resolver[0],
            'only4.example.net',
            'A',
        ).stdout.strip()
        == '93.184.216.34'
    )
    sys.stdout.write(
        'DNS64 selected public and private prefixes, preserved native AAAA and '
        'CNAME scope, suppressed zero addresses, and filtered public rebinding '
        'answers.\n'
    )


def _check_disabled_ingress(authority: list, resolver: list) -> None:
    for namespace in ('guest-test', 'wan-test'):
        for target in (authority[0], resolver[0]):
            denied = subprocess.run(
                [
                    '/usr/bin/nsenter',
                    '--net=/run/netns/' + namespace,
                    '--',
                    'dig',
                    '+time=1',
                    '+tries=1',
                    '@' + target,
                    'seeded.example.test',
                ],
                check=False,
                capture_output=True,
                timeout=5,
            )
            check_fixture(denied.returncode != 0, 'Disabled network reached DNS.')


def _check_dynamic_updates(work: Path, authority: list) -> None:
    def update(
        source: str,
        key: str | None,
        label: str,
        *,
        allowed: bool,
        transport: UpdateTransport = _UPDATE_TRANSPORT_DEFAULTS,
    ) -> None:
        request = (
            f'local {source}\nserver {authority[0]}\nzone {transport.zone}\n'
            f'update add {label}.{transport.zone}. 300 A 192.0.2.99\nsend\n'
        )
        argv = [
            'nsenter',
            '--net=/run/netns/' + transport.namespace,
            '--',
            'nsupdate',
            '-t',
            '2',
            '-u',
            '1',
            '-r',
            '0',
        ]
        if transport.tcp:
            argv.append('-v')
        if key:
            argv += ['-k', str(work / (key + '.key'))]
        result = subprocess.run(
            argv, check=False, input=request, text=True, capture_output=True, timeout=5
        )
        if (result.returncode == 0) != allowed:
            raise AssertionError((source, key, result.stderr))

    update('192.168.10.20', 'first', 'dynamic-first', allowed=True)
    update('192.168.10.21', 'second', 'dynamic-second', allowed=True)
    update(
        '192.168.10.20',
        'first',
        'dynamic-udp',
        allowed=True,
        transport=UpdateTransport(tcp=False),
    )
    update('192.168.10.21', 'second', 'undeclared', allowed=False)
    update('192.168.10.23', 'first', 'diagnostic-only', allowed=False)
    update('192.168.10.20', 'second', 'wrong-key', allowed=False)
    update('192.168.10.21', 'first', 'wrong-key', allowed=False)
    update('192.168.10.22', 'first', 'wrong-source', allowed=False)
    update('192.168.10.20', None, 'unsigned', allowed=False)
    update(
        '192.168.10.20',
        None,
        'unsigned-udp',
        allowed=False,
        transport=UpdateTransport(tcp=False),
    )
    update(
        '192.168.10.20',
        'first',
        'wrong-zone',
        allowed=False,
        transport=UpdateTransport(zone='home.arpa'),
    )
    # The same address on another attachment cannot use the signed writer.
    ns('guest-test', 'ip', 'addr', 'add', '192.168.10.20/32', 'dev', 'eth0')
    update(
        '192.168.10.20',
        'first',
        'other-attachment',
        allowed=False,
        transport=UpdateTransport(tcp=False, namespace='guest-test'),
    )
    wrong = ns(
        'lan-test',
        'dig',
        '+time=2',
        '+tries=1',
        '-b',
        '192.168.10.20',
        '@' + authority[0],
        'other-attachment.example.test',
        'A',
    ).stdout
    check_fixture('status: NXDOMAIN' in wrong)


def _check_transfer_permissions(work: Path, authority: list) -> None:
    for source, key, allowed in (
        ('192.168.10.20', 'first', True),
        ('192.168.10.21', 'second', False),
        ('192.168.10.21', 'first', False),
    ):
        result = ns(
            'lan-test',
            'dig',
            '+time=1',
            '+tries=1',
            '-b',
            source,
            '-k',
            str(work / (key + '.key')),
            '@' + authority[0],
            'example.test',
            'AXFR',
        ).stdout
        check_fixture(('dynamic-first.example.test.' in result) == allowed, result)


def _check_journal_recovery(
    named: subprocess.Popen, processes: list, credentials: Path, manifest: dict
) -> None:
    journal = Path('/var/cache/bind/db.example.test.jnl')
    check_fixture(journal.exists())
    named.kill()
    named.wait(timeout=5)
    processes.remove(named)
    previous = {p: p.read_bytes() for p in (journal, journal.with_suffix(''))}
    dns_runtime.prepare(manifest, credentials, Path('/run/lanrith-dns'))
    check_fixture(all(p.read_bytes() == data for p, data in previous.items()))


def _check_replayed_records(authority: list) -> None:
    for label in ('dynamic-first', 'dynamic-second', 'dynamic-udp'):
        answer = ns(
            'lan-test',
            'dig',
            '+time=1',
            '+tries=1',
            '+short',
            '@' + authority[0],
            label + '.example.test',
            'A',
        ).stdout.strip()
        check_fixture(answer == '192.0.2.99', answer)


def _check_dns_guest_environment() -> None:
    check_fixture(os.geteuid() == 0)
    if '--isolated-systemd' in sys.argv:
        check_fixture(Path('/proc/1/comm').read_text().strip() == 'systemd')
        check_fixture(run('systemd-detect-virt', '--vm').stdout.strip())
        check_fixture(not Path('/usr/share/lanrith/installed.json').exists())
    elif not Path('/run/.containerenv').exists():
        raise AssertionError
    check_fixture({p.name for p in Path('/sys/class/net').iterdir()} == {'lo'})


def main() -> None:
    """Verify authoritative updates and resolver behavior with the generated DNS configuration."""
    _check_dns_guest_environment()
    value, dns64_enabled, ipv6_upstream = _authoritative_declaration()
    # Exercise the DNS output while translation's separate packet runtime is
    # still gated. No translator is started or represented as qualified here.
    files = {
        **authoritative.render(value),
        **service_plane.render(value),
        'etc/nftables.conf': firewall.render(value),
    }
    processes, namespaces = [], []
    started = False
    with tempfile.TemporaryDirectory(prefix='lanrith-authoritative.') as temporary:
        work = Path(temporary)
        work.chmod(0o755)
        credentials, manifest = _install_authoritative_configuration(
            files, work, dns64_enabled=dns64_enabled
        )
        plane = service_plane.topology(value)

        @contextmanager
        def dns_services() -> Iterator[None]:
            try:
                yield
            except BaseException:
                for log in work.glob('*.log'):
                    sys.stdout.write(f'{log.name!s} {log.read_text()[-5000:]!s}\n')
                raise
            finally:
                for child in processes:
                    child.terminate()
                    child.wait(timeout=5)
                if started:
                    service_runtime.stop(plane)
                for name in reversed(namespaces):
                    run('ip', 'netns', 'del', name)

        with dns_services():
            _configure_service_networks(namespaces, ipv6_upstream=ipv6_upstream, plane=plane)
            started = True

            named = _start_dns_daemon(
                work,
                plane,
                processes,
                'named',
                '-g',
                '-n',
                '1',
                '-u',
                'bind',
                '-c',
                '/etc/bind/named.conf',
            )
            if dns64_enabled:
                _start_dns64_upstream(work, plane, processes, ipv6_upstream=ipv6_upstream)
            _start_dns_daemon(
                work,
                plane,
                processes,
                'unbound',
                '-d',
                '-p',
                '-c',
                '/etc/unbound/unbound.conf.d/lanrith.conf',
            )
            authority, resolver = plane['endpoints']['authoritative'], plane['endpoints']['dns']
            _check_alias_answers(authority, resolver)
            _check_direct_query_access(authority, resolver)
            if dns64_enabled:
                _check_dns64_answers(resolver)
            _check_disabled_ingress(authority, resolver)

            _check_dynamic_updates(work, authority)
            _check_transfer_permissions(work, authority)
            # Kill rather than graceful shutdown: replay must use the durable
            # journal, and re-seeding must not replace any persistent contents.
            _check_journal_recovery(named, processes, credentials, manifest)
            _start_dns_daemon(
                work,
                plane,
                processes,
                'named',
                '-g',
                '-n',
                '1',
                '-u',
                'bind',
                '-c',
                '/etc/bind/named.conf',
            )
            _check_replayed_records(authority)
            sys.stdout.write(
                'BIND and Unbound served all six A/AAAA aliases over IPv4/IPv6; '
                'source-and-key updates and the single AXFR writer passed; wrong sources, '
                'keys, unsigned updates, wrong zones and disabled networks were denied; '
                'dynamic records survived journal replay.\n'
            )


if __name__ == '__main__':
    main()
