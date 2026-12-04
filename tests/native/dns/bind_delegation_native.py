#!/usr/bin/python3
"""Resolve DNS-SD through a generated parent and synthetic child in an offline VM."""

import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.compiler import intent
from lanrith.compiler import render as config
from lanrith.compiler.discovery import discovery
from lanrith.compiler.dns import authoritative
from lanrith.compiler.network import service_plane
from tests.native.dns.dns_migration_native import install, install_dns_commands, run
from tests.support.checks import check_fixture
from tests.support.dns.authoritative import declaration

DNS_PORT = 53


PARENT = 'devices.example.test'
CHILD = 'home.' + PARENT + '.'


def _wait_for_authority(query: Callable, target_address: str, name: str, port: int = 53) -> None:
    deadline = time.monotonic() + 12
    while ' SOA ' not in ' '.join(
        query(target_address, name, 'SOA', '+noall', '+answer', port=port).split()
    ):
        if time.monotonic() >= deadline:
            raise AssertionError(query(target_address, name, 'SOA', port=port))
        time.sleep(0.1)


def _delegation_configuration() -> tuple[dict, str]:
    value = declaration()
    authority = value['services']['dns']['authoritative']
    del authority['writers'], authority['zones']['example.test']
    diagnostic = '192.168.10.23'
    authority['direct_readers'] = [{'network': 'home', 'addresses': diagnostic}]
    authority['zones'][PARENT] = {
        'discovery_delegation': {'views': ['home'], 'publish_browse': True}
    }
    value['hardware']['interfaces']['guest'] = {
        'name': 'guest',
        'match': {'mac': '02:00:00:00:30:01'},
    }
    value['networks']['guest'] = {'interface': 'guest', 'ipv4': '172.20.30.0/24'}
    value['services']['discovery'] = {
        'enabled': True,
        'domain': PARENT,
        'networks': ['home', 'guest'],
        'views': {'home': 'home', 'other': 'guest'},
        'default_view': 'home',
        'alias_prefix': 'lab-',
    }
    value = config.normalize(value)
    return value, diagnostic


def _install_authority_service(value: dict) -> None:
    install(authoritative.render(value))
    install_dns_commands(Path('/usr/lib/lanrith/lanrith'))
    for unit in ('lanrith-services', 'nftables'):
        install(
            {
                f'run/systemd/system/{unit}.service': (
                    '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n'
                )
            }
        )


def _check_authority_mount() -> None:
    pid = run('systemctl', 'show', 'named', '-p', 'MainPID', '--value').stdout.strip()
    opts = run(
        'nsenter', '-t', pid, '-m', 'findmnt', '-n', '-T', '/var/cache/bind', '-o', 'VFS-OPTIONS'
    )
    if 'ro' not in opts.stdout.strip().split(','):
        raise AssertionError(opts.stdout)
    run('named-checkconf', '-z')


def _check_delegated_services(resolver: list, query: Callable, instance: str, device: str) -> None:
    for address, port in (('127.0.0.1', 1053), (resolver[0], 53)):
        domains = query(
            address, 'b._dns-sd._udp.' + PARENT, 'PTR', '+short', port=port
        ).splitlines()
        if not (CHILD in domains and (('other.' + PARENT + '.' in domains) == (port == DNS_PORT))):
            raise AssertionError(domains)
        check_fixture(
            query(address, 'db._dns-sd._udp.' + PARENT, 'PTR', '+short', port=port) == CHILD
        )
        for name, kind, expected in (
            ('_ipp._tcp.' + CHILD, 'PTR', instance),
            (instance, 'TXT', '"fixture"'),
            (instance, 'SRV', '0 0 631 ' + device),
            (device, 'A', '192.0.2.45'),
        ):
            if query(address, name, kind, '+short', port=port) != expected:
                raise AssertionError(
                    (
                        address,
                        name,
                        kind,
                    )
                )


def main() -> None:
    """Check DNS-SD resolution through the parent zone and its delegated child."""
    check_fixture(sys.argv[1:] == ['--isolated-systemd'] and os.geteuid() == 0)
    check_fixture(run('systemd-detect-virt', '--vm').stdout.strip())
    check_fixture({p.name for p in Path('/sys/class/net').iterdir()} == {'lo'})
    check_fixture(not Path('/usr/share/lanrith/installed.json').exists())
    value, diagnostic = _delegation_configuration()
    server = intent.service_addresses(value, 'authoritative')
    resolver = intent.service_addresses(value, 'dns')
    proxy = intent.service_addresses(value, 'discovery')
    _install_authority_service(value)
    run('ip', 'netns', 'add', service_plane.NAMESPACE)
    ns = ['ip', 'netns', 'exec', service_plane.NAMESPACE]
    run(*ns, 'ip', 'link', 'set', 'lo', 'up')
    for addr in [*server, *resolver, *proxy, diagnostic]:
        run(*ns, 'ip', 'addr', 'add', addr + ('/128' if ':' in addr else '/32'), 'dev', 'lo')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', 'named')
    _check_authority_mount()
    work = Path('/run/lanrith-delegation-fixture')
    work.mkdir()
    shutil.chown(work, 'bind', 'bind')
    target = 'discovery-proxy.' + PARENT + '.'
    instance = 'printer._ipp._tcp.' + CHILD
    device = 'printer.' + CHILD
    (work / 'child.db').write_text(
        f'$ORIGIN {CHILD}\n$TTL 60\n@ IN SOA {target} hostmaster.{CHILD} (1 300 300 300 60)\n'
        f'@ IN NS {target}\n_ipp._tcp IN PTR {instance}\n{instance} IN SRV 0 0 631 {device}\n'
        f'{instance} IN TXT "fixture"\n{device} IN A 192.0.2.45\n'
    )
    (work / 'child.conf').write_text(
        f'options {{ directory "{work}"; listen-on {{ '
        f'{proxy[0]}; }}; listen-on-v6 {{ {proxy[1]}; }}; '
        'pid-file none; recursion no; notify no; dnssec-validation no; }; controls {};\n'
        f'zone "{CHILD}" {{ type primary; file "child.db"; }};\n'
    )
    # The independent resolver knows the parent and learns the child from its referral.
    (work / 'independent.conf').write_text(
        f'server:\n  interface: 127.0.0.1@1053\n  outgoing-interface: {diagnostic}\n'
        '  do-ip6: no\n  chroot: ""\n  pidfile: ""\n  use-syslog: no\n  module-config: "iterator"\n'
        f'  local-zone: "home.arpa." nodefault\n  local-zone: "{PARENT}." transparent\n'
        f'stub-zone:\n  name: "{PARENT}."\n  stub-addr: {server[0]}\n'
    )
    managed = service_plane.render(value)['etc/unbound/unbound.conf.d/lanrith.conf']
    (work / 'managed.conf').write_text(managed + discovery.resolver_configuration(value))

    def query(target_address: str, name: str, kind: str, *flags: str, port: int = 53) -> str:
        return run(
            *ns,
            'dig',
            '+time=2',
            '+tries=1',
            *flags,
            '-b',
            diagnostic if port == DNS_PORT else '127.0.0.1',
            '-p',
            str(port),
            '@' + target_address,
            name,
            kind,
            check=False,
        ).stdout.strip()

    with ExitStack() as stack:

        def daemon(*args: str | Path) -> None:
            job = subprocess.Popen([*ns, *args], stdout=sys.stdout, stderr=sys.stderr)
            stack.callback(job.wait, timeout=5)
            stack.callback(job.terminate)

        daemon('named', '-g', '-n', '1', '-u', 'bind', '-c', str(work / 'child.conf'))
        _wait_for_authority(query, proxy[0], CHILD)
        check_fixture(' aa;' in query(proxy[0], CHILD, 'SOA', '+norecurse', '+noall', '+comments'))
        referral = query(server[0], device, 'A', '+norecurse', '+noall', '+authority')
        if referral.split()[-2:] != ['NS', target]:
            raise AssertionError(referral)
        for kind, address in zip(('A', 'AAAA'), proxy, strict=False):
            check_fixture(query(server[0], target, kind, '+short') == address)
        check_fixture(
            'status: NXDOMAIN'
            in query(server[0], 'absent.other.' + PARENT + '.', 'A', '+norecurse')
        )
        daemon('unbound', '-d', '-p', '-c', str(work / 'independent.conf'))
        daemon('unbound', '-d', '-p', '-c', str(work / 'managed.conf'))
        _wait_for_authority(query, '127.0.0.1', PARENT, port=1053)
        _wait_for_authority(query, resolver[0], PARENT)
        _check_delegated_services(resolver, query, instance, device)
    sys.stdout.write(
        'Parent referral and glue, scoped DNS-SD and static sandbox passed with independent '
        'and managed resolvers.\n'
    )


if __name__ == '__main__':
    main()
