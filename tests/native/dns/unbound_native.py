#!/usr/bin/python3
"""Test host resolution, private DNS and TLS in an offline systemd guest."""

import argparse
import json
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
from lanrith.compiler import render as config
from lanrith.runtime.network import service_runtime
from tests.support.checks import check_fixture
from tests.support.dns.authoritative import declaration
from tests.support.network.service_plane import stage_network_commands

DIG_NO_REPLY = 9


def run(*args: str | bytes | Path, check: bool = True) -> subprocess.CompletedProcess:
    """Run an Unbound fixture command and collect its text diagnostics."""
    result = subprocess.run(args, check=False, timeout=45, capture_output=True, text=True)
    if check and result.returncode:
        msg = f'{args}: {result.stdout[-2000:]} {result.stderr[-2000:]}'
        raise RuntimeError(msg)
    return result


def write(path: str | Path, content: str) -> None:
    """Create parent directories and write a text configuration in the DNS fixture."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def network(name: str, gateway: str, peer: str) -> None:
    """Connect the resolver to its peer through a dedicated network namespace."""
    run('ip', 'netns', 'add', name)
    run('ip', 'link', 'add', name, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', name)
    run('ip', 'address', 'add', gateway + '/24', 'dev', name)
    run('ip', 'link', 'set', name, 'up')
    for args in (
        ('link', 'set', 'lo', 'up'),
        ('address', 'add', peer + '/24', 'dev', 'eth0'),
        ('link', 'set', 'eth0', 'up'),
        ('route', 'add', 'default', 'via', gateway),
    ):
        run('ip', '-n', name, *args)


def certificate(work: Path) -> None:
    """Create the fixture authority and certificate used by the TLS upstream."""
    run(
        'openssl',
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '2',
        '-subj',
        '/CN=fixture CA',
        '-addext',
        'basicConstraints=critical,CA:TRUE',
        '-keyout',
        work / 'ca.key',
        '-out',
        work / 'ca.crt',
    )
    run(
        'openssl',
        'req',
        '-new',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-subj',
        '/CN=upstream.example',
        '-keyout',
        work / 'server.key',
        '-out',
        work / 'server.req',
    )
    write(work / 'extensions', 'subjectAltName=DNS:upstream.example\nextendedKeyUsage=serverAuth\n')
    run(
        'openssl',
        'x509',
        '-req',
        '-in',
        work / 'server.req',
        '-CA',
        work / 'ca.crt',
        '-CAkey',
        work / 'ca.key',
        '-CAcreateserial',
        '-days',
        '2',
        '-extfile',
        work / 'extensions',
        '-out',
        work / 'server.crt',
    )


def upstream(work: Path, stack: ExitStack, *, tls: bool, extra_zones: str = '') -> None:
    """Start the plaintext or TLS upstream with its requested test zones."""
    label = 'tls' if tls else 'plain'
    port = 853 if tls else 53
    path = work / (label + '.conf')
    write(
        path,
        f'server:\n  interface: 198.51.100.20@{port}\n  chroot: ""\n  username: ""\n'
        '  use-syslog: no\n  log-queries: yes\n  access-control: 0.0.0.0/0 allow\n'
        '  local-zone: "public.example.net." redirect\n'
        '  local-data: "public.example.net. 1 IN A 93.184.216.34"\n'
        + extra_zones
        + (
            f'  tls-port: 853\n  tls-service-key: "{work}/server.key"\n'
            f'  tls-service-pem: "{work}/server.crt"\n'
            if tls
            else ''
        ),
    )
    log = stack.enter_context((work / (label + '.log')).open('w'))
    child = subprocess.Popen(
        ['/usr/bin/ip', 'netns', 'exec', 'wan', 'unbound', '-d', '-p', '-c', str(path)],
        stdout=log,
        stderr=log,
    )
    stack.callback(child.wait, timeout=5)
    stack.callback(child.terminate)


def _check_guest(platform: Path) -> None:
    check_fixture(Path('/proc/1/comm').read_text().strip() == 'systemd')
    check_fixture(run('systemd-detect-virt', '--vm').stdout.strip())
    check_fixture(not Path('/usr/share/lanrith/installed.json').exists())
    check_fixture({row['ifname'] for row in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'})
    check_fixture(not Path('/run/netns/lanrith-services').exists())
    if platform:
        # The VM provides its native tools and the signed platform as a separate read-only mount.
        for name in (
            'usr/sbin/unbound',
            'usr/sbin/unbound-checkconf',
            'usr/lib/systemd/system/unbound.service',
            'usr/libexec/unbound-helper',
        ):
            shutil.copyfile(platform / name, '/' + name)
        shutil.copytree(
            platform / 'etc/unbound/unbound.conf.d',
            '/etc/unbound/unbound.conf.d',
            dirs_exist_ok=True,
        )
    sys.stdout.write(str(run('unbound', '-V').stdout.splitlines()[0]) + '\n')
    sys.stdout.flush()


def _resolver_configuration() -> tuple[dict, dict, dict]:
    value = declaration()
    value['translation'] = {'nat64': {'enabled': True}}
    dns = value['services']['dns']
    del dns['authoritative']['writers']
    zone = dns['authoritative']['zones']['example.test']
    zone['persistent'] = False
    zone['records']['restored'] = {'A': '192.0.2.44'}
    dns['authoritative']['zones']['7.27.172.in-addr.arpa'] = {'records': {}}
    dns['private_dns64_startup'] = 'independent'
    peer = {'address': '198.51.100.20', 'authentication_name': 'upstream.example'}
    dns['tls_forwarding'] = {'trust': 'system', 'upstreams': [peer]}
    value['hardware']['interfaces']['guest'] = {
        'name': 'guest',
        'match': {'mac': '02:00:00:00:30:01'},
    }
    value['networks']['guest'] = {
        'interface': 'guest',
        'ipv4': '172.20.30.0/24',
        'dns': False,
        'ntp': False,
    }
    files = config.render(value)
    return value, peer, files


def _install_configuration(files: dict) -> None:
    for name, content in files.items():
        if name.startswith(
            ('etc/unbound/', 'etc/systemd/system/unbound.service.d/', 'usr/share/lanrith/zones/')
        ) or name in (
            'etc/bind/named.conf',
            'etc/systemd/system/named.service.d/61-lanrith-dns64.conf',
            'etc/nftables.conf',
            'etc/lanrith/services.nft',
            'etc/lanrith/chrony-resolv.conf',
            'usr/lib/systemd/system/lanrith-dns64-private.service',
            'usr/lib/systemd/system/lanrith-dns64-reverse.service',
        ):
            write('/' + name, content)
    resolver = Path('/etc/resolv.conf')
    resolver.unlink(missing_ok=True)
    write(resolver, files['etc/resolv.conf'])
    for name in (
        'etc/unbound/unbound.conf.d/99-lanrith-runtime.conf',
        'etc/systemd/system/unbound.service.d/30-lanrith-hardening.conf',
    ):
        shutil.copyfile(ROOT / 'mkosi/base/mkosi.extra' / name, '/' + name)


def _prepare_units() -> Path:
    work = Path('/run/unbound-fixture')
    work.mkdir()
    # Private zone failures use short retry intervals in the isolated network.
    write(
        '/etc/unbound/unbound.conf.d/98-fixture.conf',
        'server:\n  domain-insecure: "public.example.net."\n  domain-insecure: "wkp.example.net."\n'
        '  domain-insecure: "ipv4only.arpa."\n  infra-cache-min-rtt: 50\n'
        '  infra-cache-max-rtt: 500\n  outbound-msg-retry: 1\n  infra-host-ttl: 2\n',
    )
    units = Path('/etc/systemd/system')
    for name in ('lanrith-services', 'nftables'):
        write(
            units / (name + '.service'),
            '[Service]\nType=oneshot\nExecStart=/bin/true\nRemainAfterExit=yes\n',
        )
    # Simulate the private authority preparation boundary by returning failure before its native
    # start.
    write(
        units / 'named.service',
        '[Service]\nType=simple\nNetworkNamespacePath=/run/netns/lanrith-services\n'
        'ExecStartPre=/usr/bin/test -f /run/unbound-fixture/ready\n'
        'ExecStart=/usr/sbin/named -g -n 1 -u bind -c /etc/bind/named.conf\n',
    )
    Path('/run/named').mkdir(exist_ok=True)
    shutil.chown('/run/named', 'bind', 'bind')
    return work


def _check_dns64(query: Callable, target: str) -> None:
    check_fixture('93.184.216.34' in run('getent', 'ahostsv4', 'host.public.example.net').stdout)
    for proto in (False, True):
        check_fixture(
            '93.184.216.34'
            in query(f'lan-{int(proto)}.public.example.net', namespace='lan', tcp=proto)
        )
    # Verify that the TLS peer returns each original record, including
    # the records whose answers the public resolver suppresses.
    for label, kind, record in [
        ('global.wkp.example.net', 'A', '192.0.0.9'),
        ('reserved.wkp.example.net', 'A', '250.1.2.3'),
        ('literal.wkp.example.net', 'AAAA', '64:ff9b::fa01:203'),
    ]:
        direct = run(
            'ip',
            'netns',
            'exec',
            'wan',
            'dig',
            '+tls',
            '+short',
            '+time=3',
            '+tries=1',
            '@198.51.100.20',
            '-p',
            '853',
            label,
            kind,
        ).stdout.split()
        if direct != [record]:
            raise AssertionError((label, direct))
    for label, expected in [
        ('global.wkp.example.net', {'64:ff9b::c000:9'}),
        ('reserved.wkp.example.net', set()),
        ('literal.wkp.example.net', set()),
        ('ipv4only.arpa', {'64:ff9b::c000:aa', '64:ff9b::c000:ab'}),
    ]:
        reply = run(
            'ip',
            'netns',
            'exec',
            'lan',
            'dig',
            '+noall',
            '+comments',
            '+answer',
            '+time=8',
            '+tries=1',
            '@' + target,
            label,
            'AAAA',
        ).stdout
        permitted_rcodes = ('NOERROR',) if expected else ('NOERROR', 'SERVFAIL')
        if not any(f'status: {code},' in reply for code in permitted_rcodes):
            raise AssertionError((label, reply))
        answers = {
            fields[-1] for row in reply.splitlines() if (fields := row.split())[3:4] == ['AAAA']
        }
        if answers != expected:
            raise AssertionError((label, reply))
    sys.stdout.write(
        'Public Unbound DNS64 global exception, reserved A/AAAA filtering and RFC 7050 '
        'discovery passed.\n'
    )
    sys.stdout.flush()


def _check_resolver_access(query: Callable, target: str, work: Path) -> None:
    for namespace in ('guest', 'wan'):
        result = run(
            'ip',
            'netns',
            'exec',
            namespace,
            'dig',
            '+time=1',
            '+tries=1',
            '@' + target,
            'denied.public.example.net',
            'A',
            check=False,
        )
        if result.returncode != DIG_NO_REPLY:
            raise AssertionError(result.stdout)
    check_fixture(not Path('/run/unbound.ctl').exists())
    for name in ('absent.example.test', '40.7.27.172.in-addr.arpa'):
        check_fixture('status: SERVFAIL,' in query(name))
    check_fixture('host.public.example.net.' in (work / 'tls.log').read_text())
    for log in ('plain.log', 'tls.log'):
        recorded = (work / log).read_text()
        check_fixture('example.test.' not in recorded and '7.27.172.in-addr.arpa.' not in recorded)


def _check_forwarder_recovery(target: str) -> None:
    """Lose every configured upstream, then require fresh answers from the same resolver."""

    def resolver_pid() -> str:
        return run('systemctl', 'show', '-P', 'MainPID', 'unbound').stdout.strip()

    def lookup(sequence: int) -> str:
        return run(
            'dig',
            '+tries=1',
            '+time=1',
            '+short',
            '@' + target,
            f'wan-{sequence}.public.example.net.',
            'A',
            check=False,
        ).stdout.strip()

    original = resolver_pid()
    check_fixture(original != '0')
    check_fixture(lookup(-1) == '93.184.216.34')

    run('ip', '-n', 'wan', 'link', 'set', 'eth0', 'down')
    try:
        for sequence in range(20):
            check_fixture('93.184.216.34' not in lookup(sequence))
            time.sleep(0.25)
    finally:
        run('ip', '-n', 'wan', 'link', 'set', 'eth0', 'up')
        run('ip', '-n', 'wan', 'route', 'replace', 'default', 'via', '198.51.100.1', 'dev', 'eth0')

    deadline = time.monotonic() + 45
    sequence = 20
    while lookup(sequence) != '93.184.216.34':
        check_fixture(time.monotonic() < deadline, 'DNS did not recover after WAN restoration.')
        time.sleep(0.5)
        sequence += 1
    check_fixture(resolver_pid() == original)


def _check_authority_recovery(query: Callable, work: Path) -> None:
    (work / 'ready').touch()
    run('systemctl', 'start', 'named')
    for _ in range(12):
        restored = query('restored.example.test')
        if '192.0.2.44' in restored:
            break
        time.sleep(1)
    else:
        raise AssertionError(
            (
                restored,
                run(
                    'journalctl',
                    '-b',
                    '-u',
                    'named',
                    '-u',
                    'lanrith-dns64-private',
                    '-u',
                    'unbound',
                    '-n',
                    '60',
                    '-o',
                    'cat',
                ).stdout,
            )
        )
    run('systemctl', 'reload', 'unbound')
    for index in range(6):
        reloaded = query(f'reloaded-{index}.public.example.net')
        if '93.184.216.34' in reloaded:
            break
        time.sleep(1)
    else:
        raise AssertionError(
            (
                reloaded,
                run('journalctl', '-b', '-u', 'unbound', '-n', '60', '-o', 'cat').stdout,
                (work / 'tls.log').read_text()[-2000:],
            )
        )


def qualify(platform: Path) -> None:
    """Verify the generated Unbound resolver against the guest's local and upstream zones."""
    _check_guest(platform)
    value, peer, files = _resolver_configuration()
    _install_configuration(files)
    work = _prepare_units()
    plane = json.loads(files['usr/share/lanrith/service-plane.json'])
    network('lan', '192.168.10.1', '192.168.10.20')
    network('guest', '172.20.30.1', '172.20.30.20')
    network('wan', '198.51.100.1', '198.51.100.20')
    run('sysctl', '-qw', 'net.ipv4.ip_forward=1')
    run('nft', '-f', '/etc/nftables.conf')
    stage_network_commands(plane)
    service_runtime.start(plane)
    certificate(work)
    ca = Path('/etc/ssl/certs/ca-certificates.crt')
    distro_ca = ca.read_bytes()
    ca.write_bytes(distro_ca + (work / 'ca.crt').read_bytes())
    with ExitStack() as stack:
        upstream(work, stack, tls=False)
        upstream(
            work,
            stack,
            tls=True,
            extra_zones=(
                '  local-zone: "wkp.example.net." static\n'
                '  local-data: "global.wkp.example.net. 60 IN A 192.0.0.9"\n'
                '  local-data: "reserved.wkp.example.net. 60 IN A 250.1.2.3"\n'
                '  local-data: "literal.wkp.example.net. 60 IN AAAA 64:ff9b::fa01:203"\n'
                '  local-zone: "ipv4only.arpa." static\n'
                '  local-data: "ipv4only.arpa. 60 IN A 192.0.0.170"\n'
                '  local-data: "ipv4only.arpa. 60 IN A 192.0.0.171"\n'
            ),
        )
        run('systemctl', 'daemon-reload')
        check_fixture(run('unbound-checkconf', '-o', 'control-enable').stdout.strip() == 'no')
        run('systemctl', 'start', 'unbound')
        check_fixture(
            run('systemctl', 'is-failed', 'named.service', check=False).stdout.strip() == 'failed'
        )
        target = plane['endpoints']['dns'][0]

        def query(
            label: str, *, namespace: str | None = None, tcp: bool = False, check: bool = True
        ) -> str:
            prefix = ['ip', 'netns', 'exec', namespace] if namespace else []
            return run(
                *prefix,
                'dig',
                '+time=8',
                '+tries=1',
                '+tcp' if tcp else '+notcp',
                '@' + target,
                label,
                'A',
                check=check,
            ).stdout

        _check_dns64(query, target)
        _check_resolver_access(query, target, work)
        _check_authority_recovery(query, work)
        _check_forwarder_recovery(target)
        run('systemctl', 'restart', 'unbound')
        check_fixture(not Path('/run/unbound.ctl').exists())
        run(
            'ip',
            'netns',
            'exec',
            plane['namespace'],
            'unshare',
            '--mount',
            '--propagation',
            'private',
            '/bin/sh',
            '-ec',
            'mount --bind /etc/lanrith/chrony-resolv.conf /etc/resolv.conf\n'
            'exec setpriv --reuid=_chrony --regid=_chrony --clear-groups getent ahostsv4 '
            'chrony.public.example.net',
        )
        sys.stdout.write(
            'passed host NSS, LAN UDP/TCP, guest and WAN denial, chrony, control, private '
            'outage and recovery\n'
        )
        sys.stdout.flush()
        for name in ('wrong-name', 'unknown-issuer'):
            peer['authentication_name'] = (
                'other.example' if name == 'wrong-name' else 'upstream.example'
            )
            if name == 'unknown-issuer':
                ca.write_bytes(distro_ca)
            path = 'etc/unbound/unbound.conf.d/lanrith.conf'
            write('/' + path, config.render(value)[path])
            run('systemctl', 'restart', 'unbound')
            check_fixture('status: SERVFAIL,' in query(name + '.public.example.net'))
        check_fixture('public.example.net.' not in (work / 'plain.log').read_text())
        sys.stdout.write(
            'passed matching TLS identity, wrong name, untrusted issuer, zero plaintext queries\n'
        )
        sys.stdout.flush()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--platform', type=Path, help='read-only subject root in the disposable VM')
    args = parser.parse_args()
    qualify(args.platform)
