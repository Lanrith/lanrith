#!/usr/bin/env python3
"""Exercise retained zones and their pre-start DNS migration in a disposable VM."""

from __future__ import annotations

import atexit
import base64
import json
import os
import pwd
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.compiler import intent
from lanrith.compiler import render as config
from lanrith.compiler.dns import authoritative
from scripts.maintenance import dns_migration
from tests.support.checks import check_fixture
from tests.support.dns.authoritative import declaration

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


PROJECT = Path(__file__).resolve().parents[3]
ZONE = 'example.test'
STATE = Path('/var/cache/bind/db.' + ZONE)
JOURNAL = STATE.with_name(STATE.name + '.jnl')
MIGRATION_UNIT = """[Unit]
Description=Apply declared authoritative DNS RRset transitions
RequiresMountsFor=/var/cache/bind
Conflicts=named.service
Before=named.service
[Service]
Type=oneshot
RemainAfterExit=yes
User=bind
Group=bind
UMask=0077
RuntimeDirectory=lanrith-dns-migrate
RuntimeDirectoryMode=0700
BindPaths=/run/lanrith-dns-migrate:/var/lib/bind
WorkingDirectory=/var/lib/bind
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
ProtectSystem=strict
ReadWritePaths=/var/cache/bind
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
TimeoutStartSec=180
ExecStart=/usr/bin/python3 /usr/lib/lanrith/lanrith/dns_migration.py --reconcile
"""
MIGRATE = 'lanrith-dns-migrate.service'
KEY = Path('/run/dns-fixture.key')


def run(
    *args: str | bytes | Path, check: bool = True, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    """Run a DNS migration fixture command with captured text diagnostics."""
    return subprocess.run(args, text=True, capture_output=True, check=check, timeout=35, **kwargs)


def install(files: dict) -> None:
    """Install the rendered DNS migration files under the guest root."""
    for name, content in files.items():
        path = Path('/') / name
        path.parent.mkdir(exist_ok=True, parents=True)
        if name == 'etc/bind/lanrith-keys.conf' and path.is_file() and not content:
            continue
        path.write_text(content)


def _systemctl(*args: str | Path) -> None:
    result = run('systemctl', *args, check=False)
    if result.returncode:
        for unit in (MIGRATE, 'named'):
            sys.stdout.write(
                str(run('journalctl', '-u', unit, '-b', '--no-pager', '-n', '15').stdout) + '\n'
            )
            sys.stdout.flush()
        raise AssertionError((args, result.stderr))


class _DnsClient(NamedTuple):
    """Source and default server for queries from the client namespace."""

    namespace: list[str]
    source: str
    server: str

    def query(self, name: str, kind: str, target: str | None = None) -> str:
        """Return the short answer from the selected authoritative server."""
        return run(
            *self.namespace,
            'dig',
            '+time=2',
            '+tries=1',
            '+short',
            '-b',
            self.source,
            '@' + (self.server if target is None else target),
            name + '.' + ZONE + '.' if name else ZONE + '.',
            kind,
        ).stdout.strip()


def _check_migration_environment() -> None:
    check_fixture(sys.argv[1:] == ['--isolated-systemd'] and os.geteuid() == 0)
    check_fixture(Path('/proc/1/comm').read_text().strip() == 'systemd')
    check_fixture({p.name for p in Path('/sys/class/net').iterdir()} == {'lo'})
    suite = run(
        'python3',
        '-m',
        'unittest',
        'tests.unit.compiler.dns.test_authoritative',
        check=False,
    )
    if suite.returncode != 0:
        raise AssertionError(suite.stderr)
    sys.stdout.write(f'{run("named", "-v").stdout.strip()!s} {suite.stderr!s}\n')
    sys.stdout.flush()


def _migration_declaration() -> tuple[dict, dict, dict]:
    value = declaration()
    zones = value['services']['dns']['authoritative']['zones']
    zones['fresh.test'] = {
        'persistent': True,
        'records': {'@': {'A': '192.0.2.70'}},
        'fixed_records': ['@'],
    }
    zones['hosted.branch.example.test'] = {'records': {'server': {'A': '192.0.2.71'}}}
    zone = zones[ZONE]
    zone['records'].update({'retired': {'A': '192.0.2.8'}, 'host.oldpath': {'A': '192.0.2.80'}})
    del value['services']['dns']['authoritative']['writers']['first']['grants']
    old = config.normalize(value)
    return value, zone, old


def _install_migration_fixture(
    clients: list, server: str, resolver: str, old: dict
) -> tuple[list, pwd.struct_passwd]:
    namespace = 'lanrith-services'
    run('ip', 'netns', 'add', namespace)
    ns = ['ip', 'netns', 'exec', namespace]
    run(*ns, 'ip', 'link', 'set', 'lo', 'up')
    for address in [*clients, server, resolver]:
        run(*ns, 'ip', 'addr', 'add', address + '/32', 'dev', 'lo')
    bind = pwd.getpwnam('bind')
    STATE.parent.mkdir(exist_ok=True, parents=True)
    os.chown(STATE.parent, bind.pw_uid, bind.pw_gid)
    check_fixture(not (os.path.lexists(STATE) or os.path.lexists(JOURNAL)))
    install(authoritative.render(old))
    # This unit runs only inside the disposable maintenance fixture.
    source = Path(dns_migration.__file__)
    install(
        {
            'usr/lib/systemd/system/' + MIGRATE: MIGRATION_UNIT,
            'usr/lib/lanrith/lanrith/dns_migration.py': source.read_text(),
        }
    )
    run('systemd-tmpfiles', '--create', '/usr/share/lanrith/provisioning/dns-zones.conf')
    # Supply the generated named dependency edges with the isolated loopback
    # namespace and a no-op firewall fixture. Packet admission is tested elsewhere.
    for name in ('lanrith-services', 'nftables'):
        install(
            {
                f'run/systemd/system/{name}.service': (
                    '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n'
                )
            }
        )
    secrets = {}
    for name, key in (
        ('first', 'synthetic first publisher'),
        ('second', 'synthetic second publisher'),
    ):
        secret = base64.b64encode(key.encode()).decode()
        secrets[name + '_tsig'] = secret.encode()
        if name == 'first':
            KEY.write_text(f'key "first-key" {{ algorithm hmac-sha256; secret "{secret}"; }};')
            KEY.chmod(0o600)
    keys = Path('/etc/bind/lanrith-keys.conf')
    keys.write_text(authoritative.key_configuration(old, secrets))
    os.chown(keys, 0, bind.pw_gid)
    keys.chmod(0o640)
    run('systemctl', 'daemon-reload')
    return ns, bind


def _check_named_permissions(clients: list, ns: list, server: str, bind: pwd.struct_passwd) -> None:
    _systemctl('start', 'named')
    check_fixture(
        run(*ns, 'dig', '+short', '-b', clients[0], '@' + server, 'fresh.test.', 'A').stdout.strip()
        == '192.0.2.70'
    )
    public_pid = run('systemctl', 'show', '-p', 'MainPID', '--value', 'named').stdout.strip()
    status = dict(
        line.split(':', 1)
        for line in Path('/proc/' + public_pid + '/status').read_text().splitlines()
        if ':' in line
    )
    check_fixture(set(map(int, status['Uid'].split())) == {bind.pw_uid})
    check_fixture(int(status['CapBnd'], 16) == int(status['CapEff'], 16) == 1 << 10)
    check_fixture(status['NoNewPrivs'].strip() == '1')
    for path, expected in (
        ('/run/named', 'rw'),
        (str(STATE), 'rw'),
        ('/etc/bind/lanrith-keys.conf', 'ro'),
        ('/usr/share/lanrith/zones', 'ro'),
    ):
        options = run(
            'nsenter', '-t', public_pid, '-m', 'findmnt', '-n', '-T', path, '-o', 'VFS-OPTIONS'
        )
        if expected not in options.stdout.strip().split(','):
            raise AssertionError((path, options.stdout))
    sys.stdout.write(
        f'named UID {bind.pw_uid!s} CapBnd {status["CapBnd"].strip()!s} CapEff '
        f'{status["CapEff"].strip()!s} NoNewPrivs {status["NoNewPrivs"].strip()!s}\n'
    )
    sys.stdout.flush()
    _systemctl('reload', 'named')


def _start_migration_resolver(
    clients: list, ns: list, server: str, resolver: str
) -> subprocess.Popen:
    for transport in ('+tcp', '+notcp'):
        check_fixture(
            run(
                *ns,
                'dig',
                transport,
                '+short',
                '-b',
                clients[0],
                '@' + server,
                'seeded.' + ZONE,
                'A',
            ).stdout.strip()
            == '192.0.2.20'
        )
    unbound_conf = Path('/run/dns-fixture-unbound.conf')
    unbound_conf.write_text(
        f'server:\n  interface: {resolver}\n  access-control: 192.168.10.0/24 allow\n'
        '  chroot: ""\n  username: ""\n  use-syslog: no\n  pidfile: ""\n'
        '  module-config: "iterator"\n  cache-max-negative-ttl: 3\n'
        f'  local-zone: "{ZONE}." transparent\n  outgoing-interface: {resolver}\n'
        f'stub-zone:\n  name: "{ZONE}."\n  stub-addr: {server}\n'
    )
    resolver_process = subprocess.Popen(
        [*ns, 'unbound', '-d', '-p', '-c', str(unbound_conf)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    atexit.register(resolver_process.terminate)
    limit = time.monotonic() + 10
    while (
        run(
            *ns,
            'dig',
            '+time=1',
            '+tries=1',
            '+short',
            '-b',
            clients[0],
            '@' + resolver,
            'seeded.' + ZONE,
            'A',
            check=False,
        ).stdout.strip()
        != '192.0.2.20'
    ):
        check_fixture(resolver_process.poll() is None and time.monotonic() < limit)
        time.sleep(0.1)
    negative = run(
        *ns,
        'dig',
        '+time=2',
        '+tries=1',
        '+noall',
        '+comments',
        '-b',
        clients[0],
        '@' + resolver,
        'service.' + ZONE,
        'AAAA',
    )
    check_fixture('status: NXDOMAIN' in negative.stdout, negative.stdout)
    return resolver_process


def _seed_dynamic_records(dns: _DnsClient, update: Callable) -> None:
    update(
        [
            'update add publisher.example.test. 60 TXT "retained"',
            'update add alias.example.test. 60 CNAME publisher.example.test.',
        ]
    )
    check_fixture(dns.query('alias', 'CNAME') == 'publisher.example.test.')
    update(['update add oldpath.example.test. 60 NS ns1.home.arpa.'])
    check_fixture(JOURNAL.is_file())
    memory = run('systemctl', 'show', '-p', 'MemoryCurrent', '-p', 'MemoryPeak', 'named').stdout
    sys.stdout.write(f'named cgroup during publication {memory.strip()}\n')
    sys.stdout.flush()


def _check_incomplete_restore(bind: pwd.struct_passwd) -> None:
    # Simulate an interrupted primary: this backup contains a genuine unflushed
    # journal. Stop the restarting package service before restoring the pair.
    pair = {path: path.read_bytes() for path in (JOURNAL, STATE)}
    check_fixture(b'publisher' not in pair[STATE])
    _systemctl('stop', 'named', MIGRATE)
    for path, data in pair.items():
        path.write_bytes(data)
        os.chown(path, bind.pw_uid, bind.pw_gid)
        path.chmod(0o640)
    STATE.unlink()
    # BIND can reject the incomplete zone. Starting it must never reseed the volume.
    run('systemctl', 'start', 'named', check=False)
    check_fixture(not STATE.exists() and JOURNAL.read_bytes() == pair[JOURNAL])
    _systemctl('stop', 'named')
    STATE.write_bytes(pair[STATE])
    os.chown(STATE, bind.pw_uid, bind.pw_gid)
    STATE.chmod(0o640)
    run('named-checkzone', '-j', ZONE, str(STATE))


def _check_delegation_conflict(zone: dict, value: dict, old: dict, update: Callable) -> None:
    # A matching address can still be hidden by a delegation in its saved parent.
    zone['fixed_records'] = ['host.oldpath']
    install(authoritative.render(config.normalize(value)))
    _systemctl('daemon-reload')
    check_fixture(run('systemctl', 'start', MIGRATE, check=False).returncode)
    check_fixture('for oldpath.example.test. NS.' in run('journalctl', '-b', '-u', MIGRATE).stdout)
    install(authoritative.render(old))
    _systemctl('daemon-reload')
    _systemctl('start', 'named')
    update(['update delete oldpath.example.test. NS'])
    _systemctl('stop', 'named', MIGRATE)


def _check_migration_prerequisites(zone: dict, value: dict) -> None:
    # A release adopting a previous seed must verify its current journaled value.
    zone['fixed_records'] = ['SEEDED']
    zone['records']['seeded'] = {'A': '192.0.2.22'}
    install(authoritative.render(config.normalize(value)))
    _systemctl('daemon-reload')
    check_fixture(run('systemctl', 'start', MIGRATE, check=False).returncode)
    check_fixture(
        'Fixed DNS addresses or delegation conflict'
        in run('journalctl', '-b', '-u', MIGRATE).stdout
    )
    zone['fixed_records'] += ['service', 'host.lab']
    zone['records']['host.lab'] = {'A': '192.0.2.45'}
    zone['records'].update(
        {
            'seeded': {'A': '192.0.2.22'},
            'service': {'AAAA': '2001:db8::53'},
            'alias': {'AAAA': '2001:db8::99'},
        }
    )
    zone['records']['owned-alias'] = {'CNAME': 'publisher.example.test.'}
    del zone['records']['retired']
    zone['managed_rrsets'] = {
        'host.lab': {'A': {'previous': []}},
        'owned-alias': {'CNAME': {'previous': []}},
        'service': {'AAAA': {'previous': []}},
        'seeded': {'A': {'previous': ['192.0.2.20']}},
        'retired': {'A': {'previous': ['192.0.2.8'], 'remove': True}},
        'alias': {'AAAA': {'previous': []}},
    }
    files = authoritative.render(config.normalize(value))
    install(files)
    # Run the syntax checker with a disposable key in a temporary copy. It
    # cannot read the real key outside the migration unit's private mount.
    checkconf = Path('/run/dns-fixture-check.conf')
    checkconf.write_text(
        files['etc/bind/lanrith-migration.conf'].replace('/var/lib/bind/migration.key', str(KEY))
    )
    checked = run('named-checkconf', str(checkconf), check=False)
    if checked.returncode != 0:
        raise AssertionError((checked.stdout, checked.stderr))
    run('systemctl', 'daemon-reload')
    failed = run('systemctl', 'start', MIGRATE, check=False)
    check_fixture(
        failed.returncode and run('systemctl', 'is-active', 'named', check=False).returncode
    )
    details = run('journalctl', '-b', '-u', MIGRATE).stdout
    check_fixture('prerequisite conflict in zone example.test' in details, details)
    dumped = run('named-checkzone', '-j', '-D', '-o', '-', ZONE, str(STATE)).stdout
    check_fixture('192.0.2.20' in dumped and '192.0.2.8' in dumped and '2001:db8::53' not in dumped)
    del zone['managed_rrsets']['alias']
    del zone['records']['alias']
    install(authoritative.render(config.normalize(value)))


def _interrupt_acknowledged_update(bind: pwd.struct_passwd) -> None:
    # Pause the client after the real server acknowledged its atomic write.
    # Killing the whole service here leaves the primary's journal for a retry.
    wrapper = Path('/run/dns-fixture-pause')
    real_client = Path('/run/dns-fixture-nsupdate')
    shutil.copy('/usr/bin/nsupdate', real_client)
    wrapper.write_text(
        '#!/usr/bin/python3\nimport os, pathlib, signal, subprocess, sys, time\n'
        'data = sys.stdin.buffer.read()\n'
        f'rc = subprocess.run([{str(real_client)!r}, *sys.argv[1:]], input=data).returncode\n'
        'if rc == 0 and b"\\nupdate " in data:\n'
        '    os.kill(os.getppid(), signal.SIGSTOP)\n'
        '    pathlib.Path("/var/lib/bind/acknowledged").touch()\n'
        '    time.sleep(30)\nsys.exit(rc)\n'
    )
    wrapper.chmod(0o755)
    dropin = Path('/run/systemd/system') / (MIGRATE + '.d') / '90-fixture.conf'
    dropin.parent.mkdir()
    dropin.write_text(f'[Service]\nBindReadOnlyPaths={wrapper}:/usr/bin/nsupdate\n')
    _systemctl('daemon-reload')
    _systemctl('start', '--no-block', MIGRATE)
    marker = Path('/run/lanrith-dns-migrate/acknowledged')
    limit = time.monotonic() + 25
    while not marker.is_file():
        if time.monotonic() >= limit:
            raise AssertionError(run('journalctl', '-u', MIGRATE, '-n', '10').stdout)
        time.sleep(0.1)
    pid = run('systemctl', 'show', '-p', 'MainPID', '--value', MIGRATE).stdout.strip()
    check_fixture(Path(f'/proc/{pid}/ns/net').readlink() != Path('/proc/1/ns/net').readlink())
    links = json.loads(run('nsenter', '-t', pid, '-n', 'ip', '-j', 'link', 'show').stdout)
    check_fixture([link['ifname'] for link in links] == ['lo'])
    status = Path(f'/proc/{pid}/status').read_text()
    check_fixture('CapEff:\t0000000000000000' in status and f'Uid:\t{bind.pw_uid}\t' in status)
    check_fixture(run('systemctl', 'is-active', '--quiet', 'named', check=False).returncode != 0)
    denied = run(
        'nsenter',
        '-t',
        pid,
        '-n',
        'nsupdate',
        '-v',
        '-t',
        '2',
        '-k',
        '/run/lanrith-dns-migrate/migration.key',
        check=False,
        input='server 127.0.0.1 1053\nzone example.test.\n'
        'update add ordinary.example.test. 60 TXT "outside-scope"\nsend\n',
    )
    check_fixture(denied.returncode != 0 and 'REFUSED' in denied.stderr, denied.stderr)
    _systemctl('kill', '--signal=SIGKILL', MIGRATE)
    _systemctl('stop', MIGRATE, 'named')
    dropin.unlink()
    _systemctl('daemon-reload')
    run('named-checkzone', '-j', ZONE, str(STATE))
    _systemctl('start', MIGRATE)
    _systemctl('start', 'named')
    check_fixture(not Path('/run/lanrith-dns-migrate/migration.key').exists())


def _check_publisher_grants(
    dns: _DnsClient, update: Callable, clients: list, resolver: str
) -> None:
    check_fixture(dns.query('service', 'AAAA') == '2001:db8::53')
    limit = time.monotonic() + 8
    while dns.query('service', 'AAAA', resolver) != '2001:db8::53':
        check_fixture(time.monotonic() < limit)
        time.sleep(0.2)
    check_fixture(dns.query('seeded', 'A') == '192.0.2.22' and not dns.query('retired', 'A'))
    check_fixture(dns.query('publisher', 'TXT') == '"retained"')
    check_fixture(dns.query('alias', 'CNAME') == 'publisher.example.test.')
    update(['update add ordinary.example.test. 60 TXT "ok"'])
    update(['update add service.example.test. 60 AAAA 2001:db8::54'], allowed=False)
    update(['update add service.example.test. 60 CNAME elsewhere.example.test.'], allowed=False)
    check_fixture(dns.query('service', 'AAAA') == '2001:db8::53')
    update(['update add owned-alias.example.test. 60 A 192.0.2.66'], allowed=False)
    check_fixture(dns.query('owned-alias', 'CNAME') == 'publisher.example.test.')
    for command in (
        'update delete SeEdEd.example.test.',
        'update add seeded.example.test. 60 AAAA 2001:db8::45',
        'update add HOST.LAB.example.test. 60 CNAME other.example.test.',
        'update add lab.example.test. 60 NS ns1.home.arpa.',
        'update add lab.example.test. 60 DNAME other.example.test.',
        'update add example.test. 60 NS other.example.test.',
        'update add hosted.branch.example.test. 60 NS other.example.test.',
        'update add branch.example.test. 60 DNAME other.example.test.',
    ):
        update(['update add partial.example.test. 60 TXT "partial"', command], allowed=False)
        check_fixture(not dns.query('partial', 'TXT'))
    check_fixture(dns.query('host.lab', 'A') == '192.0.2.45')
    update(['update add brand-new.example.test. 60 CAA 0 issue "example.net"'])
    check_fixture('example.net' in dns.query('brand-new', 'CAA'))
    update(['update add other.example.test. 60 TXT "no"'], source=resolver, allowed=False)
    update(['update add other.example.test. 60 TXT "no"'], source=clients[1], allowed=False)


def _check_retained_journal(dns: _DnsClient, update: Callable) -> None:
    update(['update add example.test. 60 A 192.0.2.40'])
    check_fixture(dns.query('', 'A') == '192.0.2.40')
    serial = dns.query('', 'SOA').split()[2]
    # Abrupt stop after successful changes exercises real BIND journal replay.
    _systemctl('kill', '--signal=SIGKILL', '--kill-whom=main', 'named')
    _systemctl('stop', 'named', MIGRATE)
    _systemctl('start', 'named')
    check_fixture(dns.query('', 'SOA').split()[2] == serial)
    check_fixture(
        dns.query('ordinary', 'TXT') == '"ok"'
        and dns.query('alias', 'CNAME') == 'publisher.example.test.'
    )
    check_fixture(dns.query('seeded', 'A') == '192.0.2.22')
    _systemctl('stop', 'named', MIGRATE)


def _check_apex_adoption(zone: dict, value: dict, dns: _DnsClient, update: Callable) -> None:
    zone['records']['@'] = {'A': '192.0.2.41'}
    zone['fixed_records'].append('@')
    zone['managed_rrsets']['@'] = {'A': {'previous': ['192.0.2.40']}}
    install(authoritative.render(config.normalize(value)))
    _systemctl('start', MIGRATE)
    _systemctl('start', 'named')
    check_fixture(dns.query('', 'A') == '192.0.2.41' and dns.query('', 'NS') == 'ns1.home.arpa.')
    update(['update add example.test. 60 A 192.0.2.42'], allowed=False)
    value['services']['dns']['authoritative']['writers']['first']['grants'] = []
    install(authoritative.render(config.normalize(value)))
    _systemctl('restart', 'named')
    update(['update add inventory.example.test. 60 TXT "transfer-only"'], allowed=False)


def main() -> None:
    """Restart the DNS service and verify migration of its retained zones."""
    _check_migration_environment()
    value, zone, old = _migration_declaration()
    server = intent.service_addresses(old, 'authoritative')[0]
    resolver = intent.service_addresses(old, 'dns')[0]
    clients = ['192.168.10.20', '192.168.10.21']
    ns, bind = _install_migration_fixture(clients, server, resolver, old)

    dns = _DnsClient(ns, clients[0], server)

    def update(cmds: Sequence[str], source: str = clients[0], *, allowed: bool = True) -> None:
        request = '\n'.join(
            [f'local {source}', 'server ' + server, 'zone ' + ZONE, *cmds, 'send', '']
        )
        result = run(*ns, 'nsupdate', '-v', '-k', str(KEY), input=request, check=False)
        if (result.returncode == 0) != allowed:
            raise AssertionError(result.stderr)
        check_fixture(
            not (not allowed and source == clients[0] and 'REFUSED' not in result.stderr),
            result.stderr,
        )

    _check_named_permissions(clients, ns, server, bind)
    resolver_process = _start_migration_resolver(clients, ns, server, resolver)
    _seed_dynamic_records(dns, update)
    _check_incomplete_restore(bind)
    _check_delegation_conflict(zone, value, old, update)
    _check_migration_prerequisites(zone, value)
    _interrupt_acknowledged_update(bind)
    _check_publisher_grants(dns, update, clients, resolver)
    xfr = run(
        *ns,
        'dig',
        '+time=2',
        '+tries=1',
        '-b',
        clients[0],
        '-k',
        str(KEY),
        '@' + server,
        ZONE,
        'AXFR',
    ).stdout
    check_fixture('ordinary.example.test.' in xfr)
    _check_retained_journal(dns, update)
    _check_apex_adoption(zone, value, dns, update)
    transfer = run(
        *ns,
        'dig',
        '+time=2',
        '+tries=1',
        '-b',
        clients[0],
        '-k',
        str(KEY),
        '@' + server,
        ZONE,
        'AXFR',
    ).stdout
    check_fixture(
        'ordinary.example.test.' in transfer and 'inventory.example.test.' not in transfer
    )
    resolver_process.terminate()
    resolver_process.wait(timeout=5)

    sys.stdout.write(
        'Real BIND pair restore, conflict gate, scoped publisher, retained RRsets, '
        'interrupted primary and idempotent second startup passed.\n'
    )
    sys.stdout.flush()


if __name__ == '__main__':
    main()
