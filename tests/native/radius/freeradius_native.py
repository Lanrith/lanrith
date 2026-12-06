"""Offline packaged FreeRADIUS admission, provider membership and wired outage fixture."""

import argparse
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.compiler import render as config
from lanrith.compiler.radius import native, radius
from tests.support.checks import check_fixture
from tests.support.radius.declarations import (
    GROUP,
    MEMBERS,
    OTHER_GROUP,
    declaration,
    provider_export,
)

DEFAULT_CACHE_TTL_SECONDS = 300


SECRETS = {'radius_wired': 'A' * 32, 'radius_wireless': 'B' * 32, 'radius_upstream': 'C' * 32}
WIRED, WIFI = '192.168.10.40', '192.168.10.49'


def package_tree(root: Path) -> None:
    """Prepare a private FreeRADIUS configuration tree using the packaged defaults."""
    shutil.copytree('/etc/freeradius/3.0', root, symlinks=True)
    package_group = grp.getgrnam('freerad').gr_gid
    for path in (root, *root.rglob('*')):
        if not path.is_symlink():
            os.chown(path, 0, package_group)
    settings = root / 'radiusd.conf'
    settings.write_text(
        settings.read_text().replace('raddbdir = /etc/freeradius/3.0', 'raddbdir = ' + str(root))
    )
    # Each instance has only the generated MAC site enabled.
    (root / 'sites-enabled/inner-tunnel').write_text('# fixture\n')
    (root / 'mods-enabled/eap').write_text('# fixture\n')


def _wait_for_daemon(root: Path, log: Path, proc: subprocess.Popen) -> None:
    deadline = time.monotonic() + 5
    while 'Ready to process requests' not in log.read_text():
        if proc.poll() is not None or time.monotonic() > deadline:
            # Do not echo packet debug logs or client configuration.
            errors = [
                line
                for line in log.read_text().splitlines()
                if any(
                    word in line.lower()
                    for word in (
                        'error',
                        'failed',
                        'permission denied',
                        'cannot ',
                        'unknown ',
                        'unable ',
                        'invalid ',
                    )
                )
            ]
            msg = f'{root.name} startup failed: {errors[-6:]}'
            raise AssertionError(msg)
        time.sleep(0.05)


@contextmanager
def daemon(root: Path) -> Iterator[None]:
    """Run the fixture FreeRADIUS daemon with diagnostics in its own log."""
    log = root.parent / (root.name + '.log')
    with log.open('w') as stream:
        proc = subprocess.Popen(
            ['/usr/sbin/freeradius', '-f', '-lstdout', '-d', str(root)],
            stdout=stream,
            stderr=subprocess.STDOUT,
        )
        try:
            _wait_for_daemon(root, log, proc)
            yield
        except AssertionError:
            decisions = [
                row
                for row in log.read_text().splitlines()
                if row.startswith('(')
                and any(
                    token in row
                    for token in (
                        'cache',
                        'post-proxy',
                        'post-auth',
                        'if (updated',
                        'Tmp-Integer-0',
                        'Packet-Type',
                        'Login incorrect',
                    )
                )
            ]
            sys.stdout.write('\n'.join([root.name, *decisions[-70:]]) + '\n')
            sys.stdout.flush()
            raise
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def install_proxy(root: Path, value: dict, ttl: int) -> dict:
    """Install the generated proxy configuration and return its effective policy."""
    value = config.normalize(value)
    files = radius.render(value)
    for name, rendered in files.items():
        if name.startswith('etc/freeradius/3.0/'):
            body = rendered
            if ttl != DEFAULT_CACHE_TTL_SECONDS:
                body = rendered.replace('ttl = 300', f'ttl = {ttl}').replace(
                    'Cache-TTL := -300', f'Cache-TTL := -{ttl}'
                )
            (root / Path(name).relative_to('etc/freeradius/3.0')).write_text(body)
    policy = radius.manifest(value)
    (root / 'clients.conf').write_text(native.clients_configuration(policy, SECRETS))
    (root / 'proxy.conf').write_text(native.proxy_configuration(policy, SECRETS))
    return policy


def install_provider(
    root: Path, policy: dict, group: str, vlan: int = 22, *, challenge: bool = False
) -> None:
    """Configure the upstream RADIUS fixture's group, VLAN and challenge behavior."""
    # The same synthetic effective group relation used for the trusted export
    # drives actual PAP authentication and standard tunnel attributes here.
    address = policy['proxy']['address']
    (root / 'clients.conf').write_text(
        'client edge {\n ipaddr = '
        + policy['proxy']['source']
        + '\n secret = '
        + SECRETS['radius_upstream']
        + '\n require_message_authenticator = yes\n}\n'
    )
    (root / 'proxy.conf').write_text('proxy server {\n default_fallback = no\n}\n')
    pending = (
        '  update control {\n   Response-Packet-Type := Access-Challenge\n  }\n  handled\n'
        if challenge
        else ''
    )
    (root / 'sites-enabled/default').write_text(
        'server default {\n listen {\n type = auth\n ipaddr = ' + address + '\n port = 1812\n }\n'
        ' authorize {\n'
        + pending
        + '  if ("%{toupper:%{User-Name}}" != "'
        + MEMBERS[group]
        + '") {\n   reject\n  }\n'
        '  update control {\n   Cleartext-Password := &User-Name\n  }\n  pap\n }\n'
        ' authenticate {\n  Auth-Type PAP {\n   pap\n  }\n }\n post-auth {\n'
        '  update reply {\n   Tunnel-Type := VLAN\n   Tunnel-Medium-Type := IEEE-802\n'
        f'   Tunnel-Private-Group-Id := "{vlan}"\n  }}\n }}\n}}\n'
    )


class RadiusClient(NamedTuple):
    """Source, switch port and station identity for a RADIUS request."""

    source: str = WIRED
    port: int = 5
    station: str | None = None


_RADIUS_CLIENT_DEFAULTS = RadiusClient()


@contextmanager
def placement_worker(root: Path) -> Iterator[None]:
    """Activate the installed worker with one synthetic credential under an unprivileged UID."""
    reader = pwd.getpwnam('nobody')
    credentials = root / 'credentials'
    credentials.mkdir(mode=0o700)
    password = credentials / 'directory-password'
    password.write_bytes(b'fixture\nreader\n')
    password.chmod(0o400)
    for path in (credentials, password):
        os.chown(path, reader.pw_uid, reader.pw_gid)

    sock = Path('/run/lanrith-radius-placement.sock')
    with subprocess.Popen(
        [
            '/usr/bin/systemd-socket-activate',
            '--accept',
            '--inetd',
            '-l',
            str(sock),
            '-E',
            'CREDENTIALS_DIRECTORY=' + str(credentials),
            '/usr/bin/setpriv',
            '--reuid',
            str(reader.pw_uid),
            '--regid',
            str(reader.pw_gid),
            '--clear-groups',
            '/usr/lib/lanrith/radius-placement',
            'serve',
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as process:
        try:
            deadline = time.monotonic() + 3
            while not sock.exists():
                check_fixture(process.poll() is None and time.monotonic() < deadline)
                time.sleep(0.03)
            os.chown(sock, 0, grp.getgrnam('freerad').gr_gid)
            sock.chmod(0o660)
            yield
        finally:
            process.terminate()
            process.wait(timeout=5)


def prepare_daemon_state() -> None:
    """Give the packaged daemon its private volatile directories in the disposable container."""
    for entry in ('/var/log/freeradius', '/run/freeradius'):
        state = Path(entry)
        state.mkdir(parents=True, exist_ok=True)
        os.chown(state, 0, grp.getgrnam('freerad').gr_gid)
        state.chmod(0o770)


def request(
    policy: dict,
    mac: str,
    *,
    client: RadiusClient = _RADIUS_CLIENT_DEFAULTS,
    accept: bool,
    vlan: int = 22,
) -> float:
    """Submit a RADIUS request and check its admission result and VLAN attributes."""
    station = client.station

    station = mac if station is None else station
    nas = 'radius_wired' if client.source == WIRED else 'radius_wireless'
    timeout = 5
    packet = (
        f'User-Name = "{mac}"\nUser-Password = "{mac}"\nCalling-Station-Id = "{station}"\n'
        f'NAS-Port = {client.port}\nService-Type = Call-Check\nMessage-Authenticator = 0x00\n'
        f'Packet-Src-IP-Address = {client.source}\n'
    )
    start = time.monotonic()
    result = subprocess.run(
        [
            '/usr/bin/radclient',
            '-x',
            '-r',
            '1',
            '-t',
            str(timeout),
            policy['listeners'][0] + ':1812',
            'auth',
            SECRETS[nas],
        ],
        check=False,
        input=packet,
        text=True,
        capture_output=True,
        timeout=timeout + 2,
    )
    elapsed = time.monotonic() - start
    expected = 'Access-Accept' if accept else 'Access-Reject'
    observed = [row for row in result.stdout.splitlines() if row.startswith('Received ')]
    if not (len(observed) == 1 and expected in observed[0]):
        raise AssertionError(
            (
                nas,
                client.port,
                expected,
                observed,
                elapsed,
                result.returncode,
                result.stderr,
                [
                    line
                    for line in result.stdout.splitlines()
                    if 'eceived' in line or 'ERROR' in line
                ],
            )
        )
    check_fixture(elapsed < timeout)
    check_fixture(
        not (accept and f'Tunnel-Private-Group-Id:0 = "{vlan}"' not in result.stdout),
        'Wrong admission VLAN',
    )
    return elapsed


def _radius_fixture_ttl() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--full-ttl',
        action='store_true',
        help='Wait through the full 300-second outage cache lifetime.',
    )
    args = parser.parse_args()
    links = json.loads(subprocess.check_output(['/usr/bin/ip', '-j', 'link']))
    check_fixture(
        os.geteuid() == 0
        and [link['ifname'] for link in links] == ['lo']
        and not Path('/usr/share/lanrith/installed.json').exists(),
        'Requires disposable native-tools network namespace.',
    )
    sys.stdout.write(
        'freeradius sha256 '
        f'{hashlib.sha256(Path(shutil.which("freeradius")).read_bytes()).hexdigest()!s}\n'
    )
    sys.stdout.flush()
    sys.stdout.write(
        str(subprocess.check_output(['/usr/sbin/freeradius', '-v'], text=True).splitlines()[0])
        + '\n'
    )
    sys.stdout.flush()
    subprocess.run(['/usr/bin/ip', 'link', 'set', 'lo', 'up'], check=True)
    return 300 if args.full_ttl else 12


def _configure_radius_listeners(root: Path, policy: dict, peer: Path) -> tuple[str, str]:
    manifest = root / 'radius.json'
    manifest.write_text(json.dumps(policy))
    for address in [*policy['listeners'], policy['proxy']['address'], WIRED, WIFI]:
        addr = ipaddress.ip_address(address)
        subprocess.run(
            ['/usr/bin/ip', 'address', 'add', f'{addr}/{addr.max_prefixlen}', 'dev', 'lo'],
            check=True,
        )
    member, other = MEMBERS[GROUP], MEMBERS[OTHER_GROUP]
    install_provider(peer, policy, GROUP)
    return member, other


def _check_cached_membership(
    proxy: Path, peer: Path, policy: dict, member: str, other: str
) -> None:
    with daemon(proxy):
        with daemon(peer):
            request(policy, member.lower(), accept=True)
            request(policy, member, accept=True, client=RadiusClient(source=WIFI))
            request(policy, other, accept=False)
        sys.stdout.write(
            f'Warm cache after outage {round(request(policy, member, accept=True), 3)!s} seconds\n'
        )
        sys.stdout.flush()
        request(policy, member, accept=False, client=RadiusClient(port=6))
        request(policy, member, accept=False, client=RadiusClient(source=WIFI))
        request(policy, member, accept=False, client=RadiusClient(station=other))
        request(policy, other, accept=False)
        install_provider(peer, policy, OTHER_GROUP)
        with daemon(peer):
            request(policy, member, accept=False)
        request(policy, member.lower(), accept=False)


def _revalidate_provider_group(peer: Path, policy: dict, member: str, other: str) -> None:
    request(policy, other, accept=False)
    with daemon(peer):
        request(policy, member, accept=False)
        request(policy, other, accept=True)
    install_provider(peer, policy, OTHER_GROUP, challenge=True)
    with daemon(peer):
        request(policy, other, accept=False)
    request(policy, other, accept=False)
    install_provider(peer, policy, OTHER_GROUP)
    with daemon(peer):
        request(policy, other, accept=True)
    install_provider(peer, policy, OTHER_GROUP, vlan=21)
    with daemon(peer):
        request(policy, other, accept=False)
    request(policy, other, accept=False)


def main() -> None:
    """Exercise RADIUS admission and its cached behavior across a provider outage."""
    ttl = _radius_fixture_ttl()
    with tempfile.TemporaryDirectory(prefix='radius-native.') as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        proxy, peer = root / 'proxy', root / 'provider'
        package_tree(proxy)
        package_tree(peer)
        prepare_daemon_state()
        value = declaration()
        policy = install_proxy(proxy, value, ttl)
        # The runtime consumer validates the manifest before it stages any secrets.
        member, other = _configure_radius_listeners(root, policy, peer)
        _check_cached_membership(proxy, peer, policy, member, other)
        value['identity']['radius']['admission'].update(
            group_dn=OTHER_GROUP, provider_policy=provider_export(OTHER_GROUP)
        )
        policy = install_proxy(proxy, value, ttl)
        with daemon(proxy):
            _revalidate_provider_group(peer, policy, member, other)
            install_provider(peer, policy, OTHER_GROUP)
            with daemon(peer):
                request(policy, other, accept=True)
                created = time.monotonic()
            time.sleep(max(0, created + ttl - 7 - time.monotonic()))
            request(policy, other.lower(), accept=True)
            time.sleep(max(0, created + ttl + 1 - time.monotonic()))
            request(policy, other, accept=False)
            with daemon(peer):
                request(policy, other, accept=True)
        with daemon(proxy):
            request(policy, other, accept=False)
        sys.stdout.write(
            'Both policy revisions, provider recovery, scope, '
            f'rejection, TTL {ttl}s and restart passed.\n'
        )


if __name__ == '__main__':
    main()
