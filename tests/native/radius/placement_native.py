"""Exercise real FreeRADIUS, socket activation and LDAP clients on an isolated loopback."""

import json
import os
import shutil
import socketserver
import ssl
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from lanrith.build import assembly
from lanrith.compiler.radius import placement
from lanrith.runtime.directory.placement import MANIFEST
from tests.native.directory.directory_native import certificates, run
from tests.native.policy.policy_service_graph_native import (
    LDAP_BIND_REQUEST,
    LDAP_SEARCH_REQUEST,
    entry,
    fields,
    receive,
    result,
)
from tests.native.radius import freeradius_native as radius
from tests.support.checks import check_fixture
from tests.support.credentials.credential_image import fixture
from tests.support.radius.declarations import group_placement

PEER = '192.168.10.30'
BASE = b'dc=example,dc=test'
START_TLS_REQUEST = 0x77
MAC_LENGTH = 12
UNKNOWN, BASELINE, WORKSHOP, CONFLICT, UNMAPPED = (f'02ABCDEF001{n}' for n in range(5))
MEMBERSHIPS = {
    BASELINE: ['vlan-untrusted', 'untrusted-internet'],
    WORKSHOP: ['Workshop devices', 'firewall-role'],
    CONFLICT: ['vlan-untrusted', 'Workshop devices'],
    UNMAPPED: ['firewall-role'],
}


@dataclass
class Directory:
    """Track successful reader binds and control the LDAP result for a search."""

    code: int = 0
    searches: list[str] = field(default_factory=list)


@contextmanager
def directory_server(root: Path, scheme: str) -> Iterator[tuple[str, Directory]]:
    """Accept a verified TLS bind and filter the synthetic directory by requested MAC."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / 'server.crt', root / 'server.key')
    directory = Directory()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(5)
            if scheme == 'ldap+starttls':
                message, operation = receive(self.request)
                check_fixture(
                    operation[0] == START_TLS_REQUEST and b'1.3.6.1.4.1.1466.20037' in operation[1]
                )
                self.request.sendall(result(message[1], 0x78))
            with tls.wrap_socket(self.request, server_side=True) as connection:
                message, operation = receive(connection)
                check_fixture(operation[0] == LDAP_BIND_REQUEST)
                check_fixture(
                    fields(operation[1])
                    == [(2, b'\3'), (4, b'cn=router,' + BASE), (0x80, b'fixture\nreader')]
                )
                connection.sendall(result(message[1], 0x61))

                message, operation = receive(connection)
                search = fields(operation[1])
                check_fixture(operation[0] == LDAP_SEARCH_REQUEST)
                check_fixture(search[:2] == [(4, b'ou=users,' + BASE), (10, b'\1')])
                check_fixture(
                    [value for _, value in fields(search[-1][1])]
                    == [b'cn', b'ak-active', b'memberOf']
                )
                alternatives = [fields(condition)[1][1] for _, condition in fields(search[-2][1])]
                mac = next(v.decode().upper() for v in alternatives if len(v) == MAC_LENGTH)
                directory.searches.append(mac)
                if directory.code == 0 and mac in MEMBERSHIPS:
                    name = mac.lower().encode()
                    attributes = {
                        b'cn': [name],
                        b'ak-active': [b'TRUE'],
                        b'memberOf': [
                            b'cn=' + g.encode() + b',ou=groups,' + BASE for g in MEMBERSHIPS[mac]
                        ],
                    }
                    connection.sendall(
                        entry(message[1], b'cn=' + name + b',ou=users,' + BASE, attributes)
                    )
                connection.sendall(result(message[1], 0x65, code=directory.code))

    with socketserver.TCPServer((PEER, 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f'{scheme}://{PEER}:{server.server_address[1]}', directory
        finally:
            server.shutdown()
            thread.join()


def _install(root: Path) -> tuple[dict, dict, Path]:
    value = fixture(root, group_placement())
    base = root / 'base.tar'
    base.write_bytes(b'synthetic image overlay input')
    assembly.assembly(value, base, root / 'image', version='0.1.0', sequence=1)
    overlay = root / 'image/mkosi.extra'
    for name in (
        'usr/lib/lanrith/radius-placement',
        'usr/lib/lanrith/lanrith/runtime/directory/placement.py',
        'usr/lib/lanrith/lanrith/runtime/metrics/query.py',
    ):
        destination = Path('/') / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(overlay / name, destination)
    trust = MANIFEST.parent / 'trust/directory.pem'
    trust.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(root / 'ca.crt', trust)

    tree = root / 'radius'
    radius.package_tree(tree)
    policy = radius.install_proxy(tree, value, 300)
    for address in [*policy['listeners'], PEER, radius.WIRED, radius.WIFI]:
        run('ip', 'address', 'add', address, 'dev', 'lo')
    return value, policy, tree


def _check_scheme(root: Path, value: dict, policy: dict, scheme: str) -> None:
    wifi = radius.RadiusClient(source=radius.WIFI)
    with directory_server(root, scheme) as (url, directory):
        value['identity']['directories']['directory']['url'] = url
        files = placement.render(value, value['identity']['radius']['admission'])
        MANIFEST.write_text(files[str(MANIFEST).lstrip('/')])

        radius.request(policy, UNKNOWN, accept=True)
        radius.request(policy, BASELINE, accept=True)
        radius.request(policy, WORKSHOP, accept=True, vlan=1)
        radius.request(policy, CONFLICT, accept=False)
        radius.request(policy, UNMAPPED, accept=False)
        radius.request(policy, WORKSHOP, accept=True, vlan=1, client=wifi)
        directory.code = 32  # LDAP noSuchObject on the search base
        radius.request(policy, BASELINE, accept=False)
        check_fixture(
            directory.searches
            == [UNKNOWN, BASELINE, WORKSHOP, CONFLICT, UNMAPPED, WORKSHOP, BASELINE]
        )

    radius.request(policy, UNKNOWN, accept=True)
    radius.request(policy, UNKNOWN, accept=False, client=radius.RadiusClient(port=6))
    radius.request(policy, UNKNOWN, accept=False, client=wifi)
    radius.request(policy, BASELINE, accept=False)
    radius.request(policy, WORKSHOP, accept=False)


def main() -> None:
    """Run only in a disposable network namespace and filesystem."""
    check_fixture(os.geteuid() == 0 and not Path('/usr/share/lanrith/installed.json').exists())
    check_fixture([link['ifname'] for link in json.loads(run('ip', '-j', 'link').stdout)] == ['lo'])
    run('ip', 'link', 'set', 'lo', 'up')
    radius.prepare_daemon_state()
    with tempfile.TemporaryDirectory(prefix='radius-placement.') as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        certificates(root)
        value, policy, tree = _install(root)
        with radius.placement_worker(root), radius.daemon(tree):
            for scheme in ('ldap+starttls', 'ldaps'):
                _check_scheme(root, value, policy, scheme)


if __name__ == '__main__':
    main()
