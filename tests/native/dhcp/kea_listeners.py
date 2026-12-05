"""Check declared IPv4 gateways and the raw listeners of the running Kea unit."""

import ipaddress
import json
import pwd
import re
import socket
import subprocess
import sys
import time
from pathlib import Path


def expected() -> dict[str, tuple[str, int]]:
    """Read the selected gateways from the image's native Kea configuration."""
    configuration = json.loads(Path('/etc/kea/kea-dhcp4.conf').read_bytes())
    scopes = configuration['Dhcp4']['subnet4']
    return {
        scope['interface']: (
            next(o['data'] for o in scope['option-data'] if o['name'] == 'routers'),
            ipaddress.ip_network(scope['subnet']).prefixlen,
        )
        for scope in scopes
    }


def interfaces(scopes: dict[str, tuple[str, int]]) -> set[int] | None:
    """Return interface indices once every declared gateway address is ready."""
    rows = json.loads(
        subprocess.check_output(['/usr/bin/ip', '-j', '-4', 'address', 'show', 'up'], timeout=1)
    )
    ready = {
        row['ifname']: row['ifindex']
        for row in rows
        if row.get('ifname') in scopes
        and {'UP', 'LOWER_UP'} <= set(row['flags'])
        and scopes[row['ifname']] in {(a['local'], a['prefixlen']) for a in row['addr_info']}
    }
    return set(ready.values()) if ready.keys() == scopes.keys() else None


def listeners(pid: int, indices: set[int]) -> bool:
    # Match the socket table inode to a descriptor in this exact daemon.
    # Packet socket UIDs alone could include other processes using its account.
    """Match running raw packet sockets to the descriptors held by the Kea daemon."""
    process = Path('/proc', str(pid))
    uid = pwd.getpwnam('_kea').pw_uid
    if process.stat().st_uid != uid or (process / 'comm').read_text().strip() != 'kea-dhcp4':
        return False

    owned = set()
    for fd in (process / 'fd').iterdir():
        try:
            target = str(fd.readlink())
        except FileNotFoundError:  # An accepted control connection may just have closed.
            continue
        match = re.fullmatch(r'socket:\[(\d+)\]', target)
        if match:
            owned.add(match[1])

    rows = [line.split() for line in Path('/proc/self/net/packet').read_text().splitlines()[1:]]
    selected = [row for row in rows if row[8] in owned and int(row[7]) == uid]
    return {
        int(row[4]) for row in selected if int(row[2]) == socket.SOCK_RAW and int(row[5]) == 1
    } == indices


def main(argv: list[str]) -> int:
    """Wait for the configured interfaces or verify the Kea daemon's packet sockets."""
    if argv == ['interfaces']:
        delay, pid = 10, None
    elif argv in (['sockets'], ['sockets', '--wait']):
        pid = int(
            subprocess.check_output(
                ['/usr/bin/systemctl', 'show', '-P', 'MainPID', 'kea-dhcp4-server.service'],
                timeout=2,
            )
        )
        delay = 3 if '--wait' in argv else 0
    elif argv[:2] == ['sockets', '--wait'] and len(argv[2:]) == 1:
        if not re.fullmatch('[1-9][0-9]{0,9}', argv[2]):
            return 64
        delay, pid = 3, int(argv[2])
    else:
        return 64
    scopes = expected()
    deadline = time.monotonic() + delay
    while True:
        indices = interfaces(scopes)
        if indices is not None and (pid is None or (pid > 1 and listeners(pid, indices))):
            return 0
        if time.monotonic() >= deadline:
            return 1
        time.sleep(0.15)


if __name__ == '__main__':
    try:
        result = main(sys.argv[1:])
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        result = 1
    if result:
        sys.stderr.write('Required Kea IPv4 interfaces or packet sockets are unavailable.\n')
    sys.exit(result)
