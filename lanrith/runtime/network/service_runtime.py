"""Own the generated service attachment across interrupted starts and stops."""

import ctypes
import fcntl
import json
import os
import stat
import subprocess
import sys
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from os import PathLike
from pathlib import Path

PRIVATE_STATE_MODE = 0o600
MAX_STATE_BYTES = 4096


DIRECTORY = Path('/run/lanrith-services')
STATE = DIRECTORY / 'owner.json'
PIN = DIRECTORY / 'netns'
NETNS = Path('/run/netns')
CURRENT = Path('/proc/self/ns/net')
LOCK_FDS = ContextVar('service_lock_fds', default=())
CLONE_NEWNET = 0x40000000  # Linux uapi/linux/sched.h


def require(condition: object, message: str) -> None:
    """Reject inconsistent service namespace state or ownership."""
    if not condition:
        raise ValueError(message)


def run(arguments: Sequence[str | PathLike[str]]) -> str:
    """Run the network command with the service lock descriptors and return its output."""
    return subprocess.run(
        arguments,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        pass_fds=LOCK_FDS.get(),
        text=True,
        check=True,
        timeout=10,
    ).stdout


def identity(info: os.stat_result) -> list:
    """Return the device and inode recorded by stat."""
    return [info.st_dev, info.st_ino]


def file_id(path: Path) -> list | None:
    """Read the named object's identity or return None when it is absent."""
    try:
        return identity(path.lstat())
    except FileNotFoundError:
        return None


@contextmanager
def descriptor(path: str | Path, flags: int, mode: int = 0o600) -> Iterator[int]:
    """Hold an open descriptor for the duration of the operation."""
    fd = os.open(path, flags, mode)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def locked() -> Iterator[None]:
    """Hold the lock that serializes service namespace lifecycle changes."""
    DIRECTORY.mkdir(mode=0o700, exist_ok=True)
    with descriptor(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW) as directory:
        info = os.fstat(directory)
        require(
            info.st_uid == 0 and stat.S_IMODE(info.st_mode) == stat.S_IRWXU,
            'Unsafe service ownership directory',
        )
        end = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(time.monotonic() < end, 'Service attachment lifecycle is busy')
                time.sleep(0.05)
        NETNS.mkdir(mode=0o755, exist_ok=True)
        info = NETNS.lstat()
        require(
            stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            'Unsafe network namespace directory',
        )
        # An ip or mount child that outlives a killed coordinator must finish
        # its mutation before the next invocation can reconcile this record.
        token = LOCK_FDS.set((directory,))
        try:
            yield
        finally:
            LOCK_FDS.reset(token)


def save(state: dict) -> None:
    """Publish the updated service ownership record from its staging file."""
    # One private staging file can be reused after an interrupted atomic write.
    stage = DIRECTORY / 'owner.new'
    fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as out:
        json.dump(state, out)
    stage.replace(STATE)


def attachments(plane: dict) -> list[dict]:
    """Return the image's service pair and any VPP attachments."""
    return [
        {'names': [plane['host_link'], plane['service_link']], 'macs': plane['macs']},
        *plane.get('additional_pairs', []),
    ]


def provenance(plane: dict) -> dict:
    """Record the current boot, parent namespace and selected service link identities."""
    return {
        'schema': 1,
        'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'parent': identity(CURRENT.stat()),
        'names': [plane['namespace'], *[p['names'] for p in attachments(plane)]],
    }


def read_state(plane: dict) -> dict | None:
    """Read the service ownership record and verify it against the current configuration."""
    try:
        fd = os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd) as stream:
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and stat.S_IMODE(info.st_mode) == PRIVATE_STATE_MODE
            and info.st_size <= MAX_STATE_BYTES,
            'Unsafe service ownership record',
        )
        state = json.load(stream)
    require(
        all(state.get(k) == v for k, v in provenance(plane).items())
        and [{k: pair[k] for k in ('names', 'macs')} for pair in state['pairs']]
        == attachments(plane)
        and state['ns'] != state['parent'],
        'Service ownership belongs to a different lifecycle',
    )
    return state


@contextmanager
def anonymous_namespace() -> Iterator[None]:
    """Create a private network namespace and restore the original namespace on exit."""
    # Python 3.11 lacks os.unshare and os.setns. Both libc calls take int arguments.
    libc = ctypes.CDLL(None, use_errno=True)
    with descriptor(CURRENT, os.O_RDONLY) as original:
        if libc.unshare(CLONE_NEWNET) != 0:
            raise OSError(ctypes.get_errno(), 'Could not create an anonymous service namespace')
        try:
            yield
        finally:
            if libc.setns(original, CLONE_NEWNET) != 0:
                raise OSError(ctypes.get_errno(), 'Could not restore the parent network namespace')


def create(plane: dict) -> dict:
    """Create the service namespace and record ownership of its retained handles."""
    state = provenance(plane)
    public = NETNS / plane['namespace']
    # Unnamed mount points and the anonymous namespace vanish automatically
    # until their identities have all been committed to protected state.
    with (
        descriptor(DIRECTORY, os.O_TMPFILE | os.O_RDWR) as pin_slot,
        descriptor(NETNS, os.O_TMPFILE | os.O_RDWR) as public_slot,
        anonymous_namespace(),
    ):
        state.update(
            ns=identity(CURRENT.stat()),
            slots=[identity(os.fstat(pin_slot)), identity(os.fstat(public_slot))],
            pairs=[{**pair, 'indices': None} for pair in attachments(plane)],
            ready=False,
        )
        save(state)
        # Supplying a dir_fd requests linkat with AT_SYMLINK_FOLLOW for
        # /proc/self/fd/N. Publication is exclusive, including after a collision.
        os.link(f'/proc/self/fd/{pin_slot}', PIN, src_dir_fd=pin_slot)
        run(['mount', '--no-canonicalize', '--bind', str(CURRENT), str(PIN)])
        os.link(f'/proc/self/fd/{public_slot}', public, src_dir_fd=public_slot)
        run(['mount', '--no-canonicalize', '--bind', str(PIN), str(public)])
    for pair in state['pairs']:
        attach_peer(state, pair)
    return state


def attach_peer(state: dict, pair: dict) -> None:
    """Move a down networkd peer only after its reciprocal link identity is durable."""
    host, peer = pair['names']
    devices = links()
    if host not in devices and peer not in devices:
        # Deleting an owned pair on stop removes networkd's netdev. A reload recreates it.
        run(['systemctl', 'reload', 'systemd-networkd.service'])
    deadline = time.monotonic() + 8
    while True:
        devices = links()
        left, right = devices.get(host), devices.get(peer)
        if left or right:
            require(verified_pair(pair, left, right), 'Conflicting namespace attachment')
            require(all('UP' not in row['flags'] for row in (left, right)), 'Active attachment')
            break
        require(time.monotonic() < deadline, 'Timed out waiting for the configured networkd veth')
        time.sleep(0.1)
    pair['indices'] = [left['ifindex'], right['ifindex']]
    save(state)
    run(['ip', 'link', 'set', 'dev', peer, 'netns', str(PIN)])
    require(verified_pair(pair, links().get(host), links(PIN).get(peer)), 'Attachment changed')


def links(namespace: Path | None = None) -> dict:
    """Read detailed link records in the host or the selected service namespace."""
    prefix = ['nsenter', '--net=' + str(namespace), '--'] if namespace else []
    rows = json.loads(run([*prefix, 'ip', '-j', '-d', 'link', 'show']))
    return {row['ifname']: row for row in rows}


def verified_pair(state: dict, host: dict | None, peer: dict | None) -> bool:
    """Check that the observed veth endpoints match the recorded pair."""
    if not host or not peer:
        return False
    pair = [host, peer]
    indices = [row['ifindex'] for row in pair]
    return (
        all(row.get('linkinfo', {}).get('info_kind') == 'veth' for row in pair)
        and [row.get('address') for row in pair] == state['macs']
        and all(
            row.get('link_index') == other['ifindex']
            or (row.get('link_index') is None and row.get('link') == other['ifname'])
            for row, other in ((host, peer), (peer, host))
        )
        and (state['indices'] is None or state['indices'] == indices)
    )


def remove_handle(path: Path, namespace: list[int] | None, slot: list[int] | None) -> None:
    """Remove a retained namespace handle only when its recorded identity matches."""
    actual = file_id(path)
    if actual == namespace:
        run(['umount', '--lazy', '--', str(path)])
        actual = file_id(path)
    require(actual in (None, slot), 'Foreign service namespace handle at ' + str(path))
    if actual is not None:
        path.unlink(missing_ok=True)


def check_unclaimed(public: Path, plane: dict, root_links: dict) -> None:
    """Allow only a clean networkd pair before taking namespace ownership."""
    require(file_id(public) is None and file_id(PIN) is None, 'Unexpected namespace handle')
    for pair in attachments(plane):
        host, peer = pair['names']
        if host in root_links or peer in root_links:
            require(
                verified_pair(
                    {**pair, 'indices': None}, root_links.get(host), root_links.get(peer)
                ),
                'Service attachment exists without an ownership record',
            )


def release_pair(pair: dict, roots: dict, peers: dict, namespace: Path | None) -> str | None:
    """Remove a moved peer by its verified identity and preserve a pre-move networkd pair."""
    host, peer = pair['names']
    left, right = roots.get(host), peers.get(peer)
    if verified_pair(pair, left, right):
        try:
            run(['nsenter', '--net=' + str(namespace), '--', 'ip', 'link', 'del', 'dev', peer])
        except (OSError, subprocess.SubprocessError) as error:
            if peer in links(namespace):
                return str(error)
    elif (left or right) and (right or not verified_pair(pair, left, roots.get(peer))):
        return 'foreign or unverified service veth peer'
    return None


def pair_ready(pair: dict, roots: dict, peers: dict) -> bool:
    """Check the two live endpoints against the activated pair."""
    host, peer = pair['names']
    left, right = roots.get(host), peers.get(peer)
    return verified_pair(pair, left, right) and 'UP' in left['flags'] and 'UP' in right['flags']


def reconcile(plane: dict, state: dict, *, keep_ready: bool = False) -> bool:
    """Reconcile the service namespace state and optionally retain a ready instance."""
    public = NETNS / plane['namespace']
    root_links = links()
    if state is None:
        check_unclaimed(public, plane, root_links)
        return False

    handles = [PIN, public]
    handle_ids = [file_id(path) for path in handles]
    namespace = next(
        (path for path, actual in zip(handles, handle_ids, strict=False) if actual == state['ns']),
        None,
    )
    service_links = links(namespace) if namespace else {}
    pairs = state['pairs']
    declared = {pair['names'][1] for pair in pairs}
    foreign_devices = service_links.keys() - {'lo'} - declared
    if (
        keep_ready
        and state['ready']
        and not foreign_devices
        and handle_ids == [state['ns'], state['ns']]
        and all(pair_ready(pair, root_links, service_links) for pair in pairs)
    ):
        return True

    problems = [
        reason
        for pair in pairs
        if (reason := release_pair(pair, root_links, service_links, namespace))
    ]
    if foreign_devices or (problems and declared.intersection(service_links)):
        problems.append('unexpected or unremoved interface in owned service namespace')
    else:
        for path, slot in reversed(list(zip(handles, state['slots'], strict=True))):
            try:
                remove_handle(path, state['ns'], slot)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                problems.append(str(error))
    require(not problems, ', '.join(problems))
    STATE.unlink()
    return False


def configure(plane: dict) -> None:
    """Install the namespace firewall before either batch can bring up a link."""
    namespace = ['nsenter', '--net=' + str(PIN), '--']
    network = plane.get('network_directory', '/etc/lanrith/service-network') + '/'
    if 'additional_pairs' in plane:
        run([*namespace, 'sysctl', '-q', '-p', network + 'sysctl.conf'])
    run([*namespace, 'nft', '-f', plane.get('firewall', '/etc/lanrith/services.nft')])
    run(['ip', '-batch', network + 'host.ip'])
    run([*namespace, 'ip', '-batch', network + 'peer.ip'])


def await_addresses(expected: list) -> None:
    """Wait for duplicate address detection on the VPP attachment's public addresses."""
    deadline = time.monotonic() + 5
    for namespace, interface, addresses in expected:
        args = ['nsenter', '--net=' + str(PIN), '--'] if namespace else []
        while addresses:
            (link,) = json.loads(
                run([*args, 'ip', '-j', '-6', 'address', 'show', 'dev', interface])
            )
            observed = {v['local']: v for v in link['addr_info']}
            require(
                all(ip in observed and not observed[ip].get('dadfailed') for ip in addresses),
                'VPP service address absent or duplicate',
            )
            if not any(observed[ip].get('tentative') for ip in addresses):
                break
            require(time.monotonic() < deadline, 'VPP service address readiness timed out')
            time.sleep(0.05)


def start(plane: dict) -> None:
    """Reuse a verified service namespace or create and configure it under the lock."""
    with locked():
        if reconcile(plane, read_state(plane), keep_ready=True):
            return
        try:
            state = create(plane)
            configure(plane)
            if plane.get('dad'):
                await_addresses(plane['dad'])
            state['ready'] = True
            save(state)
        except BaseException:
            reconcile(plane, read_state(plane))
            raise


def stop(plane: dict) -> None:
    """Reconcile and remove the owned service namespace under the lifecycle lock."""
    with locked():
        reconcile(plane, read_state(plane))


if __name__ == '__main__':
    arguments = sys.argv[1:]
    manifest = 'service-plane.json'
    if arguments[:1] == ['vpp']:
        manifest = 'vpp-service-plane.json'
        DIRECTORY = Path('/run/lanrith-vpp-services')
        PIN, STATE = DIRECTORY / 'netns', DIRECTORY / 'owner.json'
        arguments = arguments[1:]
    plane = json.loads((Path('/usr/share/lanrith') / manifest).read_text())
    if arguments == ['start']:
        start(plane)
    elif arguments == ['stop']:
        stop(plane)
    else:
        msg = 'Expected start or stop.'
        raise SystemExit(msg)
