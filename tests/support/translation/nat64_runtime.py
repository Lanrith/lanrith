"""Publish retained NAT64 identities before starting an unprivileged translator."""

import contextlib
import ctypes
import fcntl
import hashlib
import json
import os
import pwd
import select
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from lanrith.compiler.translation import nat64_allocations as allocations
from lanrith.compiler.translation import nat64_packets
from lanrith.contracts.release.release import ReleaseError, canonical, read, require
from lanrith.runtime.translation import translation_runtime

MAX_OBSERVATION_AGE_SECONDS = 4
MAX_COMPONENTS = 4
MAX_IDENTITY_BYTES = 4096
START_TIME_INDEX = 19
MIN_EXECUTABLE_BYTES = 4


def runtime_contract(manifest: dict) -> dict:
    """Load the narrow image contract; it contains no source configuration."""
    data = json.loads(read(Path('/etc/router-policy-agent/nat64-runtime/runtime.json'), 64 * 1024))
    require(
        isinstance(data, dict)
        and set(data) == {'schema_version', 'components'}
        and data['schema_version'] == 1
        and isinstance(data['components'], list)
        and 1 <= len(data['components']) <= MAX_COMPONENTS,
        'Invalid NAT64 runtime contract.',
    )
    matches = [
        item
        for item in data['components']
        if isinstance(item, dict) and item.get('id') == manifest['interface']
    ]
    require(len(matches) == 1, 'NAT64 runtime contract omitted its component.')
    component = matches[0]
    legacy = {'id', 'status_directory', 'configuration_file', 'executable', 'username'}
    integrated = legacy | {'pending_family', 'pending_table', 'pending_set'}
    expected_executable = (
        '/usr/lib/lanrith/tayga-internal'
        if manifest['interface'] == 'nat64-internal'
        else '/usr/sbin/tayga'
    )
    require(
        set(component) in (legacy, integrated)
        and component['status_directory'] == '/run/lanrith-' + manifest['interface']
        and component['configuration_file'] == component['status_directory'] + '/tayga.conf'
        and component['executable'] == expected_executable
        and component['username'] == 'lanrith-' + manifest['interface'],
        'NAT64 runtime component changed.',
    )
    if set(component) == integrated:
        require(
            component['pending_family'] == 'inet'
            and component['pending_table'] == 'router_policy_agent'
            and isinstance(component['pending_set'], str)
            and component['pending_set'].startswith('native_n64_')
            and component['pending_set'].endswith('_pending'),
            'Invalid policy allocation source.',
        )
    return component


def snapshot(component: dict, suffix: str) -> list:
    """Read and validate the selected NAT64 allocation set from the kernel."""
    family, table = 'inet', 'lanrith'
    name = nat64_packets.label({'interface': component['id']}) + '_' + suffix
    if suffix == 'pending' and 'pending_set' in component:
        family, table, name = (
            component['pending_family'],
            component['pending_table'],
            component['pending_set'],
        )
    data = translation_runtime.run(
        'nft', '-j', 'list', 'set', family, table, name, json_output=True
    )
    entries = [entry['set'] for entry in data.get('nftables', []) if 'set' in entry]
    require(
        len(entries) == 1 and entries[0].get('type') == 'ipv6_addr', 'NAT64 allocation set changed.'
    )
    result = []
    for entry in entries[0].get('elem', []):
        # Timeout sets use {"elem":{"val":...,"expires":...}}; permanent sets
        # use bare addresses. Expiration is never imported as a permission lease.
        address = entry.get('elem', {}).get('val') if isinstance(entry, dict) else entry
        require(isinstance(address, str), 'Invalid pending NAT64 source.')
        result.append(address)
    require(len(result) <= (4096 if suffix == 'pending' else 65534), 'NAT64 set exceeds its bound.')
    return result


def publish(
    manifest: dict, component: dict, current: dict, directory: Path, runtime: Path
) -> tuple:
    """Durability precedes both daemon activation and the nft identity map."""
    pending = snapshot(component, 'pending')
    updated = allocations.allocate(manifest, current, pending)
    configuration = allocations.configuration(manifest, updated)
    path = runtime / 'tayga.conf'
    changed = (
        updated != current or not path.exists() or read(path, 8 * 1024 * 1024) != configuration
    )
    if changed:
        allocations.atomic_write(
            directory / 'dynamic.map', allocations.encode(manifest, updated, int(time.time()))
        )
        allocations.atomic_write(runtime / 'tayga.conf', configuration, mode=0o644)
    integrated = 'pending_set' in component
    if not integrated and (changed or set(snapshot(component, 'ready')) != set(updated)):
        subprocess.run(
            ['/usr/sbin/nft', '-f', '-'],
            input=nat64_packets.client_chains(manifest, updated),
            text=True,
            check=True,
            capture_output=True,
            timeout=30,
        )
    return updated, changed


def kernel_uptime() -> float:
    """Use the helper's kernel boot clock, including time spent suspended."""
    return float(Path('/proc/uptime').read_text(encoding='ascii').split()[0])


def _drop_identity_worker_privileges(account: pwd.struct_passwd) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    # Set both before and after dropping IDs: no same-UID process may
    # attach to the worker or open its inherited private descriptors.
    require(
        libc.prctl(4, 0, 0, 0, 0) == 0 and libc.prctl(38, 1, 0, 0, 0) == 0,
        'NAT64 identity worker isolation failed.',
    )
    os.setgroups([])
    os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
    os.setresuid(account.pw_uid, account.pw_uid, account.pw_uid)
    require(libc.prctl(4, 0, 0, 0, 0) == 0, 'NAT64 identity worker is dumpable.')
    with Path('/proc/self/status').open('r', encoding='ascii') as stream:
        worker_status = dict(line.split(':', 1) for line in stream.read(8192).splitlines())
    require(
        os.getresuid() == (account.pw_uid,) * 3
        and os.getresgid() == (account.pw_gid,) * 3
        and os.getgroups() == []
        and worker_status['NoNewPrivs'].strip() == '1'
        and all(
            int(worker_status[key].strip(), 16) == 0
            for key in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb')
        ),
        'NAT64 identity worker retained authority.',
    )


def _read_child_identity(child: subprocess.Popen, expected: bytes) -> bytes:
    moment = kernel_uptime()
    process = Path('/proc', str(child.pid))
    with (process / 'stat').open('rb') as stream:
        before = stream.read(4097)
    fields = before.rsplit(b') ', 1)[1].split()
    require(
        len(before) <= MAX_IDENTITY_BYTES
        and len(fields) > START_TIME_INDEX
        and fields[0] not in (b'Z', b'X'),
        'NAT64 child identity unavailable.',
    )
    with (process / 'cmdline').open('rb') as stream:
        require(stream.read(4097) == expected, 'NAT64 child command changed.')
    descriptor = os.open(process / 'exe', os.O_RDONLY | os.O_CLOEXEC)
    try:
        actual = os.fstat(descriptor)
        pinned = Path(child.args[0]).lstat()
        require(
            stat.S_ISREG(actual.st_mode)
            and actual.st_uid == 0
            and actual.st_nlink == 1
            and actual.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID) == 0
            and MIN_EXECUTABLE_BYTES <= actual.st_size <= 64 << 20
            and os.read(descriptor, 4) == b'\x7fELF'
            and (actual.st_dev, actual.st_ino) == (pinned.st_dev, pinned.st_ino)
            and str((process / 'exe').readlink()) == child.args[0],
            'NAT64 child executable changed.',
        )
    finally:
        os.close(descriptor)
    with (process / 'stat').open('rb') as stream:
        after = stream.read(4097)
    require(after.rsplit(b') ', 1)[1].split()[19] == fields[19], 'NAT64 child was replaced.')
    return canonical(
        {
            'pid': child.pid,
            'start_ticks': fields[19].decode('ascii'),
            'monotonic': moment,
            'executable_device': actual.st_dev,
            'executable_inode': actual.st_ino,
        }
    )


def process_identity(child: subprocess.Popen, account: pwd.struct_passwd) -> dict:
    """Attest this supervisor's child without granting ptrace to enforcement.

    Linux restricts /proc/PID/exe to the target UID or a ptrace-capable reader.
    A bounded fork drops to that UID, checks the immutable ELF, then exits. Its
    private pipe and non-dumpable state prevent a translator from forging the
    result. Only the existing root supervisor publishes the resulting witness.
    """
    require(
        os.geteuid() == 0
        and account.pw_uid > 0
        and account.pw_gid > 0
        and child.poll() is None
        and isinstance(child.args, list)
        and child.args
        and all(isinstance(item, str) and '\0' not in item for item in child.args),
        'Invalid NAT64 supervised child.',
    )
    expected = b'\0'.join(item.encode() for item in child.args) + b'\0'
    require(len(expected) <= MAX_IDENTITY_BYTES, 'NAT64 child command exceeds its bound.')
    incoming, outgoing = os.pipe2(os.O_CLOEXEC)
    try:
        worker = os.fork()
    except BaseException:
        os.close(incoming)
        os.close(outgoing)
        raise
    if worker == 0:
        exit_code = 1
        try:
            os.close(incoming)
            _drop_identity_worker_privileges(account)
            payload = _read_child_identity(child, expected)
            require(
                len(payload) <= MAX_IDENTITY_BYTES and os.write(outgoing, payload) == len(payload),
                'NAT64 identity worker output failed.',
            )
            exit_code = 0
        finally:
            os._exit(exit_code)
    os.close(outgoing)
    reaped = False
    deadline = time.monotonic() + 2
    try:
        require(
            select.select([incoming], [], [], max(0, deadline - time.monotonic()))[0],
            'NAT64 identity worker timed out.',
        )
        payload = os.read(incoming, 4097)
        while True:
            finished, status = os.waitpid(worker, os.WNOHANG)
            if finished:
                reaped = True
                require(
                    os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0,
                    'NAT64 identity worker rejected the child.',
                )
                break
            require(time.monotonic() < deadline, 'NAT64 identity worker timed out.')
            time.sleep(0.005)
        value = json.loads(payload)
        require(
            len(payload) <= MAX_IDENTITY_BYTES
            and value['pid'] == child.pid
            and child.poll() is None,
            'NAT64 child stopped during identity capture.',
        )
        return value
    finally:
        os.close(incoming)
        if not reaped:
            with contextlib.suppress(ProcessLookupError):
                os.kill(worker, signal.SIGKILL)
            os.waitpid(worker, 0)


def status(manifest: dict, component: dict | None = None) -> None:
    """Check the running translator and its published allocation state against the manifest."""
    component = runtime_contract(manifest) if component is None else component
    translation_runtime.status(manifest)
    directory = Path(manifest['state_directory'])
    allocations.secure_state_directory(directory)
    current = allocations.load(manifest, directory)
    runtime = Path('/run/lanrith-' + manifest['interface'])
    configuration = read(runtime / 'tayga.conf', 8 * 1024 * 1024)
    require(
        configuration == allocations.configuration(manifest, current),
        'NAT64 running configuration differs from retained source identities.',
    )
    if 'pending_set' not in component:
        require(
            set(snapshot(component, 'ready')) == set(current),
            'NAT64 source identities are not installed.',
        )
    observation = json.loads(read(runtime / 'status.json', 4096))
    require(
        set(observation)
        == {
            'pid',
            'start_ticks',
            'monotonic',
            'configuration_sha256',
            'executable_device',
            'executable_inode',
        }
        and type(observation['pid']) is int
        and observation['pid'] > 1
        and type(observation['monotonic']) in (int, float)
        and all(
            type(observation[key]) is int and observation[key] > 0
            for key in ('executable_device', 'executable_inode')
        )
        and observation['configuration_sha256'] == hashlib.sha256(configuration).hexdigest()
        and 0 <= kernel_uptime() - observation['monotonic'] < MAX_OBSERVATION_AGE_SECONDS,
        'NAT64 runtime observation is stale.',
    )
    process = Path('/proc', str(observation['pid']))
    require(
        process.joinpath('stat').read_text().rsplit(') ', 1)[1].split()[19]
        == observation['start_ticks'],
        'NAT64 translator process identity changed.',
    )
    fields = dict(
        line.split(':', 1) for line in process.joinpath('status').read_text().splitlines()
    )
    uid = pwd.getpwnam('lanrith-' + manifest['interface']).pw_uid
    require(
        set(fields['Uid'].split()) == {str(uid)}
        and all(
            int(fields[key].strip(), 16) == 0 for key in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb')
        ),
        'NAT64 translator privileges differ from the required account.',
    )
    binary = (
        '/usr/lib/lanrith/tayga-internal'
        if manifest['interface'] == 'nat64-internal'
        else '/usr/sbin/tayga'
    )
    image = Path(binary).stat()
    require(
        (observation['executable_device'], observation['executable_inode'])
        == (image.st_dev, image.st_ino),
        'NAT64 translator executable identity changed.',
    )
    expected = [binary, '--nodetach', '--config', str(runtime / 'tayga.conf')]
    require(
        process.joinpath('cmdline').read_bytes().split(b'\0')
        == [part.encode() for part in expected] + [b''],
        'NAT64 translator command changed.',
    )


def supervise(manifest: dict, *, stop: Callable[[], bool] | None = None) -> None:
    """Supervise the NAT64 allocator under its exclusive lock until shutdown."""
    translation_runtime.validate(manifest)
    name = manifest['interface']
    require(name in ('nat64', 'nat64-internal'), 'Not a NAT64 translator.')
    account = pwd.getpwnam('lanrith-' + name)
    component = runtime_contract(manifest)
    directory = Path(manifest['state_directory'])
    allocations.secure_state_directory(directory)
    runtime = Path('/run/lanrith-' + name)
    info = runtime.lstat()
    require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0,
        'Unsafe NAT64 runtime directory.',
    )
    lock = os.open(runtime / 'allocator.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = allocations.load(manifest, directory)
        child = None
        stopping = False

        def shutdown(*_unused: object) -> None:
            nonlocal stopping
            stopping = True

        def terminate() -> None:
            if child is not None and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)

        if stop is None:
            signal.signal(signal.SIGTERM, shutdown)
            signal.signal(signal.SIGINT, shutdown)
        try:
            while not stopping and not (stop and stop()):
                current, changed = publish(manifest, component, current, directory, runtime)
                if changed or child is None:
                    terminate()
                    binary = (
                        '/usr/lib/lanrith/tayga-internal'
                        if name == 'nat64-internal'
                        else '/usr/sbin/tayga'
                    )
                    child = subprocess.Popen(
                        [binary, '--nodetach', '--config', str(runtime / 'tayga.conf')],
                        user=account.pw_uid,
                        group=account.pw_gid,
                        extra_groups=[],
                        stdin=subprocess.DEVNULL,
                    )
                require(child.poll() is None, 'NAT64 translator exited unexpectedly.')
                identity = process_identity(child, account)
                configuration_sha256 = hashlib.sha256(
                    allocations.configuration(manifest, current)
                ).hexdigest()
                allocations.atomic_write(
                    runtime / 'status.json',
                    canonical({**identity, 'configuration_sha256': configuration_sha256}),
                    mode=0o644,
                )
                # A burst of new clients causes at most one restart per second.
                # Static mappings and both conntrack legs survive that restart.
                time.sleep(1)
        finally:
            terminate()
    finally:
        os.close(lock)


def main() -> None:
    """Supervise the fixture translator and publish its retained address allocations."""
    match sys.argv[1:]:
        case [name]:
            wait = False
        case ['wait', name]:
            wait = True
        case _:
            message = 'Unknown NAT64 operation.'
            raise ReleaseError(message)
    require(name in ('nat64', 'nat64-internal'), 'Unknown NAT64 operation.')
    manifest = json.loads(read(Path('/usr/share/lanrith', name + '.json'), 1024 * 1024))
    if not wait:
        supervise(manifest)
    else:
        deadline = time.monotonic() + 30
        while True:
            try:
                status(manifest)
                break
            except (OSError, ValueError, KeyError, subprocess.CalledProcessError):
                require(time.monotonic() < deadline, 'NAT64 did not reach verified readiness.')
                time.sleep(0.1)


if __name__ == '__main__':
    main()
