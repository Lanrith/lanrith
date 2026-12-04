"""Provision, verify, or resume rotation of the SSH identity on encrypted /var."""

import base64
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

PRIVATE_KEY_MODE = 0o600
MIN_PUBLIC_KEY_FIELDS = 2
MAX_HOST_KEY_RECORD_BYTES = 16_384


KEY = 'ssh_host_ed25519_key'
CURRENT = '.host-key-identity'
PENDING = '.host-key-pending'
SCRATCH = '.host-key-write'
GENERATION = re.compile('[0-9a-f]{32}')
FINGERPRINT = re.compile(r'SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]')


def require(condition: object, message: str) -> None:
    """Reject an invalid host key or rotation state."""
    if not condition:
        raise ValueError(message)


def read_file(path: Path, mode: int, limit: int = 16384) -> bytes:
    """Read a bounded host key file after verifying its ownership, type and permissions."""
    # The directory is root-only. Check type before opening a device or FIFO,
    # and the opened inode before using its contents. Never follow symlinks.
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode), f'Unsafe host-key file type: {path.name}')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and (mode == PRIVATE_KEY_MODE or info.st_gid == 0)
            and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == mode
            and 0 < info.st_size <= limit,
            f'Unsafe host-key file: {path.name}',
        )
        data = stream.read(limit + 1)
        require(len(data) == info.st_size, f'Incomplete host-key file: {path.name}')
        return data


def matches(path: Path, data: bytes, mode: int) -> bool:
    """Check whether the protected file has the expected contents and mode."""
    try:
        return read_file(path, mode) == data
    except (FileNotFoundError, ValueError):
        return False


def publish(directory_fd: int, path: Path, data: bytes, mode: int) -> None:
    """Publish the staged host key file and synchronize its directory."""
    # All writers lock the directory. One known scratch name also lets recovery
    # remove a private copy left by process death during a write.
    scratch = path.parent / SCRATCH
    scratch.unlink(missing_ok=True)
    fd = os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(fd, mode)
        os.fsync(fd)
    scratch.replace(path)
    os.fsync(directory_fd)


def generate() -> bytes:
    """Generate a new Ed25519 host key in a private temporary directory."""
    with tempfile.TemporaryDirectory(dir='/run', prefix='lanrith-ssh-key-') as tmp:
        path = Path(tmp) / KEY
        subprocess.run(
            ['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-C', '', '-N', '', '-f', str(path)],
            check=True,
            stdin=subprocess.DEVNULL,
        )
        return read_file(path, 0o600)


def derive(private: bytes) -> tuple:
    """Derive the public key from the private key through a memory-backed descriptor."""
    # Give OpenSSH only the bytes from the validated descriptor. In particular
    # it cannot consult a restored public sidecar or update persistent atimes.
    with os.fdopen(os.memfd_create('lanrith-host-key'), 'w+b') as stream:
        fd = stream.fileno()
        os.fchmod(fd, 0o600)
        stream.write(private)
        stream.flush()
        public = subprocess.run(
            ['/usr/bin/ssh-keygen', '-y', '-P', '', '-f', f'/proc/self/fd/{fd}'],
            check=True,
            stdout=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            pass_fds=(fd,),
        ).stdout
    fields = public.split()
    require(
        len(fields) >= MIN_PUBLIC_KEY_FIELDS and fields[0] == b'ssh-ed25519',
        'Expected an Ed25519 private host key.',
    )
    digest = hashlib.sha256(base64.b64decode(fields[1], validate=True)).digest()
    return public, 'SHA256:' + base64.b64encode(digest).decode().rstrip('=')


def encoded(record: dict) -> bytes:
    """Encode a host key record as sorted, newline-terminated JSON."""
    return (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()


def validate_identity(record: dict) -> dict:
    """Validate the generation and fingerprint recorded for a host key."""
    require(
        isinstance(record, dict)
        and set(record) == {'generation', 'fingerprint'}
        and isinstance(record['generation'], str)
        and (record['generation'] == 'retain' or GENERATION.fullmatch(record['generation']))
        and isinstance(record['fingerprint'], str)
        and FINGERPRINT.fullmatch(record['fingerprint']),
        'Invalid host-key identity record.',
    )
    return record


def validate_current(record: dict) -> dict:
    """Validate the current and previous identities in the host key record."""
    require(
        isinstance(record, dict)
        and set(record) == {'identity', 'previous'}
        and isinstance(record['previous'], list)
        and all(isinstance(g, str) and GENERATION.fullmatch(g) for g in record['previous'])
        and len(set(record['previous'])) == len(record['previous']),
        'Invalid host-key generation history.',
    )
    validate_identity(record['identity'])
    require(
        record['identity']['generation'] not in record['previous'],
        'Conflicting host-key generations.',
    )
    return record


def generations(names: Iterable[str]) -> set:
    """Collect and validate the completed rotation markers in the key directory."""
    markers = {name.removeprefix('.rotation-') for name in names if name.startswith('.rotation-')}
    require(all(GENERATION.fullmatch(gen) for gen in markers), 'Invalid SSH rotation receipt name.')
    return markers


class RotationPolicy(NamedTuple):
    """Requested key generation and optional signed recovery identity."""

    rotation: str
    pin: dict | None


def resume(directory: Path, names: Iterable[str], current: dict, policy: RotationPolicy) -> tuple:
    """Resume the pending host key transaction against its rotation and recovery pin."""
    transaction = json.loads(read_file(directory / PENDING, 0o600, 32768))
    require(
        isinstance(transaction, dict)
        and set(transaction) == {'private', 'record'}
        and isinstance(transaction['private'], str),
        'Invalid staged host-key transaction.',
    )
    record = validate_current(transaction['record'])
    identity = record['identity']
    generation = identity['generation']
    require(
        policy.pin == identity if policy.pin else generation == policy.rotation,
        'Boot the image authorizing the pending SSH host-key generation.',
    )
    private = transaction['private'].encode('ascii')
    public, fingerprint = derive(private)
    require(fingerprint == identity['fingerprint'], 'Staged host key differs from its fingerprint.')
    if current is not None and current != record:
        before = current['identity']['generation']
        history = current['previous'] + ([before] if before != 'retain' else [])
        require(
            generation not in ('retain', before) and record['previous'] == history,
            'Staged host-key history differs from committed state.',
        )
    require(
        generations(names) <= {generation, *record['previous']},
        'Staged SSH generation conflicts with restored receipts.',
    )
    marker = '.rotation-' + generation
    if marker in names:
        receipt = read_file(directory / marker, 0o600)
        require(
            receipt == encoded(identity)
            or (policy.pin == identity and receipt == (generation + '\n').encode()),
            'Staged SSH identity conflicts with an existing generation receipt.',
        )
    if policy.pin or generation == 'retain':
        # Only an explicitly requested new rotation can replace an old key.
        require(
            KEY not in names or matches(directory / KEY, private, 0o600),
            'Restored private key conflicts with the staged identity.',
        )
        if not policy.pin:
            require(
                KEY + '.pub' not in names or matches(directory / (KEY + '.pub'), public, 0o644),
                'Restored public key conflicts with first provisioning.',
            )
    return record, private, public


def prepare(
    directory: Path, fd: int, names: Iterable[str], current: dict, policy: RotationPolicy
) -> tuple | None:
    """Stage the key and identity records for the selected host key generation."""
    active = current['identity'] if current else None
    previous = list(current['previous']) if current else []
    consumed = [active['generation'], *previous] if active else []
    markers = generations(names)
    if active:
        require(
            markers <= set(consumed),
            'Restored SSH rotation receipts conflict with the committed generation.',
        )
    else:
        # Preserve the generation history of legacy receipts on an authorized
        # migration. Never adopt the fingerprint of their local private key.
        previous = sorted(markers - {policy.pin['generation'] if policy.pin else policy.rotation})
    if active and active['generation'] != 'retain':
        receipt = directory / ('.rotation-' + active['generation'])
        require(
            matches(receipt, encoded(active), 0o600), 'Restore the committed SSH rotation receipt.'
        )

    if policy.pin:
        require(
            active is None or active == policy.pin,
            'Restored SSH identity differs from the signed recovery pin.',
        )
        private = read_file(directory / KEY, 0o600)
        public, fingerprint = derive(private)
        require(
            policy.pin['fingerprint'] == fingerprint,
            'Private host key differs from the signed recovery pin.',
        )
        if active is None and markers:
            target = '.rotation-' + policy.pin['generation']
            require(
                policy.pin['generation'] in markers
                and read_file(directory / target, 0o600)
                in ((policy.pin['generation'] + '\n').encode(), encoded(policy.pin)),
                'Legacy SSH rotation receipt differs.',
            )
        identity = policy.pin
    elif (
        policy.rotation != 'retain'
        and policy.rotation not in consumed
        and policy.rotation not in markers
    ):
        private = generate()
        public, fingerprint = derive(private)
        identity = {'generation': policy.rotation, 'fingerprint': fingerprint}
        if active and active['generation'] != 'retain':
            previous.append(active['generation'])
    else:
        require(
            active or not markers, 'Restore or independently authorize the previous SSH rotation.'
        )
        require(
            policy.rotation == 'retain' or policy.rotation in consumed,
            'Conflicting SSH generation markers require recovery.',
        )
        if KEY in names:
            private = read_file(directory / KEY, 0o600)
            public, fingerprint = derive(private)
            require(
                active is None or active['fingerprint'] == fingerprint,
                'Private host key differs from the committed fingerprint.',
            )
            repair_public(directory, fd, names, public)
            return None
        require(
            not (names - {SCRATCH}),
            'Incomplete SSH host identity. Restore the private key or authorize rotation.',
        )
        private = generate()
        public, fingerprint = derive(private)
        identity = {'generation': 'retain', 'fingerprint': fingerprint}

    record = {'identity': identity, 'previous': previous}
    if current == record:
        repair_public(directory, fd, names, public)
        return None
    require(
        len(encoded(record)) <= MAX_HOST_KEY_RECORD_BYTES,
        'Host-key generation history exceeds the supported size.',
    )
    # The entire candidate reaches stable storage before any active pathname
    # changes. Neither a crash nor a concurrent invocation can select a new one.
    publish(
        fd,
        directory / PENDING,
        encoded({'record': record, 'private': private.decode('ascii')}),
        0o600,
    )
    return record, private, public


def repair_public(directory: Path, fd: int, names: Iterable[str], public: bytes) -> None:
    """Rebuild the public key file if its bytes or mode differ."""
    path = directory / (KEY + '.pub')
    if not matches(path, public, 0o644):
        publish(fd, path, public, 0o644)
    if SCRATCH in names:
        (directory / SCRATCH).unlink(missing_ok=True)
        os.fsync(fd)


def ensure(directory: Path, fd: int, rotation: str, pin: dict) -> None:
    """Complete or resume host key provisioning in the opened state directory."""
    with os.scandir(fd) as entries:
        names = {entry.name for entry in entries}
    current = (
        validate_current(json.loads(read_file(directory / CURRENT, 0o600)))
        if CURRENT in names
        else None
    )
    policy = RotationPolicy(rotation, pin)
    if PENDING in names:
        candidate = resume(directory, names, current, policy)
    else:
        candidate = prepare(directory, fd, names, current, policy)
        if candidate is None:
            return

    record, private, public = candidate
    identity = record['identity']
    files = [(directory / KEY, private, 0o600), (directory / (KEY + '.pub'), public, 0o644)]
    if identity['generation'] != 'retain':
        files.append(
            (directory / ('.rotation-' + identity['generation']), encoded(identity), 0o600)
        )
    files.append((directory / CURRENT, encoded(record), 0o600))
    for path, content, mode in files:
        if not matches(path, content, mode):
            publish(fd, path, content, mode)
    (directory / PENDING).unlink()
    (directory / SCRATCH).unlink(missing_ok=True)
    os.fsync(fd)


def main(policy_path: Path = Path('/usr/share/lanrith/administration.json')) -> None:
    """Prepare or verify the installed SSH host key and resume a pending rotation."""
    require(os.geteuid() == 0, 'Host-key provisioning requires root.')
    policy = json.loads(policy_path.read_text())
    fields = {'schema', 'username', 'host_key_state', 'host_key_rotation', 'serial', 'root_access'}
    require(
        isinstance(policy, dict)
        and policy.get('schema') == 1
        and fields <= set(policy) <= fields | {'host_key_pin'},
        'Invalid administration contract.',
    )
    rotation = policy['host_key_rotation']
    require(
        isinstance(rotation, str) and (rotation == 'retain' or GENERATION.fullmatch(rotation)),
        'Invalid host-key rotation generation.',
    )
    pin = validate_identity(policy['host_key_pin']) if 'host_key_pin' in policy else None
    require(
        pin is None or rotation in ('retain', pin['generation']),
        'Signed host-key policy differs from recovery pin.',
    )
    directory = Path(policy['host_key_state'])
    require(
        Path('/var/lib') in directory.parents and '..' not in directory.parts,
        'Invalid host-key state directory.',
    )
    current = Path('/')
    for component in directory.parts[1:]:
        current /= component
        try:
            info = current.lstat()
        except FileNotFoundError:
            current.mkdir(mode=0o700, exist_ok=True)
            parent = os.open(current.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
            info = current.lstat()
        require(
            stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            'Unsafe host-key state directory.',
        )
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NOATIME)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if stat.S_IMODE(os.fstat(fd).st_mode) != stat.S_IRWXU:
            os.fchmod(fd, 0o700)
        ensure(directory, fd, rotation, pin)
    finally:
        os.close(fd)


if __name__ == '__main__':
    main()
