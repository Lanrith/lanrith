"""Image-owned SNMP activation, encrypted state, and authenticated polling."""

import os
import pwd
import re
import stat
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

from lanrith.contracts.snmp import credentials
from lanrith.contracts.snmp.credentials import SNMPError
from lanrith.runtime.credentials import activation as credential_runtime
from lanrith.runtime.credentials import systemd_credential
from lanrith.runtime.credentials.activation import Activation, read_json
from lanrith.runtime.network.systemd_service import Service as SystemdService

MAX_DIRECTORY_LENGTH = 256
STATE_DIRECTORY_MODE = 0o750
PRIVATE_FILE_MODE = 0o600
MAX_STATE_FILE_BYTES = 4097
MAX_PERSISTENT_FILES = 32
MAX_PERSISTENT_FILE_BYTES = 1_048_576
MAX_TIMETICKS_DIGITS = 10
MAX_TIMETICKS = 4_294_967_295


ROOT = Path('/var/lib/lanrith/snmp')
POLICY = Path('/etc/lanrith/integrations/snmp-runtime-policy.json')
WORK = Path('/run/lanrith-snmp')
PERSISTENT = Path('/var/lib/snmp')
FILENAME = 'snmpd.conf'


def policy_value(value: dict) -> dict:
    """Validate the compiled SNMP policy and its credential delivery settings."""
    if (
        not isinstance(value, dict)
        or not {'schema', 'server', 'username'}
        <= set(value)
        <= {
            'schema',
            'server',
            'username',
            'state_directory',
            'credential_header',
            'credential_delivery',
        }
        or type(value['schema']) is not int
        or value['schema'] != 1
        or not isinstance(value['username'], str)
        or re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{2,31}', value['username']) is None
    ):
        msg = 'SNMP runtime image policy is unsupported.'
        raise SNMPError(msg, 76)
    credentials.listener_address(value['server'])
    directory = value.get('state_directory', str(ROOT))
    immutable = value.get('credential_delivery') == 'image'
    if (
        ('credential_delivery' in value and not immutable)
        or not isinstance(directory, str)
        or len(directory) > MAX_DIRECTORY_LENGTH
        or re.fullmatch(
            r'/usr/lib/lanrith/credentials/core/[a-z][a-z0-9_-]{0,63}'
            if immutable
            else r'/var/lib/[A-Za-z0-9_./-]+',
            directory,
        )
        is None
        or str(Path(directory)) != directory
        or '..' in Path(directory).parts
        or Path(directory).is_relative_to(PERSISTENT)
    ):
        msg = 'SNMP runtime private state path is unsupported.'
        raise SNMPError(msg, 76)
    header = credentials.validate_header(value.get('credential_header', credentials.HEADER))
    return {**value, 'state_directory': directory, 'credential_header': header}


def load_policy() -> dict:
    """Read the installed SNMP policy from its approved location."""
    try:
        return policy_value(read_json(POLICY.read_bytes()))
    except (OSError, ValueError, TypeError) as error:
        msg = 'SNMP runtime image policy is unavailable or invalid.'
        raise SNMPError(msg, 76) from error


class State(credential_runtime.State):
    """Store and validate the SNMP service credential using the configured management header."""

    Error = SNMPError

    def __init__(
        self, root: Path = ROOT, owner: int = 0, group: int = 0, *, header: str = credentials.HEADER
    ) -> None:
        """Bind SNMP activation state to the configured credential header."""
        super().__init__(root, owner, group)
        self.header = credentials.validate_header(header)

    def validate(self, raw: bytes) -> bytes:
        """Parse and encode the credential using the selected SNMP header."""
        return credentials.configuration(credentials.parse(raw, self.header), self.header)

    @classmethod
    def names(cls, values: list[str]) -> list[str]:
        """Accept only the SNMP credential filename in the activation journal."""
        if super().names(values) != [FILENAME]:
            msg = 'SNMP activation journal contains an unapproved file.'
            raise SNMPError(msg, 70)
        return values


def protected_ancestors(root: Path) -> None:
    """Verify ownership and permissions along the credential directory's parent path."""
    # A protected leaf is insufficient if another account can rename it from
    # a writable parent and substitute a different root-owned credential store.
    for parent in root.parents:
        try:
            info = parent.stat()
        except FileNotFoundError:
            continue
        if info.st_uid != 0 or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o022:
            msg = 'SNMP private state has an unsafe ancestor directory.'
            raise SNMPError(msg)


def private_state(root: Path = ROOT, *, header: str = credentials.HEADER) -> State:
    """Adopt only the exact legacy root-owned layout, without changing values."""
    header = credentials.validate_header(header)
    if root.resolve() != root:
        msg = 'SNMP state directory contains a symlink.'
        raise SNMPError(msg)
    protected_ancestors(root)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    protected_ancestors(root)
    with ExitStack() as stack:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, directory)
        info = os.fstat(directory)
        # The legacy group's numeric ID may differ in the new image. Mode
        # 0600 and root ownership protect the file regardless of that group.
        if info.st_uid != 0 or not (
            stat.S_IMODE(info.st_mode) == STATE_DIRECTORY_MODE
            or (info.st_gid == 0 and stat.S_IMODE(info.st_mode) == stat.S_IRWXU)
        ):
            msg = 'SNMP state directory has unsafe ownership or mode.'
            raise SNMPError(msg)
        try:
            descriptor = os.open(
                FILENAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
            )
        except FileNotFoundError:
            descriptor = None
        if descriptor is not None:
            stream = stack.enter_context(os.fdopen(descriptor, 'rb'))
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != PRIVATE_FILE_MODE
                or info.st_size > MAX_STATE_FILE_BYTES
            ):
                msg = 'SNMP credential file has unsafe metadata.'
                raise SNMPError(msg)
            if info.st_gid != 0:
                credentials.parse(stream.read(4098), header)
                os.fchown(stream.fileno(), 0, 0)
                os.fsync(stream.fileno())
        info = os.fstat(directory)
        if info.st_gid != 0 or stat.S_IMODE(info.st_mode) != stat.S_IRWXU:
            os.fchown(directory, 0, 0)
            os.fchmod(directory, 0o700)
            os.fsync(directory)
    return State(root, header=header)


def persistent_directory() -> None:
    """Check the persistent SNMP engine directory before using its state."""
    # Keep Net-SNMP's USM engine identity and monotonic boot counter. Credential
    # rollback must never restore a snapshot of this daemon-owned directory.
    if PERSISTENT.resolve() != PERSISTENT:
        msg = 'SNMP persistent engine directory contains a symlink.'
        raise SNMPError(msg)
    PERSISTENT.mkdir(mode=0o700, parents=True, exist_ok=True)
    with ExitStack() as stack:
        descriptor = os.open(PERSISTENT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, descriptor)
        directory = os.fstat(descriptor)
        if stat.S_IMODE(directory.st_mode) not in {0o700, 0o750, 0o755}:
            msg = 'SNMP persistent engine directory has unsafe permissions.'
            raise SNMPError(msg)
        account = pwd.getpwnam('Debian-snmp')
        files = []
        for path in PERSISTENT.glob('snmpd*.conf'):
            if (
                not re.fullmatch(r'snmpd(?:\.[0-9]{1,2})?\.conf', path.name)
                or len(files) >= MAX_PERSISTENT_FILES
            ):
                msg = 'SNMP persistent engine configuration contains unsupported files.'
                raise SNMPError(msg)
            file = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            stack.callback(os.close, file)
            info = os.fstat(file)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid not in {0, directory.st_uid, account.pw_uid}
                or stat.S_IMODE(info.st_mode) != PRIVATE_FILE_MODE
                or info.st_size > MAX_PERSISTENT_FILE_BYTES
            ):
                msg = 'SNMP persistent engine file has unsafe metadata.'
                raise SNMPError(msg)
            files.append((file, info))
        # Validate every file before changing any ownership. Never replace
        # engine data or decrement the boot counter during credential rollback.
        for file, info in files:
            if (info.st_uid, info.st_gid) != (account.pw_uid, account.pw_gid):
                os.fchown(file, account.pw_uid, account.pw_gid)
                os.fsync(file)
        os.fchown(descriptor, account.pw_uid, account.pw_gid)
        os.fchmod(descriptor, 0o700)
        os.fsync(descriptor)


class Service(SystemdService):
    """Activate the SNMP configuration and verify the daemon and its listeners."""

    def __init__(self, policy: dict) -> None:
        """Configure supervision for the installed snmpd unit."""
        super().__init__('snmpd.service', SNMPError, start_timeout=85)
        self.policy = policy

    def socket_inventory(self) -> list:
        """Inspect IPv6 and IPv4 UDP listeners for the managed SNMP service."""
        result = []
        for family in ('6', '4'):
            inspection = self.run(
                ['/usr/bin/ss', '-H', '-lun' + family, 'sport = :161'], 10, capture=True
            )
            if inspection.returncode:
                msg = 'SNMP socket inventory could not be inspected.'
                raise SNMPError(msg, 69)
            result.append(inspection.stdout)
        return result

    def probe(self, value: bytes) -> bool:
        """Probe the running service with the selected SNMP credentials."""
        config = credentials.parse(value, self.policy.get('credential_header', credentials.HEADER))
        State(WORK).directory(WORK, create=True)
        with tempfile.TemporaryDirectory(prefix='.acceptance.', dir=WORK) as temporary:
            path = Path(temporary) / 'snmp.conf'
            path.write_text(
                'defSecurityLevel authPriv\n'
                f'defSecurityName {config["username"]}\n'
                f'defAuthType {config["auth_protocol"]}\n'
                f'defPrivType {config["priv_protocol"]}\n'
                f'defAuthPassphrase "{config["auth_password"]}"\n'
                f'defPrivPassphrase "{config["priv_password"]}"\n'
            )
            path.chmod(0o600)
            result = self.run(
                [
                    '/usr/bin/snmpget',
                    '-v3',
                    '-r1',
                    '-t1',
                    '-Oqvt',
                    f'udp6:[{self.policy["server"]}]:161',
                    '.1.3.6.1.2.1.1.3.0',
                ],
                10,
                capture=True,
                env={
                    'PATH': '/usr/bin:/bin',
                    'MIBS': '',
                    'SNMPCONFPATH': temporary,
                    'SNMP_PERSISTENT_DIR': temporary,
                },
            )
            value = result.stdout.strip()
            return (
                result.returncode == 0
                and len(value) <= MAX_TIMETICKS_DIGITS
                and value.isdigit()
                and int(value) <= MAX_TIMETICKS
            )

    def preflight(self, values: dict[str, bytes | None]) -> None:
        """Check the proposed credential before changing persistent SNMP state."""
        value = credentials.parse(
            values[FILENAME], self.policy.get('credential_header', credentials.HEADER)
        )
        if value['username'] != self.policy['username']:
            msg = 'SNMP request does not match the image-authorized user.'
            raise SNMPError(msg)
        if not os.access('/usr/bin/snmpget', os.X_OK):
            msg = 'The image lacks the required SNMP acceptance client.'
            raise SNMPError(msg, 76)

    def verify(self, values: dict[str, bytes | None]) -> bool:
        """Verify the selected credentials against the service state and actual listeners."""
        try:
            status = self.status()
            ipv6, ipv4 = self.socket_inventory()
            if values[FILENAME] is None:
                return (
                    status['ActiveState'] in {'inactive', 'failed'}
                    and status['MainPID'] == '0'
                    and status['SubState'] in {'dead', 'failed'}
                    and not ipv6.strip()
                    and not ipv4.strip()
                )
            if (
                status['ActiveState'] != 'active'
                or status['SubState'] != 'running'
                or status['MainPID'] == '0'
            ):
                return False
            credentials.listeners(ipv6, ipv4, self.policy['server'])
            return self.probe(values[FILENAME])
        except (OSError, subprocess.SubprocessError, SNMPError):
            return False

    def rollback_values(self, values: dict[str, bytes | None]) -> dict:
        """Select rollback credentials that can restore the verified service state."""
        status = self.status()
        if (
            status['ActiveState'] in {'inactive', 'failed'}
            and status['MainPID'] == '0'
            and status['SubState'] in {'dead', 'failed'}
        ):
            return values
        if self.verify(values):
            return values
        msg = 'SNMP has no verified rollback credentials; the running daemon was preserved.'
        raise SNMPError(msg, 70)


def apply(policy: dict, request: dict) -> dict | None:
    """Apply the requested SNMP credential change through the activation transaction."""
    if policy.get('credential_delivery') == 'image':
        msg = 'SNMP credentials change only through a new image.'
        raise SNMPError(msg)
    header = policy.get('credential_header', credentials.HEADER)
    value = credentials.configuration(request, header)
    if request['username'] != policy['username']:
        msg = 'SNMP request does not match the image-authorized user.'
        raise SNMPError(msg)
    state = private_state(Path(policy.get('state_directory', ROOT)), header=header)
    service = Service(policy)
    return Activation(state, service, service.preflight).apply({FILENAME: value})


def prepare(policy: dict) -> bool | None:
    """ExecCondition: recover before start, or skip the unit when unprovisioned."""
    header = policy.get('credential_header', credentials.HEADER)
    if policy.get('credential_delivery') == 'image':
        path = Path(policy['state_directory']) / FILENAME
        if path.resolve() != path:
            msg = 'Image SNMP credential contains a link.'
            raise SNMPError(msg)
        value = systemd_credential.read(path, 4097, 0)
        if credentials.parse(value, header)['username'] != policy['username']:
            msg = 'SNMP credentials do not match the image-authorized user.'
            raise SNMPError(msg)
        persistent_directory()
        return True
    state = private_state(Path(policy.get('state_directory', ROOT)), header=header)
    with ExitStack() as stack:
        owned = True
        try:
            stack.enter_context(state.lock())
        except SNMPError as error:
            if error.code != os.EX_TEMPFAIL:
                raise
            owned = False
            data = state.metadata()
            if data is not None and data['phase'] in {'writing', 'restoring'}:
                msg = 'SNMP activation is between credential sets.'
                raise SNMPError(msg, 75) from error
        if owned:
            Activation(state, None, None).recover(boot=True)
        value = state.values([FILENAME])[FILENAME]
        if value is None:
            return False
        if credentials.parse(value, header)['username'] != policy['username']:
            msg = 'SNMP credentials do not match the image-authorized user.'
            raise SNMPError(msg)
        persistent_directory()
        return True
