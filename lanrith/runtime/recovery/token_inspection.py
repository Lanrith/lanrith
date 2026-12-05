"""Inspect the bound LUKS volume during explicitly authorized offline repair."""

import base64
import ctypes
import errno
import hashlib
import json
import os
import re
import sys
from pathlib import Path

from lanrith.contracts.boot import pcr
from lanrith.contracts.release.release import ReleaseError, canonical, require, unique
from lanrith.runtime.update.update import UUID, command

MAX_LUKS_KEYSLOTS = 32
MAX_DEVICE_PATH_LENGTH = 4096
MAX_TOKEN_JSON_BYTES = 65_536
MAX_TPM_CREDENTIAL_BYTES = 4096
MAX_TOKEN_RESULT_BYTES = 16
MAX_LUKS_SLOT = 31
IDS = tuple(str(i) for i in range(32))
KEY = re.compile(rb'(?:[cbdefghijklnrtuv]{8}-){7}[cbdefghijklnrtuv]{8}')
ZERO = '0' * 64
BARRIER = 'lanrith-state-unlock-closed-v1'
CLOSED = hashlib.sha256(bytes(32) + hashlib.sha256(BARRIER.encode()).digest()).hexdigest()
PCR = Path('/sys/class/tpm/tpm0/pcr-sha256/15')


def kernel_text(path: Path, maximum: int) -> str:
    """Read a bounded ASCII value from a kernel interface."""
    # procfs/sysfs files report synthetic sizes; artifact-file validation is
    # intentionally unsuitable here. The path is fixed by the signed code.
    with path.open('rb') as stream:
        data = stream.read(maximum + 1)
    require(0 < len(data) <= maximum, 'Kernel observation exceeds its bound.')
    return data.decode('ascii').strip()


def pcr15() -> str:
    """Read the current SHA-256 value of PCR 15."""
    value = kernel_text(PCR, 256).lower()
    require(re.fullmatch(r'[0-9a-f]{64}', value), 'Cannot observe SHA-256 PCR 15.')
    return value


def in_initrd() -> None:
    """Verify the initrd environment and that the early unlock window is open."""
    require(
        os.geteuid() == 0 and Path('/etc/initrd-release').is_file(),
        'Measured state enrollment is restricted to the verified initrd.',
    )
    require(pcr15() == ZERO, 'The early TPM unlock window is already closed.')


def _cryptsetup_api() -> tuple:
    library = ctypes.CDLL('libcryptsetup.so.12')
    pointer = ctypes.c_void_p
    library.crypt_init.argtypes = [ctypes.POINTER(pointer), ctypes.c_char_p]
    library.crypt_init.restype = ctypes.c_int
    library.crypt_load.argtypes = [pointer, ctypes.c_char_p, pointer]
    library.crypt_load.restype = ctypes.c_int
    library.crypt_token_external_path.argtypes = []
    library.crypt_token_external_path.restype = ctypes.c_char_p
    library.crypt_token_json_get.argtypes = [pointer, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
    library.crypt_token_json_get.restype = ctypes.c_int
    library.crypt_activate_by_passphrase.argtypes = [
        pointer,
        ctypes.c_char_p,
        ctypes.c_int,
        pointer,
        ctypes.c_size_t,
        ctypes.c_uint32,
    ]
    library.crypt_activate_by_passphrase.restype = ctypes.c_int
    library.crypt_free.argtypes = [pointer]
    library.crypt_free.restype = None
    callback_type = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_char_p, pointer)
    library.crypt_set_log_callback.argtypes = [pointer, callback_type, pointer]
    library.crypt_set_log_callback.restype = None
    return library, pointer, callback_type


def native_probe(
    device: str, identifier: str, *, _parameters: ctypes.c_void_p | None = None
) -> int:
    """Use the stable libcryptsetup API with a NULL mapping name; export no key."""
    require(
        isinstance(identifier, str) and re.fullmatch(r'[0-9]|[12][0-9]|3[01]', identifier),
        'Unexpected state token identifier.',
    )
    require(
        isinstance(device, str)
        and device.startswith('/')
        and '\0' not in device
        and len(device) <= MAX_DEVICE_PATH_LENGTH,
        'Unexpected state device path.',
    )
    library, pointer, callback_type = _cryptsetup_api()
    context = pointer()
    # Keep the callback alive until crypt_free; never forward native metadata
    # or diagnostic buffers to a journal or an evidence consumer.
    discard = callback_type(lambda *_: None)
    require(
        library.crypt_init(ctypes.byref(context), device.encode()) == 0 and context.value,
        'Cannot initialize the native state token probe.',
    )
    try:
        library.crypt_set_log_callback(context, discard, None)
        require(
            library.crypt_load(context, b'LUKS2', None) == 0,
            'Cannot load the native state token probe.',
        )
        encoded = ctypes.c_char_p()
        require(
            library.crypt_token_json_get(context, int(identifier), ctypes.byref(encoded))
            == int(identifier),
            'Native state token is missing.',
        )
        require(
            encoded.value is not None and len(encoded.value) <= MAX_TOKEN_JSON_BYTES,
            'Native state token exceeds its bound.',
        )
        token = json.loads(encoded.value)
        slots = token.get('keyslots')
        require(
            token.get('type') == 'systemd-tpm2'
            and isinstance(slots, list)
            and len(slots) == 1
            and isinstance(slots[0], str)
            and re.fullmatch(r'[0-9]|[12][0-9]|3[01]', slots[0]),
            'Native state token is not bound to one TPM keyslot.',
        )
        directory = library.crypt_token_external_path()
        require(
            directory is not None and directory.startswith(b'/'),
            'Native token plugin path is unavailable.',
        )
        plugin = ctypes.CDLL(
            str(Path(os.fsdecode(directory)) / 'libcryptsetup-token-systemd-tpm2.so')
        )
        plugin.cryptsetup_token_open.argtypes = [
            pointer,
            ctypes.c_int,
            ctypes.POINTER(pointer),
            ctypes.POINTER(ctypes.c_size_t),
            pointer,
        ]
        plugin.cryptsetup_token_open.restype = ctypes.c_int
        plugin.cryptsetup_token_buffer_free.argtypes = [pointer, ctypes.c_size_t]
        plugin.cryptsetup_token_buffer_free.restype = None
        password, length = pointer(), ctypes.c_size_t()
        try:
            # The token framework collapses provider errors into ENOENT. Use
            # its standard external-token ABI to retain the provider's errno.
            # Secret bytes stay in the native allocation: never dereference,
            # decode, print or copy them into a Python object or evidence file.
            code = plugin.cryptsetup_token_open(
                context, int(identifier), ctypes.byref(password), ctypes.byref(length), _parameters
            )
            if code < 0:
                return code
            require(
                password.value and 0 < length.value <= MAX_TPM_CREDENTIAL_BYTES,
                'Native TPM credential has an invalid size.',
            )
            slot = library.crypt_activate_by_passphrase(
                context, None, int(slots[0]), password, length.value, 0
            )
            require(
                slot == int(slots[0]),
                'Native TPM credential does not unlock its declared state keyslot.',
            )
            return slot
        finally:
            if password.value:
                plugin.cryptsetup_token_buffer_free(password, length.value)
    finally:
        library.crypt_free(context)


def token_test(device: str, identifier: str) -> bool:
    """Bound native calls in a child; a missing resource is not a policy rejection."""
    program = (
        'import sys;sys.path.insert(0,sys.argv[1]);'
        'from lanrith.runtime.recovery.token_inspection import native_probe;'
        'print(native_probe(sys.argv[2],sys.argv[3]))'
    )
    result = command(
        [
            sys.executable,
            '-I',
            '-c',
            program,
            str(Path(__file__).resolve().parents[3]),
            device,
            identifier,
        ]
    )
    require(
        len(result) <= MAX_TOKEN_RESULT_BYTES and re.fullmatch(r'-?[0-9]{1,4}\n', result),
        'Native state token probe process failed.',
    )
    code = int(result)
    if 0 <= code <= MAX_LUKS_SLOT:
        return True
    # The external provider preserves errno; the general token framework and
    # CLI collapse policy denial and missing-device errors into shared codes.
    require(
        code == -errno.EPERM,
        'State token probe failed unexpectedly (native errno ' + str(code) + ').',
    )
    return False


def tpm_tokens(luks: dict) -> list:
    """Collect the identifiers of TPM tokens in a LUKS header."""
    # An interrupted, image-bound retirement may leave its exact legacy token
    # with no keyslot. Classification validates that exceptional header first;
    # only live credentials can be probed or selected for opening the volume.
    return sorted(
        identifier
        for identifier, item in luks['tokens'].items()
        if item['type'] == 'systemd-tpm2' and item['keyslots']
    )


def header(device: str) -> dict:
    """Read the LUKS header metadata from the selected device."""
    return json.loads(
        command(['cryptsetup', 'luksDump', '--dump-json-metadata', device]),
        object_pairs_hook=unique,
    )


def volume_id(device: str) -> str:
    """Read and validate the selected LUKS volume UUID."""
    value = command(['cryptsetup', 'luksUUID', device]).strip()
    require(re.fullmatch(UUID, value), 'Encrypted state has an invalid UUID.')
    return value


def inventory(luks: dict) -> dict:
    """Collect the keyslots and tokens present in the LUKS metadata."""
    return {
        field: {i: hashlib.sha256(canonical(obj)).hexdigest() for i, obj in luks[field].items()}
        for field in ('keyslots', 'tokens')
    }


def recovery_slots(luks: dict) -> dict:
    """Identify the recovery keyslots declared by the installed tokens."""
    result = {}
    for identifier, token in luks['tokens'].items():
        if token['type'] == 'systemd-recovery':
            slots = token.get('keyslots')
            require(
                isinstance(slots, list)
                and len(slots) == 1
                and slots[0] in IDS
                and slots[0] in luks['keyslots']
                and slots[0] not in result.values()
                and identifier in IDS,
                'Invalid recovery slot assignment.',
            )
            result[identifier] = slots[0]
    return result


def enrollment_tokens(luks: dict, *, tpm_required: bool, policy: dict | None = None) -> list:
    """Identify admitted LUKS enrollment tokens under the installed TPM policy."""
    entries = luks.get('tokens', {})
    require(
        isinstance(entries, dict) and all(isinstance(item, dict) for item in entries.values()),
        'State encryption token metadata is malformed.',
    )
    tokens = [item.get('type') for item in entries.values()]
    if tpm_required:
        if policy is not None:
            pcr.validate(policy)
        require('systemd-tpm2' in tokens, 'State lacks its required TPM enrollment.')
        require(
            all(
                item.get('tpm2-pcrs') == (policy['direct_pcrs'] if policy else [7])
                for item in entries.values()
                if item.get('type') == 'systemd-tpm2'
            ),
            'State TPM enrollment differs from the selected Secure Boot policy.',
        )
        if policy is not None:
            require(
                isinstance(luks.get('keyslots'), dict)
                and 1 <= len(luks['keyslots']) <= MAX_LUKS_KEYSLOTS,
                'State keyslot inventory is malformed.',
            )
            covered = set()
            for item in entries.values():
                require(
                    item.get('type') in ('systemd-tpm2', 'systemd-recovery')
                    and isinstance(item.get('keyslots'), list)
                    and len(item['keyslots']) == 1
                    and isinstance(item['keyslots'][0], str)
                    and item['keyslots'][0].isdecimal()
                    and item['keyslots'][0] in luks.get('keyslots', {}),
                    'Unexpected state unlock method.',
                )
                slot = item['keyslots'][0]
                require(slot not in covered, 'State unlock tokens share a keyslot.')
                covered.add(slot)
                if item['type'] == 'systemd-recovery':
                    continue
                try:
                    public = base64.b64decode(item.get('tpm2_pubkey', ''), validate=True)
                except (ValueError, TypeError):
                    msg = 'Invalid enrolled TPM policy key.'
                    raise ReleaseError(msg) from None
                require(
                    item.get('tpm2-pcr-bank') == policy['bank']
                    and item.get('tpm2_pubkey_pcrs') == policy['signed_pcrs']
                    and item.get('tpm2_pcrlock', False) is False
                    and item.get('tpm2-pin', False) is False
                    and hashlib.sha256(public).hexdigest() == policy['public_key_sha256'],
                    'State TPM token lacks the complete authorized measured policy.',
                )
            require(
                covered == set(luks.get('keyslots', {})),
                'State contains an unapproved unlock keyslot.',
            )
    return tokens
