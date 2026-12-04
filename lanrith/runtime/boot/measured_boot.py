"""Inspect authenticated UKI PCR sections without executing or extracting code."""

import base64
import hashlib
import hmac
import itertools
import json
import os
import re
import stat
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import BinaryIO

from lanrith.contracts.release.release import ReleaseError, file_record, require, unique

DOS_HEADER_BYTES = 64
PE_HEADER_BYTES = 24
SECTION_HEADER_BYTES = 40
PE_MACHINE_AMD64 = 0x8664
MAX_PE_SECTIONS = 96
MIN_OPTIONAL_HEADER_BYTES = 112
MAX_OPTIONAL_HEADER_BYTES = 4096
MAX_SECTION_BYTES = 262_144
MAX_PCR_SIGNATURES = 16
MAX_ENCODED_SIGNATURE_LENGTH = 4096
MAX_SIGNATURE_BYTES = 2048
PE32_PLUS_MAGIC = 0x20B


# systemd's UnifiedSection enum defines PCR 11 ordering, independent of PE table order.
MEASURED_SECTIONS = (
    b'.linux',
    b'.osrel',
    b'.cmdline',
    b'.initrd',
    b'.ucode',
    b'.splash',
    b'.dtb',
    b'.uname',
    b'.sbat',
    b'.pcrpkey',
)
OTHER_SECTIONS = {b'.text', b'.rodata', b'.data', b'.reloc', b'.sdmagic', b'.pcrsig'}


def sections(path: Path) -> dict:
    """Read the selected UKI sections after validating their PE table entries."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        size = os.fstat(stream.fileno()).st_size
        dos = stream.read(DOS_HEADER_BYTES)
        require(len(dos) == DOS_HEADER_BYTES and dos[:2] == b'MZ', 'UKI lacks its PE header.')
        offset = struct.unpack_from('<I', dos, 60)[0]
        require(
            DOS_HEADER_BYTES <= offset <= min(size - PE_HEADER_BYTES, 1024 * 1024),
            'UKI PE header offset is invalid.',
        )
        stream.seek(offset)
        header = stream.read(PE_HEADER_BYTES)
        require(
            len(header) == PE_HEADER_BYTES and header[:4] == b'PE\0\0', 'UKI PE header is invalid.'
        )
        machine, count = struct.unpack_from('<HH', header, 4)
        optional = struct.unpack_from('<H', header, 20)[0]
        require(
            machine == PE_MACHINE_AMD64
            and 1 <= count <= MAX_PE_SECTIONS
            and MIN_OPTIONAL_HEADER_BYTES <= optional <= MAX_OPTIONAL_HEADER_BYTES
            and offset + PE_HEADER_BYTES + optional + count * SECTION_HEADER_BYTES <= size,
            'Unsupported UKI PE layout.',
        )
        stream.seek(offset + PE_HEADER_BYTES + optional)
        table = stream.read(count * SECTION_HEADER_BYTES)
        result = {}
        for index in range(count):
            entry = table[index * 40 : (index + 1) * 40]
            name = entry[:8].rstrip(b'\0')
            if name not in (b'.pcrsig', b'.pcrpkey'):
                continue
            require(name not in result, 'UKI contains duplicate measured-policy sections.')
            virtual_size, _, raw_size, raw_offset = struct.unpack_from('<IIII', entry, 8)
            require(
                0 < virtual_size <= raw_size <= MAX_SECTION_BYTES
                and raw_offset >= offset + PE_HEADER_BYTES + optional + count * SECTION_HEADER_BYTES
                and raw_offset + raw_size <= size,
                'UKI measured-policy section is out of bounds.',
            )
            stream.seek(raw_offset)
            result[name] = stream.read(virtual_size).rstrip(b'\0')
        require(
            set(result) == {b'.pcrsig', b'.pcrpkey'},
            'UKI lacks its required measured-policy sections.',
        )
        return result


def inspect_signature(path: Path, policy: dict) -> dict:
    """Check the signature and authority only; this does not bind UKI contents."""
    value = sections(path)
    public = value[b'.pcrpkey']
    require(
        hashlib.sha256(public).hexdigest() == policy['public_key_sha256'],
        'UKI PCR policy authority differs from installed trust.',
    )
    signatures = json.loads(value[b'.pcrsig'], object_pairs_hook=unique)
    require(
        isinstance(signatures, dict)
        and set(signatures) == {'sha256'}
        and isinstance(signatures['sha256'], list)
        and 1 <= len(signatures['sha256']) <= MAX_PCR_SIGNATURES,
        'UKI PCR signature banks differ.',
    )
    # systemd-measure fingerprints the DER PKCS#1 RSA key, rather than the
    # SubjectPublicKeyInfo envelope produced by `openssl pkey -outform DER`.
    result = subprocess.run(
        ['/usr/bin/openssl', 'rsa', '-pubin', '-RSAPublicKey_out', '-outform', 'DER'],
        check=False,
        input=public,
        capture_output=True,
        timeout=15,
    )
    require(result.returncode == 0 and result.stdout, 'UKI PCR policy public key is invalid.')
    fingerprint = hashlib.sha256(result.stdout).hexdigest()
    with tempfile.TemporaryDirectory(prefix='lanrith-pcr-verify.') as temporary:
        root = Path(temporary)
        (root / 'public.pem').write_bytes(public)
        for entry in signatures['sha256']:
            require(
                isinstance(entry, dict)
                and set(entry) == {'pcrs', 'pkfp', 'pol', 'sig'}
                and entry['pcrs'] == policy['signed_pcrs']
                and entry['pkfp'] == fingerprint
                and isinstance(entry['pol'], str)
                and re.fullmatch(r'[0-9a-f]{64}', entry['pol'])
                and isinstance(entry['sig'], str)
                and len(entry['sig']) <= MAX_ENCODED_SIGNATURE_LENGTH,
                'UKI PCR signature coverage or authority differs.',
            )
            try:
                signature = base64.b64decode(entry['sig'], validate=True)
            except (ValueError, TypeError):
                msg = 'UKI PCR signature is malformed.'
                raise ReleaseError(msg) from None
            require(0 < len(signature) <= MAX_SIGNATURE_BYTES, 'UKI PCR signature size differs.')
            (root / 'signature').write_bytes(signature)
            (root / 'policy').write_bytes(bytes.fromhex(entry['pol']))
            result = subprocess.run(
                [
                    '/usr/bin/openssl',
                    'dgst',
                    '-sha256',
                    '-verify',
                    str(root / 'public.pem'),
                    '-signature',
                    str(root / 'signature'),
                    str(root / 'policy'),
                ],
                check=False,
                capture_output=True,
                timeout=15,
            )
            require(result.returncode == 0, 'UKI measured-policy signature is invalid.')
    return {
        'bank': 'sha256',
        'signed_pcrs': policy['signed_pcrs'],
        'public_key_sha256': policy['public_key_sha256'],
        'signatures': len(signatures['sha256']),
        'early_boot_only': False,
        'content_matches': False,
        'authorized_to_unlock': False,
    }


def measured_layout(stream: BinaryIO) -> list:
    """Return validated content extents in systemd-stub measurement order."""
    before = os.fstat(stream.fileno())
    require(
        stat.S_ISREG(before.st_mode)
        and before.st_nlink == 1
        and DOS_HEADER_BYTES <= before.st_size <= 1024**3,
        'Unsafe measured UKI.',
    )
    dos = stream.read(DOS_HEADER_BYTES)
    require(len(dos) == DOS_HEADER_BYTES and dos[:2] == b'MZ', 'UKI lacks its PE header.')
    offset = struct.unpack_from('<I', dos, 60)[0]
    require(
        DOS_HEADER_BYTES <= offset <= min(before.st_size - PE_HEADER_BYTES, 1024 * 1024),
        'UKI PE header offset is invalid.',
    )
    stream.seek(offset)
    header = stream.read(PE_HEADER_BYTES)
    require(len(header) == PE_HEADER_BYTES and header[:4] == b'PE\0\0', 'UKI PE header is invalid.')
    machine, count = struct.unpack_from('<HH', header, 4)
    optional = struct.unpack_from('<H', header, 20)[0]
    table_end = offset + PE_HEADER_BYTES + optional + count * SECTION_HEADER_BYTES
    require(
        machine == PE_MACHINE_AMD64
        and 1 <= count <= MAX_PE_SECTIONS
        and MIN_OPTIONAL_HEADER_BYTES <= optional <= MAX_OPTIONAL_HEADER_BYTES
        and table_end <= before.st_size,
        'Unsupported UKI PE layout.',
    )
    stream.seek(offset + PE_HEADER_BYTES)
    options = stream.read(optional)
    require(
        len(options) == optional and struct.unpack_from('<H', options, 0)[0] == PE32_PLUS_MAGIC,
        'Unsupported UKI PE format.',
    )
    alignment = struct.unpack_from('<I', options, 32)[0]
    image_size = struct.unpack_from('<I', options, 56)[0]
    require(
        alignment and not alignment & (alignment - 1) and image_size > 0,
        'Invalid UKI virtual image geometry.',
    )
    stream.seek(offset + PE_HEADER_BYTES + optional)
    table = stream.read(count * SECTION_HEADER_BYTES)
    require(len(table) == count * SECTION_HEADER_BYTES, 'UKI section table is truncated.')
    found, extents, virtual_extents = {}, [], []
    for index in range(count):
        entry = table[index * 40 : (index + 1) * 40]
        name = entry[:8].rstrip(b'\0')
        size, address, raw_size, start = struct.unpack_from('<IIII', entry, 8)
        require(
            (name in MEASURED_SECTIONS or name in OTHER_SECTIONS) and name not in found,
            'Unsupported or duplicate UKI section.',
        )
        require(
            0 < size <= raw_size
            and start >= table_end
            and start + raw_size <= before.st_size
            and address > 0
            and address % alignment == 0
            and address + max(size, raw_size) <= image_size,
            'Invalid UKI section bounds.',
        )
        found[name] = (start, size)
        extents.append((start, start + raw_size))
        virtual_extents.append((address, address + max(size, raw_size)))
    extents.sort()
    virtual_extents.sort()
    require(
        all(a[1] <= b[0] for a, b in itertools.pairwise(extents))
        and all(a[1] <= b[0] for a, b in itertools.pairwise(virtual_extents))
        and {b'.linux', b'.initrd', b'.pcrpkey', b'.pcrsig'} <= set(found),
        'UKI section layout is incomplete or overlapping.',
    )
    measured = [(name, *found[name]) for name in MEASURED_SECTIONS if name in found]
    require(
        sum(size for _, _, size in measured) <= 512 * 1024 * 1024,
        'UKI measured sections exceed their bound.',
    )
    return measured


def check_measurement_budget(path: Path) -> None:
    """Reject an unsupported predecessor before changing the boot selection."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        measured_layout(stream)


def initrd_policy_digest(path: Path) -> str | None:
    """Stream PE virtual section bytes using systemd-measure's SHA-256 PCR 11 rules."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        pcr = bytes(32)
        for name, start, size in measured_layout(stream):
            pcr = hashlib.sha256(pcr + hashlib.sha256(name + b'\0').digest()).digest()
            section = hashlib.sha256()
            stream.seek(start)
            remaining = size
            while remaining:
                block = stream.read(min(1024 * 1024, remaining))
                require(block, 'UKI measured section is truncated.')
                section.update(block)
                remaining -= len(block)
            pcr = hashlib.sha256(pcr + section.digest()).digest()
        after = os.fstat(stream.fileno())
        require(
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            'UKI changed during measured-content inspection.',
        )
        pcr = hashlib.sha256(pcr + hashlib.sha256(b'enter-initrd').digest()).digest()
        # TPM2_PolicyPCR with SHA-256, PCR 11, three-byte PCR selection.
        selection = bytes.fromhex('00000001000b03000800')
        composite = hashlib.sha256(pcr).digest()
        return hashlib.sha256(
            bytes(32) + bytes.fromhex('0000017f') + selection + composite
        ).hexdigest()


def verify(path: Path, policy: dict) -> dict:
    """Check a signed policy against the UKI's calculated initrd measurement."""
    require(
        isinstance(policy, dict) and policy.get('signed_pcrs') == [11],
        'Only the PCR 11 initrd policy can be verified.',
    )
    before = file_record(path)
    observation = inspect_signature(path, policy)
    expected = initrd_policy_digest(path)
    signatures = json.loads(sections(path)[b'.pcrsig'], object_pairs_hook=unique)['sha256']
    require(
        any(hmac.compare_digest(entry['pol'], expected) for entry in signatures),
        'UKI initrd measurement is not covered by its signed PCR policy.',
    )
    require(file_record(path) == before, 'UKI changed during measured-policy verification.')
    return {**observation, 'content_matches': True}
