"""Build-time inputs for the steady-state measured boot and state contract."""

import hashlib
import json
import os
import re
import stat
import subprocess
import tarfile
from contextlib import ExitStack
from pathlib import Path

from lanrith.contracts.boot import pcr
from lanrith.contracts.release import image_contract, release

OPENSSL_OUTPUT_LIMIT = 16 * 1024
STATE_FORMATS_LIMIT = 32 * 1024
MOK_MANAGER = Path('/usr/lib/shim/mmx64.efi.signed')


def enrollment_certificate(certificate: Path) -> bytes:
    """Export just the owner X.509 certificate in the format MokManager reads."""
    data = release.read(certificate, release.MAX_CERTIFICATE_BYTES)
    encoding = 'PEM' if data.startswith(b'-----BEGIN CERTIFICATE-----') else 'DER'
    return subprocess.run(
        ['/usr/bin/openssl', 'x509', '-inform', encoding, '-outform', 'DER'],
        input=data,
        capture_output=True,
        check=True,
        timeout=15,
    ).stdout


def certificate_key(certificate: Path) -> bytes:
    """Check the public part of a TPM signing authority during secret-free admission."""
    public = release.public_key(certificate)
    result = subprocess.run(
        ['/usr/bin/openssl', 'pkey', '-pubin', '-text_pub', '-noout'],
        input=public,
        capture_output=True,
        check=False,
        timeout=15,
    )
    release.require(
        result.returncode == 0
        and 0 < len(result.stdout) <= OPENSSL_OUTPUT_LIMIT
        and re.search(rb'Public-Key: \(2048 bit\)', result.stdout)
        and b'Modulus:' in result.stdout
        and b'Exponent: 65537 ' in result.stdout,
        'PCR signing requires RSA-2048 with exponent 65537.',
    )
    return public


def public_key(key: Path, certificate: Path) -> bytes:
    """Keep signing material outside the image and require a TPM RSA-2048 key."""
    for path in (key, certificate):
        release.require(
            isinstance(path, Path)
            and path.is_absolute()
            and path.resolve() == path
            and path.is_file()
            and not path.is_symlink(),
            'Invalid PCR signing input.',
        )

    info = key.stat()
    release.require(
        (info.st_uid == os.geteuid() or os.geteuid() == 0)
        and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) & 0o077 == 0,
        'PCR private key must be protected by its owner.',
    )

    public = certificate_key(certificate)
    result = subprocess.run(
        ['/usr/bin/openssl', 'pkey', '-in', str(key), '-pubout'],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        timeout=15,
    )
    release.require(
        result.returncode == 0 and result.stdout == public, 'PCR key and certificate differ.'
    )
    return public


def native_formats(base: Path) -> dict | None:
    """Use only an admitted base's unique, bounded root-owned declaration."""
    result = None
    with ExitStack() as files:
        try:
            archive = files.enter_context(tarfile.open(base, 'r|*'))
        except tarfile.ReadError:
            return None

        for item in archive:
            if item.name.removeprefix('./') != 'usr/share/lanrith/state-formats.json':
                continue
            release.require(
                result is None
                and item.isfile()
                and item.uid == item.gid == 0
                and not item.mode & 0o022
                and 0 < item.size <= STATE_FORMATS_LIMIT,
                'Unsafe or duplicate native state declaration.',
            )
            data = archive.extractfile(item).read(item.size + 1)
            release.require(len(data) == item.size, 'Native state declaration is truncated.')
            result = json.loads(data, object_pairs_hook=release.unique)
            release.require(
                isinstance(result, dict)
                and set(result) == {'schema', 'consumers'}
                and type(result['schema']) is int
                and result['schema'] == 1
                and isinstance(result['consumers'], dict)
                and all(not name.startswith('extension_') for name in result['consumers']),
                'Invalid native state declaration.',
            )
            image_contract.validate(
                {
                    'schema': 1,
                    'machine_id': '0' * 32,
                    'state': result['consumers'],
                    'trust': {
                        'generation': 1,
                        'transition': 'steady',
                        'authorities': dict.fromkeys(image_contract.AUTHORITIES),
                    },
                }
            )
    return result['consumers'] if result is not None else None


def contract(
    value: dict,
    base: Path,
    certificate: Path,
    public: bytes | None,
    integrations: dict[str, str],
) -> dict:
    """Pin opaque native state formats to the admitted base until a bridge exists."""
    authority = release.file_record(certificate)['sha256']
    state = native_formats(base)
    if state is None:
        version = 'base:' + release.file_record(base)['sha256']
        state = {'platform': {'writes': version, 'reads': [version]}}

    admin = value.get('administration', {})
    # Assembly installs the provisioning helper and policy together even when
    # the admitted package base predates this reader.
    directory = admin.get('host_key_state', '/var/lib/lanrith/ssh-host-keys')
    receipt_format = (
        image_contract.SSH_V2 + hashlib.sha256(os.fsencode(Path(directory))).hexdigest()
    )
    rotation = admin.get('host_key_rotation', 'retain')
    ssh = {'writes': image_contract.SSH_V1, 'reads': [image_contract.SSH_V1, receipt_format]}
    if 'host_key_credential' not in admin and ('host_key_pin' in admin or rotation != 'retain'):
        ssh.update(writes=receipt_format, **admin.get('host_key_pin', {'generation': rotation}))
    state['ssh_identity'] = ssh

    # The immutable overlay selects the component. Never let a base archive
    # declare a legacy policy implementation compatible on its own.
    state.pop('router_policy', None)
    identity = value.get('identity', {})
    if not identity.get('policy', {}).get('enabled'):
        settings = identity.get('additive', {})
        policy = {
            'writes': image_contract.POLICY_INERT,
            'reads': [image_contract.POLICY_INERT, image_contract.POLICY_HISTORY],
        }
        if settings.get('mode') == 'enforce':
            policy['writes'] = image_contract.POLICY_HISTORY
            policy['previous_image'] = settings.get('migration', {}).get('previous_image')
        state['router_policy'] = policy

    for name, digest in integrations.items():
        release.require(
            re.fullmatch(r'[a-z][a-z0-9_-]{0,53}', name), 'Invalid state consumer identity.'
        )
        version = 'extension:' + digest
        state['extension_' + name] = {'writes': version, 'reads': [version]}

    return image_contract.validate(
        {
            'schema': 1,
            'machine_id': value['hardware']['machine_id'],
            'state': state,
            'trust': {
                'generation': 1,
                'transition': 'steady',
                'authorities': {
                    'manifest': authority,
                    'secure_boot': authority,
                    'verity': authority,
                    'pcr_policy': hashlib.sha256(public).hexdigest() if public else None,
                },
            },
        }
    )


def install(overlay: Path, public: bytes) -> dict:
    """Install the public PCR key in the overlay and return its measured boot policy."""
    policy = pcr.policy(public)
    target = overlay / 'usr/lib/systemd/tpm2-pcr-public-key.pem'
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(public)
    return policy
