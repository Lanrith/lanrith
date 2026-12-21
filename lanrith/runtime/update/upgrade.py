"""Prepare one signed release as the SSH operator, never as the image executor."""

import argparse
import fcntl
import getpass
import hashlib
import os
import pwd
import shutil
import stat
import sys
import tempfile
import warnings
from collections.abc import Callable
from contextlib import nullcontext
from pathlib import Path
from typing import BinaryIO

from lanrith.contracts.release import archive, image_contract, release
from lanrith.contracts.release.release import ReleaseError, require
from lanrith.runtime.factory import payload
from lanrith.runtime.update import update

BUNDLES = ('update.tar.gz.age', 'update.tar.gz', 'update.lanrith')
AGE_HEADER = b'age-encryption.org/v1\n'
MAX_PASSWORD = 1024
RESERVE = 64 * 1024 * 1024
METADATA = {
    'release.json': release.MAX_MANIFEST_BYTES,
    'release.json.sig': release.MAX_SIGNATURE_BYTES,
}


def _password(*, pipe: bool) -> str:
    if pipe:
        require(not sys.stdin.isatty(), 'Use a private pipe for --passphrase-stdin.')
        raw = sys.stdin.buffer.readline(MAX_PASSWORD + 2).removesuffix(b'\n')
        require(raw and len(raw) <= MAX_PASSWORD, 'Invalid release passphrase input.')
        return raw.decode('ascii')

    require(sys.stdin.isatty(), 'Use a terminal or --passphrase-stdin to unlock the update.')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try:
            return getpass.getpass('Release passphrase: ')
        except getpass.GetPassWarning as error:
            msg = 'Could not disable terminal echo.'
            raise ReleaseError(msg) from error


def _select(directory: Path) -> Path:
    choices = [directory / name for name in BUNDLES if os.path.lexists(directory / name)]
    require(choices, f'Upload one complete update to {directory} first.')
    require(len(choices) == 1, 'Multiple updates found. Leave only the intended update.')
    return choices[0]


def _check_candidate(installed: dict, manifest: dict, directory: Path) -> None:
    require(manifest['architecture'] == 'x86-64', 'Update architecture differs.')
    require('image_contract' in manifest, 'Missing signed state contract.')
    contract = manifest['image_contract']
    image_contract.compatible(installed['image_contract'], contract)
    require(image_contract.local_recovery(contract), 'Update requires a fixed predecessor.')

    limits = installed['payload_limits']
    sizes = [item['size'] for item in manifest['artifacts']]
    require(
        all(item['size'] <= limits[item['role']] for item in manifest['artifacts']),
        'Update exceeds installed payload limits.',
    )
    require(
        shutil.disk_usage(directory).free >= 2 * sum(sizes) + RESERVE,
        'Insufficient space to unpack and admit this update.',
    )


def _extract(source: BinaryIO, root: Path, installed: dict) -> dict:
    certificate = Path(installed['certificate'])
    policy = release.ReleasePolicy(
        'update', installed['update_image_id'], minimum_sequence=installed['deployment_sequence']
    )
    sizes = {}

    def admit(name: str, size: int) -> None:
        if name in METADATA:
            require(0 < size <= METADATA[name], 'Oversized update metadata.')
            return

        if not sizes:
            # Lanrith writes both signed metadata files before the first payload.
            require(
                all((root / key).is_file() for key in METADATA), 'Missing leading update metadata.'
            )
            manifest = release.authenticated_manifest(
                release.read(root / 'release.json', release.MAX_MANIFEST_BYTES),
                release.read(root / 'release.json.sig', release.MAX_SIGNATURE_BYTES),
                certificate,
                policy=policy,
            )
            _check_candidate(installed, manifest, root)
            sizes.update({item['name']: item['size'] for item in manifest['artifacts']})
        require(sizes.get(name) == size, 'Unexpected update member or size.')

    limits = installed['payload_limits']
    archive.extract(
        source,
        root,
        limits=archive.ArchiveLimits(
            entries=len(METADATA) + len(release.ROLES['update']),
            maximum_size=sum(limits.values()) + sum(METADATA.values()),
            maximum_file=max(*limits.values(), *METADATA.values()),
            admit_file=admit,
        ),
    )
    for member in root.iterdir():
        member.chmod(0o600)
    return release.verify(root, certificate, policy=policy)


def _unchanged(before: os.stat_result, after: os.stat_result) -> bool:
    return (
        os.path.samestat(before, after)
        and before.st_size == after.st_size
        and before.st_mtime_ns == after.st_mtime_ns
        and before.st_ctime_ns == after.st_ctime_ns
    )


def _prepare(
    bundle: Path, root: Path, installed: dict, *, pipe: bool
) -> tuple[dict, os.stat_result]:
    descriptor = os.open(bundle, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(descriptor)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1
            and info.st_uid == os.geteuid()
            and 0 < info.st_size <= sum(installed['payload_limits'].values()) + RESERVE,
            'Unsafe, empty or oversized update file.',
        )
        header = stream.peek(len(AGE_HEADER))
        encrypted = header.startswith(AGE_HEADER)
        require(encrypted or header.startswith(b'\x1f\x8b'), 'Unrecognized update file.')
        require(encrypted or not pipe, 'Passphrase supplied for an unencrypted update.')
        require(bundle.name != 'update.tar.gz.age' or encrypted, 'Expected a protected update.')
        compressed = (
            payload.decrypted(stream, _password(pipe=pipe)) if encrypted else nullcontext(stream)
        )
        with compressed as source:
            require(
                not encrypted or source.peek(2).startswith(b'\x1f\x8b'),
                'Unable to unlock the update. Check the release passphrase and file integrity.',
            )
            manifest = _extract(source, root, installed)
        require(_unchanged(info, os.fstat(descriptor)), 'Update changed during verification.')
    return manifest, info


def _confirm() -> bool:
    require(sys.stdin.isatty(), 'Confirmation requires a terminal. Use --yes to approve a reboot.')
    sys.stderr.write('Install this update and reboot the router? [y/N] ')
    sys.stderr.flush()
    return sys.stdin.readline().strip().lower() in ('y', 'yes')


def _submit(root: Path, digest: str, manifest: dict, send: Callable) -> None:
    # The executor opens only a direct child named for the authenticated manifest.
    target = root.parent / digest
    require(
        not os.path.lexists(target),
        f'Upload already exists at {target}. Check lanrith-image status.',
    )
    before = root.stat()
    root.rename(target)
    try:
        sys.stdout.write('Requesting final checks, staging and reboot. SSH may disconnect.\n')
        sys.stdout.flush()
        try:
            result = send({'schema': 1, 'action': 'trigger', 'digest': digest})
        except OSError as error:
            msg = 'Upgrade result unknown. Check lanrith-image status before retrying.'
            raise ReleaseError(msg) from error
        require(
            result['phase'] == 'rebooting'
            and result['digest'] == digest
            and result['candidate']['deployment_sequence'] == manifest['deployment_sequence'],
            'Unexpected executor response. Check lanrith-image status before retrying.',
        )
    finally:
        if os.path.samestat(before, target.lstat()):
            shutil.rmtree(target)


def run(installed: dict, args: argparse.Namespace, send: Callable) -> None:
    """Inspect or submit a single upload using only the existing operator socket."""
    directory = update.upload_directory(installed)
    info = directory.lstat()
    require(
        stat.S_ISDIR(info.st_mode)
        and stat.S_IMODE(info.st_mode) == stat.S_IRWXU
        and info.st_uid == os.geteuid() == pwd.getpwnam(installed['operator']).pw_uid,
        'Run this command as the configured image operator in a private upload directory.',
    )
    lock = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            msg = 'Another update is already being prepared.'
            raise ReleaseError(msg) from error

        bundle = _select(directory)
        with tempfile.TemporaryDirectory(dir=directory, prefix='.prepare-') as temporary:
            root = Path(temporary)
            manifest, uploaded = _prepare(bundle, root, installed, pipe=args.passphrase_stdin)
            raw = release.read(root / 'release.json', release.MAX_MANIFEST_BYTES)
            require(
                release.document(raw) == manifest, 'Update identity changed after verification.'
            )
            digest = hashlib.sha256(raw).hexdigest()
            sys.stdout.write(
                f'Verified {manifest["image_id"]}\n'
                f'Current deployment {installed["deployment_sequence"]} '
                f'(Lanrith {installed["platform_version"]})\n'
                f'Update deployment {manifest["deployment_sequence"]} '
                f'(Lanrith {manifest["platform_version"]})\n'
                f'Manifest SHA-256 {digest}\n'
            )
            sys.stdout.flush()
            if args.action == 'inspect':
                return
            status = send({'schema': 1, 'action': 'status'})
            require(
                status['accepted'] == image_contract.installed_identity(installed)
                and (status['operation'] or {}).get('phase') not in ('staging', 'rebooting'),
                'The running image must be accepted with no pending operation.',
            )
            if not args.yes and not _confirm():
                sys.stdout.write('Upgrade cancelled. No reboot requested.\n')
                return

            _submit(root, digest, manifest, send)
            if _unchanged(uploaded, bundle.lstat()):
                bundle.unlink()
            sys.stdout.write('Reboot requested. Check lanrith-image status after reconnecting.\n')
    finally:
        os.close(lock)
