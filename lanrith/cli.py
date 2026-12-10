"""Build and verify a router image from declared network intent."""

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from contextlib import ExitStack
from pathlib import Path

from lanrith.build import assembly as build
from lanrith.build.media import distribution
from lanrith.build.owner_inputs import validate_owner
from lanrith.build.qualification import admission
from lanrith.build.release import trust
from lanrith.build.release.signing import SIGNING_TMPFS, sign
from lanrith.compiler import render as config
from lanrith.contracts.release import release


def _add_image_arguments(image: argparse.ArgumentParser) -> None:
    image.add_argument('configuration', type=Path)
    image.add_argument('--base', type=Path, required=True)
    image.add_argument('--initrd-base', type=Path, required=True)
    image.add_argument('--workspace', type=Path, required=True)
    image.add_argument('--output', type=Path, required=True)
    protection = image.add_mutually_exclusive_group()
    protection.add_argument(
        '--protect', action='store_true', help='Prompt privately for a release passphrase'
    )
    protection.add_argument(
        '--release-passphrase-file', type=Path, help='Private release passphrase file'
    )
    image.add_argument('--platform-lock', type=Path)
    image.add_argument('--platform-bundle', type=Path)
    image.add_argument('--version', required=True)
    image.add_argument('--sequence', type=int, required=True)
    image.add_argument('--certificate', type=Path)
    image.add_argument('--key', type=Path)
    image.add_argument('--serial-passphrase-hash', type=Path)
    image.add_argument(
        '--recovery-passphrase-hash',
        type=Path,
        help='Protected scrypt hash for the fixed-command initrd recovery console',
    )
    image.add_argument('--pcr-key', type=Path, help='Persistent RSA-2048 PCR policy signing key')
    image.add_argument(
        '--pcr-certificate', type=Path, help='Certificate for the PCR policy signing key'
    )
    image.add_argument(
        '--fallback-release',
        type=Path,
        help='Signed accepted prior release to bind for authenticated fallback',
    )
    image.add_argument('--fallback-disk-by-id', help='Whole-disk by-id path for the prior release')
    image.add_argument(
        '--fallback-esp-uuid', help='Partition UUID of the boot ESP containing the prior release'
    )
    image.add_argument('--qualification', action='store_true')


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    owner = commands.add_parser('validate-owner')
    owner.add_argument('--owner', required=True, type=Path)
    validate = commands.add_parser('validate')
    validate.add_argument('configuration', type=Path)
    render = commands.add_parser('render')
    render.add_argument('configuration', type=Path)
    render.add_argument('--output', type=Path, required=True)
    verify = commands.add_parser('verify')
    verify.add_argument('directory', type=Path)
    verify.add_argument('--certificate', type=Path, required=True)
    verify.add_argument('--image-id', default='lanrith')
    verify.add_argument('--purpose', choices=('update', 'factory'), default='update')
    verify.add_argument('--minimum-sequence', type=int, default=0)
    sign_command = commands.add_parser('sign')
    sign_command.add_argument('directory', type=Path)
    sign_command.add_argument('--key', type=Path, required=True)
    platform = commands.add_parser('verify-platform')
    platform.add_argument('directory', type=Path)
    platform.add_argument('--lock', type=Path, required=True)
    image = commands.add_parser('build')
    _add_image_arguments(image)
    for command in (validate, render, image):
        command.add_argument(
            '--hardware-facts', type=Path, help='Private JSON snapshot of verified target hardware'
        )
        command.add_argument(
            '--hardware-facts-sha256', help='Reviewed SHA-256 of the hardware snapshot'
        )
        command.add_argument(
            '--translation-allocations',
            type=Path,
            help='Reviewed NAT64 reservation history or legacy IPv6 to IPv4 migration map',
        )
        command.add_argument(
            '--translation-allocations-sha256',
            help='Reviewed SHA-256 of the retained source identity map',
        )
    image.add_argument(
        '--integration-lock',
        type=Path,
        help='Reviewed private mapping of extension IDs to canonical directories and manifest '
        'digests',
    )
    return parser


def _configuration_inputs(args: argparse.Namespace) -> tuple[dict | None, dict | None]:
    target_facts = None
    retained_allocations = None
    if args.command in ('validate', 'render', 'build'):
        release.require(
            (args.hardware_facts is None) == (args.hardware_facts_sha256 is None),
            'Hardware facts require an explicit reviewed digest.',
        )
        if args.hardware_facts is not None:
            raw = release.read(args.hardware_facts, 1024 * 1024)
            release.require(
                hashlib.sha256(raw).hexdigest() == args.hardware_facts_sha256,
                'Hardware facts differ from the reviewed snapshot.',
            )
            target_facts = json.loads(raw, object_pairs_hook=release.unique)
        release.require(
            (args.translation_allocations is None) == (args.translation_allocations_sha256 is None),
            'Translation allocations require an explicit reviewed digest.',
        )
        if args.translation_allocations is not None:
            raw = release.read(args.translation_allocations, 1024 * 1024)
            release.require(
                hashlib.sha256(raw).hexdigest() == args.translation_allocations_sha256,
                'Translation allocations differ from the reviewed snapshot.',
            )
            retained_allocations = json.loads(raw, object_pairs_hook=release.unique)
            release.require(
                isinstance(retained_allocations, dict),
                'Translation allocations must be an object.',
            )
    if args.command in ('validate', 'render', 'build'):
        inline = config.inline_inputs(config.load(args.configuration))
        release.require(
            target_facts is None or 'target_facts' not in inline,
            'Hardware facts were supplied twice.',
        )
        release.require(
            retained_allocations is None or 'retained_allocations' not in inline,
            'Translation allocations were supplied twice.',
        )
        target_facts = inline.get('target_facts', target_facts)
        retained_allocations = inline.get('retained_allocations', retained_allocations)
    return target_facts, retained_allocations


def _verify_build_inputs(args: argparse.Namespace) -> None:
    release.require(
        args.qualification or (args.platform_lock and args.platform_bundle),
        'Production assembly requires a reviewed platform lock and authenticated bundle.',
    )
    release.require(
        not args.qualification or args.key is None,
        'Qualification mode cannot use production signing material.',
    )
    if not args.qualification:
        selection = trust.lock(args.platform_lock)
        trust.verify(args.platform_bundle.resolve(), selection)
        trust.verify_builder(selection, args.platform_bundle / 'builder.intoto.jsonl')
        admission.assess(args.platform_bundle, selection)
        release.require(
            args.version == selection['version'][1:],
            'Image version differs from its admitted platform.',
        )
        release.require(
            args.base.name in selection['files']
            and release.file_record(args.base)['sha256'] == selection['files'][args.base.name],
            'Selected base differs from admitted platform inputs.',
        )
        release.require(
            args.initrd_base.name in selection['files']
            and release.file_record(args.initrd_base)['sha256']
            == selection['files'][args.initrd_base.name],
            'Selected initrd differs from admitted platform inputs.',
        )


def _integrations(args: argparse.Namespace) -> dict:
    integrations = {}
    if args.integration_lock:
        pins = json.loads(
            release.read(args.integration_lock, 65536), object_pairs_hook=release.unique
        )
        for name, pin in pins.items():
            release.require(
                isinstance(pin, dict) and set(pin) == {'directory', 'sha256'},
                'Invalid integration selection.',
            )
            integrations[name] = (Path(pin['directory']).absolute(), pin['sha256'])
    return integrations


def _signing_authority(args: argparse.Namespace, resources: ExitStack) -> None:
    if args.qualification:
        release.require(
            args.certificate is None,
            'Qualification uses an ephemeral test authority only.',
        )
        private = Path(
            resources.enter_context(
                tempfile.TemporaryDirectory(prefix='lanrith-qualification.', dir=SIGNING_TMPFS)
            )
        )
        args.key, args.certificate = private / 'test.key', private / 'test.crt'
        subprocess.run(
            [
                '/usr/bin/openssl',
                'req',
                '-x509',
                '-newkey',
                'rsa:2048',
                '-nodes',
                '-days',
                '1',
                '-subj',
                '/CN=Lanrith Disposable Qualification Authority',
                '-keyout',
                str(args.key),
                '-out',
                str(args.certificate),
            ],
            check=True,
            capture_output=True,
        )
        args.key.chmod(0o600)
    release.require(
        args.key is not None and args.certificate is not None,
        'Signed image assembly requires owner authority.',
    )


def _export_image(args: argparse.Namespace, identity: dict) -> None:
    workspace = args.workspace.resolve()
    password = distribution.read_password(args.release_passphrase_file, prompt=args.protect)
    build.run(workspace)
    update, factory = workspace / 'update-release', workspace / 'factory-release'
    build.update_payload(workspace, identity, update)
    sign(update, args.key)
    release.verify(
        update,
        args.certificate,
        policy=release.ReleasePolicy(purpose='update', image_id=identity['image_id']),
    )
    build.factory_payload(
        workspace, identity, update, factory, export=build.FactoryExport(password=password)
    )
    sign(factory, args.key)
    release.verify(
        factory,
        args.certificate,
        policy=release.ReleasePolicy(purpose='factory', image_id=identity['image_id']),
    )
    distribution.publish(
        factory, update, args.output.resolve(), args.key, distribution.DistributionOptions(password)
    )
    sys.stdout.write(
        json.dumps(
            {
                **identity,
                'signed': True,
                'qualification_only': args.qualification,
                'qualified': False,
            }
        )
        + '\n'
    )


def _build_image(
    args: argparse.Namespace, target_facts: dict | None, retained_allocations: dict | None
) -> None:
    _verify_build_inputs(args)
    configuration = config.load(args.configuration)
    integrations = _integrations(args)

    with ExitStack() as resources:
        _signing_authority(args, resources)
        identity = build.assembly(
            configuration,
            args.base.resolve(),
            args.workspace.resolve(),
            version=args.version,
            sequence=args.sequence,
            certificate=args.certificate.resolve(),
            private_key=args.key,
            integrations=integrations,
            serial_hash=args.serial_passphrase_hash,
            initrd_base=args.initrd_base.resolve(),
            fallback_release=args.fallback_release.resolve() if args.fallback_release else None,
            fallback_disk_by_id=args.fallback_disk_by_id,
            fallback_esp_uuid=args.fallback_esp_uuid,
            pcr_key=args.pcr_key.resolve() if args.pcr_key else None,
            pcr_certificate=args.pcr_certificate.resolve() if args.pcr_certificate else None,
            recovery_hash=args.recovery_passphrase_hash.resolve()
            if args.recovery_passphrase_hash
            else None,
            target_facts=target_facts,
            retained_allocations=retained_allocations,
        )

        _export_image(args, identity)


def main(arguments: Sequence[str] | None = None) -> int:
    """Dispatch the requested configuration, image build or release verification command."""
    args = _parser().parse_args(arguments)
    try:
        target_facts, retained_allocations = _configuration_inputs(args)
        if args.command == 'validate-owner':
            sys.stdout.write(json.dumps(validate_owner(args.owner.resolve())) + '\n')
        elif args.command == 'validate':
            value = config.load(args.configuration)
            config.render(
                value, target_facts=target_facts, retained_allocations=retained_allocations
            )
            sys.stdout.write(
                json.dumps(
                    {
                        'valid': True,
                        'networks': len(value['networks']),
                        'extensions': len(value.get('extensions', [])),
                    }
                )
                + '\n'
            )
        elif args.command == 'render':
            digest = config.write(
                config.load(args.configuration),
                args.output,
                target_facts=target_facts,
                retained_allocations=retained_allocations,
            )
            sys.stdout.write(json.dumps({'configuration_sha256': digest}) + '\n')
        elif args.command == 'verify':
            value = release.verify(
                args.directory.resolve(),
                args.certificate,
                policy=release.ReleasePolicy(
                    purpose=args.purpose,
                    image_id=args.image_id,
                    minimum_sequence=args.minimum_sequence,
                ),
            )
            sys.stdout.write(
                json.dumps({'verified': True, 'deployment_sequence': value['deployment_sequence']})
                + '\n'
            )
        elif args.command == 'sign':
            sign(args.directory.resolve(), args.key)
            sys.stdout.write('Release manifest signed.\n')
        elif args.command == 'verify-platform':
            selection = trust.lock(args.lock)
            reference = trust.verify(args.directory.resolve(), selection)
            trust.verify_builder(selection, args.directory / 'builder.intoto.jsonl')
            sys.stdout.write(json.dumps({'verified': True, 'builder': reference}) + '\n')
        else:
            _build_image(args, target_facts, retained_allocations)
    except (
        release.ReleaseError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as error:
        sys.stderr.write(
            (
                str(error)
                if isinstance(error, release.ReleaseError)
                else 'Build or verification operation failed.'
            )
            + '\n'
        )
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
