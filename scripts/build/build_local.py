#!/usr/bin/env python3
"""Preflight and assemble an owner image with existing local signing files."""

import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build import build_inputs, local
from lanrith.build.media import distribution
from lanrith.contracts.release import release


def main() -> None:
    """Validate local owner inputs and assemble the image in its private workspace."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--boot-inputs',
        type=Path,
        help='Private build-time JSON paths for PCR signing and bound recovery',
    )
    parser.add_argument('command', choices=('preflight', 'assemble'))
    parser.add_argument('--owner', type=Path, required=True)
    parser.add_argument('--platform', type=Path, required=True)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--engine', choices=('podman', 'docker'), default='podman')
    parser.add_argument('--sequence', type=int)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--boot-key', type=Path)
    parser.add_argument('--boot-certificate', type=Path)
    parser.add_argument('--serial-hash', type=Path)
    protection = parser.add_mutually_exclusive_group()
    protection.add_argument('--protect', action='store_true')
    protection.add_argument('--release-passphrase-file', type=Path)
    args = parser.parse_args()
    extra = {'boot_options': build_inputs.load(args.boot_inputs)} if args.boot_inputs else {}
    if args.command == 'preflight':
        release.require(args.sequence is not None, 'Preflight requires a deployment sequence.')
        release.require(
            not args.request.exists() and not args.request.is_symlink(), 'Request already exists.'
        )
        value = local.admit(
            local.BuildSources(owner=args.owner.resolve(), platform=args.platform.resolve()),
            sequence=args.sequence,
            engine=args.engine,
            serial_hash=args.serial_hash,
            **extra,
        )
        with args.request.open('xb') as stream:
            args.request.chmod(0o600)
            stream.write(release.canonical(value))
        sys.stdout.write(
            'Local platform, configuration and builder admission passed; exact request written.\n'
        )
    else:
        release.require(
            all((args.work, args.output, args.boot_key, args.boot_certificate)),
            'Assembly requires new work/output paths and existing boot key/certificate files.',
        )
        local.assemble(
            local.BuildSources(owner=args.owner.resolve(), platform=args.platform.resolve()),
            paths=local.AssemblyPaths(
                request=args.request.resolve(),
                work=args.work.absolute(),
                output=args.output.absolute(),
            ),
            signing=local.SigningInputs(
                key=args.boot_key,
                certificate=args.boot_certificate,
                serial_hash=args.serial_hash,
                release_passphrase=distribution.read_password(
                    args.release_passphrase_file, prompt=args.protect
                ),
            ),
            engine=args.engine,
            **extra,
        )
        sys.stdout.write('Signed update and factory artifacts verified and retained privately.\n')


if __name__ == '__main__':
    try:
        main()
    except (
        release.ReleaseError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as error:
        sys.stderr.write(
            str(
                str(error)
                if isinstance(error, release.ReleaseError)
                else 'Local image build failed.'
            )
            + '\n'
        )
        sys.exit(1)
