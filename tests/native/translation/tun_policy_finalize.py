#!/usr/bin/env python3
"""Execute the actual policy finalizer, then independently reproduce its pin.

Run in an offline disposable container with the profile CLI and compiled fixture.
The miniature chroot contains native tools and build inputs, never owner YAML.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


OWNER_READ_MODE = 0o400
PUBLIC_READ_MODE = 0o444


def run(*args: str | bytes | Path, **kwargs: Unpack[RunOptions]) -> str:
    """Run a tunnel policy finalization command and return its text output."""
    return subprocess.run(
        args, check=True, text=True, capture_output=True, timeout=20, **kwargs
    ).stdout


def _traced_run(
    args: Sequence[str | Path], *, check: bool = False, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    result = subprocess.run(args, check=check, **kwargs)
    if result.returncode:
        sys.stderr.write(str(result.stderr) + '\n')
    return result


def _stage_policy_root(root: Path, fixture: Path, profile: Path) -> tuple[Path, list[str]]:
    def copy(source: Path, destination: Path) -> None:
        path = root / destination.lstrip('/')
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, path)
        path.chmod(0o755)

    binaries = ['/usr/bin/python3', '/usr/sbin/nft', '/usr/sbin/ip']
    version = f'{sys.version_info.major}.{sys.version_info.minor}'
    library = Path('/usr/lib/python' + version)
    shutil.copytree(library, root / library.relative_to('/'))
    dependencies = set()
    for source in [*binaries, *map(str, (library / 'lib-dynload').glob('*.so'))]:
        for dependency in re.findall(r'(?:=>\s*)?(/[^\s()]+)', run('ldd', source)):
            dependencies.add(dependency)
    for source in {*binaries, *dependencies}:
        copy(source, source)
    copy(profile, '/usr/bin/router-policy-profile')
    for directory in ('run', 'dev', 'usr/share/lanrith', 'usr/lib/lanrith-build'):
        (root / directory).mkdir(parents=True, exist_ok=True)
    # Rootless containers cannot create device nodes; bind the existing
    # device only for the actual chroot invocation below.
    (root / 'dev/null').touch()
    copy(fixture / 'accounts.passwd', '/etc/passwd')
    for name in ('protocols', 'services'):
        copy('/etc/' + name, '/etc/' + name)
    copy(fixture / 'policy.nft', '/etc/nftables.conf')
    inputs = root / 'usr/lib/lanrith-build'
    shutil.copyfile(fixture / 'baseline.json', inputs / 'policy-baseline.json')
    (inputs / 'policy-baseline.json').chmod(0o600)
    (inputs / 'policy-backend').write_text('tun\n')
    guards = (fixture / 'identity-egress.nft').read_text()
    interfaces = sorted(set(re.findall(r'device "([^"]+)"', guards)))
    (inputs / 'policy-interfaces.json').write_text(json.dumps(interfaces))
    (inputs / 'policy-egress.nft').write_text(guards)
    return inputs, interfaces


def _check_observation_program(root: Path, metadata: dict, listing: Path) -> None:
    observed = root / 'usr/share/lanrith/policy-program.json'
    program = json.loads(observed.read_text())
    if observed.stat().st_mode & 0o777 != PUBLIC_READ_MODE:
        raise AssertionError
    if set(program) != {'schema_version', 'backend', 'program_sha256', 'objects'}:
        raise AssertionError
    if not (program['schema_version'] == 1 and program['backend'] == 'tun'):
        raise AssertionError
    if program['program_sha256'] != metadata['floor_sha256']:
        raise AssertionError
    if program['objects'] != [
        row for row in json.loads(listing.read_text())['nftables'] if 'metainfo' not in row
    ]:
        raise AssertionError
    if 'baseline' in program:
        raise AssertionError


def _reproduce_profile(
    fixture: Path, profile: Path, temporary: str, interfaces: list[str], metadata: dict
) -> Path:
    for interface in interfaces:
        run('ip', 'link', 'add', 'dev', interface, 'type', 'dummy')
    run('nft', '-f', str(fixture / 'policy.nft'))
    run('nft', '-f', str(fixture / 'identity-egress.nft'))
    listing = Path(temporary) / 'runtime.json'
    listing.write_text(run('nft', '-j', '-n', 'list', 'ruleset'))
    output = Path(temporary) / 'runtime-pin'
    output.mkdir(mode=0o700)
    run(
        str(profile),
        '-backend',
        'tun',
        '-baseline',
        str(fixture / 'baseline.json'),
        '-ruleset',
        str(listing),
        '-guards',
        str(fixture / 'identity-egress.nft'),
        '-output-directory',
        str(output),
    )
    if metadata != json.loads((output / 'router-profile-metadata.json').read_text()):
        msg = 'build and runtime program pins differ'
        raise AssertionError(msg)
    return listing


def main(fixture: Path, finalizer: Path, profile: Path) -> None:
    """Run the image policy finalizer and recompute the generated profile digest."""
    if not (os.geteuid() == 0 and Path('/run/.containerenv').exists()):
        raise AssertionError
    if {row['ifname'] for row in json.loads(run('ip', '-j', 'link'))} != {'lo'}:
        raise AssertionError
    loader = SourceFileLoader('image_finalizer', str(finalizer))
    spec = spec_from_loader(loader.name, loader)
    module = module_from_spec(spec)
    loader.exec_module(module)

    # These are synthetic build inputs; expose subprocess diagnostics in the
    # test without changing the production finalizer's redacted error handling.
    module.subprocess = SimpleNamespace(run=_traced_run, DEVNULL=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary) / 'root'
        root.mkdir()

        inputs, interfaces = _stage_policy_root(root, fixture, profile)
        run('mount', '--bind', '/dev/null', str(root / 'dev/null'))
        try:
            module.finalize_policy(root)
        except Exception:
            diagnostic = subprocess.run(
                ['/usr/sbin/chroot', str(root), '/usr/sbin/nft', '-c', '-f', '/etc/nftables.conf'],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
            sys.stderr.write(str(diagnostic.stderr) + '\n')
            raise
        finally:
            run('umount', str(root / 'dev/null'))
        metadata = json.loads((root / 'usr/share/lanrith/policy-profile-metadata.json').read_text())
        installed = root / 'etc/router-policy-agent/profile/profile.json'
        if installed.stat().st_mode & 0o777 != OWNER_READ_MODE:
            raise AssertionError
        if hashlib.sha256(installed.read_bytes()).hexdigest() != metadata['profile_sha256']:
            raise AssertionError
        if inputs.exists() or (root / 'run/lanrith-policy-build').exists():
            raise AssertionError
        listing = _reproduce_profile(fixture, profile, temporary, interfaces, metadata)
        _check_observation_program(root, metadata, listing)
        sys.stdout.write(
            (
                json.dumps(
                    {
                        'status': 'pass',
                        'actual_finalizer': True,
                        'numeric_runtime_pin_matches': True,
                        'baseline_and_scratch_removed': True,
                        'runtime_profile_mode': '0400',
                        'runtime_yaml': False,
                        'native_observation_program': True,
                    },
                    sort_keys=True,
                )
            )
            + '\n'
        )


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
