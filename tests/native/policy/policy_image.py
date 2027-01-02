#!/usr/bin/env python3
"""Assemble directory policy with the actual packaged tools and inspect its root."""

import argparse
import hashlib
import json
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.build.finalize_image import verify_policy_access
from lanrith.compiler.policy.additive import SHADOW_RULES
from lanrith.contracts.release import release
from tests.support.credentials.certificates import self_signed_rsa
from tests.support.policy.additive import translated_site


def run(*args: str | bytes | Path) -> bytes:
    """Run a policy image qualification command and return its output bytes."""
    return subprocess.run(
        args, check=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=300
    ).stdout


def declaration(secret: Path) -> dict:
    """Exercise scoped admission and both translators without enabling grants."""
    value = translated_site()
    value['services']['discovery'] = {
        'enabled': True,
        'domain': 'devices.example.test',
        'alias_prefix': 'lab-',
        'networks': ['home', 'devices'],
    }
    value['runtime'] = {'trust': {'trust/directory.pem': (secret / 'test.crt').read_text()}}
    value['credentials'] = {}
    for reference in ('directory_bind', 'radius_wired', 'radius_wireless', 'radius_upstream'):
        path = secret / reference
        path.write_text(secrets.token_hex(24) + '\n')
        path.chmod(0o600)
        value['credentials'][reference] = {'file': str(path)}
    return value


def verify_profile(root: Path, shadow: bytes) -> None:
    """Check the packaged profile against the proposed rules and the installed owner."""
    config = root / 'etc/router-policy-agent'
    metadata = root / 'usr/share/lanrith'
    agent = json.loads((config / 'agent-v1.json').read_bytes())
    installation = agent['installation']
    profile = json.loads((config / 'profile-v1.json').read_bytes())
    evidence = json.loads((metadata / 'policy-evidence-v1.json').read_bytes())
    extension = (metadata / 'policy-v3.nft').read_bytes()
    release.require(
        agent['mode'] == 'shadow'
        and b'jump r3_fallback' in shadow
        and b'r3_fallback' not in (root / 'etc/nftables.conf').read_bytes()
        and not (root / 'usr/lib/systemd/system/router-policy-helper.service').exists(),
        'The shadow image must leave active forwarding under owner control.',
    )
    release.require(
        profile['schema'] == 1
        and profile['owner_revision']
        == installation['owner_revision']
        == evidence['owner_revision']
        and profile['topology_generation'] == installation['topology']['generation']
        and profile['interfaces'] == sorted(evidence['interfaces'])
        and profile['ruleset_sha256'] == hashlib.sha256(shadow).hexdigest()
        and profile['extension_sha256'] == hashlib.sha256(extension).hexdigest()
        and release.HEX.fullmatch(profile['kernel_sha256']),
        'Assembled policy profile differs from the owner or compiled firewall.',
    )


def main() -> None:
    """Assemble the directory policy with its packaged tools and inspect the staged files."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--initrd-base', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    release.require(
        args.work.is_absolute() and not args.work.exists() and not args.work.is_symlink(),
        'Policy image qualification requires a new workspace.',
    )
    args.work.mkdir(mode=0o700)
    # Keep peak disk usage bounded before the separate boot/update VM matrix.
    with (
        tempfile.TemporaryDirectory(dir=args.work, prefix='assembly.') as directory,
        tempfile.TemporaryDirectory(
            dir='/dev/shm', prefix='lanrith-policy-authority.'
        ) as authority,
    ):
        work, secret = Path(directory), Path(authority)
        self_signed_rsa(
            secret / 'test.key',
            secret / 'test.crt',
            common_name='Lanrith Disposable Policy Qualification Authority',
        )
        (secret / 'test.key').chmod(0o600)
        value = declaration(secret)
        assembly = work / 'image'
        identity = build.assembly(
            value,
            args.base,
            assembly,
            version='0.1.0',
            sequence=1,
            certificate=secret / 'test.crt',
            private_key=secret / 'test.key',
            initrd_base=args.initrd_base,
        )
        shadow = (assembly / 'mkosi.extra' / SHADOW_RULES).read_bytes()
        build.run(assembly)
        roots = list((assembly / 'output').glob(identity['image_id'] + '_1*.root.raw'))
        release.require(len(roots) == 1, 'Policy image has no unique split root filesystem.')
        root = work / 'root'
        # Extract as root with the image's actual owners and modes. A root-only
        # profile check cannot detect a missing directory search permission.
        run('fsck.erofs', '--extract=' + str(root), str(roots[0]))
        verify_policy_access(root)
        verify_profile(root, shadow)
        run(
            sys.executable,
            str(Path(__file__).parents[3] / 'scripts/checks/runtime_boundary.py'),
            str(root),
        )
    sys.stdout.write('Real directory-policy image assembly and compiled runtime boundary passed.\n')
    sys.stdout.flush()


if __name__ == '__main__':
    main()
