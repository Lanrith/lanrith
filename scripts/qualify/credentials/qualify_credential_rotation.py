#!/usr/bin/env python3
"""Plan and check fresh peer authentication for a candidate and its fallback."""

import argparse
import hashlib
import json
import re
import secrets
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.contracts.credentials import credential_values, extension_credential_values
from lanrith.contracts.release import release
from lanrith.contracts.release.release import canonical, read, require, unique
from lanrith.runtime.update import image_operation

MAX_SELECTED_CREDENTIALS = 64
MAX_PEERS = 1024
MAX_RESPONSE_BYTES = 4096


PHASES = {
    'candidate': 'candidate',
    'fallback': 'fallback',
    'restored-candidate': 'candidate',
    'retired-fallback': 'fallback',
    'retired-candidate': 'candidate',
}


def index(value: dict) -> dict:
    """Read the catalog index for the installed extensions."""
    selected = value.get('extension_credential_catalogs', {})
    require(
        isinstance(selected, dict) and len(selected) <= MAX_SELECTED_CREDENTIALS,
        'Extension credential index differs.',
    )
    for extension, row in selected.items():
        extension_credential_values.namespace(extension)
        require(
            isinstance(row, dict)
            and set(row) == {'sha256', 'core_required'}
            and isinstance(row['sha256'], str)
            and re.fullmatch(r'[0-9a-f]{64}', row['sha256'])
            and type(row['core_required']) is bool,
            'Extension credential index binding differs.',
        )
    return selected


def bound(path: Path, digest: str) -> dict:
    """Read a slot credential catalog and verify its recorded digest."""
    raw = read(path, 256 * 1024)
    require(
        hashlib.sha256(raw).hexdigest() == digest, 'Credential catalog differs from slot metadata.'
    )
    return json.loads(raw, object_pairs_hook=unique)


def inventory(root: Path) -> dict:
    """Collect native and extension credential inventories from the selected slot."""
    metadata = root / 'usr/share/lanrith'
    installed = json.loads(read(metadata / 'installed.json', 65536), object_pairs_hook=unique)
    identity = image_operation.identity(installed)
    readers = {}
    path = metadata / 'credentials.json'
    digest = installed['credential_catalog_sha256']
    if digest is not None:
        selected = credential_values.validate_catalog(bound(path, digest))
        for item in selected['credentials']:
            units = credential_values.STARTUP_UNITS[item['format']]
            if (
                item['path'].startswith('/usr/lib/lanrith/credentials/')
                and not (root / 'usr/lib/systemd/system/lanrith-credential-ready.service').exists()
            ):
                units = {
                    {
                        'pppoe-username': 'lanrith-pppoe.service',
                        'pppoe-password': 'lanrith-pppoe.service',
                        'bgp-token': 'frr.service',
                        'tsig-base64': 'named.service',
                        'radius-secret': 'freeradius.service',
                        'directory-password': 'lanrith-policy-reader.service',
                        'log-password': 'alloy.service',
                        'snmp-user': 'snmpd.service',
                    }[item['format']]
                }
            elif item['format'] == 'directory-password':
                # The v1 catalog spells both layouts identically. Read the
                # booted slot's helper declaration to identify its real reader.
                helpers = [
                    'lanrith-policy-reader-setup.service',
                    'lanrith-policy-bootstrap.service',
                ]
                load = 'LoadCredential=' + item['reference'] + ':' + item['path']
                found = []
                for helper in helpers:
                    unit = root / 'usr/lib/systemd/system' / helper
                    if unit.is_file() and load in read(unit, 65536).decode().splitlines():
                        found.append(helper)
                require(
                    len(found) == 1, 'Directory credential helper differs from the signed slot.'
                )
                units = {found[0], 'lanrith-policy-reader.service'}
            readers[item['reference']] = sorted(units)
    else:
        require(not path.exists() and not path.is_symlink(), 'Unexpected core credential catalog.')
    for extension, row in index(installed).items():
        path = metadata / 'extension-credentials' / (extension + '.json')
        selected = extension_credential_values.validate_catalog(
            extension, bound(path, row['sha256'])
        )
        for item in selected['credentials']:
            readers[extension + '/' + item['reference']] = sorted(item['parameters']['consumers'])
    return {
        'identity': identity,
        'readers': readers,
        'peers': {name: {} for name in sorted(readers)},
    }


def slots(candidate: Path, fallback: Path) -> dict:
    """Check that the candidate and fallback inventories belong to compatible slots."""
    result = {'candidate': inventory(candidate), 'fallback': inventory(fallback)}
    new, old = (r['identity'] for r in result.values())
    require(
        new['image_id'] == old['image_id']
        and new['deployment_sequence'] > old['deployment_sequence'],
        'Rotation needs successive candidate and fallback identities for the same image.',
    )
    return result


def check(plan: dict, inventories: dict, phase: str, probe: Path) -> dict:
    """Verify the rotation probe results against the inventories for the selected phase."""
    require(
        isinstance(plan, dict) and set(plan) == set(inventories), 'Rotation slot inventory differs.'
    )
    for name, expected in inventories.items():
        supplied = plan[name]
        require(
            isinstance(supplied, dict)
            and set(supplied) == set(expected)
            and supplied['identity'] == expected['identity']
            and supplied['readers'] == expected['readers']
            and isinstance(supplied['peers'], dict)
            and set(supplied['peers']) == set(expected['peers']),
            'Rotation plan differs from the slot catalogs.',
        )
        for peers in supplied['peers'].values():
            require(
                isinstance(peers, dict)
                and 1 <= len(peers) <= MAX_PEERS
                and all(
                    isinstance(peer, str)
                    and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}', peer)
                    and mode in ('overlap', 'reversal', 'unchanged')
                    for peer, mode in peers.items()
                ),
                'Each credential needs its peer identities and rotation policy.',
            )
    require(
        probe.is_absolute() and probe.is_file(),
        'Supply an absolute path to the trusted peer probe.',
    )
    slot = plan[PHASES[phase]]
    results = []
    for name, peers in sorted(slot['peers'].items()):
        for peer, mode in sorted(peers.items()):
            expected = (
                'denied' if phase == 'retired-fallback' and mode != 'unchanged' else 'authenticated'
            )
            request = {
                'phase': phase,
                'identity': slot['identity'],
                'reference': name,
                'peer': peer,
                'challenge': secrets.token_hex(16),
            }
            # The owner controls this adapter and authenticates the remote image
            # and peer. Suppress its diagnostics and publish only checked fields.
            response = subprocess.run(
                [str(probe)],
                input=canonical(request),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=60,
                check=False,
            )
            require(
                response.returncode == 0 and 0 < len(response.stdout) <= MAX_RESPONSE_BYTES,
                'Peer probe unavailable for ' + name + ' at ' + peer + '.',
            )
            observed = json.loads(response.stdout, object_pairs_hook=unique)
            require(
                isinstance(observed, dict)
                and isinstance(observed.get('identity'), dict)
                and image_operation.identity(observed['identity']) == slot['identity']
                and observed
                == {
                    'identity': slot['identity'],
                    'challenge': request['challenge'],
                    'outcome': expected,
                },
                'Peer authentication differs for ' + name + ' at ' + peer + '.',
            )
            results.append(
                {
                    'reference': name,
                    'peer': peer,
                    'policy': mode,
                    'outcome': expected,
                    'challenge': request['challenge'],
                }
            )
    return {'phase': phase, 'identity': slot['identity'], 'results': results}


def main() -> None:
    """Plan the rotation and verify fresh peer authentication across the candidate and fallback."""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate', 'fallback'):
        parser.add_argument(
            '--' + name, type=Path, required=True, help='Read-only root of the verified slot'
        )
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('plan')
    run = commands.add_parser('check')
    run.add_argument('--phase', choices=PHASES, required=True)
    run.add_argument('--plan', type=Path, required=True)
    run.add_argument('--probe', type=Path, required=True)
    args = parser.parse_args()
    try:
        selected = slots(args.candidate, args.fallback)
        if args.action == 'check':
            selected = check(
                json.loads(read(args.plan, 4 * 1024 * 1024), object_pairs_hook=unique),
                selected,
                args.phase,
                args.probe,
            )
        sys.stdout.write(json.dumps(selected, indent=2, sort_keys=True) + '\n')
    except (
        KeyError,
        OSError,
        ValueError,
        TypeError,
        RecursionError,
        subprocess.SubprocessError,
    ) as error:
        sys.exit(
            str(error)
            if isinstance(error, release.ReleaseError)
            else 'Credential rotation evidence is unavailable.'
        )


if __name__ == '__main__':
    main()
