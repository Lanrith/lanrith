"""Bind offline LDAP fixture results to the admitted local package payloads."""

import argparse
import sys
from pathlib import Path

from automation.common import document, run
from lanrith.contracts.release.release import file_record, read, require

PROVIDERS = ('openldap', 'samba_ad', 'authentik')
STEPS = [
    'baseline',
    'add',
    'rename',
    'disable',
    'enable',
    'remove',
    'restore',
    'duplicate',
    'unique',
    'two',
    'unresolved',
    'two',
    'no_attribute',
    'restore_policy',
    'empty_rules',
    'restore_policy',
    'bad_json',
    'restore_policy',
    'old_schema',
    'restore_policy',
    'bad_sibling',
    'restore_policy',
    'recreate_user',
    'restore',
    'delete',
    'recreate_group',
    'add',
    'empty_scope',
]
MAX_LOG = 16 * 1024 * 1024
ROOT = Path(__file__).resolve().parents[2]


def _verify_edits(rows: list[dict], report: dict) -> None:
    identities = [row for row in rows if 'binaries' in row]
    require(
        len(identities) == 1
        and identities[0]['binaries'] == report['commands']
        and identities[0]['base'] == report['base_sha256'],
        'Routed provider used different commands or base.',
    )
    snapshots = [row for row in rows if row.get('test') == 'T03' and 'step' in row]
    packets = [row for row in rows if row.get('test') == 'T05' and 'step' in row]
    require(
        [row['step'] for row in snapshots] == STEPS == [row['step'] for row in packets],
        'Incomplete provider experiment.',
    )
    for snapshot, proof in zip(snapshots, packets, strict=True):
        require(
            proof['samples'] > 0
            and proof['independent_checks'] > 0
            and proof['read_complete_ms'] == snapshot['completed_ms']
            and proof['inspected_ms'] == snapshot['inspected_ms']
            and snapshot['read_ms'] <= snapshot['completed_ms'] <= snapshot['inspected_ms'],
            'Uncorrelated or missing provider delivery evidence.',
        )


def receipt(path: Path, name: str, report: dict) -> dict:
    """Reject missing controls, mismatched binaries or incomplete source transitions."""
    rows = [
        document(line)
        for line in read(path, MAX_LOG).splitlines()
        if line.startswith(b'{') and line.endswith(b'}')
    ]
    require(
        rows
        and rows[-1].get('result') == 'pass'
        and rows[-1].get('provider') == name
        and rows[-1].get('production_approved') is False
        and all(row.get('result', 'pass') == 'pass' for row in rows),
        'Missing or failed provider run.',
    )
    if name == 'openldap':
        require(
            [row['reader_sha256'] for row in rows if 'reader_sha256' in row]
            == [report['commands']['router-policy-reader']],
            'OpenLDAP used another reader.',
        )
    else:
        _verify_edits(rows, report)

    return {
        'result': 'pass',
        'console_sha256': file_record(path)['sha256'],
        'routed_observations': 0 if name == 'openldap' else len(STEPS),
    }


def exercise(args: argparse.Namespace, work: Path, report: dict, name: str) -> dict:
    """Run the selected local fixture without accessing any external directory."""
    if name == 'authentik':
        command = ['qualification/authentik_lab.py', 'run', '--cache', args.authentik_cache]
    else:
        command = ['qualification/providers.py', 'samba' if name == 'samba_ad' else 'openldap']
    if name != 'openldap':
        command.extend(['--base', args.base, '--base-sha256', args.base_sha256, '--lanrith', ROOT])

    destination = args.output / (name + '.log')
    with destination.open('xb') as stream:
        run(
            sys.executable,
            *command,
            '--binaries',
            work / 'commands',
            cwd=args.agent,
            timeout=1_200,
            stdout=stream,
        )
    return receipt(destination, name, report)
