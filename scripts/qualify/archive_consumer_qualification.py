#!/usr/bin/env python3
"""Retain operational canary evidence without private-repository attestations."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build.executables import build_tool
from lanrith.contracts.release import release

MAX_REPORT_BYTES = 65_536


REPOSITORY = 'Lanrith/config-template-qualification'
NAME = 'consumer-qualification.json'
FIELDS = {
    'schema',
    'kind',
    'result',
    'repository',
    'source_commit',
    'workflow_commit',
    'platform_version',
    'platform_lock_sha256',
    'configuration_sha256',
    'deployment_record_sha256',
    'deployable',
    'signing_authority',
    'run_url',
}


def validate_report(raw: bytes, context: dict) -> dict:
    """Validate the canary report and bind it to the workflow that produced it."""
    release.require(
        context['GITHUB_REPOSITORY'] == REPOSITORY and context['GITHUB_REF'] == 'refs/heads/main',
        'Canary evidence publication requires its isolated main branch.',
    )
    release.require(0 < len(raw) <= MAX_REPORT_BYTES, 'Canary report exceeds its bounded envelope.')
    report = json.loads(raw, object_pairs_hook=release.unique)
    release.require(
        isinstance(report, dict) and set(report) == FIELDS,
        'Canary report contains an unexpected evidence field.',
    )
    release.require(
        report['schema'] == 1
        and report['kind'] == 'isolated-consumer-qualification'
        and report['result'] == 'pass'
        and report['deployable'] is False
        and report['signing_authority'] == 'disposable-per-run',
        'Canary report is not disposable qualification evidence.',
    )
    release.require(
        report['repository'] == REPOSITORY
        and report['source_commit'] == context['GITHUB_SHA']
        and report['workflow_commit'] == context['LANRITH_WORKFLOW_COMMIT']
        and report['run_url']
        == 'https://github.com/' + REPOSITORY + '/actions/runs/' + context['GITHUB_RUN_ID'],
        'Canary report identifies another source, workflow or run.',
    )
    for field in ('source_commit', 'workflow_commit'):
        release.require(
            isinstance(report[field], str) and re.fullmatch(r'[0-9a-f]{40}', report[field]),
            'Invalid canary source digest.',
        )
    for field in ('platform_lock_sha256', 'configuration_sha256', 'deployment_record_sha256'):
        release.require(
            isinstance(report[field], str) and re.fullmatch(r'[0-9a-f]{64}', report[field]),
            'Invalid canary evidence digest.',
        )
    release.require(
        isinstance(report['platform_version'], str)
        and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', report['platform_version']),
        'Invalid qualified platform version.',
    )
    return report


def verify_archive(published: dict, raw: bytes, tag: str, source: str) -> None:
    """Verify the published archive identity and compare its report with the local bytes."""
    release.require(
        published.get('immutable') is True
        and published.get('draft') is False
        and published.get('prerelease') is True
        and published['tag_name'] == tag
        and published['target_commitish'] == source,
        'Canary archive is mutable or identifies another source.',
    )
    assets = published['assets']
    release.require(
        len(assets) == 1
        and assets[0]['name'] == NAME
        and assets[0]['digest'] == 'sha256:' + hashlib.sha256(raw).hexdigest(),
        'Published canary report differs from its validated bytes.',
    )


def publish(path: Path) -> None:
    """Publish the validated canary report and verify the resulting immutable archive."""
    release.require(path.name == NAME, 'Unexpected canary report filename.')
    raw = release.read(path, MAX_REPORT_BYTES)
    report = validate_report(raw, os.environ)
    run, attempt = os.environ['GITHUB_RUN_ID'], os.environ['GITHUB_RUN_ATTEMPT']
    release.require(
        re.fullmatch(r'[1-9][0-9]*', run) and re.fullmatch(r'[1-9][0-9]*', attempt),
        'Invalid canary run identity.',
    )
    tag = 'audit-consumer-qualification-' + run + '-' + attempt

    github = build_tool('gh')

    def gh(*args: str | Path) -> str:
        return subprocess.run([github, *args], check=True, capture_output=True, text=True).stdout

    gh(
        'release',
        'create',
        tag,
        '--repo',
        REPOSITORY,
        '--target',
        report['source_commit'],
        '--draft',
        '--prerelease',
        '--latest=false',
        '--title',
        'Isolated consumer qualification',
        '--notes',
        'Operational canary evidence for '
        + report['run_url']
        + ', attempt '
        + attempt
        + '. This report has no hosted attestation and grants no production release authorization.',
        str(path),
    )
    gh('release', 'edit', tag, '--repo', REPOSITORY, '--draft=false')
    published = json.loads(gh('api', 'repos/' + REPOSITORY + '/releases/tags/' + tag))
    verify_archive(published, raw, tag, report['source_commit'])
    sys.stdout.write(
        (
            str(
                'Verified immutable canary report: https://github.com/'
                + REPOSITORY
                + '/releases/tag/'
                + tag
            )
        )
        + '\n'
    )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path)
    publish(parser.parse_args().report)
