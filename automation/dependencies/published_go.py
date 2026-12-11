"""Check complete published Go binaries against proposed inputs, without executing them."""

import gzip
import hashlib
import importlib.util
import json
import os
import re
import tempfile
from pathlib import Path
from typing import NamedTuple

from automation.common import (
    canonical,
    digest,
    document,
    fetch_json,
    now,
    osv_queries,
    pages,
    require,
    run,
    sha,
    unique,
    version,
)
from lanrith.build.release import archive


class Finding(NamedTuple):
    """A reachable advisory and the installed module that owns its package."""

    advisory: str
    module: str
    installed: str
    advisory_parent: str = ''


def findings(raw: bytes) -> list[Finding]:
    """Collect reachable vulnerabilities from the published Go binary scan."""
    require(
        0 < len(raw) <= 16 * 1024 * 1024, 'Published binary scanner output is empty or excessive.'
    )
    decoder, text, offset, records = json.JSONDecoder(object_pairs_hook=unique), raw.decode(), 0, []
    while offset < len(text):
        if text[offset].isspace():
            offset += 1
            continue
        value, offset = decoder.raw_decode(text, offset)
        require(isinstance(value, dict) and len(value) == 1, 'Invalid binary scanner message.')
        records.append(value)
    configs = [r['config'] for r in records if 'config' in r]
    inventories = [r['SBOM'] for r in records if 'SBOM' in r]
    require(
        len(configs) == len(inventories) == 1
        and configs[0].get('scanner_name') == 'govulncheck'
        and configs[0].get('scan_mode') == 'binary'
        and configs[0].get('scan_level') == 'symbol'
        and configs[0].get('db') == 'https://vuln.go.dev',
        'Binary scan coverage is not complete symbol analysis.',
    )
    modules = {m['path']: m['version'] for m in inventories[0]['modules']}
    modules['stdlib'] = inventories[0]['go_version'].removeprefix('go')
    affected_modules = {
        entry['osv']['id']: {
            row['package']['name']
            for row in entry['osv']['affected']
            if row['package']['ecosystem'] == 'Go'
        }
        for entry in records
        if 'osv' in entry
    }
    result = set()
    for message in records:
        if 'finding' not in message:
            continue
        value = message['finding']
        require(value.get('trace'), 'Binary finding lacks its affected subject.')
        frame = value['trace'][0]
        if not frame.get('function'):
            continue  # Inventory/package overlap is not a reachable-symbol finding.
        module = frame['module']
        # Go nested modules can be attributed to their parent by the binary
        # scanner. Resolve the most specific actual SBOM owner of the package.
        owners = [
            m
            for m in modules
            if frame.get('package') == m or frame.get('package', '').startswith(m + '/')
        ]
        if owners:
            module = max(owners, key=len)
        require(
            module in modules and re.fullmatch(r'GO-[0-9]{4}-[0-9]+', value['osv']),
            'Reachable finding is not bound to the binary inventory.',
        )
        affected = affected_modules.get(value['osv'], set())
        parents = [
            name
            for name in affected
            if module.startswith(name + '/') and modules.get(name) == modules[module]
        ]
        parent = '' if module in affected else max(parents, key=len, default='')
        result.add(Finding(value['osv'], module, modules[module], parent))
    return sorted(result)


def _advisories(module: str, installed: str, selected: str) -> tuple[set[str], set[str]]:
    old, new = osv_queries(
        [
            {'package': {'ecosystem': 'Go', 'name': module}, 'version': value}
            for value in (installed, selected)
        ]
    )
    return {v['id'] for v in old.get('vulns', [])}, {v['id'] for v in new.get('vulns', [])}


def _tag_origin(module: str, release: str) -> tuple[str, str, str]:
    escaped = ''.join('!' + c.lower() if c.isupper() else c for c in module)
    info = fetch_json('https://proxy.golang.org/' + escaped + '/@v/' + release + '.info')
    origin = info.get('Origin') or {}
    directory = origin.get('Subdir', '')
    require(
        info.get('Version') == release
        and origin.get('VCS') == 'git'
        and re.fullmatch(r'https://github\.com/[\w.-]+/[\w.-]+', origin.get('URL', ''))
        and origin.get('Ref') == 'refs/tags/' + (directory + '/' if directory else '') + release,
        'Go proxy did not identify the exact module release tag for ' + module,
    )
    return origin['URL'], directory, sha(origin.get('Hash', ''))


def _paired_releases(parent: str, nested: str, installed: str, selected: str) -> bool:
    """Verify that parent and nested tags point to the same old and new upstream revisions."""
    revisions = []
    for release in (installed, selected):
        repo, directory, commit = _tag_origin(parent, release)
        child_directory = (directory + nested.removeprefix(parent)).lstrip('/')
        if _tag_origin(nested, release) != (repo, child_directory, commit):
            return False
        revisions.append((repo, directory, commit))

    old, new = revisions
    return old[:2] == new[:2] and old[2] != new[2]


def _fixed(finding: Finding, proposed: dict) -> bool:
    selected = proposed.get(finding.module)
    if not selected or version(selected) <= version(finding.installed):
        return False

    old, new = _advisories(finding.module, finding.installed, selected)
    if finding.advisory in new:
        return False
    if finding.advisory in old:
        return True

    # A Go advisory may name a parent while the binary's package belongs to
    # a separately tagged nested module. Verify both installed and proposed tags.
    parent = finding.advisory_parent
    if not finding.module.startswith(parent + '/') or proposed.get(parent) != selected:
        return False
    old, new = _advisories(parent, finding.installed, selected)
    return (
        finding.advisory in old
        and finding.advisory not in new
        and _paired_releases(parent, finding.module, finding.installed, selected)
    )


def covered(binary: str, observed: list[Finding], root: Path, previous: dict) -> list:
    """Identify published findings lacking a corresponding source remediation."""
    alloy = document((root / 'builders/alloy/source.json').read_bytes())
    selection = document((root / 'build-inputs.json').read_bytes())
    proposed = {}
    if binary in ('alloy', 'alloy-beyla'):
        proposed = {n: p['version'] for n, p in alloy['security_modules'].items()}
        proposed['stdlib'] = alloy['go_version'].removeprefix('go')
    elif binary in ('prometheus-node-exporter', 'prometheus-chrony-exporter'):
        component = binary.removeprefix('prometheus-')
        exporter = document((root / 'builders' / component / 'source.json').read_bytes())
        proposed['stdlib'] = exporter['go_version'].removeprefix('go')
    else:
        component = 'discovery-bridge' if binary == 'discovery-bridge' else 'router-policy-agent'
        if selection['component_releases'][component] != previous['component_releases'][component]:
            # component_selection already authenticated a newly qualified release;
            # image qualification rescans the exact replacement binaries.
            return []
    blockers = []
    for finding in observed:
        if _fixed(finding, proposed):
            continue
        blockers.append(
            binary
            + ': '
            + finding.advisory
            + ' in '
            + finding.module
            + ' '
            + finding.installed
            + '; no verified fix is covered by the proposed inputs'
        )
    return blockers


def reconcile(root: Path, tools: Path, previous: dict) -> None:
    """Check published Go binaries against the proposed source remediations."""
    releases = [
        r
        for r in pages('repos/Lanrith/lanrith/releases?per_page=100')
        if not r['draft']
        and not r['prerelease']
        and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', r['tag_name'])
    ]
    if not releases:
        return
    release = max(releases, key=lambda r: version(r['tag_name']))
    require(
        release.get('immutable') is True,
        'Published vulnerability coverage needs an immutable release.',
    )
    assets = {a['name']: a for a in release['assets']}
    names = ['selection.json', 'selection.json.intoto.jsonl', 'security.json', 'go-binaries.tar.gz']
    require(
        all(
            n in assets
            and 0
            < assets[n]['size']
            <= (512 * 1024 * 1024 if n.endswith('.tar.gz') else 16 * 1024 * 1024)
            for n in names
        ),
        'Published Go inventory is missing or exceeds download bounds.',
    )
    spec = importlib.util.spec_from_file_location(
        'retained_security_scan', tools / 'scripts/security/security_audit.py'
    )
    scan = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scan)
    blockers = []
    with tempfile.TemporaryDirectory(prefix='lanrith-published-go.') as temporary:
        work = Path(temporary)
        for name in names:
            run(
                'gh',
                'release',
                'download',
                release['tag_name'],
                '--repo',
                'Lanrith/lanrith',
                '--dir',
                str(work),
                '--pattern',
                name,
                capture_output=True,
                timeout=300,
            )
        selected = document((work / 'selection.json').read_bytes())
        run(
            'gh',
            'attestation',
            'verify',
            str(work / 'selection.json'),
            '--bundle',
            str(work / 'selection.json.intoto.jsonl'),
            '--repo',
            'Lanrith/lanrith',
            '--signer-workflow',
            'Lanrith/lanrith/.github/workflows/build-base.yml',
            '--source-digest',
            sha(selected['source_commit']),
            '--signer-digest',
            sha(selected['signer_commit']),
            '--source-ref',
            'refs/heads/main',
            '--deny-self-hosted-runners',
            capture_output=True,
        )
        for name in ('security.json', 'go-binaries.tar.gz'):
            with (work / name).open('rb') as stream:
                require(
                    hashlib.file_digest(stream, 'sha256').hexdigest() == selected['files'][name],
                    'Published vulnerability subject differs from authenticated selection.',
                )
        old = document((work / 'security.json').read_bytes(), maximum=16 * 1024 * 1024)
        expected = scan.retained_binary_names(old['custom']['components'])
        binaries = work / 'binaries'
        binaries.mkdir()
        require(
            archive.extract(
                work / 'go-binaries.tar.gz',
                binaries,
                limits=archive.ArchiveLimits(
                    entries=len(expected), maximum_file=1024**3, maximum_size=2 * 1024**3
                ),
            )
            == expected,
            'Published Go binary coverage is incomplete.',
        )
        for name in sorted(expected):
            result = run(
                'govulncheck',
                '-json',
                '-mode=binary',
                str(binaries / name),
                capture_output=True,
                timeout=300,
            )
            observed = findings(result.stdout)
            blockers.extend(covered(name, observed, root, previous))
            if os.environ.get('LANRITH_EVIDENCE_DIR'):
                destination = Path(os.environ['LANRITH_EVIDENCE_DIR'])
                destination.mkdir(parents=True, exist_ok=True)
                identity = digest(canonical({'release': release['tag_name'], 'binary': name}))
                (destination / (identity + '.json')).write_bytes(
                    canonical(
                        {
                            'schema': 1,
                            'release': release['html_url'],
                            'selection_sha256': digest((work / 'selection.json').read_bytes()),
                            'binary': name,
                            'response_sha256': digest(result.stdout),
                            'retrieved_at': now(),
                        }
                    )
                )
                (destination / (identity + '.response.gz')).write_bytes(
                    gzip.compress(result.stdout, mtime=0)
                )
    require(
        not blockers,
        'Reachable published vulnerabilities require a reviewed remediation:\n'
        + '\n'.join(blockers),
    )
