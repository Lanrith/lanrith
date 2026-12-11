"""Resolve security-only proposals without executing dependency install hooks."""

import datetime as dt
import gzip
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from automation.common import (
    MaintenanceError,
    api,
    canonical,
    contents,
    digest,
    document,
    fetch,
    fetch_json,
    pages,
    repository,
    require,
    run,
    sha,
    version,
)
from automation.dependencies import (
    embedded_go,
    go_dependencies,
    inputs,
    native_sources,
    npm_toolchain,
    published_go,
    python_dependencies,
)
from automation.release import evidence
from automation.release.release_authorization import validate_record
from lanrith.build.executables import build_tool
from lanrith.build.packages import go_security, npm_advisories, remediation


def component_selection(repo: str, tag: str) -> dict:
    """Resolve the qualified component release and its evidence for a tag."""
    repository(repo)
    version(tag)
    release = api('repos/' + repo + '/releases/tags/' + tag)
    require(
        release.get('immutable') is True and not release['draft'] and not release['prerelease'],
        'Component is not a qualified stable release.',
    )
    name = 'release.json' if repo.endswith('/discovery-bridge') else 'component-release.json'
    with tempfile.TemporaryDirectory(prefix='lanrith-component.') as temporary:
        root = Path(temporary)
        run(
            'gh',
            'release',
            'download',
            tag,
            '--repo',
            repo,
            '--dir',
            str(root),
            '--pattern',
            name,
            '--pattern',
            name + '.intoto.jsonl',
            '--pattern',
            'update-record.json',
            '--pattern',
            'update-record.json.intoto.jsonl',
            capture_output=True,
        )
        raw = (root / name).read_bytes()
        manifest = document(raw)
        revision = sha(manifest['source_commit'])
        require(
            manifest['version'] == tag[1:], 'Component release version differs from its manifest.'
        )
        run(
            'gh',
            'attestation',
            'verify',
            str(root / name),
            '--bundle',
            str(root / (name + '.intoto.jsonl')),
            '--repo',
            repo,
            '--signer-workflow',
            repo + '/.github/workflows/build-release.yml',
            '--source-digest',
            revision,
            '--signer-digest',
            revision,
            '--source-ref',
            'refs/heads/main',
            '--deny-self-hosted-runners',
            capture_output=True,
        )
        audit = (root / 'update-record.json').read_bytes()
        history = document(audit)
        require(
            history['repository'] == repo
            and history['source_commit'] == revision
            and history['version'].removeprefix('v') == tag[1:]
            and history['pull_requests']
            and all(p['validation'] for p in history['pull_requests']),
            'Component lacks its qualified change and approval history.',
        )
        run(
            'gh',
            'attestation',
            'verify',
            str(root / 'update-record.json'),
            '--bundle',
            str(root / 'update-record.json.intoto.jsonl'),
            '--repo',
            repo,
            '--signer-workflow',
            repo + '/.github/workflows/build-release.yml',
            '--source-digest',
            revision,
            '--signer-digest',
            revision,
            '--source-ref',
            'refs/heads/main',
            '--deny-self-hosted-runners',
            capture_output=True,
        )
        for pull in history['pull_requests']:
            if not pull['approvals']:
                validate_record(
                    repo, revision, pull, contents(repo, 'security/update-policy.json', revision)
                )
        files = {name: digest(raw), 'update-record.json': digest(audit)}
        if repo.endswith('/discovery-bridge'):
            files.update(
                {
                    n: h
                    for n, h in manifest['platforms']['amd64']['artifacts'].items()
                    if n.endswith('_amd64.deb')
                }
            )
        else:
            files.update(
                {
                    n: r['sha256']
                    for n, r in manifest['files'].items()
                    if n.endswith('_amd64.deb') or n == 'security.txt'
                }
            )
        require(
            any(n.endswith('_amd64.deb') for n in files), 'Component contains no native package.'
        )
        return {
            'repository': repo,
            'tag': tag,
            'source_commit': revision,
            'workflow_commit': revision,
            'files': files,
        }


def component_reason(component: str, old: dict, selected: dict) -> dict:
    """Record the component release behind a proposed pin change."""
    return {
        'id': selected['repository'] + '@' + selected['tag'],
        'type': 'qualified-component-update',
        'package': component,
        'ecosystem': 'Lanrith',
        'installed': old['tag'],
        'fixed': selected['tag'],
        'source': 'https://github.com/'
        + selected['repository']
        + '/releases/tag/'
        + selected['tag'],
        'evidence_sha256': digest(canonical(selected)),
    }


def _fixed_versions(advisory: dict, name: str, installed: str) -> list[str]:
    choices = []
    for affected in advisory['affected']:
        if affected.get('package', {}).get('name') != name:
            continue
        for interval in affected.get('ranges', []):
            for event in interval.get('events', []):
                value = event.get('fixed')
                if (
                    value
                    and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', value)
                    and version(value)[0] == version(installed)[0]
                    and version(value) > version(installed)
                ):
                    choices.append(value)
    return choices


def _restore_direct_dependencies(ui: Path, requested: dict, direct: dict) -> dict:
    # Temporarily request exact transitive fixes so npm supplies their registry
    # metadata. Restore the original direct dependency set before reconciliation;
    # a fix must still satisfy its existing parents without adding dependencies.
    package_path = ui / 'package.json'
    selected_package = document(package_path.read_bytes())
    final_package = requested
    for group in ('dependencies', 'devDependencies'):
        for name in direct:
            if name in final_package.get(group, {}):
                final_package[group][name] = selected_package[group][name]
    package_path.write_text(json.dumps(final_package, indent=2) + '\n')
    return final_package


def _restore_locked_packages(
    ui: Path, before: tuple, final_package: dict, direct: dict, targets: dict
) -> None:
    # Preserve every unrelated locked package, including other approved packages.
    # npm then verifies compatibility with the selected direct and transitive fixes.
    lock_path = ui / 'package-lock.json'
    resolved = document(lock_path.read_bytes())
    root_record = document(before[1])['packages']['']
    for group in ('dependencies', 'devDependencies'):
        if group in root_record:
            root_record[group] = final_package[group]
    resolved['packages'][''] = root_record
    for name, record in document(before[1])['packages'].items():
        package_name = name.rsplit('node_modules/', 1)[-1]
        if (
            name
            and package_name not in targets
            and not ('vitest' in direct and package_name.startswith('@vitest/'))
            and name in resolved['packages']
        ):
            resolved['packages'][name] = record
    lock_path.write_text(json.dumps(resolved, indent=2) + '\n')


def _resolved_ui_reasons(after: tuple, lock: dict, reasons: list) -> list:
    new_lock = document(after[1])['packages']
    final_reasons = []
    for r in reasons:
        matching = [
            new_lock[p]['version']
            for p, v in lock['packages'].items()
            if p.rsplit('node_modules/', 1)[-1] == r['package']
            and v.get('version') == r['installed']
        ]
        require(
            matching and len(set(matching)) == 1,
            'UI fix did not resolve every affected instance consistently.',
        )
        final_reasons.append(
            inputs.npm_reason(r['id'], r['package'], r['installed'], matching[0])
            if r['source'] == npm_advisories.GITHUB_URL + r['id']
            else inputs.reason(r['id'], 'npm', r['package'], r['installed'], matching[0])
        )
    return final_reasons


def _update_ui_overrides(ui: Path, fixes: dict) -> dict:
    package_path = ui / 'package.json'
    requested = document(package_path.read_bytes())
    for name, fixed in fixes.items():
        if name in requested.get('overrides', {}):
            require(
                isinstance(requested['overrides'][name], str)
                and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', requested['overrides'][name]),
                'UI override requires a reviewed migration: ' + name,
            )
            requested['overrides'][name] = fixed
    package_path.write_text(json.dumps(requested, indent=2) + '\n')
    return requested


def _add_companion_reasons(after: tuple, lock: dict, targets: dict, reasons: list[dict]) -> None:
    new_lock = document(after[1])['packages']
    for path, old in lock['packages'].items():
        if not path or path not in new_lock or old.get('version') == new_lock[path].get('version'):
            continue
        name = path.rsplit('node_modules/', 1)[-1]
        if name in targets:
            continue
        parents = [
            r
            for r in reasons
            if r['type'] == 'security-fix'
            and name in new_lock.get('node_modules/' + r['package'], {}).get('dependencies', {})
        ]
        require(parents, 'npm changed an unrelated dependency: ' + name)
        reasons.append(
            inputs.npm_dependency_reason(
                parents[0], name, old['version'], new_lock[path]['version']
            )
        )


def _unfixed_npm(advisory: dict, name: str, source: str) -> bool:
    if source != 'npm':
        return remediation.osv_unfixed(advisory, {'ecosystem': 'npm', 'name': name})
    affected = [
        item
        for item in advisory['vulnerabilities']
        if item.get('package') == {'ecosystem': 'npm', 'name': name}
    ]
    return bool(
        affected
        and all(
            'first_patched_version' in item and item['first_patched_version'] is None
            for item in affected
        )
    )


def npm_updates(pin: dict, patch: bytes, policy: dict) -> tuple:
    """Rebuild npm dependency updates from the pinned frontend source and policy."""
    before = inputs.ui_manifests(pin, patch)
    old_package, lock = map(document, before)
    scan = npm_advisories.report(npm_advisories.lock_modules(lock), request=fetch)
    identified = {}
    for finding in sorted(scan['findings'], key=lambda item: item['source'] == 'npm'):
        name, installed = finding['query']['package']['name'], finding['query']['version']
        for identity in finding['advisories']:
            identified[name, installed, identity] = finding['source']
    fixes, reasons = {}, []
    for (name, installed, identity), source in sorted(identified.items()):
        if source == 'npm':
            advisory = npm_advisories.github_advisory(identity, request=fetch)
            choices = [
                value
                for value in npm_advisories.fixed_versions(advisory, name)
                if version(value)[0] == version(installed)[0]
                and version(value) > version(installed)
            ]
        else:
            advisory = fetch_json('https://api.osv.dev/v1/vulns/' + identity)
            choices = _fixed_versions(advisory, name, installed)
        if not choices and _unfixed_npm(advisory, name, source):
            continue
        require(
            choices,
            'UI advisory needs a major-version or source migration: ' + name + ' ' + identity,
        )
        patch_choices = [v for v in choices if version(v)[:2] == version(installed)[:2]]
        fixed = min(patch_choices or choices, key=version)
        fixes[name] = max((fixed, fixes.get(name, fixed)), key=version)
        reasons.append(
            inputs.npm_reason(identity, name, installed, fixed)
            if source == 'npm'
            else inputs.reason(identity, 'npm', name, installed, fixed)
        )
    if not fixes:
        return patch, []
    # Vitest's packages share a patch line; resolve its direct parent to the fixed mocker line.
    direct = {
        n: v
        for n, v in fixes.items()
        if n in old_package.get('devDependencies', {}) or n in old_package.get('dependencies', {})
    }
    for name, fixed in fixes.items():
        if name.startswith('@vitest/'):
            direct['vitest'] = max((fixed, direct.get('vitest', fixed)), key=version)
    targets = {**fixes, **direct}
    with tempfile.TemporaryDirectory(prefix='lanrith-ui-proposal.') as temporary:
        root = Path(temporary)
        npm_environment = npm_toolchain.environment(pin, root)
        ui = root / 'internal/web/ui'
        ui.mkdir(parents=True)
        for name in ('package.json', 'package-lock.json'):
            (ui / name).write_bytes(
                contents('grafana/alloy', 'internal/web/ui/' + name, pin['commit'])
            )
        run('git', 'init', '-q', str(root), capture_output=True)
        run('git', 'add', 'internal', cwd=root, capture_output=True)
        patch_path = root / 'existing.patch'
        patch_path.write_bytes(patch)
        run('git', 'apply', str(patch_path), cwd=root, capture_output=True)
        requested = _update_ui_overrides(ui, fixes)
        run(
            'npm',
            'install',
            '--package-lock-only',
            '--ignore-scripts',
            '--no-audit',
            '--no-fund',
            '--save-exact',
            *(name + '@' + value for name, value in sorted(targets.items())),
            cwd=ui,
            env=npm_environment,
            capture_output=True,
            timeout=300,
        )
        final_package = _restore_direct_dependencies(ui, requested, direct)
        _restore_locked_packages(ui, before, final_package, direct, targets)
        run(
            'npm',
            'install',
            '--package-lock-only',
            '--ignore-scripts',
            '--no-audit',
            '--no-fund',
            cwd=ui,
            env=npm_environment,
            capture_output=True,
            timeout=300,
        )
        after = tuple((ui / name).read_bytes() for name in ('package.json', 'package-lock.json'))
        # Resolve all findings against the actual final graph, not intermediate requested versions.
        reasons = _resolved_ui_reasons(after, lock, reasons)
        _add_companion_reasons(after, lock, targets, reasons)
        inputs.validate_npm_manifests(before, after, reasons, policy)
        require(
            not npm_advisories.admission_report(
                npm_advisories.lock_modules(document(after[1])), request=fetch
            )['blocking_findings'],
            'Resolved UI dependencies still have fixable security findings.',
        )
        result = run(
            'git',
            'diff',
            '--no-ext-diff',
            '--',
            'internal/web/ui/package.json',
            'internal/web/ui/package-lock.json',
            cwd=root,
            capture_output=True,
        ).stdout
        return result, reasons


def debian_reasons(tools: Path) -> list:
    """Collect Debian security updates for the latest release selection."""
    releases = pages('repos/Lanrith/lanrith/releases?per_page=100')
    releases = [
        r
        for r in releases
        if not r['draft']
        and not r['prerelease']
        and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', r['tag_name'])
    ]
    if not releases:
        return []
    release = max(releases, key=lambda r: version(r['tag_name']))
    with tempfile.TemporaryDirectory(prefix='lanrith-debian-proposal.') as temporary:
        root = Path(temporary)
        run(
            'gh',
            'release',
            'download',
            release['tag_name'],
            '--repo',
            'Lanrith/lanrith',
            '--dir',
            str(root),
            '--pattern',
            'selection.json',
            '--pattern',
            'selection.json.intoto.jsonl',
            '--pattern',
            'package-sources.json',
            capture_output=True,
        )
        selection = document((root / 'selection.json').read_bytes())
        run(
            'gh',
            'attestation',
            'verify',
            str(root / 'selection.json'),
            '--bundle',
            str(root / 'selection.json.intoto.jsonl'),
            '--repo',
            'Lanrith/lanrith',
            '--signer-workflow',
            'Lanrith/lanrith/.github/workflows/build-base.yml',
            '--source-digest',
            sha(selection['source_commit']),
            '--signer-digest',
            sha(selection['signer_commit']),
            '--source-ref',
            'refs/heads/main',
            '--deny-self-hosted-runners',
            capture_output=True,
        )
        sources = (root / 'package-sources.json').read_bytes()
        require(
            digest(sources) == selection['files']['package-sources.json'],
            'Installed source inventory differs from its provenance.',
        )
        raw = fetch(
            'https://security-tracker.debian.org/tracker/data/json', maximum=128 * 1024 * 1024
        )
        tracker = json.loads(raw)
        spec = importlib.util.spec_from_file_location(
            'debian_gate', tools / 'scripts/security/audit_debian_vulnerabilities.py'
        )
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        findings = gate.evaluate(document(sources)['packages'], tracker, 'trixie')[0]
        result = []
        for identity, package, installed, fixed, urgency in findings:
            require(
                urgency == 'available-fix',
                'Debian advisory has no available fixed version: ' + identity,
            )
            record = tracker[package][identity]
            result.append(
                {
                    'id': identity,
                    'type': 'debian-security-fix',
                    'package': package,
                    'ecosystem': 'Debian',
                    'installed': installed,
                    'fixed': fixed,
                    'source': 'https://security-tracker.debian.org/tracker/data/json',
                    'evidence_sha256': digest(canonical(record)),
                }
            )
        return result


def refresh_snapshot(root: Path) -> None:
    """Refresh the pinned Debian snapshot metadata in the build inputs."""
    stamp = (
        dt.datetime.now(dt.UTC)
        .replace(minute=0, second=0, microsecond=0)
        .strftime('%Y%m%dT%H%M%SZ')
    )
    selection = document((root / 'build-inputs.json').read_bytes())
    path = root / 'builders/build-inputs.lock'
    text = path.read_text()
    require(
        all(stamp >= selection[key] for key in ('debian_snapshot', 'security_snapshot')),
        'Snapshot would regress.',
    )
    metadata_rows = []
    for prefix, archive, suite in (
        ('DEBIAN', 'debian', 'trixie'),
        ('DEBIAN_SECURITY', 'debian-security', 'trixie-security'),
        ('DEBIAN_BOOKWORM', 'debian', 'bookworm'),
        ('DEBIAN_BOOKWORM_SECURITY', 'debian-security', 'bookworm-security'),
    ):
        metadata = fetch(
            f'https://snapshot.debian.org/archive/{archive}/{stamp}/dists/{suite}/Release',
            maximum=2 * 1024 * 1024,
        )
        require(b'\nSHA256:\n' in metadata, 'Debian snapshot has no archive digest coverage.')
        metadata_rows.append((prefix, archive, metadata))
    previous = inputs.lock_values(text.encode())
    if all(
        previous[prefix + '_RELEASE_SHA256'] == digest(metadata)
        for prefix, archive, metadata in metadata_rows
    ):
        return
    for prefix, archive, metadata in metadata_rows:
        for key, value in (
            (prefix + '_SNAPSHOT', stamp),
            (prefix + '_RELEASE_SHA256', digest(metadata)),
        ):
            text, count = re.subn(r'^' + key + r'=.+$', key + '=' + value, text, flags=re.MULTILINE)
            require(count == 1, 'Expected one builder lock entry: ' + key)
        if 'BOOKWORM' not in prefix:
            selection[
                'security_release_sha256'
                if archive.endswith('security')
                else 'debian_release_sha256'
            ] = digest(metadata)
    selection['debian_snapshot'] = selection['security_snapshot'] = stamp
    path.write_text(text)
    (root / 'build-inputs.json').write_bytes(canonical(selection))


def _record_go_scan(
    result: subprocess.CompletedProcess, compiler: str, assessment: dict | None = None
) -> None:
    destination = os.environ.get('LANRITH_EVIDENCE_DIR')
    if not destination:
        return
    path = Path(destination)
    path.mkdir(parents=True, exist_ok=True)
    identity = digest(canonical({'scan': 'go-source', 'compiler': compiler}))
    raw = result.stdout + result.stderr
    record = {
        'schema': 1,
        'kind': 'go-source-security-scan',
        'compiler': compiler,
        'exit_status': result.returncode,
        'response_sha256': digest(raw),
        'stdout_sha256': digest(result.stdout),
        'stderr_sha256': digest(result.stderr),
        'retrieved_at': dt.datetime.now(dt.UTC).isoformat(),
        'security_assessment': assessment,
    }
    (path / (identity + '.json')).write_bytes(canonical(record))
    (path / (identity + '.response.gz')).write_bytes(gzip.compress(raw, mtime=0))


def scan_go(root: Path, previous: str, reasons: list[dict], policy: dict) -> None:
    """Scan with the exact reviewed compiler, including an authenticated proposed fix."""
    selected = (root / '.go-version').read_text().strip()
    require(
        re.fullmatch(r'1\.[0-9]+\.[0-9]+', selected)
        and '.'.join(selected.split('.')[:2]) in policy['go_branches'],
        'Source scan needs an exact reviewed stable Go version.',
    )
    if selected != previous:
        inputs.validate_go(previous, selected, reasons, policy)
        matching = [
            r
            for r in reasons
            if r['type'] == 'security-fix'
            and r['ecosystem'] == 'Go'
            and r['package'] == 'stdlib'
            and r['installed'] == previous
            and r['fixed'] == selected
        ]
        for record in matching:
            inputs.validate_reason(record)

    # No +auto: source manifests cannot select a different compiler. Official Go
    # downloads the exact SDK through the proxy and verifies it with sum.golang.org.
    env = {**go_dependencies.environment(), 'GOTOOLCHAIN': 'go' + selected}
    compiler = subprocess.run(
        [build_tool('go'), 'env', 'GOVERSION'],
        check=False,
        cwd=root,
        env=env,
        capture_output=True,
        timeout=300,
    )
    require(
        compiler.returncode == 0 and compiler.stdout.decode().strip() == 'go' + selected,
        'Source scanner did not obtain the exact verified Go compiler: '
        + (compiler.stdout + compiler.stderr).decode(errors='replace')[-2000:],
    )
    sys.stdout.write('Source scan compiler: ' + compiler.stdout.decode().strip() + '\n')
    result = subprocess.run(
        [build_tool('govulncheck'), '-json', './...'],
        check=False,
        cwd=root,
        env=env,
        capture_output=True,
        timeout=600,
    )
    _record_go_scan(result, selected)
    require(
        result.returncode == 0,
        'Reachable Go vulnerability or incomplete source scan: '
        + (result.stdout + result.stderr).decode(errors='replace')[-2000:],
    )
    assessment = go_security.assess(result.stdout, mode='source', compiler=selected)
    _record_go_scan(result, selected, assessment)
    sys.stdout.write(
        'Source security admission: '
        + assessment['admission_result']
        + '; awaiting upstream fixes: '
        + str(len(assessment['awaiting_upstream_fixes']))
        + '\n'
    )
    require(not assessment['blocking_findings'], 'Reachable Go vulnerability has a published fix.')


def _update_project_toolchains(root: Path, policy: dict, reasons: list) -> None:
    if (root / 'requirements.txt').exists():
        reasons.extend(
            python_dependencies.update(
                root, allow_minor=policy.get('automatic_minor_security_updates', False)
            )
        )
    if (root / 'go.mod').exists():
        reasons.extend(
            go_dependencies.update(
                root, allow_minor=policy.get('automatic_minor_security_updates', False)
            )
        )
    for name in ('.go-version',):
        current = (root / name).read_text().strip()
        selected, found = inputs.go_security_update(current, policy['go_branches'])
        reasons.extend(found)
        if selected != current:
            (root / name).write_text(selected + '\n')
    toolchains = root / '.github/toolchains.json'
    if toolchains.exists():
        value = document(toolchains.read_bytes())
        previous = value['go'].get('previous')
        for role, current in value['go'].items():
            selected, found = inputs.go_security_update(current, policy['go_branches'])
            reasons.extend(found)
            value['go'][role] = selected
        if 'integration_image' in value and value['go']['previous'] != previous:
            value['integration_image'] = inputs.image(
                'golang', value['go']['previous'] + '-bookworm'
            )
        toolchains.write_bytes(canonical(value))


def update_builder_go_inputs(root: Path, policy: dict, reasons: list) -> None:
    """Resolve builder compilers and exporter dependencies with the same verified pin policy."""
    for name in (
        'builders/alloy/source.json',
        'builders/node-exporter/source.json',
        'builders/chrony-exporter/source.json',
    ):
        path = root / name
        pin = document(path.read_bytes())
        current = pin['go_version'].removeprefix('go')
        selected, found = inputs.go_security_update(current, policy['go_branches'])
        reasons.extend(found)
        if selected != current:
            pin['go_version'] = ('go' if 'builder' in pin else '') + selected
            pin['builder' if 'builder' in pin else 'go_image'] = inputs.image(
                'golang', selected + '-bookworm'
            )
        if 'builder' in pin:
            previous = pin['security_modules']
            pin['security_modules'], found = embedded_go.update(
                previous,
                allow_minor=policy.get('automatic_minor_security_updates', False),
                profile=path.parent.name,
            )
            reasons.extend(found)
            if pin['security_modules'] != previous:
                prefix, separator, number = pin['package_version'].rpartition('+lanrith')
                require(separator and number.isdigit(), 'Exporter has no local package revision.')
                pin['package_version'] = prefix + '+lanrith' + str(int(number) + 1)
        path.write_bytes(canonical(pin))


def update_alloy_dependencies(
    root: Path, policy: dict, reasons: list, *, blocked: list | None = None
) -> dict:
    """Update independent Alloy inputs while retaining unresolved upstream publication evidence."""
    alloy = root / 'builders/alloy/source.json'
    pin = document(alloy.read_bytes())
    selected, found = inputs.node_security_update(
        pin['node_version'],
        policy['node_branches'],
        allow_minor=policy.get('automatic_minor_security_updates', False),
    )
    if selected != pin['node_version']:
        try:
            selected_image = inputs.image('node', selected + '-bookworm')
        except inputs.UpstreamImagePendingError as pending:
            if blocked is None:
                raise
            blocked.append(
                {
                    'scanner': 'node-image',
                    'state': 'waiting-for-upstream',
                    'error': str(pending),
                    'upstream': pending.subject,
                    'reasons': found,
                }
            )
        else:
            pin['node_version'] = selected
            pin['node_image'] = selected_image
            reasons.extend(found)
            alloy.write_bytes(canonical(pin))
    patch = root / 'builders/alloy/ui-dependencies.patch'

    previous_modules = pin['security_modules']
    pin['security_modules'], embedded_reasons = embedded_go.update(
        previous_modules, allow_minor=policy.get('automatic_minor_security_updates', False)
    )
    reasons.extend(embedded_reasons)
    updated, found = npm_updates(pin, patch.read_bytes(), policy)
    if updated != patch.read_bytes() or pin['security_modules'] != previous_modules:
        prefix, separator, number = pin['package_version'].rpartition('+lanrith')
        require(separator and number.isdigit(), 'Alloy package has no reviewed local revision.')
        pin['package_version'] = prefix + '+lanrith' + str(int(number) + 1)
        patch.write_bytes(updated)
        alloy.write_bytes(canonical(pin))
    reasons.extend(found)
    return pin


def _update_debian_snapshot(root: Path, tools: Path, reasons: list, blocked: list | None) -> None:
    try:
        found = debian_reasons(tools)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        if blocked is None:
            raise
        blocked.append({'scanner': 'debian', 'error': str(error)[-2000:]})
        return
    if found:
        refresh_snapshot(root)
        unbound_fixes = {r['fixed'] for r in found if r['package'] == 'unbound'}
        if unbound_fixes:
            require(
                len(unbound_fixes) == 1,
                'Unbound advisories disagree on the required source version.',
            )
            path = root / 'builders/unbound-source.lock'
            path.write_bytes(native_sources.unbound(path.read_bytes(), unbound_fixes.pop()))
        reasons.extend(found)


def _update_component_releases(root: Path, reasons: list) -> dict:
    selection = document((root / 'build-inputs.json').read_bytes())
    for component, old in selection['component_releases'].items():
        values = pages('repos/' + old['repository'] + '/releases?per_page=100')
        tags = [
            r['tag_name']
            for r in values
            if not r['draft']
            and not r['prerelease']
            and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', r['tag_name'])
            and version(r['tag_name'])[:2] == version(old['tag'])[:2]
        ]
        if tags and version(max(tags, key=version)) > version(old['tag']):
            selected = component_selection(old['repository'], max(tags, key=version))
            selection['component_releases'][component] = selected
            reasons.append(component_reason(component, old, selected))
    selection['custom_package_inputs'] = {
        path.relative_to(root).as_posix(): digest(path.read_bytes())
        for path in sorted((root / 'builders').rglob('*'))
        if path.is_file() and '__pycache__' not in path.parts
    }
    (root / 'build-inputs.json').write_bytes(canonical(selection))
    return selection


def _write_package_policy(root: Path, pin: dict, selection: dict) -> None:
    security_path = root / 'security/policy.json'
    security = document(security_path.read_bytes())
    versions = {'alloy': pin['package_version']}
    for component in ('node-exporter', 'chrony-exporter'):
        exporter = document((root / 'builders' / component / 'source.json').read_bytes())
        versions['prometheus-' + component] = exporter['package_version']
    unbound_version = inputs.lock_values((root / 'builders/unbound-source.lock').read_bytes())[
        'UNBOUND_VERSION'
    ]
    versions.update(dict.fromkeys(('unbound', 'libunbound8', 'unbound-anchor'), unbound_version))
    for component, selected in selection['component_releases'].items():
        for name in (
            ['discovery-bridge']
            if component == 'discovery-bridge'
            else ['router-policy-reader', 'router-policy-helper', 'router-policy-collector']
        ):
            versions[name] = selected['tag'][1:]
    for name, value in versions.items():
        security['required_exact_packages'][name] = value
        security['local_package_sources'][name]['version'] = value
    security_path.write_bytes(canonical(security))


def propose(
    root: Path, tools: Path, repo: str, producer: str, *, blocked: list | None = None
) -> dict | None:
    """Record the dependency changes and their reasons for a security proposal."""
    repository(repo)
    policy_raw = (root / 'security/update-policy.json').read_bytes()
    policy = document(policy_raw)
    require(
        policy['repository'] == repo and policy['paid_ai'] is False,
        'Proposal policy is for another repository.',
    )
    base = run('git', 'rev-parse', 'HEAD', cwd=root, capture_output=True, text=True).stdout.strip()
    require(
        not run('git', 'status', '--porcelain', cwd=root, capture_output=True).stdout,
        'Proposals need a clean checkout.',
    )
    before = {
        name: (root / name).read_bytes()
        for name in run(
            'git', 'ls-files', '-z', cwd=root, capture_output=True, text=True
        ).stdout.split('\0')
        if name
    }
    reasons = []
    _update_project_toolchains(root, policy, reasons)
    if repo == 'Lanrith/lanrith':
        update_builder_go_inputs(root, policy, reasons)
        pin = update_alloy_dependencies(root, policy, reasons, blocked=blocked)
        _update_debian_snapshot(root, tools, reasons, blocked)
        selection = _update_component_releases(root, reasons)
        _write_package_policy(root, pin, selection)

        published_go.reconcile(root, tools, document(before['build-inputs.json']))
    if (root / 'go.mod').exists():
        # Source reachability and authoritative patch availability determine admission.
        scan_go(root, before['.go-version'].decode().strip(), reasons, policy)
    after = {name: (root / name).read_bytes() for name in before}
    changed = {name for name in before if before[name] != after[name]}
    if not changed:
        if blocked:
            if all(item.get('state') == 'waiting-for-upstream' for item in blocked):
                return None
            message = 'No independent update candidate; scans remain blocked: ' + '; '.join(
                item['scanner'] + ': ' + item['error'] for item in blocked
            )
            raise MaintenanceError(message)
        sys.stdout.write('No new security input change is required.\n')
        return None
    # Canonical formatting by itself is not an update reason.
    require(reasons, 'Input bytes changed without a security or qualified-component reason.')
    reasons = sorted(
        {canonical(r): r for r in reasons}.values(),
        key=lambda r: (r['type'], r['package'], r['installed'], r['fixed'], r['id']),
    )
    manual_findings = inputs.validate_changes(
        inputs.DependencyRevision({n: before[n] for n in changed}, before.__getitem__),
        inputs.DependencyRevision({n: after[n] for n in changed}, after.__getitem__),
        reasons,
        policy,
    )
    record = evidence.candidate(
        evidence.ProposalSource(repo, base, policy_raw),
        evidence.ChangedInputs({n: before[n] for n in changed}, {n: after[n] for n in changed}),
        reasons,
        producer,
        requires_human=bool(manual_findings),
    )
    evidence.write(root / evidence.CANDIDATE, record)
    sys.stdout.write(
        str('Prepared ' + record['candidate_id'] + ' for ' + record['remediation_id']) + '\n'
    )
    return record
