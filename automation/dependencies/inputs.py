"""Authenticated version metadata and narrow dependency input validation."""

from __future__ import annotations

import datetime as dt
import re
import tempfile
import time
import urllib.error
import urllib.parse
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from typing import TYPE_CHECKING

from automation.common import (
    MaintenanceError,
    canonical,
    contents,
    digest,
    document,
    fetch,
    fetch_json,
    osv_queries,
    require,
    run,
    version,
)
from automation.dependencies import (
    embedded_go,
    go_dependencies,
    native_sources,
    python_dependencies,
)
from automation.review import proposal
from lanrith.build.https import HTTPSRequest
from lanrith.build.packages import npm_advisories

if TYPE_CHECKING:
    from collections.abc import Callable, Collection


NPM_LOCKFILE_VERSION = 3


class UpstreamImagePendingError(MaintenanceError):
    """A selected security version has not yet appeared in the official image registry."""

    def __init__(self, name: str, tag: str) -> None:
        """Retain only the allowlisted registry subject and a safe diagnostic."""
        self.subject = {'registry': 'registry-1.docker.io', 'image': 'library/' + name, 'tag': tag}
        super().__init__(
            'Waiting for official ' + name + ':' + tag + ' after three registry checks (HTTP 404).'
        )


def changed_fields(before: dict, after: dict) -> set:
    """Find changed values in two input records with the same field names."""
    require(
        isinstance(before, dict) and isinstance(after, dict) and set(before) == set(after),
        'Automatic updates cannot change the input schema.',
    )
    return {key for key in before if before[key] != after[key]}


def stable_patch(before: str, after: str, branches: Collection[str]) -> None:
    """Check that the patch advances within a supported release branch."""
    old, new = version(before), version(after)
    require(
        old[:2] == new[:2] and old < new and '.'.join(map(str, old[:2])) in branches,
        'Version change leaves its reviewed stable patch line.',
    )


def image(name: str, tag: str) -> str:
    """Resolve the selected container tag to a digest-pinned image reference."""
    require(
        name in ('golang', 'node') and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+-bookworm', tag),
        'Image is outside reviewed official toolchains.',
    )
    token = fetch_json(
        'https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/'
        + name
        + ':pull'
    )['token']
    request = HTTPSRequest(
        'https://registry-1.docker.io/v2/library/' + name + '/manifests/' + tag,
        headers={
            'Authorization': 'Bearer ' + token,
            'Accept': 'application/vnd.oci.image.index.v1+json, '
            'application/vnd.docker.distribution.manifest.list.v2+json',
        },
    )
    for attempt in range(3):
        try:
            with request.open(timeout=60) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
            break
        except urllib.error.HTTPError as error:
            error.close()
            if error.code != HTTPStatus.NOT_FOUND:
                raise
            if attempt == len((1, 3)):
                raise UpstreamImagePendingError(name, tag) from None
            time.sleep((1, 3)[attempt])
    require(len(raw) <= 2 * 1024 * 1024, 'Image index is too large.')
    value = document(raw)
    matches = [
        entry
        for entry in value['manifests']
        if entry.get('platform', {}).get('os') == 'linux'
        and entry['platform'].get('architecture') == 'amd64'
        and not entry['platform'].get('variant')
    ]
    require(
        len(matches) == 1 and re.fullmatch(r'sha256:[0-9a-f]{64}', matches[0]['digest']),
        'Official image has no unique native digest.',
    )
    return 'docker.io/library/' + name + '@' + matches[0]['digest']


def reason(identity: str, ecosystem: str, package: str, installed: str, fixed: str) -> dict:
    """Build an advisory record for the installed and fixed package versions."""
    raw = fetch('https://api.osv.dev/v1/vulns/' + identity)
    advisory = document(raw)
    require(
        advisory.get('id') == identity and not advisory.get('withdrawn'),
        'Advisory is missing or withdrawn.',
    )
    queries = [
        {'package': {'ecosystem': ecosystem, 'name': package}, 'version': v}
        for v in (installed, fixed)
    ]
    old, new = osv_queries(queries)
    require(
        identity in {v['id'] for v in old.get('vulns', [])}
        and identity not in {v['id'] for v in new.get('vulns', [])},
        'The recorded version change does not resolve this advisory.',
    )
    return {
        'id': identity,
        'type': 'security-fix',
        'ecosystem': ecosystem,
        'package': package,
        'installed': installed,
        'fixed': fixed,
        'source': 'https://api.osv.dev/v1/vulns/' + identity,
        'evidence_sha256': digest(canonical(advisory)),
    }


def go_security_update(current: str, branches: Collection[str]) -> tuple:
    """Find an eligible Go security release and its supporting advisories."""
    version(current)
    releases = fetch_json('https://go.dev/dl/?mode=json')
    candidates = [
        r['version'].removeprefix('go')
        for r in releases
        if r.get('stable') and version(r['version'].removeprefix('go'))[:2] == version(current)[:2]
    ]
    require(candidates, 'Go branch is no longer supported; human migration is required.')
    results = osv_queries([{'package': {'ecosystem': 'Go', 'name': 'stdlib'}, 'version': current}])[
        0
    ]
    if not results.get('vulns'):
        return current, []
    selected = max(candidates, key=version)
    if version(selected) <= version(current):
        return current, []
    stable_patch(current, selected, branches)
    remaining = osv_queries(
        [{'package': {'ecosystem': 'Go', 'name': 'stdlib'}, 'version': selected}]
    )[0]
    unresolved = {item['id'] for item in remaining.get('vulns', [])}
    reasons = [
        reason(v['id'], 'Go', 'stdlib', current, selected)
        for v in results['vulns']
        if v['id'] not in unresolved
    ]
    if not reasons:
        return current, []
    return selected, reasons


def node_security_update(
    current: str, branches: Collection[str], *, allow_minor: bool = False
) -> tuple:
    """Select an eligible Node.js security release and record the upstream reason."""
    old = version(current)
    require(str(old[0]) in branches, 'Node branch is not reviewed.')
    releases = fetch_json('https://nodejs.org/dist/index.json')
    choices = [
        r
        for r in releases
        if r.get('security') is True
        and r.get('lts')
        and version(r['version'])[0] == old[0]
        and (allow_minor or version(r['version'])[:2] == old[:2])
        and version(r['version']) > old
    ]
    if not choices:
        require(
            not any(
                r.get('security') is True
                and r.get('lts')
                and version(r['version'])[0] == old[0]
                and version(r['version']) > old
                for r in releases
            ),
            'Node security release requires a reviewed minor-version migration.',
        )
        return current, []
    selected = max(choices, key=lambda r: version(r['version']))
    fixed = selected['version'][1:]
    return fixed, [
        {
            'id': 'node-' + selected['version'],
            'type': 'node-security-release',
            'package': 'node',
            'ecosystem': 'Node.js',
            'installed': current,
            'fixed': fixed,
            'source': 'https://nodejs.org/dist/index.json',
            'evidence_sha256': digest(canonical(selected)),
        }
    ]


def npm_reason(identity: str, package: str, installed: str, fixed: str) -> dict:
    """Bind an npm fix to reviewed GitHub evidence and fresh registry applicability."""
    advisory = npm_advisories.github_advisory(identity, request=fetch)
    old_version, new_version = version(installed), version(fixed)
    require(
        old_version < new_version and old_version[0] == new_version[0],
        'npm security fixes must advance within the installed major version.',
    )
    require(
        any(
            version(boundary)[0] == new_version[0] and version(boundary) <= new_version
            for boundary in npm_advisories.fixed_versions(advisory, package)
        ),
        'The GitHub advisory does not identify a compatible fixed npm version.',
    )
    findings = npm_advisories.bulk(
        [{'name': package, 'version': value} for value in (installed, fixed)], request=fetch
    )['findings']
    require(
        any(
            item['query']['version'] == installed and identity in item['advisories']
            for item in findings
        )
        and not any(
            item['query']['version'] == fixed and identity in item['advisories']
            for item in findings
        ),
        'The recorded npm version change does not resolve this advisory.',
    )
    # Daily exploit-probability scores and discussion metadata do not change the
    # affected/fixed versions. Retain the full response, but bind approval to the
    # advisory itself so those independent updates cannot churn a qualified PR.
    security_evidence = {
        key: value for key, value in advisory.items() if key not in {'epss', 'comments', 'credits'}
    }
    return {
        'id': identity,
        'type': 'security-fix',
        'ecosystem': 'npm',
        'package': package,
        'installed': installed,
        'fixed': fixed,
        'source': npm_advisories.GITHUB_URL + identity,
        'evidence_sha256': digest(canonical(security_evidence)),
    }


def validate_reason(record: dict) -> None:
    """Recheck a proposed security fix against current advisory metadata."""
    if (
        record['type'] == 'security-fix'
        and record['ecosystem'] == 'npm'
        and record['source'] == npm_advisories.GITHUB_URL + record['id']
    ):
        fresh = npm_reason(record['id'], record['package'], record['installed'], record['fixed'])
        require(fresh == record, 'Advisory evidence changed since this candidate was proposed.')
        return
    require(
        record['type'] == 'security-fix'
        and record['source'] == 'https://api.osv.dev/v1/vulns/' + record['id']
        and re.fullmatch(
            r'(?:GO-[0-9]{4}-[0-9]+|GHSA-[a-z0-9-]+|CVE-[0-9]{4}-[0-9]+)', record['id']
        ),
        'Unapproved advisory identity or source.',
    )
    # Modified upstream advisories need a fresh candidate, not a silently changed review.
    fresh = reason(
        record['id'], record['ecosystem'], record['package'], record['installed'], record['fixed']
    )
    require(fresh == record, 'Advisory evidence changed since this candidate was proposed.')


def has_reason(reasons: list[dict], ecosystem: str, package: str, before: str, after: str) -> None:
    """Require evidence for the named package and version transition."""
    require(
        any(
            r['type'] == 'security-fix'
            and r['ecosystem'] == ecosystem
            and r['package'] == package
            and r['installed'] == before
            and r['fixed'] == after
            for r in reasons
        ),
        'A version change has no matching security-fix reason: '
        f'{ecosystem} {package} {before} -> {after}',
    )


def validate_go(before: str, after: str, reasons: list[dict], policy: dict) -> None:
    """Check the toolchain update against policy and its advisory evidence."""
    old, new = before.removeprefix('go'), after.removeprefix('go')
    stable_patch(old, new, policy['go_branches'])
    has_reason(reasons, 'Go', 'stdlib', old, new)


def lock_values(raw: bytes) -> dict:
    """Index the package versions recorded in the npm lockfile."""
    result = {}
    for line in raw.decode().splitlines():
        if line and not line.startswith('#'):
            key, separator, value = line.partition('=')
            require(separator and key not in result, 'Malformed builder lock input.')
            result[key] = value
    return result


HUMAN_NATIVE_REVIEW = 'Native source upgrade requires independent human review.'
HUMAN_NPM_REVIEW = (
    'UI dependency change outside the approved patch set requires independent human review.'
)
HUMAN_REVIEW_FINDINGS = frozenset((HUMAN_NATIVE_REVIEW, HUMAN_NPM_REVIEW))


def npm_requires_human(name: str, before: str, after: str, policy: dict) -> bool:
    """Decide whether the npm version change requires human review under policy."""
    old, new = version(before), version(after)
    require(
        old[0] == new[0] and old < new,
        'UI security fix must advance an existing stable major version.',
    )
    return not policy.get('automatic_minor_security_updates', False) and (
        name not in policy['npm_packages'] or old[:2] != new[:2]
    )


def npm_direct_version(name: str, requested: str, lock: dict) -> str:
    """Bind a direct range to its installed version before authorizing a fix."""
    require(
        isinstance(requested, str) and re.fullmatch(r'[~^]?[0-9]+\.[0-9]+\.[0-9]+', requested),
        'UI direct dependency range requires a reviewed migration.',
    )
    installed = lock['packages'].get('node_modules/' + name, {}).get('version')
    require(isinstance(installed, str), 'UI direct dependency has no locked version.')
    actual, lower = version(installed), version(requested.lstrip('~^'))
    if requested.startswith('~'):
        matches = actual[:2] == lower[:2] and actual >= lower
    elif requested.startswith('^'):
        prefix = 1 if lower[0] else 2 if lower[1] else 3
        matches = actual[:prefix] == lower[:prefix] and actual >= lower
    else:
        matches = actual == lower
    require(matches, 'UI direct dependency differs from its locked version.')
    return installed


def npm_registry_source(name: str, selected: str) -> str:
    """Identify the registry metadata for an exact validated package and version."""
    version(selected)
    require(re.fullmatch(r'(?:@[a-z0-9._-]+/)?[a-z0-9._-]+', name), 'Invalid npm package identity.')
    return 'https://registry.npmjs.org/' + urllib.parse.quote(name, safe='') + '/' + selected


def npm_dependency_reason(parent: dict, name: str, installed: str, selected: str) -> dict:
    """Record the minimum existing dependency required by an advisory-fixed parent."""
    require(
        parent['type'] == 'security-fix' and parent['ecosystem'] == 'npm',
        'A companion update needs an advisory-fixed parent.',
    )
    source = npm_registry_source(parent['package'], parent['fixed'])
    metadata = fetch_json(source)
    requested = metadata.get('dependencies', {}).get(name)
    require(
        isinstance(requested, str) and re.fullmatch(r'[~^]?[0-9]+\.[0-9]+\.[0-9]+', requested),
        'Companion dependency has no simple stable lower bound.',
    )
    require(
        selected == requested.lstrip('~^')
        and version(installed) < version(selected)
        and version(installed)[0] == version(selected)[0],
        'Companion update must be the required minimum within its existing major.',
    )
    return {
        'id': 'npm-required:'
        + parent['package']
        + '@'
        + parent['fixed']
        + ':'
        + name
        + '@'
        + selected,
        'type': 'npm-security-dependency',
        'ecosystem': 'npm',
        'package': name,
        'installed': installed,
        'fixed': selected,
        'source': source,
        'evidence_sha256': digest(canonical(metadata)),
    }


def validate_npm_dependency_reason(record: dict, reasons: list[dict]) -> dict:
    """Verify the companion update against the advisory-fixed parent and its registry metadata."""
    parents = [
        r
        for r in reasons
        if r['type'] == 'security-fix'
        and r['ecosystem'] == 'npm'
        and npm_registry_source(r['package'], r['fixed']) == record['source']
    ]
    require(parents, 'Companion update has no authenticated security-fix parent.')
    parent = parents[0]
    require(
        npm_dependency_reason(parent, record['package'], record['installed'], record['fixed'])
        == record,
        'Companion dependency evidence changed.',
    )
    return parent


def has_npm_reason(reasons: list[dict], path: str, old: dict, new: dict) -> None:
    """Require an advisory or a verified transitive requirement for this lockfile change."""
    name = path.rsplit('node_modules/', 1)[-1]
    installed, selected = old[path]['version'], new[path]['version']
    matching = [
        r
        for r in reasons
        if r['ecosystem'] == 'npm'
        and r['package'] == name
        and r['installed'] == installed
        and r['fixed'] == selected
    ]
    if any(r['type'] == 'security-fix' for r in matching):
        return
    companions = [r for r in matching if r['type'] == 'npm-security-dependency']
    require(
        companions, 'UI dependency change has no advisory or required companion reason: ' + name
    )
    instances = [path for path in old if path and path.rsplit('node_modules/', 1)[-1] == name]
    require(
        instances == ['node_modules/' + name]
        and all(
            name not in old.get('', {}).get(group, {})
            for group in ('dependencies', 'devDependencies')
        ),
        'Companion update must identify one existing transitive dependency.',
    )
    for companion in companions:
        parent = validate_npm_dependency_reason(companion, reasons)
        path = 'node_modules/' + parent['package']
        require(
            old.get(path, {}).get('version') == parent['installed']
            and new.get(path, {}).get('version') == parent['fixed']
            and name in new[path].get('dependencies', {}),
            'Companion update is disconnected from its locked security fix.',
        )


def _review_npm_dependencies(
    before: tuple[dict, dict],
    after: tuple[dict, dict],
    reasons: list[dict],
    policy: dict,
) -> bool:
    old_package, old_lock = before
    new_package, new_lock = after
    manual = False
    fields = changed_fields(old_package, new_package)
    require(
        fields <= {'dependencies', 'devDependencies', 'overrides'},
        'UI manifest changed commands or metadata.',
    )
    old_overrides, new_overrides = (
        old_package.get('overrides', {}),
        new_package.get('overrides', {}),
    )
    for name in changed_fields(old_overrides, new_overrides):
        old_value, new_value = old_overrides[name], new_overrides[name]
        require(
            all(
                isinstance(v, str) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', v)
                for v in (old_value, new_value)
            ),
            'UI override must remain an exact stable version.',
        )
        has_reason(reasons, 'npm', name, old_value, new_value)
        manual = npm_requires_human(name, old_value, new_value, policy) or manual
    for name in changed_fields(old_overrides, new_overrides):
        instances = [
            value
            for path, value in new_lock['packages'].items()
            if path and path.rsplit('node_modules/', 1)[-1] == name
        ]
        require(
            instances and all(value['version'] == new_overrides[name] for value in instances),
            'UI override does not match every locked instance.',
        )
    for group in ('dependencies', 'devDependencies'):
        old, new = old_package.get(group, {}), new_package.get(group, {})
        for name in changed_fields(old, new):
            installed = npm_direct_version(name, old[name], old_lock)
            require(
                new_lock['packages'].get('node_modules/' + name, {}).get('version') == new[name],
                'UI direct fix must pin the new locked version exactly.',
            )
            if policy.get('automatic_minor_security_updates', False):
                has_reason(reasons, 'npm', name, installed, new[name])
            if npm_requires_human(name, installed, new[name], policy):
                has_reason(reasons, 'npm', name, installed, new[name])
                manual = True
    return manual


def validate_npm_manifests(
    before: tuple[bytes, bytes], after: tuple[bytes, bytes], reasons: list[dict], policy: dict
) -> bool:
    """Compare npm package and lockfile changes with the proposed update reasons."""
    old_package, old_lock = (document(v) for v in before)
    new_package, new_lock = (document(v) for v in after)
    manual = _review_npm_dependencies(
        (old_package, old_lock), (new_package, new_lock), reasons, policy
    )
    require(
        changed_fields(old_lock, new_lock) <= {'packages'}
        and new_lock.get('lockfileVersion') == NPM_LOCKFILE_VERSION,
        'UI lockfile changed its format or unrelated metadata.',
    )
    old, new = old_lock['packages'], new_lock['packages']
    require(set(old) == set(new), 'Adding or removing dependencies requires human review.')
    changed = []
    for path in sorted(old):
        if old[path] == new[path]:
            continue
        if path == '':
            require(
                changed_fields(old[path], new[path]) <= {'dependencies', 'devDependencies'},
                'UI root lock metadata changed.',
            )
            for group in ('dependencies', 'devDependencies'):
                require(
                    new[path].get(group) == new_package.get(group), 'UI manifest and lock disagree.'
                )
            continue
        require(
            set(old[path]) == set(new[path]),
            'npm lock metadata changed for '
            + path
            + ': added '
            + ', '.join(sorted(set(new[path]) - set(old[path])))
            + '; removed '
            + ', '.join(sorted(set(old[path]) - set(new[path])))
            + '. Preserve the reviewed toolchain or request a metadata review.',
        )
        fields = changed_fields(old[path], new[path])
        require(
            fields
            <= {'version', 'resolved', 'integrity', 'dependencies', 'peerDependencies', 'engines'},
            'UI dependency changed installation hooks, executables or unrelated metadata.',
        )
        name = path.rsplit('node_modules/', 1)[-1]
        if policy.get('automatic_minor_security_updates', False):
            has_npm_reason(reasons, path, old, new)
        if npm_requires_human(name, old[path]['version'], new[path]['version'], policy):
            has_npm_reason(reasons, path, old, new)
            manual = True
        metadata = fetch_json(
            'https://registry.npmjs.org/'
            + urllib.parse.quote(name, safe='')
            + '/'
            + new[path]['version']
        )
        for field in fields & {'dependencies', 'peerDependencies', 'engines'}:
            require(
                new[path].get(field) == metadata.get(field),
                'UI dependency constraints differ from its registry metadata.',
            )
        dist = metadata['dist']
        require(
            new[path]['resolved'] == dist['tarball']
            and new[path]['integrity'] == dist['integrity']
            and urllib.parse.urlsplit(dist['tarball']).hostname == 'registry.npmjs.org'
            and new[path]['integrity'].startswith('sha512-'),
            'UI dependency does not match its registry integrity.',
        )
        changed.append(name)
    require(
        changed and any(r['ecosystem'] == 'npm' and r['package'] in changed for r in reasons),
        'UI patch has no matching advisory fix.',
    )
    for r in reasons:
        if r['ecosystem'] == 'npm':
            matching = [
                (p, v)
                for p, v in old.items()
                if p.rsplit('node_modules/', 1)[-1] == r['package']
                and v.get('version') == r['installed']
            ]
            require(
                matching and all(new[p]['version'] == r['fixed'] for p, _ in matching),
                'UI patch did not apply the recorded fix to all affected instances.',
            )
    return manual


def ui_manifests(pin: dict, patch: bytes) -> tuple:
    """Reconstruct the UI dependency manifests at the pinned source revision."""
    require(len(patch) <= 1024 * 1024, 'UI patch is too large.')
    paths = re.findall(rb'^\+\+\+ b/(.+)$', patch, re.MULTILINE)
    require(
        paths
        and len(paths) == len(set(paths))
        and set(paths) <= {b'internal/web/ui/package.json', b'internal/web/ui/package-lock.json'},
        'UI patch touches executable source.',
    )
    allowed = {b'internal/web/ui/package.json', b'internal/web/ui/package-lock.json'}
    headers = re.findall(rb'^diff --git a/(.+) b/(.+)$', patch, re.MULTILINE)
    require(
        all(a == b and a in allowed for a, b in headers)
        and not re.search(
            rb'^(?:GIT binary patch|new file mode|deleted file mode|'
            rb'old mode|new mode|rename |copy )',
            patch,
            re.MULTILINE,
        ),
        'UI patch changes file type, identity or binary source.',
    )

    with tempfile.TemporaryDirectory(prefix='lanrith-ui-review.') as temporary:
        root = Path(temporary)
        for filename in ('package.json', 'package-lock.json'):
            path = root / 'internal/web/ui' / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(
                contents('grafana/alloy', 'internal/web/ui/' + filename, pin['commit'])
            )
        run('git', 'init', '-q', str(root), capture_output=True)
        patch_file = root / 'dependency.patch'
        patch_file.write_bytes(patch)
        run('git', 'apply', '--check', str(patch_file), cwd=root, capture_output=True)
        run('git', 'apply', str(patch_file), cwd=root, capture_output=True)
        require(
            all(
                p.is_file() and not p.is_symlink() and p.stat().st_size <= 4 * 1024 * 1024
                for p in (
                    root / 'internal/web/ui/package.json',
                    root / 'internal/web/ui/package-lock.json',
                )
            ),
            'UI manifests must remain bounded regular files.',
        )
        return tuple(
            (root / 'internal/web/ui' / filename).read_bytes()
            for filename in ('package.json', 'package-lock.json')
        )


@dataclass(frozen=True)
class DependencyRevision:
    """Selected dependency changes and access to related files at the same revision."""

    changes: dict[str, bytes]
    read: Callable[[str], bytes]


@dataclass
class _DependencyReview:
    before: DependencyRevision
    after: DependencyRevision
    reasons: list[dict]
    policy: dict

    def _manifests(self) -> None:
        require(
            set(self.before.changes) == set(self.after.changes)
            and len(self.before.changes) <= self.policy['maximum_changes'],
            'Unexpected update file coverage.',
        )
        if {'pyproject.toml', 'requirements.txt'} & set(self.before.changes):
            python_dependencies.validate(
                (self.before.read('pyproject.toml'), self.before.read('requirements.txt')),
                (self.after.read('pyproject.toml'), self.after.read('requirements.txt')),
                self.reasons,
                allow_minor=self.policy.get('automatic_minor_security_updates', False),
            )
        if {'go.mod', 'go.sum'} & set(self.before.changes):
            go_dependencies.validate(
                (self.before.read('go.mod'), self.before.read('go.sum')),
                (self.after.read('go.mod'), self.after.read('go.sum')),
                self.reasons,
                allow_minor=self.policy.get('automatic_minor_security_updates', False),
            )

    def _toolchains(self, old_raw: bytes, new_raw: bytes) -> None:
        old, new = document(old_raw), document(new_raw)
        require(
            changed_fields(old, new) <= {'go', 'integration_image'}, 'Toolchain schema changed.'
        )
        for role in changed_fields(old['go'], new['go']):
            validate_go(old['go'][role], new['go'][role], self.reasons, self.policy)
        previous_changed = old['go'].get('previous') != new['go'].get('previous')
        image_changed = old.get('integration_image') != new.get('integration_image')
        require(
            not image_changed or previous_changed,
            'Integration image changed without a previous compiler security update.',
        )
        if 'integration_image' in old and previous_changed:
            require(
                image_changed
                and new['integration_image']
                == image('golang', new['go']['previous'] + '-bookworm'),
                'Integration image does not match the selected compiler.',
            )

    def _node_release(self, old: dict, new: dict) -> None:
        if self.policy.get('automatic_minor_security_updates', False):
            before_node, after_node = (
                version(old['node_version']),
                version(new['node_version']),
            )
            require(
                before_node < after_node and before_node[0] == after_node[0],
                'Node security update leaves its supported stable major.',
            )
        else:
            stable_patch(
                old['node_version'],
                new['node_version'],
                ['.'.join(map(str, version(old['node_version'])[:2]))],
            )
        require(
            str(version(new['node_version'])[0]) in self.policy['node_branches']
            and any(
                r['type'] == 'node-security-release'
                and r['installed'] == old['node_version']
                and r['fixed'] == new['node_version']
                for r in self.reasons
            ),
            'Node patch has no matching security release.',
        )
        require(
            new['node_image'] == image('node', new['node_version'] + '-bookworm'),
            'Node image does not match its security release.',
        )

    def _component(self, path: str, old_raw: bytes, new_raw: bytes) -> None:
        old, new = document(old_raw), document(new_raw)
        allowed = (
            {
                'go_version',
                'go_image',
                'node_version',
                'node_image',
                'package_version',
                'security_modules',
            }
            if 'alloy' in path
            else {'go_version', 'builder', 'security_modules', 'package_version'}
        )
        fields = changed_fields(old, new)
        require(fields <= allowed, 'Component update changed reviewed source or build recipes.')
        if 'security_modules' in fields:
            embedded_go.validate(
                old['security_modules'],
                new['security_modules'],
                self.reasons,
                allow_minor=self.policy.get('automatic_minor_security_updates', False),
                profile=path.split('/')[1],
            )
            require(
                'package_version' in fields,
                'Embedded security updates must advance the local package revision.',
            )
        if 'go_version' in fields:
            validate_go(old['go_version'], new['go_version'], self.reasons, self.policy)
            key = 'go_image' if 'alloy' in path else 'builder'
            require(
                new[key] == image('golang', new['go_version'].removeprefix('go') + '-bookworm'),
                'Go image differs from the authenticated selected version.',
            )
        require(
            not fields & {'go_image', 'builder'} or 'go_version' in fields,
            'Image changed without a compiler security update.',
        )
        if fields & {'node_version', 'node_image'}:
            self._node_release(old, new)
        if 'package_version' in fields:
            prefix, separator, number = old['package_version'].rpartition('+lanrith')
            require(
                separator
                and new['package_version'] == prefix + '+lanrith' + str(int(number) + 1)
                and (
                    (
                        'alloy' in path
                        and 'builders/alloy/ui-dependencies.patch' in self.after.changes
                    )
                    or 'security_modules' in fields
                ),
                'Unexpected local package revision.',
            )

    def _platform_inputs(self, old_raw: bytes, new_raw: bytes) -> None:
        old, new = document(old_raw), document(new_raw)
        require(
            changed_fields(old, new)
            <= {
                'custom_package_inputs',
                'debian_snapshot',
                'security_snapshot',
                'debian_release_sha256',
                'security_release_sha256',
                'component_releases',
            },
            'Platform selection changed unrelated inputs.',
        )
        for name, expected in new['custom_package_inputs'].items():
            require(
                name.startswith('builders/') and digest(self.after.read(name)) == expected,
                'Custom input selection differs from the actual reviewed bytes.',
            )
        require(
            set(old['custom_package_inputs']) == set(new['custom_package_inputs']),
            'Custom recipe coverage changed.',
        )
        if old['component_releases'] != new['component_releases']:
            for component in changed_fields(old['component_releases'], new['component_releases']):
                a, b = (
                    old['component_releases'][component],
                    new['component_releases'][component],
                )
                stable_patch(a['tag'], b['tag'], ['.'.join(map(str, version(a['tag'])[:2]))])
                require(
                    b['repository'] in self.policy['component_repositories']
                    and b == proposal.component_selection(b['repository'], b['tag']),
                    'Component release lacks matching qualified provenance.',
                )
        self._debian_snapshots(old, new)

    def _debian_snapshots(self, old: dict, new: dict) -> None:
        for key, archive, suite in (
            ('debian_snapshot', 'debian', 'trixie'),
            ('security_snapshot', 'debian-security', 'trixie-security'),
        ):
            if new[key] != old[key]:
                require(
                    any(r['type'] == 'debian-security-fix' for r in self.reasons),
                    'Unrelated daily Debian snapshot churn.',
                )
                require(
                    re.fullmatch('[0-9]{8}T[0-9]{6}Z', new[key])
                    and new[key] >= old[key]
                    and dt.datetime.strptime(new[key], '%Y%m%dT%H%M%SZ').replace(tzinfo=dt.UTC)
                    <= dt.datetime.now(dt.UTC),
                    'Debian snapshot moved backwards or into the future.',
                )
                metadata = fetch(
                    f'https://snapshot.debian.org/archive/{archive}/{new[key]}/dists/{suite}/Release'
                )
                field = (
                    'security_release_sha256'
                    if archive.endswith('security')
                    else 'debian_release_sha256'
                )
                require(
                    digest(metadata) == new[field],
                    'Debian selection metadata does not match its snapshot.',
                )

    def _builder_lock(self, old_raw: bytes, new_raw: bytes) -> None:
        old, new = lock_values(old_raw), lock_values(new_raw)
        fields = changed_fields(old, new)
        require(
            fields
            and all(
                re.fullmatch(
                    r'DEBIAN_(?:BOOKWORM_)?(?:SECURITY_)?(?:SNAPSHOT|RELEASE_SHA256)', field
                )
                for field in fields
            ),
            'Builder lock changed unrelated recipes or compilers.',
        )
        selection = document(self.after.read('build-inputs.json'))
        for prefix, archive, suite in (
            ('DEBIAN', 'debian', 'trixie'),
            ('DEBIAN_SECURITY', 'debian-security', 'trixie-security'),
            ('DEBIAN_BOOKWORM', 'debian', 'bookworm'),
            ('DEBIAN_BOOKWORM_SECURITY', 'debian-security', 'bookworm-security'),
        ):
            if prefix + '_SNAPSHOT' in fields or prefix + '_RELEASE_SHA256' in fields:
                require(
                    new[prefix + '_SNAPSHOT'] == selection['debian_snapshot'],
                    'Builder snapshot differs from platform selection.',
                )
                raw = fetch(
                    f'https://snapshot.debian.org/archive/{archive}/'
                    f'{new[prefix + "_SNAPSHOT"]}/dists/{suite}/Release'
                )
                require(
                    digest(raw) == new[prefix + '_RELEASE_SHA256'],
                    'Builder archive metadata digest differs.',
                )

    def _package_policy(self, old_raw: bytes, new_raw: bytes) -> None:
        old, new = document(old_raw), document(new_raw)
        require(
            changed_fields(old, new) <= {'required_exact_packages', 'local_package_sources'},
            'Update weakens a security rule.',
        )
        selection = document(self.after.read('build-inputs.json'))
        expected = {
            'alloy': document(self.after.read('builders/alloy/source.json'))['package_version']
        }
        for component in ('node-exporter', 'chrony-exporter'):
            exporter = document(self.after.read('builders/' + component + '/source.json'))
            expected['prometheus-' + component] = exporter['package_version']
        unbound_version = lock_values(self.after.read('builders/unbound-source.lock'))[
            'UNBOUND_VERSION'
        ]
        expected.update(
            dict.fromkeys(('unbound', 'libunbound8', 'unbound-anchor'), unbound_version)
        )
        for component, pin in selection['component_releases'].items():
            for name in (
                ['discovery-bridge']
                if component == 'discovery-bridge'
                else ['router-policy-reader', 'router-policy-helper', 'router-policy-collector']
            ):
                expected[name] = pin['tag'][1:]
        for name in changed_fields(old['required_exact_packages'], new['required_exact_packages']):
            require(
                name in expected and new['required_exact_packages'][name] == expected[name],
                'Package policy version is not derived from selected inputs.',
            )
        for name in changed_fields(old['local_package_sources'], new['local_package_sources']):
            a, b = old['local_package_sources'][name], new['local_package_sources'][name]
            require(
                name in expected
                and changed_fields(a, b) == {'version'}
                and b['version'] == expected[name],
                'Local source policy changed more than its selected package version.',
            )

    def validate(self) -> list[str]:
        manual_findings = []
        self._manifests()

        paired_manifests = {'go.mod', 'go.sum', 'pyproject.toml', 'requirements.txt'}
        for path in sorted(self.before.changes.keys() - paired_manifests):
            old_raw, new_raw = self.before.changes[path], self.after.changes[path]
            if path == '.go-version':
                validate_go(
                    old_raw.decode().strip(), new_raw.decode().strip(), self.reasons, self.policy
                )
            elif path in (
                'builders/alloy/source.json',
                'builders/node-exporter/source.json',
                'builders/chrony-exporter/source.json',
            ):
                self._component(path, old_raw, new_raw)
            elif path == 'builders/alloy/ui-dependencies.patch':
                pin = document(self.before.read('builders/alloy/source.json'))
                if validate_npm_manifests(
                    ui_manifests(pin, old_raw),
                    ui_manifests(pin, new_raw),
                    self.reasons,
                    self.policy,
                ):
                    manual_findings.append(HUMAN_NPM_REVIEW)
            elif path == 'builders/unbound-source.lock':
                native_sources.validate_unbound(old_raw, new_raw, self.reasons)
                manual_findings.append(HUMAN_NATIVE_REVIEW)
            else:
                validators = {
                    '.github/toolchains.json': self._toolchains,
                    'build-inputs.json': self._platform_inputs,
                    'builders/build-inputs.lock': self._builder_lock,
                    'security/policy.json': self._package_policy,
                }
                validate = validators.get(path)
                if validate is None:
                    message = 'This path needs human review: ' + path
                    raise MaintenanceError(message)
                validate(old_raw, new_raw)

        return manual_findings


def validate_changes(
    before: DependencyRevision,
    after: DependencyRevision,
    reasons: list[dict],
    policy: dict,
) -> list[str]:
    """Validate selected dependency changes against their source revisions and review policy."""
    return _DependencyReview(before, after, reasons, policy).validate()
