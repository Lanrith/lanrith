"""Prepare complete workflow changes for human review, never automatic approval."""

import datetime as dt
import importlib.util
import re
import tempfile
from pathlib import Path

from automation.common import (
    MaintenanceError,
    api,
    canonical,
    contents,
    digest,
    document,
    pages,
    repository,
    require,
    run,
    sha,
    timestamp,
    version,
)
from automation.release import release_authorization

MIN_CONTROLLER_REFERENCES = 5


REPO = 'Lanrith/lanrith'
PIN = re.compile(
    r'(?m)^(\s+(?:- )?uses: )([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@'
    r'([0-9a-f]{40})( # v([0-9]+\.[0-9]+\.[0-9]+))$'
)
CONTROLLER = re.compile(r'Lanrith/lanrith/\.github/workflows/[a-z-]+\.yml@[0-9a-f]{40}')


class ControllerAssessmentPendingError(MaintenanceError):
    """An authenticated controller release is still waiting for a healthy assessment."""


def assessment_ready(report: dict, selection: dict) -> None:
    """Separate known waiting conditions from invalid evidence and scanner failures."""
    require(
        report['platform_version'] == selection['version']
        and report['inventory_sha256'] == selection['files']['inventory.json']
        and not set(selection['files'].values()) & set(report['revoked_sha256'])
        and not report['scanner_errors']
        and report['result'] == ('fail' if report['failures'] else 'pass'),
        'Controller retained security assessment is incomplete or invalid.',
    )
    age = dt.datetime.now(dt.UTC) - timestamp(report['assessed_at'])
    require(age >= dt.timedelta(0), 'Controller assessment is future-dated.')
    if report['result'] == 'fail' or age > dt.timedelta(hours=18):
        message = (
            'Controller '
            + selection['version']
            + ' is awaiting a fresh passing security assessment.'
        )
        raise ControllerAssessmentPendingError(message)
    require(not report['failures'], 'Passing controller assessment contains failures.')


def proposal_paths(root: Path, repo: str) -> list:
    """Stage the workflow changes and the evidence required by this repository."""
    repository(repo)
    paths = [
        '.github/workflows/',
        'security/automation-update.json',
        'security/slsa-assessment.json' if repo == REPO else 'security/maintenance-source.json',
    ]
    for name in paths:
        path = root / name
        require(
            not path.is_symlink()
            and not any((root / parent).is_symlink() for parent in Path(name).parents),
            'Workflow proposal evidence must not contain symlinks.',
        )
        require(
            path.is_dir() if name.endswith('/') else path.is_file(),
            'Workflow proposal is missing required evidence: ' + name,
        )
    return paths


def action_changes(before: str, after: str) -> list:
    """List changes to the pinned workflow actions."""
    old, new = list(PIN.finditer(before)), list(PIN.finditer(after))
    require(len(old) == len(new) and old, 'Action update changed its pin inventory.')

    def mask_pins(text: str) -> str:
        return PIN.sub(lambda match: match[1] + match[2] + '@PIN', text)

    require(
        mask_pins(before) == mask_pins(after),
        'Action update contains changes outside SHA pins and version annotations.',
    )
    changes = []
    for a, b in zip(old, new, strict=False):
        require(
            a[2] == b[2] and a[1] == b[1],
            'Action update changed its repository or execution context.',
        )
        if a.groups()[2:] == b.groups()[2:]:
            continue
        require(
            version(a[5]) < version(b[5]) and version(a[5])[0] == version(b[5])[0],
            'Action migration needs a separately prepared human change.',
        )
        upstream = '/'.join(b[2].split('/')[:2])
        require(
            upstream != REPO, 'Shared controller updates require the complete authenticated bundle.'
        )
        release = api('repos/' + upstream + '/releases/tags/v' + b[5])
        require(
            not release['draft'] and not release['prerelease'],
            'Action version is not a published stable release.',
        )
        target = api('repos/' + upstream + '/git/ref/tags/v' + b[5])['object']
        if target['type'] == 'tag':
            target = api('repos/' + upstream + '/git/tags/' + sha(target['sha']))['object']
        require(
            target['type'] == 'commit' and target['sha'] == b[3],
            'Action pin differs from its upstream version.',
        )
        comparison = api('repos/' + upstream + '/compare/' + a[3] + '...' + b[3])
        require(
            comparison['status'] == 'ahead' and comparison['merge_base_commit']['sha'] == a[3],
            'Action update is not a forward change on its published source history.',
        )
        changes.append(
            {
                'repository': upstream,
                'from': a[3],
                'to': b[3],
                'version': 'v' + b[5],
                'review_diff': 'https://github.com/' + upstream + '/compare/' + a[3] + '...' + b[3],
            }
        )
    require(changes, 'Action update contains no advancement.')
    return changes


def merge_action_update(before: str, proposed: str, current: str) -> tuple:
    """Validate against protected main, then compose only the changed pins."""
    changes = action_changes(before, proposed)
    old, new, selected = (list(PIN.finditer(text)) for text in (before, proposed, current))
    require(len(old) == len(selected), 'Prepared Action pin inventory changed.')
    replacements = []
    for a, b, c in zip(old, new, selected, strict=False):
        require(a.groups()[:2] == c.groups()[:2], 'Prepared Action execution context changed.')
        if a.groups()[2:] == b.groups()[2:]:
            continue
        require(
            c.groups()[2:] in (a.groups()[2:], b.groups()[2:]),
            'Action discovery PRs propose conflicting pins; resolve their upstream version first.',
        )
        replacements.append((c.start(), c.end(), b[0]))
    for start, end, replacement in reversed(replacements):
        current = current[:start] + replacement + current[end:]
    return current, changes


def controller_source(tools: Path, chosen: dict, releases: list[dict]) -> dict:
    """Materialize the selected controller source for review."""
    require(chosen.get('immutable') is True, 'Controller release must be immutable.')
    spec = importlib.util.spec_from_file_location(
        'controller_publication', tools / 'scripts/maintenance/watchdog.py'
    )
    watchdog = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(watchdog)
    publication = watchdog.verified_publication(REPO, releases, chosen)
    require(publication is not None, 'Controller lacks authenticated publication verification.')
    with tempfile.TemporaryDirectory(prefix='lanrith-controller.') as temporary:
        root = Path(temporary)

        def download(tag: str, names: list[str]) -> None:
            for name in names:
                run(
                    'gh',
                    'release',
                    'download',
                    tag,
                    '--repo',
                    REPO,
                    '--dir',
                    temporary,
                    '--pattern',
                    name,
                    capture_output=True,
                )

        download(
            chosen['tag_name'],
            ['selection.json', 'selection.json.intoto.jsonl', 'update-record.json'],
        )
        selection = document((root / 'selection.json').read_bytes())
        commit = sha(selection['source_commit'])
        require(
            selection['version'] == chosen['tag_name']
            and selection['repository'] == REPO
            and selection['signer_commit'] == commit,
            'Controller release source and workflow identities differ.',
        )
        run(
            'gh',
            'attestation',
            'verify',
            str(root / 'selection.json'),
            '--bundle',
            str(root / 'selection.json.intoto.jsonl'),
            '--repo',
            REPO,
            '--signer-workflow',
            REPO + '/.github/workflows/build-base.yml',
            '--source-digest',
            commit,
            '--signer-digest',
            commit,
            '--source-ref',
            'refs/heads/main',
            '--deny-self-hosted-runners',
            capture_output=True,
        )
        download(publication['tag_name'], ['publication-verification.json'])
        verification_raw = (root / 'publication-verification.json').read_bytes()
        require(
            any(
                a['name'] == 'publication-verification.json'
                and a['digest'] == 'sha256:' + digest(verification_raw)
                for a in publication['assets']
            ),
            'Downloaded controller verification changed after authentication.',
        )
        verification = document(verification_raw)
        require(
            verification['source_commit'] == commit and verification['tag'] == chosen['tag_name'],
            'Controller publication and selection identify different source.',
        )
        history_raw = (root / 'update-record.json').read_bytes()
        require(
            digest(history_raw) == verification['update_record_sha256'],
            'Controller authorization record differs from verified publication.',
        )
        history = document(history_raw)
        require(
            history['repository'] == REPO
            and history['source_commit'] == commit
            and history['pull_requests']
            and all(p['validation'] for p in history['pull_requests']),
            'Controller has incomplete qualification history.',
        )

        for pull in history['pull_requests']:
            if not pull['approvals']:
                release_authorization.validate_record(
                    REPO, commit, pull, contents(REPO, 'security/update-policy.json', commit)
                )
        suffix = '-' + selection['files']['inventory.json'][:12]
        assessments = [
            r
            for r in releases
            if not r['draft']
            and r['tag_name'].startswith('assessment-')
            and r['tag_name'].endswith(suffix)
        ]
        if not assessments:
            message = (
                'Controller '
                + selection['version']
                + ' is awaiting its retained security assessment.'
            )
            raise ControllerAssessmentPendingError(message)
        assessment = max(assessments, key=lambda r: r['tag_name'])
        require(assessment.get('immutable') is True, 'Controller assessment is mutable.')
        download(
            assessment['tag_name'],
            ['security-assessment.json', 'security-assessment.json.intoto.jsonl'],
        )
        report = document((root / 'security-assessment.json').read_bytes())
        signer = sha(report['source_commit'])
        run(
            'gh',
            'attestation',
            'verify',
            str(root / 'security-assessment.json'),
            '--bundle',
            str(root / 'security-assessment.json.intoto.jsonl'),
            '--repo',
            REPO,
            '--signer-workflow',
            REPO + '/.github/workflows/security-audit.yml',
            '--source-digest',
            signer,
            '--signer-digest',
            signer,
            '--source-ref',
            'refs/heads/main',
            '--deny-self-hosted-runners',
            capture_output=True,
        )
        assessment_ready(report, selection)
        return {
            'schema': 2,
            'repository': REPO,
            'version': chosen['tag_name'],
            'source_commit': commit,
            'publication_audit': publication['html_url'],
            'retained_assessment': assessment['html_url'],
            'verification_record_sha256': digest(
                (root / 'publication-verification.json').read_bytes()
            ),
            'authorization_record_sha256': digest(history_raw),
            'release_authorization': 'independent-review'
            if all(p['approvals'] for p in history['pull_requests'])
            else 'maintainer-merge',
        }


def update_controller(root: Path, selected: dict) -> None:
    """Update the workflows that consume the selected maintenance controller."""
    path = root / 'security/maintenance-source.json'
    old = document(path.read_bytes())
    require(
        version(selected['version']) > version(old['version']),
        'Controller update is not a stable advancement.',
    )
    changes, references, collectors = {}, 0, 0
    for workflow in sorted((root / '.github/workflows').glob('*.yml')):
        text = workflow.read_text()
        updated, count = re.subn(
            r'(Lanrith/lanrith/\.github/workflows/[a-z-]+\.yml@)'
            + re.escape(old['source_commit'])
            + r'\b',
            lambda m: m[1] + selected['source_commit'],
            text,
        )
        references += count
        updated, count = re.subn(
            r'(repository: Lanrith/lanrith\s+ref: )' + re.escape(old['source_commit']) + r'\b',
            lambda m: m[1] + selected['source_commit'],
            updated,
        )
        collectors += count
        if text != updated:
            changes[workflow] = updated
    require(
        references >= MIN_CONTROLLER_REFERENCES and collectors == 1,
        'Controller reference inventory is incomplete.',
    )
    require(
        not any(old['source_commit'] in value for value in changes.values()),
        'Controller update left an obsolete reference.',
    )
    for workflow, text in changes.items():
        workflow.write_text(text)
    path.write_bytes(canonical(selected))
    # Bootstrap the complete updater and recovery callers in the same reviewed
    # transaction as their qualified implementation, then keep them pinned too.
    for filename, title, cron in (
        ('maintenance-reconcile.yml', 'Reconcile security automation', '47 * * * *'),
        ('prepare-workflow-updates.yml', 'Prepare complete workflow updates', '37 */6 * * *'),
    ):
        permissions = (
            (
                '      contents: read\n      actions: write\n      pull-requests: read\n'
                '      checks: read\n      issues: write\n'
            )
            if filename.startswith('maintenance-')
            else ('      contents: read\n      actions: read\n      pull-requests: read\n')
        )
        (root / '.github/workflows' / filename).write_text(
            'name: ' + title + '\non:\n  schedule:\n'
            "    - cron: '"
            + cron
            + "'\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  maintain:\n"
            "    if: github.ref == 'refs/heads/main'\n    permissions:\n"
            + permissions
            + '    uses: Lanrith/lanrith/.github/workflows/'
            + filename
            + '@'
            + selected['source_commit']
            + '\n    secrets: inherit\n'
        )


def _update_controller_release(root: Path, tools: Path, reasons: list) -> None:
    releases = pages('repos/' + REPO + '/releases?per_page=100')
    stable = [
        r
        for r in releases
        if not r['draft']
        and not r['prerelease']
        and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', r['tag_name'])
    ]
    require(stable, 'No qualified controller release is available.')
    chosen = max(stable, key=lambda r: version(r['tag_name']))
    old = document((root / 'security/maintenance-source.json').read_bytes())
    if version(chosen['tag_name']) > version(old['version']):
        selected = controller_source(tools, chosen, releases)
        for filename in ('maintenance-reconcile.yml', 'prepare-workflow-updates.yml'):
            require(
                contents(REPO, '.github/workflows/' + filename, selected['source_commit']),
                'Qualified controller does not yet support complete update and recovery callers.',
            )
        update_controller(root, selected)
        reasons.append(
            {'kind': 'complete-controller-update', 'previous': old, 'selected': selected}
        )


def _apply_workflow_pins(root: Path, repo: str, base: str, pr: dict, files: list) -> dict | None:
    updates, changes = {}, []
    for file in files:
        path = file['filename']
        old = run('git', 'show', base + ':' + path, cwd=root, capture_output=True, text=True).stdout
        new = contents(repo, path, pr['head']['sha']).decode()
        if CONTROLLER.findall(old) != CONTROLLER.findall(new):
            # Controller pins are handled by authenticated release selection.
            continue
        merged, verified = merge_action_update(old, new, (root / path).read_text())
        changes.extend(verified)
        updates[root / path] = merged
    if updates:
        for path, text in updates.items():
            path.write_text(text)
        return {
            'kind': 'action-pin-update',
            'source_pr': pr['html_url'],
            'source_head': pr['head']['sha'],
            'changes': changes,
        }

    return None


def prepare(root: Path, tools: Path, repo: str) -> dict | None:
    """Generate the proposed maintenance controller changes and their evidence."""
    require(
        not run('git', 'status', '--porcelain', cwd=root, capture_output=True).stdout,
        'Control updates require a clean main checkout.',
    )
    base = run('git', 'rev-parse', 'HEAD', cwd=root, capture_output=True, text=True).stdout.strip()
    reasons = []
    if repo != REPO:
        _update_controller_release(root, tools, reasons)
    # Dependabot remains a discovery source for third-party Actions. Copy only
    # validated pin changes, pairing all affected design-assessment bytes in this PR.
    for pr in pages('repos/' + repo + '/pulls?state=open&per_page=100'):
        if (
            pr['user']['login'] != 'dependabot[bot]'
            or pr['user']['type'] != 'Bot'
            or pr['head']['repo']['full_name'] != repo
        ):
            continue
        files = pages('repos/' + repo + '/pulls/' + str(pr['number']) + '/files?per_page=100')
        if not files or not all(
            f['status'] == 'modified'
            and re.fullmatch(r'\.github/workflows/[a-z-]+\.yml', f['filename'])
            for f in files
        ):
            continue
        if (
            api('repos/' + repo + '/compare/' + base + '...' + pr['head']['sha'])[
                'merge_base_commit'
            ]['sha']
            != base
        ):
            continue
        change = _apply_workflow_pins(root, repo, base, pr, files)
        if change:
            reasons.append(change)
    if not reasons:
        return None
    assessment = root / 'security/slsa-assessment.json'
    if assessment.exists():
        value = document(assessment.read_bytes())
        value['reviewed_workflows'] = {
            name: digest((root / name).read_bytes()) for name in value['reviewed_workflows']
        }
        assessment.write_bytes(canonical(value))
    record = {
        'schema': 1,
        'repository': repo,
        'base_sha': base,
        'requires_human': True,
        'reason': 'Prepare workflow pins and their complete provenance/assessment companions '
        'together.',
        'updates': reasons,
    }
    (root / 'security/automation-update.json').write_bytes(canonical(record))
    return record
