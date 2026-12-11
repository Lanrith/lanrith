#!/usr/bin/env python3
"""Enforce pinned actions and the absence of privileged PR signing paths."""

import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(root := Path(__file__).resolve().parents[2]))
from lanrith.build.qualification.assessment import validate_platform

ARCHIVE_RETENTION_DAYS = 30
JOB_TIMEOUT_MINUTES = 5
VERSION_STEP_COUNT = 2
MAINTENANCE_STEP_COUNT = 4
HOST_APT_COMMAND_COUNT = 2
UBUNTU_APT_SETUP = """test -s /etc/apt/sources.list.d/ubuntu.sources
apt_options=(
  -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/ubuntu.sources
  -o Dir::Etc::sourceparts=/dev/null
  -o Acquire::Retries=3
  -o APT::Update::Error-Mode=any
)
"""


validate_platform(root)


def check_host_packages(value: dict) -> None:
    """Host tools use authenticated Ubuntu sources without unrelated runner repositories."""
    for job in value['jobs'].values():
        for step in job.get('steps', []):
            run = step.get('run', '')
            if not isinstance(run, str) or 'apt-get' not in run:
                continue
            commands = [line for line in run.splitlines() if 'apt-get' in line]
            if not (
                job['runs-on'] == 'ubuntu-24.04'
                and len(commands) == HOST_APT_COMMAND_COUNT
                and UBUNTU_APT_SETUP + '\n'.join(commands) in run
                and commands[0] == 'sudo apt-get "${apt_options[@]}" update -qq'
                and re.fullmatch(
                    r'sudo apt-get "\$\{apt_options\[@\]\}" install --yes '
                    r'[a-z0-9][a-z0-9-]*(?: [a-z0-9][a-z0-9-]*)*',
                    commands[1],
                )
                and not step.get('continue-on-error')
            ):
                message = 'Host APT installs must require signed Ubuntu sources and bounded retries'
                raise AssertionError(message)


def check_archive_recovery(value: dict) -> None:
    """Check the trusted draft recovery job and its narrowly scoped credential."""
    recovery = value['jobs']['recover-archives']
    if recovery['permissions'] != {'contents': 'read', 'actions': 'read'}:
        message = 'maintenance-reconcile.yml'
        raise AssertionError(message)
    expected_gate = (
        "github.ref == 'refs/heads/main' && (github.event_name != 'workflow_run' || "
        "github.event.workflow_run.name == 'Security freshness watchdog' || "
        "github.event.workflow_run.conclusion == 'failure')"
    )
    if recovery['if'] != expected_gate:
        message = 'maintenance-reconcile.yml'
        raise AssertionError(message)
    if value[True]['workflow_run'] != {
        'workflows': ['Security freshness watchdog', 'Package qualification', 'Release'],
        'types': ['completed'],
    }:
        message = 'Security failures must reach trusted, bounded maintenance reconciliation'
        raise AssertionError(message)
    if value['jobs']['reconcile']['if'] != 'always() && ' + expected_gate:
        message = 'Failure recovery must retain its protected main gate'
        raise AssertionError(message)
    checkout = recovery['steps'][0]['with']
    if checkout != {
        'repository': '${{ job.workflow_repository }}',
        'ref': '${{ job.workflow_sha }}',
        'persist-credentials': False,
    }:
        message = 'Archive recovery must use exact reviewed source'
        raise AssertionError(message)
    token = recovery['steps'][1]
    if not (
        token['uses'].startswith('actions/create-github-app-token@')
        and token['with']
        == {
            'app-id': '${{ vars.LANRITH_UPDATE_APP_ID }}',
            'private-key': '${{ secrets.LANRITH_UPDATE_APP_PRIVATE_KEY }}',
            'owner': '${{ github.repository_owner }}',
            'repositories': '${{ github.event.repository.name }}',
            'permission-contents': 'write',
        }
    ):
        message = 'Archive recovery needs a repository-scoped contents-only token'
        raise AssertionError(message)
    if not (
        recovery['steps'][2]['run'] == 'python3 scripts/maintenance/recover_audit_drafts.py'
        and recovery['steps'][2]['env'] == {'GH_TOKEN': '${{ steps.archive-token.outputs.token }}'}
    ):
        message = 'maintenance-reconcile.yml'
        raise AssertionError(message)
    if value['jobs']['reconcile']['needs'] != 'recover-archives':
        message = 'maintenance-reconcile.yml'
        raise AssertionError(message)


def check_archive_workflow(value: dict) -> None:
    """Check the reviewed archive publisher and its attested inputs."""
    publisher = value['jobs']['publish']
    if publisher['permissions'] != {'contents': 'write'}:
        message = 'archive-evidence.yml'
        raise AssertionError(message)
    checkout = next(
        s['with'] for s in publisher['steps'] if s.get('uses', '').startswith('actions/checkout@')
    )
    if checkout != {
        'repository': '${{ job.workflow_repository }}',
        'ref': '${{ job.workflow_sha }}',
        'path': 'tools',
        'persist-credentials': False,
    }:
        message = 'Archive writer must execute only reviewed source'
        raise AssertionError(message)
    if publisher['steps'][-1]['run'] != 'python3 tools/scripts/maintenance/archive_evidence.py':
        message = 'archive-evidence.yml'
        raise AssertionError(message)
    attester = value['jobs']['attest']
    upload = next(s for s in attester['steps'] if s.get('id') == 'upload')
    if upload['with']['retention-days'] != ARCHIVE_RETENTION_DAYS:
        message = 'Retain signed audit envelopes through bounded publication recovery'
        raise AssertionError(message)
    seal = next(
        s['run']
        for s in attester['steps']
        if s.get('name') == 'Check the bounded evidence envelope without executing it'
    )
    if not ('archive-record.json' in seal and "'source_artifact_id'" in seal):
        message = 'Seal the complete archive inventory and producer identity'
        raise AssertionError(message)


def check_automation_canary(value: dict, text: str) -> None:
    """Canary fixtures can test approval logic but must have no approval or release authority."""
    job = value['jobs']['exercise']
    if not (
        value['permissions'] == {'contents': 'read'}
        and set(value['jobs']) == {'exercise', 'health'}
        and set(job) == {'runs-on', 'timeout-minutes', 'steps'}
        and job['runs-on'] == 'ubuntu-24.04'
        and value[True]['push']['branches'] == ['main']
        and set(value[True]) == {'push', 'schedule', 'workflow_dispatch'}
        and 'secrets.' not in text
        and all(
            not step.get('uses') or step['uses'].startswith('actions/checkout@')
            for step in job['steps']
        )
    ):
        message = 'Automation canary must remain read-only, without signing or App authority.'
        raise AssertionError(message)


def check_health_finalizer(name: str, value: dict) -> None:
    """Health reporting executes trusted source, never PR code or a caller's script."""
    job = value['jobs']['health']
    gate = (
        "always() && github.repository == 'Lanrith/lanrith' && github.ref == 'refs/heads/main' "
        "&& (contains(needs.*.result, 'success') || contains(needs.*.result, 'failure') "
        "|| contains(needs.*.result, 'cancelled'))"
    )
    if not (
        job['uses'] == './.github/workflows/watchdog.yml'
        and job['permissions'] == {'contents': 'read', 'actions': 'read', 'issues': 'write'}
        and job['if'] == gate
        and job['with']['completed-workflow'] == name
        and set(job) == {'needs', 'if', 'permissions', 'uses', 'with'}
        and set(job['needs']) == set(value['jobs']) - {'health'}
    ):
        message = (
            'Health reporting must retain main-only execution and exact prerequisite coverage.'
        )
        raise AssertionError(message)


def check_reusable_permissions(name: str, allowed: dict, chain: tuple = ()) -> None:
    """Reject permissions that existing component callers cannot delegate to a reusable workflow."""
    if name in chain:
        message = 'Recursive reusable workflow call.'
        raise AssertionError(message)
    value = yaml.safe_load((root / '.github/workflows' / name).read_text())
    levels = {'none': 0, 'read': 1, 'write': 2}
    for job in value['jobs'].values():
        permissions = job.get('permissions', value.get('permissions', {}))
        if any(
            levels[level] > levels[allowed.get(scope, 'none')]
            for scope, level in permissions.items()
        ):
            message = 'Reusable workflow exceeds component caller permissions: ' + name
            raise AssertionError(message)
        target = job.get('uses', '')
        if target.startswith('./.github/workflows/'):
            check_reusable_permissions(target.rsplit('/', 1)[-1], permissions, (*chain, name))


for reusable, delegated in {
    'cleanup-artifacts.yml': {
        'contents': 'write',
        'actions': 'write',
        'id-token': 'write',
        'attestations': 'write',
    },
    'prepare-workflow-updates.yml': {
        'contents': 'read',
        'actions': 'read',
        'pull-requests': 'read',
    },
    'maintenance-reconcile.yml': {
        'contents': 'read',
        'actions': 'write',
        'pull-requests': 'read',
        'checks': 'read',
        'issues': 'write',
    },
}.items():
    check_reusable_permissions(reusable, delegated)


for path in (root / '.github/workflows').glob('*.yml'):
    text = path.read_text()
    value = yaml.safe_load(text)
    check_host_packages(value)
    if path.name == 'automation-canary.yml':
        check_automation_canary(value, text)
    if 'health' in value.get('jobs', {}):
        check_health_finalizer(path.name, value)
    if not (isinstance(value, dict) and 'permissions' in value):
        raise AssertionError(path.name)
    if 'pull_request_target' in text:
        raise AssertionError(path.name)
    if value.get('cache-mode') not in (None, 'none', 'read'):
        raise AssertionError(path.name)
    if path.name == 'build-base.yml':
        jobs = value['jobs']
        if jobs['packages']['permissions'] != {'contents': 'read'}:
            raise AssertionError(path.name)
        version = jobs['version']
        if not (version['needs'] == 'check' and version['permissions'] == {'contents': 'write'}):
            raise AssertionError(path.name)
        if not (
            version['runs-on'] == 'ubuntu-24.04'
            and version['timeout-minutes'] == JOB_TIMEOUT_MINUTES
        ):
            raise AssertionError(path.name)
        if version['if'] != (
            "github.repository == 'Lanrith/lanrith' && github.ref == 'refs/heads/main' && "
            "(github.event_name == 'push' || github.event_name == 'workflow_dispatch')"
        ):
            msg = 'Version selection must be trusted Main only'
            raise AssertionError(msg)
        if len(version['steps']) != VERSION_STEP_COUNT:
            msg = 'The version writer must not execute build or downloaded code'
            raise AssertionError(msg)
        checkout, selector = version['steps']
        if not (
            checkout['uses'].startswith('actions/checkout@')
            and checkout['with']
            == {
                'repository': '${{ job.workflow_repository }}',
                'ref': '${{ job.workflow_sha }}',
                'persist-credentials': False,
            }
        ):
            msg = 'Version selection must use its exact reviewed workflow source'
            raise AssertionError(msg)
        if not (
            selector['id'] == 'version'
            and selector['run'] == 'python3 scripts/release/next_version.py'
            and selector['env'] == {'GH_TOKEN': '${{ github.token }}'}
        ):
            raise AssertionError(path.name)
        if version['outputs'] != {'value': '${{ steps.version.outputs.value }}'}:
            raise AssertionError(path.name)
        if not (
            set(jobs['packages']['needs']) == {'check', 'cache', 'version'}
            and "needs.version.result == 'success'" in jobs['packages']['if']
        ):
            raise AssertionError(path.name)
        if jobs['packages']['outputs']['version'] != '${{ needs.version.outputs.value }}':
            raise AssertionError(path.name)
        if 'next_version.py' in str(jobs['packages']):
            msg = 'Read-only compilation cannot enumerate reserved drafts'
            raise AssertionError(msg)
        receiver = next(
            s for s in jobs['packages']['steps'] if s.get('env', {}).get('RELEASE_VERSION')
        )
        if not (
            receiver['env'] == {'RELEASE_VERSION': '${{ needs.version.outputs.value }}'}
            and 're.fullmatch' in receiver['run']
            and '${{' not in receiver['run']
        ):
            msg = 'Validate version data without shell interpolation'
            raise AssertionError(msg)
        if not (
            '--phase packages' in str(jobs['packages'])
            and '--privileged' not in str(jobs['packages'])
        ):
            raise AssertionError(path.name)
        if not (
            '--phase image' in str(jobs['build'])
            and 'cache-artifact-id' not in jobs['build']['outputs']
        ):
            raise AssertionError(path.name)
        if set(jobs['attest']['needs']) != {'build', 'packages'}:
            raise AssertionError(path.name)
        handoff = next(
            step for step in jobs['attest']['steps'] if step.get('id') == 'cache-download'
        )
        if handoff['with']['artifact-ids'] != '${{ needs.packages.outputs.cache-artifact-id }}':
            raise AssertionError(path.name)
        if "needs.build.outputs.production-qualified == 'true'" not in handoff['if']:
            raise AssertionError(path.name)
    if path.name in ('build-base.yml', 'package-check.yml'):
        roles = [('packages', 'packages'), ('build', 'native')]
        if path.name == 'package-check.yml':
            roles = [
                ('packages', 'packages'),
                ('image', 'native'),
                ('profiles', '${{ matrix.profile }}'),
            ]
        for job_name, role in roles:
            steps = value['jobs'][job_name]['steps']
            preparation = next(i for i, step in enumerate(steps) if step.get('id') == 'runner-disk')
            if steps[preparation]['run'] != 'python3 scripts/maintenance/prepare_runner.py':
                msg = 'Build jobs must share the reviewed disk preparation'
                raise AssertionError(msg)
            first_download = next(
                i
                for i, step in enumerate(steps)
                if step.get('uses', '').startswith('actions/download-artifact@')
            )
            if not (preparation < first_download):
                msg = 'Disk preparation must precede artifact downloads'
                raise AssertionError(msg)
            report = steps[preparation + 1]
            if not (
                report['if'] == 'always()'
                and report['uses'].startswith('actions/upload-artifact@')
                and report['with']
                == {
                    'name': 'runner-disk-' + role + '-${{ github.run_attempt }}',
                    'path': '${{ runner.temp }}/runner-disk.json',
                    'if-no-files-found': 'ignore',
                    'retention-days': 1,
                }
            ):
                msg = 'Disk failures must retain bounded one-day diagnostics'
                raise AssertionError(msg)
        preparation_source = (root / 'scripts/maintenance/prepare_runner.py').read_text()
        if 'MINIMUM_FREE_BYTES = 60 * 1024**3' not in preparation_source:
            msg = 'The reviewed 60 GiB build budget must remain enforced'
            raise AssertionError(msg)
    if path.name == 'package-check.yml':
        if (
            value['concurrency']['cancel-in-progress']
            != "${{ github.event_name == 'pull_request' }}"
        ):
            message = (
                'Superseded PR qualification must not block the current head or waste build storage'
            )
            raise AssertionError(message)
        jobs = value['jobs']
        current = jobs['current-security']
        if (
            current['needs'] != 'build'
            or current['if'] != "needs.build.outputs.security-current == 'true'"
            or current['name'] != 'Current security feeds'
            or jobs['build']['outputs'].get('security-current')
            != '${{ steps.qualification.outputs.security-current }}'
        ):
            msg = 'Automatic approval must distinguish current feeds from PR snapshots'
            raise AssertionError(msg)
        if jobs['preflight']['uses'] != './.github/workflows/check.yml':
            raise AssertionError(path.name)
        if jobs['cache']['needs'] != 'preflight':
            msg = 'Cache handoffs must wait for source qualification'
            raise AssertionError(msg)
        if not (
            set(jobs['packages']['needs']) == {'preflight', 'cache'}
            and "needs.preflight.result == 'success'" in jobs['packages']['if']
        ):
            msg = 'Expensive package compilation must wait for successful source qualification'
            raise AssertionError(msg)
        if (
            set(jobs['build']['needs']) != {'image', 'profiles'}
            or jobs['profiles']['needs'] != 'image'
            or set(jobs['profiles']['strategy']['matrix']['profile'])
            != {'tpm2', 'tpm2-provisioning-failure', 'manual', 'rootless', 'consoles'}
        ):
            msg = 'Image admission requires all five boot qualification jobs'
            raise AssertionError(msg)
        report = next(
            s
            for s in value['jobs']['build']['steps']
            if s.get('name') == 'Retain small qualification reports, including on failure'
        )
        # The privileged VM/storage work tree contains private authorities and
        # root-owned directories. Upload only the flat public report directory.
        if report['if'] != 'always()':
            raise AssertionError(path.name)
        if set(report['with']['path'].splitlines()) != (
            {
                '${{ runner.temp }}/lanrith-output/*.json',
                '${{ runner.temp }}/lanrith-output/*.txt',
            }
        ):
            msg = 'Qualification reports must not traverse the privileged work tree'
            raise AssertionError(msg)
        if report['with']['retention-days'] != 1:
            raise AssertionError(path.name)
    if path.name == 'consumer.yml':
        call = value[True]['workflow_call']
        if call['inputs']['signing-profile'] != {'type': 'string', 'default': 'protected'}:
            raise AssertionError(path.name)
        if set(call['secrets']) != (
            {
                'LANRITH_BOOT_KEY',
                'LANRITH_BOOT_CERTIFICATE',
                'LANRITH_SERVICE_CREDENTIALS',
                'LANRITH_RELEASE_PASSPHRASE',
                'LANRITH_SERIAL_PASSPHRASE_HASH',
                'LANRITH_PCR_KEY',
                'LANRITH_PCR_CERTIFICATE',
                'LANRITH_RECOVERY_PASSPHRASE_HASH',
                'LANRITH_EVIDENCE_KEY',
                'LANRITH_EVIDENCE_CERTIFICATE',
            }
        ):
            raise AssertionError(path.name)
        jobs = value['jobs']
        if jobs['sign']['if'] != (
            "inputs.publish && github.ref == 'refs/heads/main' && "
            "(github.event_name == 'push' || github.event_name == 'workflow_dispatch')"
        ):
            raise AssertionError(path.name)
        for job, environment in (('sign', 'lanrith-signing'), ('evidence', 'lanrith-evidence')):
            if (
                jobs[job]['environment']
                != "${{ inputs.signing-profile != 'repository' && '" + environment + "' || '' }}"
            ):
                raise AssertionError(path.name)
        if not (jobs['evidence']['needs'] == 'sign' and jobs['publish']['needs'] == 'evidence'):
            raise AssertionError(path.name)
        if value.get('cache-mode') != 'none':
            raise AssertionError(path.name)
        assembly = next(
            step for step in jobs['sign']['steps'] if 'consumer.py assemble' in step.get('run', '')
        )
        for index in range(100):
            if (
                assembly['env'].get(f'OWNER_SERVICE_{index}')
                != '${{ secrets[steps.admission.outputs.service_' + str(index) + '] }}'
            ):
                raise AssertionError(path.name)
        for job_name, job in jobs.items():
            for step in job.get('steps', []):
                for name in step.get('env', {}):
                    if (
                        name.startswith(('LANRITH_BOOT_', 'LANRITH_PCR_', 'OWNER_SERVICE_'))
                        or name
                        in (
                            'LANRITH_SERVICE_CREDENTIALS',
                            'LANRITH_SERIAL_PASSPHRASE_HASH',
                            'LANRITH_RECOVERY_PASSPHRASE_HASH',
                        )
                    ) and (
                        not (job_name == 'sign' and 'consumer.py assemble' in step.get('run', ''))
                    ):
                        raise AssertionError(path.name)
                    if name == 'LANRITH_RELEASE_PASSPHRASE' and not (
                        (job_name == 'sign' and 'consumer.py assemble' in step.get('run', ''))
                        or (job_name == 'evidence' and 'private_evidence.py' in step.get('run', ''))
                    ):
                        raise AssertionError(path.name)
                    if name.startswith('LANRITH_EVIDENCE_') and not (
                        job_name == 'evidence' and 'private_evidence.py' in step.get('run', '')
                    ):
                        raise AssertionError(path.name)
    if path.name == 'consumer-qualification.yml':
        image = value['jobs']['image']
        if image['if'] != "github.repository == 'Lanrith/config-template-qualification'":
            raise AssertionError(path.name)
        if image['permissions'] != {'contents': 'read'}:
            raise AssertionError(path.name)
        preparation = next(
            s for s in image['steps'] if s.get('name') == 'Prepare the isolated build runner'
        )
        if (
            preparation['run'].splitlines()[0]
            != 'python3 tools/scripts/maintenance/prepare_runner.py --profile isolated-consumer'
        ):
            raise AssertionError(path.name)
    for action in re.findall(r'^\s+(?:-\s+)?uses:\s+(\S+)', text, re.MULTILINE):
        if not (
            action.startswith('./.github/workflows/')
            or re.fullmatch(r'[^@ ]+@[0-9a-f]{40}', action)
        ):
            raise AssertionError((path.name, action))
    for name, job in value.get('jobs', {}).items():
        if job.get('cache-mode') not in (None, 'none', 'read', 'write-only'):
            raise AssertionError(path.name)
        if name in ('attest', 'sign', 'publish'):
            if 'uses' in job:
                if not (
                    job['uses'] == './.github/workflows/publish-release.yml'
                    and path.name == 'build-base.yml'
                ):
                    raise AssertionError(path.name)
            elif job.get('runs-on') != 'ubuntu-24.04':
                raise AssertionError(path.name)
        if (name == 'attest') and (
            not ('actions/checkout@' not in str(job) and 'setup-go@' not in str(job))
        ):
            raise AssertionError(path.name)
        for step in job.get('steps', []):
            action = step.get('uses', '').split('@')[0]
            if action.startswith('actions/cache'):
                if action == 'actions/cache/restore':
                    if not (path.name == 'restore-cache.yml' and name == 'restore'):
                        raise AssertionError(path.name)
                    if not (
                        value.get('cache-mode') == 'read'
                        and value['permissions'] == {'contents': 'read'}
                    ):
                        raise AssertionError(path.name)
                    following = job['steps'][job['steps'].index(step) + 1 :]
                    if not (
                        all(
                            s.get('uses', '').startswith('actions/upload-artifact@')
                            and 'run' not in s
                            for s in following
                        )
                    ):
                        raise AssertionError(path.name)
                elif action == 'actions/cache/save':
                    if not (path.name == 'build-base.yml' and name == 'attest'):
                        raise AssertionError(path.name)
                    if not (
                        job.get('cache-mode') == 'write-only'
                        and step.get('if') == "steps.cache-bundle.outcome == 'success'"
                    ):
                        raise AssertionError(path.name)
                else:
                    raise AssertionError('Implicit cache restore/save is not allowed: ' + path.name)
    if path.name == 'security-review.yml':
        if not ('pull_request_target' not in text and 'pull_request:' not in text):
            raise AssertionError(path.name)
        for job_name in ('inspect', 'admission', 'approve', 'finalize'):
            job = value['jobs'][job_name]
            checkouts = [
                s for s in job['steps'] if s.get('uses', '').startswith('actions/checkout@')
            ]
            if not (
                checkouts
                and all(
                    s['with'].get('repository') == '${{ job.workflow_repository }}'
                    and s['with'].get('ref') == '${{ job.workflow_sha }}'
                    and s['with'].get('persist-credentials') is False
                    for s in checkouts
                )
            ):
                msg = 'Reviewer must execute only its reviewed workflow source'
                raise AssertionError(msg)
        if not ({'approve', 'archive'} <= set(value['jobs']['finalize']['needs'])):
            msg = 'Merge gate must wait for durable approval evidence'
            raise AssertionError(msg)
        approval = value['jobs']['approve']
        if not (
            approval['environment'] == 'lanrith-review'
            and "outputs.mode == 'enforce'" in approval['if']
        ):
            raise AssertionError(path.name)
        if "LANRITH_SECURITY_APPROVALS_ENABLED == 'true'" not in approval['if']:
            raise AssertionError(path.name)
        if approval['permissions'] != {'contents': 'read'}:
            raise AssertionError(path.name)
    if path.name == 'cleanup-artifacts.yml':
        if value[True]['workflow_run'] != (
            {
                'workflows': [
                    'Package qualification',
                    'Release',
                    'Check',
                    'Retained release security',
                    'Propose dependency updates',
                    'Reconcile security automation',
                ],
                'types': ['completed'],
            }
        ):
            msg = (
                'Cleanup must recover on independent maintenance completions without '
                'triggering itself'
            )
            raise AssertionError(msg)
        if value['concurrency'] != (
            {
                'group': 'completed-artifact-cleanup',
                'cancel-in-progress': False,
            }
        ):
            msg = 'Cleanup wakeups must serialize without cancelling an audited deletion'
            raise AssertionError(msg)
        if value['jobs']['plan']['if'] != "github.ref == 'refs/heads/main'":
            msg = 'Cleanup must use trusted main workflow source'
            raise AssertionError(msg)
        if value['jobs']['archive']['if'] != "needs.plan.outputs.has-artifacts == 'true'":
            msg = 'Empty cleanup must not generate audit releases'
            raise AssertionError(msg)
        upload = next(s for s in value['jobs']['plan']['steps'] if s.get('id') == 'upload')
        if upload['if'] != "steps.plan.outputs.has-artifacts == 'true'":
            msg = 'Empty cleanup must not upload its own artifacts'
            raise AssertionError(msg)
    if path.name == 'security-proposal.yml':
        if set(value['jobs']['publish']['needs']) != {'resolve', 'archive'}:
            msg = 'PR publication must wait for immutable proposal evidence'
            raise AssertionError(msg)
        if value['jobs']['archive']['needs'] != 'resolve':
            msg = 'Proposal archive must precede the publishing credential'
            raise AssertionError(msg)
        if 'request-review' in text:
            msg = 'Publishing a proposal must not request review before CI'
            raise AssertionError(msg)
    if path.name == 'review-routing.yml':
        if not (value['permissions'] == {} and set(value['jobs']) == {'signal'}):
            raise AssertionError(path.name)
        if value['jobs']['signal']['steps'] != [{'run': 'true'}]:
            msg = 'Untrusted PR routing can only signal, without checkout or write permissions'
            raise AssertionError(msg)
        if set(value[True]['pull_request']['types']) != (
            {
                'opened',
                'reopened',
                'synchronize',
                'ready_for_review',
            }
        ):
            raise AssertionError(path.name)
    if path.name == 'retry-runner-capacity.yml':
        if not (value['permissions'] == {} and value.get('cache-mode') == 'none'):
            raise AssertionError(path.name)
        if value[True] != (
            {
                'workflow_run': {
                    'workflows': ['Release', 'Package qualification', 'Check'],
                    'types': ['completed'],
                }
            }
        ):
            raise AssertionError(path.name)
        if value['concurrency'] != (
            {
                'group': 'runner-capacity-${{ github.event.workflow_run.id }}',
                'cancel-in-progress': False,
            }
        ):
            raise AssertionError(path.name)
        jobs = value['jobs']
        if set(jobs) != {'plan', 'archive-plan', 'retry', 'archive-result'}:
            raise AssertionError(path.name)
        if jobs['plan']['if'] != (
            "github.repository == 'Lanrith/lanrith' && github.ref == 'refs/heads/main' && "
            'contains(fromJSON(\'["failure", "cancelled"]\'), github.event.workflow_run.conclusion)'
        ):
            msg = 'Capacity planning must use trusted Main failure events only'
            raise AssertionError(msg)
        if jobs['plan']['permissions'] != (
            {
                'contents': 'read',
                'actions': 'read',
                'pull-requests': 'read',
                'checks': 'read',
            }
        ):
            raise AssertionError(path.name)
        if jobs['retry']['permissions'] != (
            {
                'contents': 'read',
                'actions': 'write',
                'pull-requests': 'read',
                'checks': 'read',
            }
        ):
            raise AssertionError(path.name)
        if not (
            jobs['archive-plan']['needs'] == 'plan'
            and jobs['archive-plan']['if'] == "needs.plan.outputs.archive == 'true'"
        ):
            msg = 'Ignored capacity events must not create archives'
            raise AssertionError(msg)
        upload = next(step for step in jobs['plan']['steps'] if step.get('id') == 'upload')
        if upload['if'] != "steps.plan.outputs.archive == 'true'":
            msg = 'Ignored capacity events must not upload temporary records'
            raise AssertionError(msg)
        if not (
            set(jobs['retry']['needs']) == {'plan', 'archive-plan'}
            and jobs['retry']['if'] == "needs.plan.outputs.eligible == 'true'"
        ):
            msg = 'Retry must wait for archived eligible intent'
            raise AssertionError(msg)
        for name in ('plan', 'retry'):
            job = jobs[name]
            if not (
                job['runs-on'] == 'ubuntu-24.04'
                and job['timeout-minutes'] == JOB_TIMEOUT_MINUTES
                and job['env']['LANRITH_TOOLS_SHA'] == '${{ github.workflow_sha }}'
            ):
                raise AssertionError(path.name)
            checkout = job['steps'][0]
            if not (
                checkout['uses'].startswith('actions/checkout@')
                and checkout['with']
                == {
                    'repository': '${{ job.workflow_repository }}',
                    'ref': '${{ job.workflow_sha }}',
                    'path': 'tools',
                    'persist-credentials': False,
                }
            ):
                msg = 'Capacity recovery must never execute PR source'
                raise AssertionError(msg)
            commands = [step['run'] for step in job['steps'] if 'run' in step]
            if not (
                len(commands) == 1
                and commands[0].startswith(
                    'python3 tools/scripts/maintenance/retry_runner_capacity.py '
                    + ('plan ' if name == 'plan' else 'execute ')
                )
            ):
                raise AssertionError(path.name)
            if not ('build_base.py' not in str(job) and 'setup-go@' not in str(job)):
                raise AssertionError(path.name)
        for name, topic in (
            ('archive-plan', 'capacity-plan'),
            ('archive-result', 'capacity-result'),
        ):
            if not (
                jobs[name]['uses'] == './.github/workflows/archive-evidence.yml'
                and jobs[name]['with']['topic'] == topic
            ):
                raise AssertionError(path.name)
        if jobs['archive-result']['if'] != "always() && needs.retry.outputs.result-id != ''":
            raise AssertionError(path.name)
        if 'MAX_ATTEMPTS = 3' not in (root / 'automation/maintenance/capacity.py').read_text():
            msg = 'Capacity retries must remain bounded'
            raise AssertionError(msg)
    if path.name == 'request-human-review.yml':
        job = value['jobs']['notify']
        if not ("github.ref == 'refs/heads/main'" in job['if'] and 'environment' not in job):
            raise AssertionError(path.name)
        if job['permissions'] != (
            {
                'contents': 'read',
                'actions': 'read',
                'pull-requests': 'write',
                'issues': 'write',
            }
        ):
            raise AssertionError(path.name)
        if value[True]['workflow_run']['workflows'] != (
            [
                'Review routing',
                'Check',
                'Package qualification',
                'CI',
            ]
        ):
            raise AssertionError(path.name)
        if set(value[True]['workflow_run']['types']) != {'in_progress', 'completed'}:
            raise AssertionError(path.name)
        checkout = next(
            s['with'] for s in job['steps'] if s.get('uses', '').startswith('actions/checkout@')
        )
        if checkout != (
            {
                'repository': '${{ job.workflow_repository }}',
                'ref': '${{ job.workflow_sha }}',
                'path': 'tools',
                'persist-credentials': False,
            }
        ):
            msg = 'Notification must run only its trusted workflow source'
            raise AssertionError(msg)
    if path.name == 'prepare-workflow-updates.yml':
        publisher = next(
            step
            for step in value['jobs']['prepare']['steps']
            if step.get('uses', '').startswith('peter-evans/create-pull-request@')
        )['with']
        if publisher['add-paths'] != '${{ steps.prepare.outputs.paths }}':
            msg = 'Stage only the complete repository-specific proposal paths'
            raise AssertionError(msg)
        identity = (
            'lanrith-dependency-updater[bot] '
            '<343878804+lanrith-dependency-updater[bot]@users.noreply.github.com>'
        )
        if not publisher['author'] == publisher['committer'] == identity:
            msg = 'Automated commits must name the updater App'
            raise AssertionError(msg)
    if path.name == 'publish-release.yml':
        if value['jobs']['publish']['if'] != (
            "github.ref == 'refs/heads/main' && "
            "(github.event_name == 'push' || github.event_name == 'workflow_dispatch')"
        ):
            msg = 'Publication must be trusted Main only'
            raise AssertionError(msg)
        steps = value['jobs']['publish']['steps']
        if len(steps) != MAINTENANCE_STEP_COUNT:
            msg = (
                'The publisher must only check out trusted tools, download data, publish and '
                'upload verification'
            )
            raise AssertionError(msg)
        checkout, download, publisher, upload = steps
        if not (
            checkout['uses'].startswith('actions/checkout@')
            and checkout['with']
            == {
                'repository': '${{ job.workflow_repository }}',
                'ref': '${{ job.workflow_sha }}',
                'path': 'tools',
                'persist-credentials': False,
            }
        ):
            msg = 'The publisher must use its exact reviewed workflow source'
            raise AssertionError(msg)
        if not (
            download['uses'].startswith('actions/download-artifact@')
            and download['with']['path'] == 'release'
        ):
            raise AssertionError(path.name)
        if download['with']['artifact-ids'] != '${{ inputs.artifact-id }}':
            raise AssertionError(path.name)
        if publisher['run'] != 'python3 tools/scripts/release/publish_release.py':
            msg = 'Never execute publisher code from the downloaded artifact'
            raise AssertionError(msg)
        if not upload['uses'].startswith('actions/upload-artifact@'):
            raise AssertionError(path.name)
        text = (root / 'scripts/release/publish_release.py').read_text()
    if path.name == 'maintenance-reconcile.yml':
        check_archive_recovery(value)
    if path.name == 'archive-evidence.yml':
        check_archive_workflow(value)
    if path.name == 'publish-release.yml' and not (
        '--draft' in text
        and '--draft=false' in text
        and '--clobber'
        not in text.replace(
            '# No overwrite or --clobber path is available, including on retries.', ''
        )
    ):
        raise AssertionError(path.name)
sys.stdout.write('Workflow trust boundaries verified.\n')
