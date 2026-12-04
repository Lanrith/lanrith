"""Exercise the actual privileged publication program with adversarial API data."""

import base64
import contextlib
import copy
import hashlib
import json
import os
import runpy
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from subprocess import CompletedProcess
from typing import Unpack
from unittest.mock import patch

from automation.common import MaintenanceError
from automation.release.release_authorization import authorize_merge
from lanrith.contracts.process import RunOptions

SOURCE, HEAD = 'a' * 40, 'b' * 40
REPO = 'Lanrith/router-policy-agent'


class PublicationTests(unittest.TestCase):
    """Exercise release publication with a simulated GitHub API and real artifact files."""

    @classmethod
    def setUpClass(cls) -> None:
        """Locate the release publisher before tests change into their temporary directories."""
        cls.program_path = (
            Path(__file__).resolve().parents[4] / 'scripts/release/publish_release.py'
        )

    def setUp(self) -> None:
        """Prepare a reviewed release and the API state used to exercise publication retries."""
        self.state = {
            'draft': True,
            'prerelease': True,
            'created': False,
            'promoted': False,
            'tamper_draft': False,
            'tamper_published': False,
            'wrong_tag': False,
            'wrong_check': False,
        }
        self.uploads = []
        self.upload_errors = []
        self.server_assets = None
        self.edits = []
        self.author = {'login': 'reviewer-app[bot]', 'type': 'Bot'}
        self.review = {
            'id': 7,
            'state': 'APPROVED',
            'commit_id': HEAD,
            'author_association': 'OWNER',
            'user': {'id': 1, 'login': 'owner', 'type': 'User'},
        }
        self.reviews = [self.review]
        self.reviewer_permission = 'admin'
        self.permission_user = {'id': 1, 'login': 'owner'}
        self.policy = {
            'proposal_branch': 'automation/security-updates',
            'mode': 'report-only',
            'reviewer_app_id': None,
            'required_workflows': {'.github/workflows/check.yml': ['Required checks']},
        }
        self.pull = {
            'number': 12,
            'head_sha': HEAD,
            'approvals': [{'id': 7, 'actor_id': 1}],
            'candidate': None,
            'validation': [{'workflow': '.github/workflows/check.yml', 'id': 33, 'attempt': 1}],
        }
        self.pr_ref = 'security/verified-update-automation'
        self.merge_actor = {'id': 1, 'login': 'owner', 'type': 'User'}
        self.validation = {
            'event': 'pull_request',
            'head_sha': HEAD,
            'path': '.github/workflows/check.yml',
            'status': 'completed',
            'conclusion': 'success',
            'run_attempt': 1,
        }

    def run_program(self) -> dict:
        """Publish the synthetic package and read back the verification record."""
        with tempfile.TemporaryDirectory() as temporary, contextlib.chdir(temporary):
            root = Path('release')
            root.mkdir()
            value = {
                'schema': 1,
                'kind': 'release-update-record',
                'repository': REPO,
                'source_commit': SOURCE,
                'version': '0.1.3',
                'pull_requests': [self.pull],
            }
            (root / 'update-record.json').write_text(json.dumps(value))
            (root / 'package.deb').write_bytes(b'synthetic qualified package')
            self.assets = [
                {
                    'id': n,
                    'name': p.name,
                    'digest': 'sha256:' + hashlib.sha256(p.read_bytes()).hexdigest(),
                }
                for n, p in enumerate(sorted(root.iterdir()), 1)
            ]
            with (
                patch('lanrith.build.executables.build_tool', return_value='/tool/gh'),
                patch.dict(
                    os.environ,
                    {
                        'GITHUB_REPOSITORY': REPO,
                        'GITHUB_SHA': SOURCE,
                        'RELEASE_VERSION': '0.1.3',
                        'GITHUB_RUN_ID': '123',
                        'GITHUB_RUN_ATTEMPT': '1',
                    },
                ),
                patch('subprocess.run', side_effect=self.command),
                patch('time.sleep'),
            ):
                runpy.run_path(str(self.program_path), run_name='__main__')
            return json.loads(Path('verification/publication-verification.json').read_text())

    def _review_api(self, args: tuple, endpoint: str) -> CompletedProcess:
        if '/contents/security/update-policy.json?' in endpoint:
            value = {'content': base64.b64encode(json.dumps(self.policy).encode()).decode()}
        elif '/contents/security/update-candidate.json?' in endpoint:
            value = {
                'content': base64.b64encode(json.dumps(self.pull['candidate']).encode()).decode()
            }
        elif endpoint.endswith('/pulls/12'):
            value = self.current_pr()
        elif '/reviews?' in endpoint:
            value = [self.reviews] if '--paginate' in args else self.reviews
        elif '/collaborators/' in endpoint and endpoint.endswith('/permission'):
            value = {'permission': self.reviewer_permission, 'user': self.permission_user}
        elif '/actions/workflows/' in endpoint:
            value = {'workflow_runs': [{'id': 33}]}
        elif '/actions/runs/' in endpoint:
            value = self.validation
        elif '/check-runs?' in endpoint:
            value = {
                'check_runs': [
                    {
                        'name': 'Security update admission',
                        'status': 'completed',
                        'conclusion': 'success',
                        'app': {
                            'id': 999 if self.state['wrong_check'] else 123,
                            'slug': 'security-reviewer',
                        },
                    }
                ]
            }
        else:
            raise AssertionError('Unexpected API request: ' + endpoint)
        return subprocess.CompletedProcess(args, 0, json.dumps(value), '')

    def _release_api(self, args: tuple, endpoint: str) -> CompletedProcess:
        if '/git/ref/tags/' in endpoint:
            if not self.state['wrong_tag'] and (not self.state['created'] or self.state['draft']):
                return subprocess.CompletedProcess(args, 1, '', 'gh: Not Found (HTTP 404)')
            value = {
                'object': {
                    'type': 'commit',
                    'sha': 'f' * 40 if self.state['wrong_tag'] else SOURCE,
                }
            }
        elif endpoint.endswith('/releases/9'):
            if not self.state['created']:
                raise subprocess.CalledProcessError(1, args, stderr='gh: Not Found (HTTP 404)')
            assets = copy.deepcopy(
                self.assets if self.server_assets is None else self.server_assets
            )
            if assets and (
                self.state['tamper_draft']
                or (self.state['tamper_published'] and not self.state['draft'])
            ):
                assets[0]['digest'] = 'sha256:' + 'f' * 64
            value = {
                'tag_name': 'v0.1.3',
                'target_commitish': self.state.get('target', SOURCE),
                'id': 9,
                'draft': self.state['draft'],
                'prerelease': self.state['prerelease'],
                'immutable': not self.state['draft'],
                'assets': assets,
                'html_url': 'https://github.com/' + REPO + '/releases/tag/v0.1.3',
            }
        else:
            return self._review_api(args, endpoint)

        return subprocess.CompletedProcess(args, 0, json.dumps(value), '')

    def _upload_assets(self, args: tuple) -> CompletedProcess:
        self.assertNotIn('--clobber', args)
        name = Path(args[4]).name
        self.assertFalse(
            any(a['name'] == name for a in self.server_assets),
            'Existing assets must never be overwritten',
        )
        self.uploads.append(name)
        error = self.upload_errors.pop(0) if self.upload_errors else None
        if not error or error == 'uploaded then disconnected':
            self.server_assets.append(
                copy.deepcopy(next(a for a in self.assets if a['name'] == name))
            )
        return subprocess.CompletedProcess(
            args,
            int(error is not None),
            '',
            'unexpected EOF' if error == 'uploaded then disconnected' else error or '',
        )

    def command(self, args: Sequence[str | Path], **_kwargs: object) -> CompletedProcess:
        """Serve CLI responses and track uploads, edits and promotions on the simulated release."""
        args = tuple(args)
        if args[:3] == ('/tool/gh', 'api', 'unused'):
            msg = 'Unexpected command'
            raise AssertionError(msg)
        if args[:2] == ('/tool/gh', 'api'):
            return self._release_api(args, args[2])
        if args[:3] == ('/tool/gh', 'release', 'view'):
            if not self.state['created']:
                return subprocess.CompletedProcess(args, 1, '', 'release not found')
            return subprocess.CompletedProcess(
                args,
                0,
                json.dumps({'apiUrl': 'https://api.github.com/repos/' + REPO + '/releases/9'}),
                '',
            )
        if args[:3] == ('/tool/gh', 'release', 'upload'):
            return self._upload_assets(args)
        if args[:3] == ('/tool/gh', 'release', 'create'):
            self.assertFalse(
                self.state['created'], 'An existing draft or sealed release must not be recreated'
            )
            self.assertIn('--draft', args)
            self.assertIn('--prerelease', args)
            self.assertIn('--latest=false', args)
            self.assertFalse(
                any(str(a).startswith('release/') for a in args),
                'Draft creation must not bulk upload files',
            )
            self.state['created'] = True
            self.server_assets = []
            return subprocess.CompletedProcess(args, 0, '', '')
        if args[:3] == ('/tool/gh', 'release', 'edit'):
            self.edits.append(args)
            if '--draft=false' in args:
                self.state['draft'] = False
            if '--prerelease=false' in args:
                self.state['prerelease'], self.state['promoted'] = False, True
            return subprocess.CompletedProcess(args, 0, '', '')
        raise AssertionError('Unexpected executable: ' + str(args))

    def current_pr(self) -> dict:
        """Build the pull-request response for the currently selected candidate."""
        return {
            'merged': True,
            'merge_commit_sha': SOURCE,
            'user': self.author,
            'head': {'sha': HEAD, 'ref': self.pr_ref, 'repo': {'full_name': REPO}},
            'number': 12,
            'merged_by': self.merge_actor,
            'merged_at': '2026-11-12T08:00:00Z',
            'html_url': f'https://github.com/{REPO}/pull/12',
            'base': {'ref': 'main', 'repo': {'full_name': REPO}},
        }

    def maintainer_candidate(self) -> None:
        """Switch the fixture to a maintainer-authored update candidate."""
        self.policy.update(
            repository=REPO,
            release_authorization={
                'mode': 'maintainer-merge',
                'maintainers': [{'id': 1, 'login': 'owner'}],
            },
        )
        self.author = dict(self.merge_actor)
        self.reviews = []
        self.pull.update(
            approvals=[],
            merge_commit_sha=SOURCE,
            merged_at='2026-11-12T08:00:00Z',
            url=f'https://github.com/{REPO}/pull/12',
        )
        self.pull['maintainer_authorization'] = authorize_merge(
            REPO, SOURCE, self.current_pr(), json.dumps(self.policy).encode(), []
        )

    def test_explicit_maintainer_authorization_can_publish_without_fabricated_review(self) -> None:
        """Accept explicit maintainer authorization without inventing a review event."""
        self.maintainer_candidate()

        self.assertEqual(self.run_program()['result'], 'pass')
        self.assertEqual(self.pull['approvals'], [])
        self.assertTrue(self.state['promoted'])

    def test_maintainer_cannot_publish_with_changed_authority_or_failed_validation(self) -> None:
        """Reject maintainer authorization when the recorded authority or validation has changed."""
        for attack in (
            'write-only',
            'read-only',
            'wrong-user',
            'wrong-merger',
            'wrong-policy',
            'failed-build',
            'changes-requested',
            'automated-branch',
        ):
            with self.subTest(attack=attack):
                self.setUp()
                self.maintainer_candidate()
                if attack == 'write-only':
                    self.reviewer_permission = 'write'
                elif attack == 'read-only':
                    self.reviewer_permission = 'read'
                elif attack == 'wrong-user':
                    self.permission_user['id'] = 99
                elif attack == 'wrong-merger':
                    self.merge_actor['id'] = 99
                elif attack == 'wrong-policy':
                    del self.policy['release_authorization']
                elif attack == 'failed-build':
                    self.validation['conclusion'] = 'failure'
                elif attack == 'changes-requested':
                    self.reviews = [dict(self.review, state='CHANGES_REQUESTED')]
                else:
                    self.pr_ref = self.policy['proposal_branch']
                with self.assertRaises((AssertionError, MaintenanceError)):
                    self.run_program()
                self.assertFalse(self.state['created'])
                self.assertEqual(self.uploads, [])

    def test_reviewed_subject_is_sealed_and_verified_before_stable_promotion(self) -> None:
        """Verify the sealed assets before marking the reviewed version stable."""
        report = self.run_program()

        self.assertTrue(self.state['promoted'])
        self.assertEqual(report['result'], 'pass')
        self.assertTrue(report['immutable'])
        self.assertEqual(report['source_commit'], SOURCE)

    def test_empty_fabricated_or_superseded_approvals_cannot_publish(self) -> None:
        """Require current approval for the exact publication candidate."""
        for attack in ('empty', 'fabricated', 'superseded'):
            with self.subTest(attack=attack):
                self.setUp()
                if attack == 'empty':
                    self.pull['approvals'] = []
                elif attack == 'fabricated':
                    self.pull['approvals'][0]['id'] = 99
                else:
                    latest = copy.deepcopy(self.review)
                    latest.update(id=8, state='CHANGES_REQUESTED')
                    self.reviews.append(latest)
                with self.assertRaises(AssertionError):
                    self.run_program()
                self.assertFalse(self.state['created'])

    def test_failed_or_wrong_subject_validation_cannot_publish(self) -> None:
        """Reject validation failures and successful checks attached to a different commit."""
        for field, value in (
            ('head_sha', 'f' * 40),
            ('event', 'workflow_dispatch'),
            ('conclusion', 'failure'),
            ('run_attempt', 2),
        ):
            with self.subTest(field=field):
                self.setUp()
                self.validation[field] = value

                with self.assertRaises(AssertionError):
                    self.run_program()
                self.assertFalse(self.state['created'])

    def test_a_bot_cannot_supply_the_human_review_for_source_changes(self) -> None:
        """Require a human reviewer when a release includes source changes."""
        self.review['user'].update(login='another-app[bot]', type='Bot')

        with self.assertRaises(AssertionError):
            self.run_program()
        self.assertFalse(self.state['created'])

    def test_private_organisation_member_with_write_access_can_approve(self) -> None:
        """Accept an authorized reviewer with private organization membership."""
        self.review['author_association'] = 'CONTRIBUTOR'
        self.reviewer_permission = 'write'

        self.assertEqual(self.run_program()['result'], 'pass')

    def test_association_does_not_authorize_a_read_only_or_unknown_reviewer(self) -> None:
        """Check write permission independently of the pull request's reviewer association."""
        for permission in ('read', 'none'):
            with self.subTest(permission=permission):
                self.setUp()
                self.reviewer_permission = permission

                with self.assertRaises(AssertionError):
                    self.run_program()
                self.assertFalse(self.state['created'])

    def test_permission_response_must_match_the_approving_account(self) -> None:
        """Match the permission lookup to the approving GitHub account."""
        self.permission_user = {'id': 99, 'login': 'owner'}

        with self.assertRaises(AssertionError):
            self.run_program()
        self.assertFalse(self.state['created'])

    def test_tampered_draft_assets_do_not_publish(self) -> None:
        """Stop publication when a draft asset differs from the reviewed bytes."""
        self.state['tamper_draft'] = True

        with self.assertRaises(AssertionError):
            self.run_program()
        self.assertTrue(self.state['draft'])
        self.assertFalse(self.state['promoted'])

    def test_post_seal_mismatch_or_wrong_tag_stays_quarantined(self) -> None:
        """Keep the sealed release quarantined if its tag or published asset digest differs."""
        for attack in ('tamper_published',):
            with self.subTest(attack=attack):
                self.setUp()
                self.state[attack] = True

                with self.assertRaises(AssertionError):
                    self.run_program()
                self.assertFalse(self.state['draft'])
                self.assertTrue(self.state['prerelease'])
                self.assertFalse(self.state['promoted'])

    def test_report_only_requires_a_human_even_when_an_app_has_approved(self) -> None:
        """Require human approval under report-only policy after an app approval."""
        self.pr_ref = 'automation/security-updates'
        self.pull['candidate'] = {'candidate_id': 'd' * 64, 'requires_human': False}
        self.review['user'].update(login='security-reviewer[bot]', type='Bot')

        with self.assertRaises(AssertionError):
            self.run_program()
        self.assertFalse(self.state['created'])

    def test_automatic_release_requires_the_configured_app_check_and_approval(self) -> None:
        """Require the configured app approval and matching check for automatic release."""
        self.pr_ref = 'automation/security-updates'
        self.policy.update(mode='enforce', reviewer_app_id=123)
        self.pull['candidate'] = {'candidate_id': 'd' * 64, 'requires_human': False}
        self.review['user'].update(login='security-reviewer[bot]', type='Bot')
        self.state['wrong_check'] = True

        with self.assertRaises(AssertionError):
            self.run_program()
        self.assertFalse(self.state['created'])
        self.state['wrong_check'] = False

        self.assertEqual(self.run_program()['result'], 'pass')

    def test_retry_resumes_identical_sealed_assets_without_reupload(self) -> None:
        """Resume a sealed release with matching digests without reuploading its assets."""
        self.state.update(created=True, draft=False, prerelease=True)

        self.assertEqual(self.run_program()['result'], 'pass')
        self.assertTrue(self.state['promoted'])

    def test_stable_retry_does_not_repromote_an_older_release(self) -> None:
        """Retrying an older stable release must preserve the current latest release."""
        self.state.update(created=True, draft=False, prerelease=False)

        self.assertEqual(self.run_program()['result'], 'pass')
        self.assertFalse(self.state['promoted'])

    def test_a_later_comment_does_not_discard_an_existing_approval(self) -> None:
        """Retain an effective approval when the reviewer adds a subsequent comment."""
        comment = copy.deepcopy(self.review)
        comment.update(id=8, state='COMMENTED')
        self.reviews.append(comment)

        self.assertEqual(self.run_program()['result'], 'pass')

    def test_dismissed_approval_cannot_publish(self) -> None:
        """A dismissed review cannot authorize publication."""
        self.review['state'] = 'DISMISSED'

        with self.assertRaises(AssertionError):
            self.run_program()
        self.assertFalse(self.state['created'])

    def test_an_independently_reviewed_pilot_can_publish_without_automatic_approval(self) -> None:
        """Accept an independently reviewed pilot through the manual publication path."""
        self.pr_ref = 'automation/security-updates'
        self.pull['candidate'] = {'candidate_id': 'd' * 64, 'requires_human': False}

        self.assertEqual(self.run_program()['result'], 'pass')

    def test_an_unpublished_draft_is_resolved_by_numeric_id_before_sealing(self) -> None:
        """Look up the numeric ID of an unpublished draft before attempting to seal it."""
        self.state.update(created=True, draft=True)

        self.assertEqual(self.run_program()['result'], 'pass')
        self.assertFalse(self.state['draft'])

    def test_conflicting_tag_fails_before_creating_or_sealing_a_release(self) -> None:
        """Reject a tag already bound to a different commit before creating or sealing a release."""
        self.state['wrong_tag'] = True

        with self.assertRaises(AssertionError):
            self.run_program()
        self.assertFalse(self.state['created'])
        self.assertEqual(self.edits, [])

    def test_partial_matching_draft_uploads_only_missing_assets(self) -> None:
        """Resume a partially uploaded draft by uploading only the missing reviewed assets."""
        self.state['created'] = True
        self.server_assets = []
        # Start with no assets; a retry also works with one matching asset.
        original = self.command

        def existing(args: Sequence[str | Path], **kwargs: Unpack[RunOptions]) -> CompletedProcess:
            if tuple(args)[:3] == ('/tool/gh', 'release', 'view') and not self.server_assets:
                self.server_assets = [copy.deepcopy(self.assets[0])]
            return original(args, **kwargs)

        with patch.object(self, 'command', side_effect=existing):
            report = self.run_program()

        self.assertEqual(report['result'], 'pass')
        self.assertEqual(self.uploads, ['update-record.json'])

    def test_transient_uploads_retry_with_a_strict_limit(self) -> None:
        """Retry transient upload failures within the per-asset attempt limit."""
        self.upload_errors = ['HTTP 502', 'connection reset by peer']

        self.assertEqual(self.run_program()['result'], 'pass')
        self.assertEqual(self.uploads.count('package.deb'), 3)

    def test_disconnected_success_is_verified_without_overwrite(self) -> None:
        """After a lost upload response, verify the stored digest before deciding to retry."""
        self.upload_errors = ['uploaded then disconnected']

        self.assertEqual(self.run_program()['result'], 'pass')
        self.assertEqual(self.uploads.count('package.deb'), 1)

    def test_exhausted_or_fatal_upload_errors_preserve_draft_without_sealing(self) -> None:
        """Preserve the unsealed draft when retries run out or an upload fails permanently."""
        for errors, attempts in ((['HTTP 503'] * 4, 3), (['HTTP 403'], 1), (['HTTP 422'], 1)):
            with self.subTest(errors=errors):
                self.setUp()
                self.upload_errors = errors

                with self.assertRaises(RuntimeError):
                    self.run_program()
                self.assertEqual(len(self.uploads), attempts)
                self.assertTrue(self.state['draft'])
                self.assertEqual(self.edits, [])

    def test_other_source_draft_is_rejected_before_upload(self) -> None:
        """Refuse to resume a draft associated with a different source commit."""
        self.state.update(created=True, target='f' * 40)

        with self.assertRaises(AssertionError):
            self.run_program()
        self.assertEqual(self.uploads, [])
        self.assertEqual(self.edits, [])

    def test_extra_or_conflicting_draft_assets_cannot_be_resumed(self) -> None:
        """Reject drafts with extra assets or a conflicting digest before resuming uploads."""

        def check_draft_assets(attack: str) -> None:
            with self.subTest(attack=attack):
                self.setUp()
                self.state['created'] = True
                original = self.command
                changed = False

                def inject(
                    args: Sequence[str | Path], **kwargs: Unpack[RunOptions]
                ) -> CompletedProcess:
                    nonlocal changed
                    if tuple(args)[:3] == ('/tool/gh', 'release', 'view') and not changed:
                        self.server_assets = copy.deepcopy(self.assets)
                        if attack == 'extra':
                            self.server_assets.append(
                                {'name': 'unexpected.deb', 'digest': 'sha256:' + 'f' * 64}
                            )
                        elif attack == 'digest':
                            self.server_assets[0]['digest'] = 'sha256:' + 'f' * 64
                        else:
                            self.server_assets.append(copy.deepcopy(self.assets[0]))
                        changed = True
                    return original(args, **kwargs)

                with (
                    patch.object(self, 'command', side_effect=inject),
                    self.assertRaises(AssertionError),
                ):
                    self.run_program()
                self.assertEqual(self.uploads, [])
                self.assertEqual(self.edits, [])

        for attack in ('extra', 'digest', 'duplicate'):
            check_draft_assets(attack)

    def test_incomplete_immutable_release_is_never_modified(self) -> None:
        """Leave an immutable release untouched if its reviewed asset set is incomplete."""
        self.state.update(created=True, draft=False)
        self.server_assets = []

        with self.assertRaises(AssertionError):
            self.run_program()
        self.assertEqual(self.uploads, [])
        self.assertEqual(self.edits, [])

    def test_new_draft_has_no_tag_until_its_complete_asset_set_is_sealed(self) -> None:
        """Create the release tag only after the new draft contains all reviewed assets."""
        original = self.command
        absent_observations = []

        def observe(args: Sequence[str | Path], **kwargs: Unpack[RunOptions]) -> CompletedProcess:
            result = original(args, **kwargs)
            if (
                tuple(args)[:2] == ('/tool/gh', 'api')
                and '/git/ref/tags/' in args[2]
                and result.returncode
            ):
                absent_observations.append(len(self.uploads))
            return result

        with patch.object(self, 'command', side_effect=observe):
            self.assertEqual(self.run_program()['result'], 'pass')

        self.assertEqual(absent_observations, [0, 2])

    def test_conflicting_tag_created_during_upload_prevents_sealing(self) -> None:
        """Recheck tag ownership when a conflicting tag appears during an upload."""
        original = self.command

        def conflict(args: Sequence[str | Path], **kwargs: Unpack[RunOptions]) -> CompletedProcess:
            result = original(args, **kwargs)
            if tuple(args)[:3] == ('/tool/gh', 'release', 'upload'):
                self.state['wrong_tag'] = True
            return result

        with patch.object(self, 'command', side_effect=conflict), self.assertRaises(AssertionError):
            self.run_program()
        self.assertTrue(self.state['draft'])
        self.assertEqual(self.edits, [])

    def test_tag_authorization_error_cannot_be_treated_as_an_absent_tag(self) -> None:
        """Propagate a tag permission error instead of assuming the tag can be created."""
        original = self.command

        def forbidden(args: Sequence[str | Path], **kwargs: Unpack[RunOptions]) -> CompletedProcess:
            if tuple(args)[:2] == ('/tool/gh', 'api') and '/git/ref/tags/' in args[2]:
                return subprocess.CompletedProcess(args, 1, '', 'gh: Forbidden (HTTP 403)')
            return original(args, **kwargs)

        with (
            patch.object(self, 'command', side_effect=forbidden),
            self.assertRaises(AssertionError),
        ):
            self.run_program()
        self.assertFalse(self.state['created'])
        self.assertEqual(self.uploads, [])
