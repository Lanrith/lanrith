"""Later publication needs positive evidence of the old reviewed remediation."""

import copy
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from automation.common import MaintenanceError, canonical, digest
from automation.release import completion, releases
from tests.unit.automation.test_maintenance import PublicationCompletionTests


class LaterCompletionTests(unittest.TestCase):
    """Reject version guesses, unrelated inventory and changed approval subjects."""

    def test_exact_component_identity_and_installed_packages_are_required(self) -> None:
        """The inventory must contain each package of the recorded qualified component."""
        selected = {
            'repository': 'Lanrith/router-policy-agent',
            'tag': 'v0.1.20',
            'source_commit': 'a' * 40,
            'files': {'component.deb': 'b' * 64},
        }
        candidate = {
            'changes': {'build-inputs.json': {}, 'security/policy.json': {}},
            'reasons': [
                {
                    'type': 'qualified-component-update',
                    'package': 'router-policy-agent',
                    'fixed': 'v0.1.20',
                    'evidence_sha256': digest(canonical(selected)),
                }
            ],
        }
        inputs = {'component_releases': {'router-policy-agent': selected}}
        inventory = {
            'packages': [
                {'name': name, 'version': '0.1.20'}
                for name in completion.COMPONENT_PACKAGES['router-policy-agent']
            ]
        }
        self.assertIsNotNone(completion.component_witness(candidate, inputs, inventory))
        for case in (
            'source',
            'newer-unverified-version',
            'missing-package',
            'unrelated-change',
            'other-reason',
        ):
            with self.subTest(case=case):
                changed, released, installed = copy.deepcopy((candidate, inputs, inventory))
                if case == 'source':
                    released['component_releases']['router-policy-agent']['source_commit'] = (
                        'c' * 40
                    )
                elif case == 'newer-unverified-version':
                    released['component_releases']['router-policy-agent']['tag'] = 'v0.1.21'
                elif case == 'missing-package':
                    installed['packages'].pop()
                elif case == 'unrelated-change':
                    changed['changes']['scripts/unsafe.py'] = {}
                else:
                    changed['reasons'][0]['type'] = 'security-fix'
                self.assertIsNone(completion.component_witness(changed, released, installed))

    def test_only_a_complete_tree_can_prove_that_an_input_is_missing(self) -> None:
        """Do not infer deletion from a partial response or from a failed file read."""
        source = 'a' * 40
        path = 'builders/alloy/source.json'
        entry = {'path': path, 'type': 'blob', 'mode': '100644'}
        listing = {'tree': [entry], 'truncated': True}
        repo = 'Lanrith/lanrith'

        with self.assertRaisesRegex(MaintenanceError, 'incomplete'):
            completion.source_files(repo, source, get=lambda _: listing)

        listing['truncated'] = False
        files = completion.source_files(repo, source, get=lambda _: listing)
        self.assertEqual(files, {path})

        def unavailable(*_args: str) -> bytes:
            message = 'Unavailable input'
            raise MaintenanceError(message)

        with self.assertRaisesRegex(MaintenanceError, 'Unavailable input'):
            completion.unchanged_witness(repo, source, {'changes': {path: {}}}, read=unavailable)

    def test_unchanged_input_witness_does_not_accept_a_reverted_fix(self) -> None:
        """An ancestor merge alone cannot excuse changed or reverted input bytes."""
        candidate = {'changes': {'.go-version': {'after_sha256': digest(b'1.27.4\n')}}}
        for raw in (b'1.27.4\n', b'1.27.2\n'):
            witness = completion.unchanged_witness(
                'Lanrith/lanrith', 'a' * 40, candidate, read=lambda *_, selected=raw: selected
            )
            self.assertEqual(witness is not None, raw == b'1.27.4\n')

    def test_foreign_or_ambiguous_issue_cannot_select_a_pull_request(self) -> None:
        """Only one bot-created candidate and repository-local PR may select the evidence."""
        issue = {
            'title': '[security-' + 'a' * 20 + '] Apply verified security fixes',
            'user': {'login': 'github-actions[bot]'},
            'body': 'Candidate: `'
            + 'b' * 64
            + '`\nPull request: https://github.com/Lanrith/lanrith/pull/133',
        }
        self.assertEqual(completion.issue_subject('Lanrith/lanrith', issue), (133, 'b' * 64))
        for changed in (
            {**issue, 'user': {'login': 'foreign'}},
            {**issue, 'body': issue['body'] + '\n' + issue['body']},
            {**issue, 'pull_request': {}},
        ):
            self.assertIsNone(completion.issue_subject('Lanrith/lanrith', changed))


class ArchivedCompletionTests(PublicationCompletionTests):
    """Archive the full closure intent before the first issue mutation."""

    def test_retired_input_leaves_only_its_own_issue_unproven(self) -> None:
        """An older deleted input must not block independent publication evidence."""
        older = ({'number': 157}, {'changes': {'builders/alloy/source.json': {}}})
        tree = {
            'truncated': False,
            'tree': [{'path': 'build-inputs.json', 'type': 'blob', 'mode': '100644'}],
        }
        original = self.api
        endpoint = (
            'repos/Lanrith/lanrith/git/trees/' + self.verification['source_commit'] + '?recursive=1'
        )

        def query(path: str) -> dict:
            return tree if path == endpoint else original(path)

        with (
            patch.object(self, 'api', side_effect=query),
            patch.object(completion, 'carried_candidate', side_effect=[older, None]),
            patch.object(releases, 'contents', side_effect=MaintenanceError('HTTP 404')) as read,
        ):
            plan = self.complete()

        read.assert_not_called()
        self.assertEqual(plan['carried_remediations'], [])
        self.assertEqual([item['issue'] for item in plan['closures']], [10])
        self.assertEqual(self.mutations, [])

    def test_plan_only_does_not_close_the_issue(self) -> None:
        """A prepared completion is evidence for review, not permission to mutate early."""
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'verification.json'
            path.write_bytes(canonical(self.verification))
            with (
                patch.dict(os.environ, {'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '1'}),
                patch.object(releases, 'api', side_effect=self.api),
                patch.object(releases, 'pages', return_value=self.issues),
                patch('automation.common.run', side_effect=self.download),
            ):
                plan = releases.complete('Lanrith/lanrith', 'b' * 40, path)
            self.assertEqual(self.mutations, [])
            self.assertEqual(plan['kind'], 'remediation-completion-plan')
            self.assertEqual(plan['closures'][0]['issue'], 10)

    def test_apply_requires_authenticated_exact_archive_and_unchanged_issue(self) -> None:
        """Tampering with the archive or concurrent issue edits prevents closure."""
        repo, source = 'Lanrith/lanrith', 'b' * 40
        tag = 'audit-completion-123-1'
        plan = {
            'kind': 'remediation-completion-plan',
            'repository': repo,
            'source_commit': source,
            'run_id': 123,
            'run_attempt': 1,
            'publication': self.verification,
            'closures': [{'issue': 10, 'before_sha256': digest(b'original'), 'body': 'proven'}],
        }
        for case in ('valid', 'wrong-archive', 'unsigned', 'changed-issue'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / 'completion.json'
                path.write_bytes(canonical(plan))
                mutations = []

                def get(
                    endpoint: str,
                    *,
                    selected: str = case,
                    record: Path = path,
                    requests: list = mutations,
                    **kwargs: object,
                ) -> dict:
                    if kwargs.get('method'):
                        requests.append(endpoint)
                        return {}
                    if endpoint.endswith('/' + tag):
                        return {
                            'immutable': True,
                            'draft': False,
                            'html_url': 'https://example.invalid/proof',
                            'assets': [
                                {
                                    'name': 'completion.json',
                                    'digest': 'sha256:'
                                    + (
                                        '0' * 64
                                        if selected == 'wrong-archive'
                                        else digest(record.read_bytes())
                                    ),
                                }
                            ],
                        }
                    if '/issues/' in endpoint:
                        return {
                            'state': 'open',
                            'body': 'changed' if selected == 'changed-issue' else 'original',
                        }
                    return self.api(endpoint)

                with (
                    patch.dict(os.environ, {'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '1'}),
                    patch.object(releases, 'api', side_effect=get),
                    patch.object(
                        releases.audit_archive,
                        'verified',
                        return_value=None if case == 'unsigned' else tag,
                    ),
                ):
                    if case == 'valid':
                        self.assertEqual(
                            releases.apply_completion(repo, source, path, tag)['closed_issues'],
                            [10],
                        )
                    else:
                        with self.assertRaises(MaintenanceError):
                            releases.apply_completion(repo, source, path, tag)
                        self.assertEqual(mutations, [])
