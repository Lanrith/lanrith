"""An accepted review must have the write authority required by GitHub protection."""

import copy
import tempfile
import unittest
from pathlib import Path
from typing import Unpack
from unittest.mock import patch

import tests.unit.automation.test_maintenance as fixtures
from automation import common
from automation.common import MaintenanceError
from automation.release import evidence
from automation.review import controller as review
from tests.support.automation import GitHubRequestOptions

authority_response = fixtures.authority_response


class CountedApprovalTests(unittest.TestCase):
    """Count reviews only from a reviewer with verified repository write access."""

    def test_an_archive_without_verified_write_authority_cannot_release_admission(self) -> None:
        """An archive without verified write authority cannot release admission."""
        factory = fixtures.DurableApprovalTests()
        factory.setUp()
        factory.previous['approval'].pop('repository_write_access_verified')

        with self.assertRaisesRegex(MaintenanceError, 'Archived approval'):
            factory.finalize()
        self.assertEqual(factory.writes, [])

    def test_rejected_authority_preserves_the_actual_review_and_failure_for_archival(self) -> None:
        """Rejected authority preserves the actual review and failure for archival."""
        factory = fixtures.ApprovalBoundaryTests()
        factory.setUp()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'update-record.json'
            evidence.write(path, factory.record)

            with (
                patch.object(review, 'inspect', return_value=(factory.fresh, factory.policy)),
                patch.object(review, 'api', side_effect=factory.api),
                patch.object(
                    review,
                    'approval_authority',
                    side_effect=MaintenanceError('Missing repository write access'),
                ),
                self.assertRaises(MaintenanceError),
            ):
                review.approve('Lanrith/lanrith', 12, path, fixtures.PRODUCER, 'true')

            rejected = evidence.read(path)

        self.assertEqual(rejected['approval']['review_id'], 21)
        self.assertEqual(rejected['approval']['commit_id'], fixtures.HEAD)
        self.assertIs(rejected['approval']['repository_write_access_verified'], expr2=False)
        self.assertIs(rejected['eligible'], expr2=False)
        self.assertEqual(rejected['findings'], ['Missing repository write access'])
        self.assertIsNone(rejected['admission_check']['conclusion'])

    def test_an_accepted_but_uncounted_app_review_cannot_finish_approval(self) -> None:
        """An accepted but uncounted app review cannot finish approval."""
        factory = fixtures.ApprovalBoundaryTests()
        factory.setUp()
        original = factory.api

        def get(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list | None:
            if endpoint == 'graphql':
                value = authority_response()
                value['data']['repository']['pullRequest']['reviews']['nodes'][0][
                    'authorCanPushToRepository'
                ] = False
                return value
            return original(endpoint, **kwargs)

        with (
            patch.object(factory, 'api', side_effect=get),
            self.assertRaisesRegex(MaintenanceError, 'repository write access'),
        ):
            factory.approve()

    def test_revoking_reviewer_write_access_cannot_release_the_durable_merge_gate(self) -> None:
        """Revoking reviewer write access cannot release the durable merge gate."""
        factory = fixtures.DurableApprovalTests()
        factory.setUp()
        original = factory.api

        def get(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list | None:
            if endpoint == 'graphql':
                value = authority_response()
                value['data']['repository']['pullRequest']['reviews']['nodes'][0][
                    'authorCanPushToRepository'
                ] = False
                return value
            return original(endpoint, **kwargs)

        with (
            patch.object(factory, 'api', side_effect=get),
            self.assertRaisesRegex(MaintenanceError, 'repository write access'),
        ):
            factory.finalize()
        self.assertEqual(factory.writes, [])


class ApprovalAuthoritySubjectTests(unittest.TestCase):
    """Bind the reviewer's authority lookup to the approved account and repository."""

    def test_transport_exception_does_not_allow_other_endpoints_or_graphql_get(self) -> None:
        """Transport exception does not allow other endpoints or graphql get."""
        for endpoint, method in (
            ('graphql', 'GET'),
            ('https://other.example/graphql', 'POST'),
            ('graphql\nrepos/Lanrith/lanrith', 'POST'),
        ):
            with (
                self.subTest(endpoint=endpoint),
                patch.object(common.subprocess, 'run') as request,
                self.assertRaises(MaintenanceError),
            ):
                common.api(endpoint, method=method)
            request.assert_not_called()

    def test_only_github_write_authority_for_the_exact_review_and_pr_is_accepted(self) -> None:
        """Only GitHub write authority for the exact review and PR is accepted."""
        approval = {
            'review_id': 21,
            'reviewer_login': 'security-reviewer[bot]',
            'commit_id': fixtures.HEAD,
        }
        mutations = (
            (
                'other repository',
                lambda repo, _pull, _review: repo.update(nameWithOwner='Lanrith/discovery-bridge'),
            ),
            ('other PR', lambda _repo, pull, _review: pull.update(number=13)),
            ('changed head', lambda _repo, pull, _review: pull.update(headRefOid='f' * 40)),
            ('changed base', lambda _repo, pull, _review: pull.update(baseRefOid='f' * 40)),
            ('other review', lambda _repo, _pull, review: review.update(databaseId=22)),
            (
                'other actor',
                lambda _repo, _pull, review: review['author'].update(login='dependency-updater'),
            ),
            (
                'human identity',
                lambda _repo, _pull, review: review['author'].update(__typename='User'),
            ),
            ('other commit', lambda _repo, _pull, review: review['commit'].update(oid='f' * 40)),
            ('dismissed review', lambda _repo, _pull, review: review.update(state='DISMISSED')),
            (
                'missing authority',
                lambda _repo, _pull, review: review.pop('authorCanPushToRepository'),
            ),
            (
                'nonboolean authority',
                lambda _repo, _pull, review: review.update(authorCanPushToRepository='true'),
            ),
            (
                'duplicate review',
                lambda _repo, pull, review: pull['reviews']['nodes'].append(copy.deepcopy(review)),
            ),
        )
        for name, change in mutations:
            value = authority_response()
            repo = value['data']['repository']
            pull = repo['pullRequest']
            change(repo, pull, pull['reviews']['nodes'][0])

            with (
                self.subTest(name=name),
                patch.object(review, 'api', return_value=value),
                self.assertRaises(MaintenanceError),
            ):
                review.approval_authority(
                    'Lanrith/lanrith', 12, fixtures.HEAD, fixtures.BASE, approval
                )

    def test_graphql_errors_and_missing_data_fail_closed(self) -> None:
        """Graphql errors and missing data fail closed."""
        approval = {
            'review_id': 21,
            'reviewer_login': 'security-reviewer[bot]',
            'commit_id': fixtures.HEAD,
        }
        for value in (
            {'errors': [{'message': 'Not authorized'}]},
            {'data': {'repository': None}},
            {'errors': [{'message': 'Partial response'}], **authority_response()},
        ):
            with (
                self.subTest(value=value),
                patch.object(review, 'api', return_value=value),
                self.assertRaises(MaintenanceError),
            ):
                review.approval_authority(
                    'Lanrith/lanrith', 12, fixtures.HEAD, fixtures.BASE, approval
                )

    def test_verified_authority_is_bound_to_the_recorded_review(self) -> None:
        """Verified authority is bound to the recorded review."""
        approval = {
            'review_id': 21,
            'reviewer_login': 'security-reviewer[bot]',
            'commit_id': fixtures.HEAD,
        }
        with patch.object(review, 'api', return_value=authority_response()) as get:
            self.assertTrue(
                review.approval_authority(
                    'Lanrith/lanrith', 12, fixtures.HEAD, fixtures.BASE, approval
                )
            )

        self.assertEqual(get.call_args.args, ('graphql',))
        self.assertEqual(get.call_args.kwargs['method'], 'POST')
        self.assertEqual(
            get.call_args.kwargs['payload']['variables'],
            {'owner': 'Lanrith', 'name': 'lanrith', 'number': 12},
        )
