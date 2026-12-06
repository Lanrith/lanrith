"""Rerunning publication verifies original signed bytes for a deployment sequence."""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.build.release import evidence, signing
from lanrith.contracts.release import release
from scripts.release import publish_owner
from tests.support.credentials.certificates import self_signed_rsa


class OwnerPublicationTests(unittest.TestCase):
    """Exercise public retry verification using two actual signing authorities."""

    def test_published_sequence_is_verified_without_upload_or_edit(self) -> None:
        """Accept the original signed release and reject a changed published part."""
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        owner = root / 'owner'
        trust = owner / 'trust'
        trust.mkdir(parents=True)
        published = root / 'published'
        published.mkdir()
        for role in ('boot', 'evidence'):
            self_signed_rsa(
                root / (role + '.key'), trust / (role + '.crt'), common_name='Synthetic ' + role
            )
            (root / (role + '.key')).chmod(0o600)

        products = {}
        for kind, name in (('update', 'update.tar.gz.age'), ('installer', 'installer.img')):
            path = published / name
            path.write_bytes(b'synthetic distribution fixture')
            item = release.file_record(path)
            products[kind] = {**item, 'parts': [item]}
        data = release.canonical(
            {
                'schema': 'lanrith-distribution-v1',
                'protected': True,
                'image_id': 'test-router',
                'deployment_sequence': 12,
                'products': products,
            }
        )
        (published / 'distribution.json').write_bytes(data)
        (published / 'distribution.json.sig').write_bytes(
            signing.sign_bytes(data, root / 'boot.key')
        )
        identity = evidence.WorkflowIdentity('example/router', 'a' * 40, 'b' * 40, owner_local=True)
        statement = evidence.predicate(published, workflow=identity, invocation='11', inputs={})
        evidence.sign(
            statement,
            root / 'evidence.key',
            trust / 'evidence.crt',
            published / 'provenance.dsse.json',
        )
        current = root / 'current'
        shutil.copytree(published, current)

        def github(*args: str) -> str:
            if args[:2] == ('release', 'download'):
                shutil.copytree(published, args[-1], dirs_exist_ok=True)
                return ''
            self.assertEqual(args[0], 'api', args)
            if '/commits/' in args[-1]:
                return json.dumps({'sha': identity.source_commit})
            if '/matching-refs/' in args[-1]:
                return json.dumps([{'ref': 'refs/tags/deployment-12'}])
            if '/releases?' in args[-1]:
                return json.dumps(
                    [
                        [
                            {
                                'tag_name': 'deployment-12',
                                'draft': False,
                                'target_commitish': identity.source_commit,
                            }
                        ]
                    ]
                )
            return '{"private":false}'

        env = {
            'GITHUB_REPOSITORY': identity.repository,
            'GITHUB_SHA': identity.source_commit,
            'GITHUB_RUN_NUMBER': '12',
            'LANRITH_OWNER_WORKFLOW': 'true',
        }
        with (
            patch.dict(os.environ, env),
            patch.object(
                publish_owner.trust,
                'lock',
                return_value={'signer_commit': identity.workflow_commit},
            ),
            patch.object(
                publish_owner.config, 'load', return_value={'release': {'image_id': 'test-router'}}
            ),
            patch.object(publish_owner, 'gh', side_effect=github),
        ):
            publish_owner.publish(owner, current)
            (published / 'installer.img').write_bytes(b'modified')
            with self.assertRaisesRegex(release.ReleaseError, 'subject differs'):
                publish_owner.publish(owner, current)
