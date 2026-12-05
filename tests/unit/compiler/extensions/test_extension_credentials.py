"""Extension secret custody stays independent from core and other extensions."""

import base64
import copy
import unittest
from collections.abc import Sequence

from lanrith.contracts.credentials import credential_values
from lanrith.contracts.credentials import extension_credential_values as values
from lanrith.contracts.release.release import ReleaseError, canonical


def catalog(
    extension: str = 'example-addon',
    names: tuple = ('bootstrap',),
    units: Sequence[str] = ('example-app.service',),
) -> dict:
    """Construct an extension credential catalog for the selected slots and units."""
    return values.declarations(
        extension,
        [{'name': name, 'format': 'json', 'consumers': list(units)} for name in names],
        {'usr/lib/systemd/system/' + unit for unit in units},
    )


def encoded(selected: dict) -> dict:
    """Base64-encode each fixture credential for staging."""
    return {name: base64.b64encode(raw).decode('ascii') for name, raw in selected.items()}


class ExtensionCredentialValuesTests(unittest.TestCase):
    """Bind extension credential readers to their declared paths and descriptors."""

    def test_paths_and_service_readers_are_derived_and_descriptor_bound(self) -> None:
        """Paths and service readers are derived and descriptor bound."""
        selected = catalog(units=('example-worker.service', 'example-app.service'))
        item = selected['credentials'][0]

        self.assertEqual(
            item['path'], '/var/lib/lanrith/extension-credentials/example-addon/bootstrap'
        )
        self.assertEqual(
            item['parameters'], {'consumers': ['example-app.service', 'example-worker.service']}
        )
        self.assertEqual(values.validate_catalog('example-addon', selected), selected)

        changed = catalog(units=('example-worker.service',))

        self.assertNotEqual(canonical(item), canonical(changed['credentials'][0]))
        for key, value in (
            ('path', '/var/lib/another-app/bootstrap'),
            ('format', 'directory-password'),
            ('reference', '../bootstrap'),
            ('parameters', {}),
        ):
            wrong = copy.deepcopy(selected)
            wrong['credentials'][0][key] = value

            with self.subTest(key=key), self.assertRaises(ValueError):
                values.validate_catalog('example-addon', wrong)
        with self.assertRaises(ValueError):
            values.validate_catalog('other-addon', selected)

    def test_only_unique_bounded_owned_literal_service_files_can_receive_credentials(self) -> None:
        """Only unique bounded owned literal service files can receive credentials."""
        bad_units = (
            [],
            ['example-app.service'] * 2,
            ['example@.service'],
            ['../other.service'],
            ['example.socket'],
            ['lanrith-health.service'],
            ['systemd-user.service'],
            ['a.service\nExecStart=/bin/sh'],
            ['unit' + str(i) + '.service' for i in range(65)],
        )
        for units in bad_units:
            with self.subTest(units=units), self.assertRaises(ValueError):
                catalog(units=units)
        with self.assertRaisesRegex(ReleaseError, 'owned'):
            values.declarations(
                'example-addon',
                [{'name': 'bootstrap', 'format': 'json', 'consumers': ['other.service']}],
                {'usr/lib/systemd/system/example-app.service'},
            )
        for names in (('bootstrap', 'bootstrap'), tuple('slot' + str(i) for i in range(17))):
            with self.subTest(names=names), self.assertRaises(ValueError):
                catalog(names=names)
        for extension in ('../other', '', 'Example', 'a' * 49, 'example/other', 'other\n'):
            with self.subTest(extension=extension), self.assertRaises(ValueError):
                catalog(extension=extension)
        extra = catalog()
        extra['units'].append('other.service')

        with self.assertRaises(ValueError):
            values.validate_catalog('example-addon', extra)

    def test_json_object_grammar_bounds_and_redacts_invalid_values(self) -> None:
        """Enforce JSON object size and grammar limits and redact invalid input."""
        item = catalog()['credentials'][0]
        raw = b'{ "account": "synthetic", "nested": [true, null, 3.5] }\n'

        self.assertEqual(
            values.validate(item, raw), b'{"account":"synthetic","nested":[true,null,3.5]}\n'
        )
        invalid = (
            b'',
            b'null',
            b'[]',
            b'"secret-marker"',
            b'{"a":1,"a":2}',
            b'{"secret-marker":NaN}',
            b'{"a":Infinity}',
            b'{"a":1e999}',
            b'{"a":"\\ud800"}',
            b'{"a":"\xff"}',
            b'{"a":"\x00"}',
            b'{"secret-marker":',
            b'{"a":' + b'[' * 1024 + b'0' + b']' * 1024 + b'}',
            canonical({'a': 'x' * values.VALUE_LIMIT}),
            canonical({'a': [0] * values.NODE_LIMIT}),
            canonical({'a': [0] * 10, 'b': [[[0]]]}) + b'x',
        )
        for raw in invalid:
            with (
                self.subTest(size=len(raw)),
                self.assertRaisesRegex(
                    credential_values.CredentialValueError,
                    r'^Extension credential does not match its JSON bounds\.$',
                ),
            ):
                values.validate(item, raw)
        nested = 0
        for _ in range(values.DEPTH_LIMIT + 1):
            nested = [nested]
        with self.assertRaises(ValueError):
            values.validate(item, canonical({'nested': nested}))
        maximum = b'{"key":"' + b'x' * (values.VALUE_LIMIT - 10) + b'"}'

        self.assertEqual(len(maximum), values.VALUE_LIMIT)
        self.assertEqual(values.decoded(encoded({'bootstrap': maximum})['bootstrap']), maximum)
        self.assertTrue(values.validate(item, maximum))
        for text in (
            '',
            'YR==',
            'YQ==\n',
            '!!!!',
            'a' * (values.ENCODED_LIMIT + 1),
            base64.b64encode(maximum + b' ').decode(),
        ):
            with self.subTest(size=len(text)), self.assertRaises(ValueError):
                values.decoded(text)

    def test_core_catalog_cannot_claim_extension_state_or_consumer_grammar(self) -> None:
        """Core catalog cannot claim extension state or consumer grammar."""
        for path in (
            '/var/lib/lanrith/extension-credentials/example-addon/bootstrap',
            '/var/lib/lanrith/extension-credential-provisioning/example-addon/pending.json',
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                credential_values.validate_catalog(
                    {
                        'schema': 1,
                        'credentials': [
                            {
                                'reference': 'bootstrap',
                                'format': 'log-password',
                                'path': path,
                                'parameters': {},
                            }
                        ],
                        'units': ['alloy.service'],
                    }
                )
        with self.assertRaises(ValueError):
            credential_values.validate_catalog(catalog())
