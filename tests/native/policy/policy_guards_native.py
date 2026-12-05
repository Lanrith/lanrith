#!/usr/bin/env python3
"""Guard reloads are atomic and preserve live identity data without renewal."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.runtime.policy import policy_runtime as runtime
from tests.support.checks import check_fixture
from tests.support.policy import profile_fixture

check_fixture(os.geteuid() == 0)
if '--isolated' not in sys.argv:
    subprocess.run(
        ['/usr/bin/unshare', '--net', '--', sys.executable, __file__, '--isolated'], check=True
    )
    raise SystemExit(0)

INITIAL_GUARD_RULES = 4
MAX_BINDING_LIFETIME_SECONDS = 60
EXPECTED_GUARD_RULES = 7


nft = shutil.which('nft')
check_fixture(nft)


def apply(text: str) -> None:
    """Apply the supplied nftables batch in the isolated policy fixture."""
    result = subprocess.run(
        [nft, '-f', '-'], check=False, input=text, text=True, capture_output=True
    )
    if result.returncode != 0:
        raise AssertionError(result.stderr)


def listing() -> list[dict]:
    """Return the fixture's current nftables ruleset as decoded JSON objects."""
    return json.loads(subprocess.check_output([nft, '-j', 'list', 'ruleset']))['nftables']


def rules(objects: list[dict]) -> list:
    """Extract rules without kernel-assigned handles for stable comparisons."""
    return [
        {key: value for key, value in item['rule'].items() if key != 'handle'}
        for item in objects
        if 'rule' in item
    ]


def expiry(objects: list[dict]) -> int:
    """Read the remaining lifetime of the IPv4 binding set entry."""
    entry = next(
        item['set'] for item in objects if 'set' in item and item['set']['name'] == 'tp_bound4'
    )
    return entry['elem'][0]['elem']['expires']


with tempfile.TemporaryDirectory(prefix='lanrith-guards.') as temporary:
    with mock.patch.object(runtime.time, 'monotonic', side_effect=(0, 46)):
        try:
            profile_fixture.wait_interfaces({'guard_interfaces': ['lo', 'absent1', 'absent2']})
        except profile_fixture.GuardReadinessError as error:
            if str(error) != 'Missing policy guard interfaces: absent1, absent2':
                raise AssertionError from error
        else:
            msg = 'Expected the signed missing-link diagnosis.'
            raise AssertionError(msg)
    directory = Path(temporary)
    path = directory / 'guards.nft'
    guards = (
        'table netdev lanrith_identity {\n'
        ' set tp_bound4 { type ipv4_addr; flags timeout; }\n'
        ' chain tp_identity { ip saddr @tp_bound4 return; drop; }\n'
        ' chain tp_egress_0 { type filter hook egress device "lo" priority 0; policy accept;\n'
        '  jump tp_identity\n }\n}\n'
    )
    path.write_text(guards)
    path.chmod(0o400)
    contract = {'nft_executable': nft, 'profile_directory': temporary, 'guard_interfaces': ['lo']}
    pins = {'guards_sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    with (
        mock.patch.object(profile_fixture, 'load_contract', return_value=contract),
        mock.patch.object(profile_fixture, 'metadata', return_value=pins),
        mock.patch.object(profile_fixture, 'wait_interfaces'),
    ):
        profile_fixture.install_guards()
        apply(
            'table inet unrelated {\n chain untouched {\n counter\n }\n}\n'
            'add element netdev lanrith_identity tp_bound4 { 192.0.2.7 timeout 60s }\n'
        )
        before = listing()
        check_fixture(
            len(rules(before)) == INITIAL_GUARD_RULES
            and 0 < expiry(before) <= MAX_BINDING_LIFETIME_SECONDS
        )
        try:
            profile_fixture.verify_guard_hooks({**contract, 'guard_interfaces': ['another']})
        except profile_fixture.GuardReadinessError as error:
            if 'another' not in str(error):
                raise AssertionError from error
        else:
            msg = 'A hook for a different device passed readiness.'
            raise AssertionError(msg)
        # Positive control reproduces the former append-on-restart behavior.
        apply(guards)
        check_fixture(len(rules(listing())) == EXPECTED_GUARD_RULES)
        try:
            profile_fixture.verify_guard_hooks(contract)
        except profile_fixture.GuardReadinessError:
            pass
        else:
            msg = 'Duplicate guard jump passed readiness.'
            raise AssertionError(msg)
        time.sleep(1)
        profile_fixture.install_guards()
        repaired = listing()
        check_fixture(rules(repaired) == rules(before))
        check_fixture(0 < expiry(repaired) < expiry(before))
        profile_fixture.install_guards()
        check_fixture(rules(listing()) == rules(before))
        # A failed replacement must not expose the flushed intermediate state.
        path.write_text(guards + 'add rule netdev lanrith_identity tp_identity jump absent_chain\n')
        pins['guards_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
        try:
            profile_fixture.install_guards()
        except runtime.PolicyRuntimeError:
            pass
        else:
            msg = 'Invalid atomic guard replacement unexpectedly succeeded.'
            raise AssertionError(msg)
        check_fixture(rules(listing()) == rules(before))
        check_fixture(0 < expiry(listing()) <= expiry(repaired))
sys.stdout.write(
    'Native guard reloads preserve rules, identity expiry and unrelated tables; failed '
    'batches are atomic.\n'
)
