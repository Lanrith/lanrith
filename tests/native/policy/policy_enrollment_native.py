#!/usr/bin/env python3
"""Interrupt policy first-install commits on disposable private Linux storage."""

import json
import os
import secrets
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.runtime.factory import policy_store
from lanrith.runtime.policy import policy_runtime as runtime
from tests.support.checks import check_fixture
from tests.support.policy import profile_fixture


def fixture_provision(contract: dict) -> None:
    """Give the external provisioner a seed from the actual candidate helper."""
    state = Path(contract['state_directory'])
    check_fixture(state == Path('/var/lib/lanrith/policy-agent') and not list(state.iterdir()))
    state.rmdir()
    with tempfile.TemporaryDirectory(dir='/run') as temporary:
        root = Path(temporary)
        seeds = root / policy_store.SEEDS
        seeds.mkdir(parents=True, mode=0o700)
        config = root / 'config'
        config.mkdir(mode=0o700)
        helper = json.loads((runtime.CONFIG / 'helper.json').read_bytes())
        helper['state_directory'] = str(seeds)
        runtime.atomic(config / 'helper.json', helper)
        runtime.command(
            [contract['helper_executable'], '-config-directory', str(config), '-initialize-state']
        )
        policy_store.provision(root, Path('/var'))


def exercise(root: Path) -> None:
    """Interrupt the external writer and prove that rerunning it preserves live history."""
    seeds = root / policy_store.SEEDS
    seeds.mkdir(parents=True)
    for name in policy_store.FILES:
        (seeds / name).write_bytes(name.encode())
    volume = root / 'var'
    state = volume / 'lib/lanrith/policy-agent'
    interrupted = state.parent / '.policy-first-install'
    interrupted.mkdir(mode=0o700, parents=True)
    (interrupted / 'state.json').write_text('incomplete')
    check_fixture(not state.exists())
    policy_store.provision(root, volume)
    check_fixture({p.name for p in state.iterdir()} == set(policy_store.FILES))
    check_fixture((state / 'state.json').read_bytes() == b'state.json')
    (state / 'state.json').write_bytes(b'historical')
    try:
        policy_store.provision(root, volume)
    except ValueError:
        check_fixture((state / 'state.json').read_bytes() == b'historical')
    else:
        msg = 'External provisioning accepted an existing policy store.'
        raise AssertionError(msg)


def reader_retry(root: Path) -> None:
    """Retry reader provisioning after an interrupted installation of its credentials."""
    ca = root / 'ca.pem'
    ca.write_bytes(b'synthetic CA')
    password = secrets.token_hex(24)
    destination = root / 'reader'
    contract = {
        'directory': {
            'ca_file': str(ca),
            'url': 'ldaps://example.test',
            'base_dn': 'dc=example,dc=test',
            'bind_dn': 'cn=fixture',
        }
    }
    identity = SimpleNamespace(pw_uid=42, pw_gid=42)
    with (
        patch.object(profile_fixture, 'READER', destination),
        patch.object(profile_fixture.pwd, 'getpwnam', return_value=identity),
    ):
        pid = os.fork()
        if pid == 0:
            chown = os.chown

            def stop_after_chown(path: Path, uid: int, gid: int) -> None:
                chown(path, uid, gid)
                os._exit(73)

            with patch.object(os, 'chown', stop_after_chown):
                profile_fixture.prepare_reader(contract, password)
            os._exit(1)
        check_fixture(os.waitpid(pid, 0)[1] == 73 << 8)
        check_fixture(not destination.exists())
        profile_fixture.prepare_reader(contract, password)
        info = destination.stat()
        check_fixture((info.st_uid, info.st_gid, info.st_mode & 4095) == (42, 42, 448))
        for path in destination.iterdir():
            info = path.stat()
            check_fixture((info.st_uid, info.st_gid, info.st_mode & 4095) == (42, 42, 384))
        check_fixture(
            json.loads((destination / 'credentials.json').read_bytes())['password'] == password
        )
        os.chown(destination, 0, 0)
        try:
            profile_fixture.prepare_reader(contract, 'changed')
        except runtime.PolicyRuntimeError:
            pass
        else:
            msg = 'Unexpected reader directory owner accepted'
            raise AssertionError(msg)
        check_fixture(
            json.loads((destination / 'credentials.json').read_bytes())['password'] == password
        )
    sys.stdout.write(
        'PASS reader publication resumes after process exit and rejects unexpected ownership\n'
    )


if __name__ == '__main__':
    check_fixture(os.geteuid() == 0, 'Use an isolated Linux user namespace or disposable guest')
    with tempfile.TemporaryDirectory() as temporary:
        exercise(Path(temporary))
        reader_retry(Path(temporary))
