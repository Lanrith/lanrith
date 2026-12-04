#!/usr/bin/env python3
"""Interrupt policy first-install commits on disposable private Linux storage."""

import json
import os
import secrets
import sys
import tempfile
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import ParamSpec
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.runtime.policy import policy_runtime as runtime
from tests.support.checks import check_fixture

EXPECTED_LAST_SEQUENCE = 7


_Params = ParamSpec('_Params')


def interrupt_after(
    contract: dict, owner: ModuleType, method: str, matches: Callable[_Params, bool]
) -> None:
    """Interrupt enrollment after the selected operation completes in the child process."""
    original = getattr(owner, method)
    pid = os.fork()
    if pid == 0:

        def interrupted(*args: _Params.args, **kwargs: _Params.kwargs) -> object:
            result = original(*args, **kwargs)
            if matches(*args, **kwargs):
                os._exit(79)
            return result

        with patch.object(owner, method, interrupted):
            runtime.enroll_or_recover(contract)
        os._exit(1)
    if os.waitpid(pid, 0)[1] != 79 << 8:
        raise AssertionError(method)


def _check_unacknowledged_files(
    history: Path, counter: Path, state: Path, marker: Path, rejects: Callable
) -> None:
    for entry in (history, counter, state / '.lock', state / 'unrecognized'):
        entry.touch(mode=0o600)
        rejects('Unacknowledged')
        check_fixture(not marker.exists())
        entry.unlink()


def _check_replaced_state_directory(
    contract: dict, marker: Path, state: Path, root: Path, rejects: Callable
) -> None:
    interrupt_after(
        contract, os, 'setxattr', lambda _fd, _name, _value, flags: flags == os.XATTR_CREATE
    )
    check_fixture(not (marker.exists() or list(state.iterdir())))
    interrupt_after(contract, runtime, 'atomic', lambda _path, value: value != runtime.ENROLLED)
    check_fixture(marker.read_bytes().startswith(b'installing-v2 ') and not list(state.iterdir()))
    state.rename(root / 'original')
    state.mkdir(mode=0o700)
    rejects('does not match')
    check_fixture(not list(state.iterdir()))
    state.rmdir()
    (root / 'original').rename(state)
    (state / 'other').touch()
    rejects('unrecognized')
    (state / 'other').unlink()


def _check_interrupted_lock(
    contract: dict, state: Path, counter: Path, expected: dict, rejects: Callable
) -> None:
    interrupt_after(
        contract,
        runtime.fcntl,
        'flock',
        lambda _fd, flags: flags == runtime.fcntl.LOCK_EX | runtime.fcntl.LOCK_NB,
    )
    check_fixture([p.name for p in state.iterdir()] == ['.lock'])
    runtime.atomic(counter, expected[counter.name])
    rejects('state.json is missing')
    counter.unlink()
    with (state / '.lock').open('rb') as lock:
        runtime.fcntl.flock(lock, runtime.fcntl.LOCK_EX | runtime.fcntl.LOCK_NB)
        try:
            runtime.enroll_or_recover(contract)
        except BlockingIOError:
            pass
        else:
            msg = 'Active helper lock was ignored'
            raise AssertionError(msg)


def _check_history_identity(
    contract: dict, counter: Path, expected: dict, history: Path, rejects: Callable
) -> tuple[int, int]:
    interrupt_after(
        contract,
        runtime,
        'install_record',
        lambda _directory, name, _value: name == history.name,
    )
    check_fixture(history.read_bytes() == expected[history.name] and not counter.exists())
    inode = history.stat().st_ino
    history.chmod(0o640)
    rejects('state.json differs')
    history.chmod(0o600)
    os.chown(history, 42, 42)
    rejects('state.json differs')
    os.chown(history, 0, 0)
    history.write_text('{"cohort":["fixture"]}')
    rejects('state.json differs')
    check_fixture(not counter.exists())
    history.write_bytes(expected[history.name])
    interrupt_after(
        contract,
        runtime,
        'install_record',
        lambda _directory, name, _value: name == counter.name,
    )
    check_fixture(history.stat().st_ino == inode)
    zero_inode = counter.stat().st_ino
    return inode, zero_inode


def _check_retained_identity(
    state: Path, marker: Path, rejects: Callable, counter: Path, contract: dict
) -> None:
    os.removexattr(state, runtime.INSTALL_ID)
    marker.write_bytes(b'unknown-enrollment')
    rejects('does not match')
    marker.write_bytes(runtime.ENROLLED)
    counter.write_text('{"schema_version":1,"last":7}')
    runtime.enroll_or_recover(contract)
    check_fixture(json.loads(counter.read_bytes())['last'] == EXPECTED_LAST_SEQUENCE)
    counter.unlink()


def _check_missing_records(
    counter: Path, rejects: Callable, expected: dict, history: Path, marker: Path
) -> None:
    for _ in range(2):
        rejects('ownership-epoch.json')
        check_fixture(not counter.exists())
    for content in (
        b'{}',
        b'{"schema_version":1,"last":-1}',
        b'{"schema_version":1,"last":true}',
    ):
        runtime.atomic(counter, content)
        rejects('ownership-epoch.json')
        check_fixture(counter.read_bytes() == content)
    runtime.atomic(counter, expected[counter.name])
    history.unlink()
    rejects('state.json')
    check_fixture(not history.exists())
    runtime.atomic(history, b'{')
    rejects('state.json')
    check_fixture(history.read_bytes() == b'{')
    counter.unlink()
    history.unlink()
    rejects('state.json')
    check_fixture(marker.read_bytes() == runtime.ENROLLED)


def exercise(root: Path) -> None:
    """Exercise enrollment recovery after interruptions to its persistent state transitions."""
    state = root / 'state'
    state.mkdir(mode=0o700)
    control = root / 'control'
    control.mkdir(mode=0o700)
    marker = control / 'enrolled'
    contract = {'state_directory': str(state), 'recover_executable': '/fixture/recover'}
    expected = {
        'state.json': b'{"fixture":"empty"}',
        'ownership-epoch.json': b'{"schema_version":1,"last":0}',
    }
    history = state / 'state.json'
    counter = state / 'ownership-epoch.json'

    def recover(args: Sequence[str]) -> None:
        check_fixture(args[0] == contract['recover_executable'])
        try:
            json.loads(history.read_bytes())
        except (OSError, ValueError):
            msg = 'fixture recovery refused damaged history'
            raise runtime.PolicyRuntimeError(msg) from None

    def rejects(label: str) -> None:
        try:
            runtime.enroll_or_recover(contract)
        except runtime.EnrollmentError as error:
            if label not in str(error):
                raise AssertionError(str(error)) from error
        else:
            raise AssertionError(label)

    with ExitStack() as stack:
        stack.enter_context(patch.object(runtime, 'ENROLLMENT', marker))
        stack.enter_context(patch.object(runtime, 'initial_records', return_value=expected))
        stack.enter_context(patch.object(runtime, 'command', recover))
        _check_unacknowledged_files(history, counter, state, marker, rejects)

        _check_replaced_state_directory(contract, marker, state, root, rejects)

        # Interrupt once after the helper's durable-store lock is acquired.
        _check_interrupted_lock(contract, state, counter, expected, rejects)

        inode, zero_inode = _check_history_identity(contract, counter, expected, history, rejects)
        counter.write_text('{"schema_version":1,"last":7}')
        rejects('ownership-epoch.json differs')
        counter.write_bytes(expected[counter.name])
        interrupt_after(contract, runtime, 'atomic', lambda _path, value: value == runtime.ENROLLED)
        check_fixture(marker.read_bytes() == runtime.ENROLLED)
        interrupt_after(
            contract, os, 'setxattr', lambda _fd, _name, _value, flags: flags == os.XATTR_REPLACE
        )
        runtime.enroll_or_recover(contract)
        check_fixture(os.getxattr(state, runtime.INSTALL_ID) == b'enrolled')
        check_fixture((history.stat().st_ino, counter.stat().st_ino) == (inode, zero_inode))
        check_fixture(counter.read_bytes() == expected[counter.name])

        # The installed v1 layout predates the directory identity attribute.
        _check_retained_identity(state, marker, rejects, counter, contract)
        _check_missing_records(counter, rejects, expected, history, marker)

    sys.stdout.write(
        'PASS interrupted enrollment, native lock, store substitution, v1 compatibility and '
        'damaged records\n'
    )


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
        patch.object(runtime, 'READER', destination),
        patch.object(runtime.pwd, 'getpwnam', return_value=identity),
    ):
        pid = os.fork()
        if pid == 0:
            chown = os.chown

            def stop_after_chown(path: Path, uid: int, gid: int) -> None:
                chown(path, uid, gid)
                os._exit(73)

            with patch.object(os, 'chown', stop_after_chown):
                runtime.prepare_reader(contract, password)
            os._exit(1)
        check_fixture(os.waitpid(pid, 0)[1] == 73 << 8)
        check_fixture(not destination.exists())
        runtime.prepare_reader(contract, password)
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
            runtime.prepare_reader(contract, 'changed')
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
