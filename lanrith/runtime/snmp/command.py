"""SNMP runtime protocol. Private input only on stdin; bounded public output."""

import json
import signal
import subprocess
import sys
from pathlib import Path
from types import FrameType
from typing import Never

from lanrith.contracts.snmp.credentials import SNMPError
from lanrith.runtime.credentials.activation import read_json
from lanrith.runtime.snmp.service import State, apply, load_policy, prepare

MAX_COMMAND_INPUT_BYTES = 8192


def interrupted(_signal: int, _frame: FrameType | None) -> Never:
    """Interrupt SNMP command processing on the registered signal."""
    msg = 'SNMP activation was interrupted; retry managed recovery.'
    raise SNMPError(msg, 70)


def _report_status(policy: dict) -> None:
    state = State(Path(policy['state_directory']), header=policy['credential_header'])
    try:
        state.directory(state.root)
        pending = state.metadata()
    except FileNotFoundError:
        pending = None
    sys.stdout.write(
        json.dumps(
            {
                'journal_present': pending is not None,
                'phase': pending['phase'] if pending else None,
            }
        )
        + '\n'
    )


def _apply_request(policy: dict) -> None:
    raw = sys.stdin.buffer.read(MAX_COMMAND_INPUT_BYTES + 1)
    if len(raw) > MAX_COMMAND_INPUT_BYTES:
        msg = 'SNMP request exceeds its size limit.'
        raise SNMPError(msg)
    try:
        request = read_json(raw)
    except (ValueError, UnicodeError) as error:
        msg = 'SNMP request is not valid unambiguous JSON.'
        raise SNMPError(msg) from error
    sys.stdout.write(json.dumps(apply(policy, request)) + '\n')


def _dispatch(arguments: list[str]) -> None:
    policy = load_policy()
    if arguments == ['protocol']:
        sys.stdout.write('snmp-runtime-v1\n')
    elif arguments == ['status']:
        _report_status(policy)
    elif arguments == ['prepare']:
        raise SystemExit(0 if prepare(policy) else 1)
    elif arguments == ['apply']:
        _apply_request(policy)
    else:
        msg = 'SNMP runtime requires protocol, status, prepare, or apply.'
        raise SNMPError(msg, 64)


def main() -> None:
    """Dispatch an SNMP credential or service operation and report its public outcome."""
    for name in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(name, interrupted)

    try:
        _dispatch(sys.argv[1:])
    except SNMPError as error:
        sys.stderr.write(str(error) + '\n')
        # ExecCondition exit codes 1 through 254 skip the unit. Operational errors must fail it.
        raise SystemExit(255 if sys.argv[1:] == ['prepare'] else error.code) from None
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        sys.stderr.write(
            'SNMP runtime failed; inspect public service status and retry managed recovery.\n'
        )
        raise SystemExit(255 if sys.argv[1:] == ['prepare'] else 70) from None


if __name__ == '__main__':
    main()
