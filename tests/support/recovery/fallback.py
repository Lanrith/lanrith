"""Prepare the stalled fallback used in disposable recovery images."""

import ast


def stall_failed_boot(source: str) -> str:
    """Insert the stall at the start of the single fallback entry point."""
    entries = [
        node
        for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name == 'failed_boot'
    ]
    if len(entries) != 1:
        message = 'Synthetic fallback entry differs.'
        raise ValueError(message)

    first = entries[0].body[0]
    lines = source.splitlines(keepends=True)
    lines.insert(first.lineno - 1, '    import time\n    time.sleep(120)\n')
    return ''.join(lines)
