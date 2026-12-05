"""Switch signed firewall tables between slots in an isolated SNMP qualification guest."""

import re
import subprocess
from pathlib import Path


def load_slot_firewall(path: Path) -> None:
    """Model a new boot's host tables while retaining the fixture's established UDP tuple."""
    rules = path.read_text()
    tables = re.findall(r'^table (\w+ \w+) \{', rules, re.MULTILINE)
    if not tables:
        msg = 'The SNMP fixture configuration contains no host tables.'
        raise ValueError(msg)
    transaction = ''.join(f'destroy table {table}\n' for table in tables) + rules
    subprocess.run(
        ['/usr/sbin/nft', '-f', '-'], input=transaction, text=True, check=True, timeout=10
    )
