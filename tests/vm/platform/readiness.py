"""Run as the lab operator over SSH after login, on each expected accepted boot."""

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.update.update import command

MAX_AGE = 60


def run(*args: str) -> str:
    """Capture only the requested observation from the disposable guest."""
    return command(args, timeout=75)


def accepted(status: dict, image: dict, default: str, boot_id: str, sequence: int) -> bool:
    """Require the committed image, selector, fresh native check and current boot to agree."""
    boot = status.get('boot') or {}
    health = status.get('health') or {}
    age = health.get('age_seconds')
    expected = {
        'image_id': status['image_id'],
        'configuration_sha256': status['configuration_sha256'],
        'deployment_sequence': sequence,
        'uki_name': f'{status["image_id"]}_{sequence}.efi',
    }
    return (
        image.get('accepted') == expected
        and default == expected['uki_name']
        and status['deployment_sequence'] == sequence
        and boot.get('boot_id') == boot_id
        and boot.get('image_id') == expected['image_id']
        and boot.get('deployment_sequence') == sequence
        and boot.get('selected_entry') == default
        and boot.get('boot_complete') is True
        and boot.get('accepted') is True
        and health.get('state') == 'complete'
        and health.get('result') == 'passed'
        and type(age) is int
        and 0 <= age <= MAX_AGE
    )


def main(sequence: int) -> int:
    """Check the running image's required units separately from failed optional units."""
    plan = json.loads(Path('/usr/share/lanrith/health.json').read_bytes())
    required = set(plan['units'])
    # Preserve the forwarded test agent for sudo's PAM authentication.
    refresh = subprocess.run(
        ['/usr/bin/sudo', '-n', '/usr/bin/systemctl', 'start', 'lanrith-health.service'],
        check=False,
        capture_output=True,
        timeout=75,
    )
    states = run('systemctl', 'show', '-p', 'ActiveState', '--value', *sorted(required))
    active = states.split().count('active')
    failed = run('systemctl', '--failed', '--plain', '--no-legend', '--no-pager')
    optional = {row.split()[0] for row in failed.splitlines() if row.strip()} - required
    image = json.loads(run('lanrith-image', 'status'))
    status = json.loads(run('lanrith-status'))
    selector = subprocess.run(
        [
            '/usr/bin/sudo',
            '-n',
            '/usr/bin/cat',
            '/sys/firmware/efi/efivars/LoaderEntryDefault-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f',
        ],
        check=False,
        capture_output=True,
        timeout=30,
    )
    default = selector.stdout[4:].decode('utf-16-le').rstrip('\0')
    boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    passed = (
        refresh.returncode == selector.returncode == 0
        and bool(required)
        and active == len(required)
        and accepted(status, image, default, boot_id, sequence)
    )
    sys.stdout.write(
        json.dumps(
            {
                'sequence': sequence,
                'accepted': passed,
                'required': len(required),
                'active': active,
                'optional_failures': sorted(optional),
            }
        )
        + '\n'
    )
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main(int(sys.argv[1])))
