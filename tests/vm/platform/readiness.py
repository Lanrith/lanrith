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


def acceptance_checks(
    status: dict, image: dict, default: str, boot_id: str, sequence: int
) -> dict[str, bool]:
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
    return {
        'image': image.get('accepted') == expected,
        'default': default == expected['uki_name'],
        'boot': (
            status['deployment_sequence'] == sequence
            and boot.get('boot_id') == boot_id
            and boot.get('image_id') == expected['image_id']
            and boot.get('deployment_sequence') == sequence
            and boot.get('selected_entry') == default
            and boot.get('boot_complete') is True
            and boot.get('accepted') is True
        ),
        'health': (
            health.get('state') == 'complete'
            and health.get('result') == 'passed'
            and type(age) is int
            and 0 <= age <= MAX_AGE
        ),
    }


def refresh_health() -> subprocess.CompletedProcess:
    """Allow PAM to use the forwarded SSH agent without reading the operator's stdin."""
    # sudo -n skips authentication entirely under the installed sudoers policy.
    return subprocess.run(
        ['/usr/bin/sudo', '/usr/bin/systemctl', 'start', 'lanrith-health.service'],
        stdin=subprocess.DEVNULL,
        check=False,
        capture_output=True,
        timeout=75,
    )


def read_selector() -> subprocess.CompletedProcess:
    """Read the persistent firmware selection with the same SSH agent."""
    return subprocess.run(
        [
            '/usr/bin/sudo',
            '/usr/bin/cat',
            '/sys/firmware/efi/efivars/LoaderEntryDefault-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f',
        ],
        stdin=subprocess.DEVNULL,
        check=False,
        capture_output=True,
        timeout=30,
    )


def observe(sequence: int, report: dict) -> None:
    """Record each observation by name so a failed query can be diagnosed safely."""
    report['step'] = 'plan'
    plan = json.loads(Path('/usr/share/lanrith/health.json').read_bytes())
    required = set(plan['units'])
    report['required'] = len(required)

    report['step'] = 'refresh'
    refresh = refresh_health()
    report['refresh'] = refresh.returncode == 0

    report['step'] = 'units'
    states = run('systemctl', 'show', '-p', 'ActiveState', '--value', *sorted(required))
    report['active'] = states.split().count('active')
    report['units'] = bool(required) and report['active'] == len(required)
    failed = run('systemctl', '--failed', '--plain', '--no-legend', '--no-pager')
    optional = {row.split()[0] for row in failed.splitlines() if row.strip()} - required
    report['optional_failures'] = sorted(optional)

    report['step'] = 'image'
    image = json.loads(run('lanrith-image', 'status'))
    report['step'] = 'status'
    status = json.loads(run('lanrith-status'))
    boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()

    report['step'] = 'selector'
    selector = read_selector()
    report['selector'] = selector.returncode == 0
    default = selector.stdout[4:].decode('utf-16-le').rstrip('\0')

    report['step'] = 'acceptance'
    checks = acceptance_checks(status, image, default, boot_id, sequence)
    report.update(checks)
    report['accepted'] = (
        report['refresh'] and report['selector'] and report['units'] and all(checks.values())
    )


def main(sequence: int) -> int:
    """Report readiness without exposing command output or credentials."""
    report = {'sequence': sequence, 'accepted': False}
    try:
        observe(sequence, report)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        report['query_failed'] = True
    sys.stdout.write(json.dumps(report) + '\n')
    return 0 if report['accepted'] else 1


if __name__ == '__main__':
    sys.exit(main(int(sys.argv[1])))
