"""Reconcile signed-image RRset transitions in the offline maintenance primary."""

import argparse
import base64
import json
import os
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

MAX_UPDATE_BYTES = 32_768


class MigrationError(ValueError):
    """A DNS update or configuration check failed during zone migration."""


def prerequisite(record: dict, values: Sequence[str]) -> list:
    """Build the nsupdate prerequisites for the expected record set."""
    name, kind = record['name'], record['type']
    if not values:
        return [f'prereq nxrrset {name} {kind}']
    return [f'prereq yxrrset {name} {kind} {value}' for value in values]


def transaction(zone: str, commands: Sequence[str], key: str | Path) -> bool:
    """Send a zone update with the selected key and classify its response."""
    request = '\n'.join(['server 127.0.0.1 1053', 'zone ' + zone + '.', *commands, 'send', ''])
    result = subprocess.run(
        ['/usr/bin/nsupdate', '-v', '-t', '3', '-k', str(key)],
        check=False,
        input=request,
        capture_output=True,
        text=True,
        timeout=5,
        env={**os.environ, 'LC_ALL': 'C'},
    )
    if result.returncode == 0:
        return True
    # Only a failed prerequisite means "different data". Authentication,
    # refusal, transport failures and malformed requests must stop migration.
    if result.stderr.strip() in (
        'update failed: NXRRSET',
        'update failed: YXRRSET',
        'update failed: NXDOMAIN',
        'update failed: YXDOMAIN',
    ):
        return False
    msg = f'Unable to check or update release-managed DNS zone {zone}.'
    raise MigrationError(msg)


def reconcile(zone: str, records: Sequence[dict], key: str | Path) -> None:
    """Update a zone only when its managed records meet the declared prerequisites."""
    expected = [line for r in records for line in prerequisite(r, r['desired'])]
    if transaction(zone, expected, key):
        return
    checks, edits = [], []
    for record in records:
        desired = prerequisite(record, record['desired'])
        if transaction(zone, desired, key):
            checks.extend(desired)
            continue
        name, kind = record['name'], record['type']
        checks.extend(prerequisite(record, record['previous']))
        if record['desired']:
            if kind in ('A', 'AAAA'):
                checks.append(f'prereq nxrrset {name} CNAME')
            elif not record['previous']:
                # A CNAME cannot share its owner with a publisher's other data.
                checks.append(f'prereq nxdomain {name}')
        edits.append(f'update delete {name} {kind}')
        edits.extend(f'update add {name} 300 {kind} {value}' for value in record['desired'])
    if not transaction(zone, checks + edits, key):
        msg = f'Release-managed DNS prerequisite conflict in zone {zone}.'
        raise MigrationError(msg)
    if not transaction(zone, expected, key):
        msg = f'Release-managed DNS result mismatch in zone {zone}.'
        raise MigrationError(msg)


def check_fixed(zone: str, records: Sequence[dict], key: str | Path) -> None:
    """Check fixed records in batches bounded by their encoded update size."""

    # The private primary has no concurrent publishers. Multiple read-only
    # RFC 2136 requests can check a large inventory without a DNS size limit.
    def verify(batch: Sequence[dict]) -> bool:
        commands = [line for r in batch for line in prerequisite(r, r['desired'])]
        return transaction(zone, commands, key)

    def check(batch: Sequence[dict]) -> None:
        if verify(batch):
            return
        # Report a specific failed prerequisite, even for a large zone. Each
        # batch is a conjunction over the same read-only state.
        while len(batch) > 1:
            middle = len(batch) // 2
            batch = batch[middle:] if verify(batch[:middle]) else batch[:middle]
        record = batch[0]
        msg = (
            f'Fixed DNS addresses or delegation conflict in zone {zone} '
            f'for {record["name"]} {record["type"]}.'
        )
        raise MigrationError(msg)

    batch = []
    size = 0
    for record in records:
        cost = sum(len(line) + 32 for line in prerequisite(record, record['desired']))
        if batch and size + cost > MAX_UPDATE_BYTES:
            check(batch)
            batch = []
            size = 0
        batch.append(record)
        size += cost
    if batch:
        check(batch)


def migrate(
    plan: dict, config: str | Path, key: str | Path, fixed: dict[str, list[dict]] | None = None
) -> None:
    """Run the private migration primary and reconcile the declared zones."""
    fixed = fixed or {}
    # The image supplies both the plan and matching exact-name/type grants.
    # Only this service sees the auxiliary listener and volatile key directory.
    secret = base64.b64encode(os.urandom(32)).decode('ascii')
    # The service owns a fresh private runtime directory on each activation.
    fd = os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(
                f'key "lanrith-migration" {{ algorithm hmac-sha256; secret "{secret}"; }};\n'
            )
        with subprocess.Popen(
            ['/usr/sbin/named', '-g', '-n', '1', '-c', str(config)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as named:
            try:
                deadline = time.monotonic() + 12
                for zone in sorted(plan.keys() | fixed.keys()):
                    while True:
                        if named.poll() is not None:
                            msg = 'Private migration DNS primary exited during startup.'
                            raise MigrationError(msg)
                        try:
                            if transaction(zone, ['prereq yxrrset ' + zone + '. SOA'], key):
                                break
                        except MigrationError:
                            pass
                        if time.monotonic() >= deadline:
                            msg = f'Private migration DNS primary could not load zone {zone}.'
                            raise MigrationError(msg)
                        time.sleep(0.1)
                    changes = plan.get(zone, [])
                    managed = {(r['name'], r['type']) for r in changes}
                    # Check everything outside this atomic migration before writing.
                    # reconcile verifies the desired values of the managed RRsets.
                    check_fixed(
                        zone,
                        [r for r in fixed.get(zone, []) if (r['name'], r['type']) not in managed],
                        key,
                    )
                    if changes:
                        reconcile(zone, changes, key)
            finally:
                named.terminate()
                try:
                    named.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    named.kill()
                    named.wait()
                    msg = 'Private migration DNS primary failed to stop.'
                    raise MigrationError(msg) from None
            if named.returncode != 0:
                msg = 'Private migration DNS primary stopped abnormally.'
                raise MigrationError(msg)
    finally:
        key.unlink(missing_ok=True)


def offline_mount(path: Path, live: Path) -> Path:
    """Select an explicit external mount with no symlink components."""
    if (
        not path.is_absolute()
        or path.resolve(strict=True) != path
        or not path.is_mount()
        or path.samefile(live)
        or path.samefile('/')
        or ':' in str(path)
    ):
        msg = 'Select the mounted offline image root and its separate retained /var volume.'
        raise MigrationError(msg)
    return path


def run_external(root: Path, volume: Path) -> None:
    """Run the image's BIND against the offline journal in a private network namespace."""
    root = offline_mount(root, Path('/'))
    volume = offline_mount(volume, Path('/var'))
    if root.samefile(volume) or not os.statvfs(root).f_flag & os.ST_RDONLY:
        msg = 'The image root must be a separate read-only mount.'
        raise MigrationError(msg)
    zones = volume / 'cache/bind'
    if zones.resolve(strict=True) != zones or not zones.is_dir():
        msg = 'The retained volume has no authoritative zone directory.'
        raise MigrationError(msg)
    entries = (root / 'etc/passwd').read_text().splitlines()
    (account,) = [line.split(':') for line in entries if line.startswith('bind:')]
    uid, gid = int(account[2]), int(account[3])
    if not uid or not gid:
        msg = 'The image requires an unprivileged BIND account.'
        raise MigrationError(msg)

    subprocess.run(
        [
            '/usr/bin/systemd-nspawn',
            '--quiet',
            '--settings=no',
            '--register=no',
            '--keep-unit',
            '--read-only',
            '--private-network',
            '--link-journal=no',
            '--resolv-conf=off',
            '--timezone=off',
            '--directory=' + str(root),
            '--user=bind',
            '--bind=' + str(zones) + ':/var/cache/bind',
            f'--tmpfs=/var/lib/bind:mode=0700,uid={uid},gid={gid}',
            '--bind-ro=' + str(Path(__file__).resolve()) + ':/run/lanrith-dns-migration.py',
            '/usr/bin/python3',
            '-I',
            '/run/lanrith-dns-migration.py',
            '--reconcile',
        ],
        check=True,
        timeout=180,
    )


def main(arguments: Sequence[str]) -> None:
    """Apply the requested transition from a maintenance system with both volumes mounted."""
    if list(arguments) != ['--reconcile']:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--root', required=True, type=Path, help='read-only target image mount')
        parser.add_argument('--var', required=True, type=Path, help='offline retained /var mount')
        args = parser.parse_args(arguments)
        run_external(args.root, args.var)
        return
    migrate(
        json.loads(Path('/usr/share/lanrith/dns-migration.json').read_text()),
        Path('/etc/bind/lanrith-migration.conf'),
        Path('/var/lib/bind/migration.key'),
        json.loads(Path('/usr/share/lanrith/dns-fixed.json').read_text()),
    )


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except MigrationError as error:
        raise SystemExit(str(error)) from None
    except (ValueError, OSError, subprocess.SubprocessError):
        msg = 'Unable to reconcile release-managed DNS records.'
        raise SystemExit(msg) from None
