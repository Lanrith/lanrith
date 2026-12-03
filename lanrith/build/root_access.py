"""Apply and verify the build-time operator root-access policy."""

import os
import shutil
import stat
from collections.abc import Callable
from functools import partial
from pathlib import Path

PASSWD_FIELDS = 7
SHADOW_FIELDS = 9


GROUP_FIELDS = 4

REMOVED = (
    'usr/bin/sudo',
    'usr/bin/sudoedit',
    'usr/bin/su',
    'bin/su',
    'etc/sudoers',
    'etc/sudoers.d',
    'etc/pam.d/sudo',
    'etc/pam.d/sudo-i',
    'etc/pam.d/lanrith-sudo-auth',
    'etc/pam.d/su',
    'etc/pam.d/su-l',
    'etc/security/authorized_keys',
    'etc/security/admin.serial-passphrase.hash',
    'root/.ssh',
    'usr/lib/lanrith/verify-serial-passphrase',
    'usr/lib/lanrith/serial-idle-watchdog',
)


def _remove(root: Path, relative: str) -> None:
    path = root / relative
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def _rewrite_database(path: Path, transform: Callable[[list[str]], None]) -> None:
    if not path.is_file() or path.is_symlink():
        msg = 'Root-access account database is unavailable or unsafe.'
        raise ValueError(msg)
    output = []
    for line in path.read_text().splitlines():
        fields = line.split(':')
        transform(fields)
        output.append(':'.join(fields))
    path.write_text('\n'.join(output) + '\n')


def _lock_root(root: Path) -> None:
    seen = False

    def passwd(fields: list[str]) -> None:
        nonlocal seen
        if fields[0] == 'root':
            if len(fields) != PASSWD_FIELDS or fields[2] != '0':
                msg = 'Root account record is malformed.'
                raise ValueError(msg)
            fields[6] = '/usr/sbin/nologin'
            seen = True

    _rewrite_database(root / 'etc/passwd', passwd)
    if not seen:
        msg = 'Root account record is missing.'
        raise ValueError(msg)

    seen = False

    def shadow(fields: list[str]) -> None:
        nonlocal seen
        if fields[0] == 'root':
            if len(fields) != SHADOW_FIELDS:
                msg = 'Root shadow record is malformed.'
                raise ValueError(msg)
            fields[1] = '!'
            seen = True

    _rewrite_database(root / 'etc/shadow', shadow)
    if not seen:
        msg = 'Root shadow record is missing.'
        raise ValueError(msg)


def _remove_sudo_membership(root: Path, username: str) -> None:
    for name in ('group', 'gshadow'):

        def transform(fields: list[str]) -> None:
            if fields[0] == 'sudo':
                if len(fields) != GROUP_FIELDS:
                    msg = 'Sudo group record is malformed.'
                    raise ValueError(msg)
                fields[-1] = ','.join(
                    member for member in fields[-1].split(',') if member and member != username
                )

        _rewrite_database(root / 'etc' / name, transform)
    sysusers = root / 'usr/lib/sysusers.d'
    if not sysusers.is_dir() or sysusers.is_symlink():
        msg = 'System-user declarations are unavailable or unsafe.'
        raise ValueError(msg)
    for path in sysusers.glob('*.conf'):
        if path.is_symlink() or not path.is_file():
            msg = 'System-user declaration is unsafe.'
            raise ValueError(msg)
        lines = []
        for line in path.read_text().splitlines():
            fields = line.split()
            if fields[:3] == ['m', username, 'sudo']:
                continue
            lines.append(line)
        path.write_text('\n'.join(lines) + '\n')


def _strip_file_privileges(root: Path) -> None:
    for path in root.rglob('*'):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            continue
        if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
            path.chmod(stat.S_IMODE(info.st_mode) & ~(stat.S_ISUID | stat.S_ISGID))
        if 'security.capability' in os.listxattr(path, follow_symlinks=False):
            os.removexattr(path, 'security.capability', follow_symlinks=False)


def _verify_locked_accounts(root: Path, username: str) -> None:
    passwd = [line.split(':') for line in (root / 'etc/passwd').read_text().splitlines()]
    uid_zero = [fields for fields in passwd if len(fields) == PASSWD_FIELDS and fields[2] == '0']
    if len(uid_zero) != 1 or uid_zero[0][0] != 'root' or uid_zero[0][6] != '/usr/sbin/nologin':
        msg = 'Disabled root access retained a login-capable UID 0 account.'
        raise ValueError(msg)
    shadow = {
        fields[0]: fields[1]
        for line in (root / 'etc/shadow').read_text().splitlines()
        if len(fields := line.split(':')) == SHADOW_FIELDS
    }
    if shadow.get('root') not in ('!', '*', '!*'):
        msg = 'Disabled root access retained an unlockable root password.'
        raise ValueError(msg)
    for name in ('group', 'gshadow'):
        for line in (root / 'etc' / name).read_text().splitlines():
            fields = line.split(':')
            if fields[0] == 'sudo' and username in fields[-1].split(','):
                msg = 'Administrator remains a sudo group member.'
                raise ValueError(msg)


def _verify_unprivileged_files(root: Path) -> None:
    for path in root.rglob('*'):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            continue
        if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
            msg = 'Disabled root access retained a privileged executable mode.'
            raise ValueError(msg)
        if 'security.capability' in os.listxattr(path, follow_symlinks=False):
            msg = 'Disabled root access retained a file capability.'
            raise ValueError(msg)


def verify_root_access_disabled(root: Path, username: str) -> None:
    """Verify that the staged image excludes the disabled root access paths and permissions."""
    for relative in REMOVED:
        path = root / relative
        if path.exists() or path.is_symlink():
            msg = 'Disabled root access retained an elevation path.'
            raise ValueError(msg)
    _verify_locked_accounts(root, username)
    _verify_unprivileged_files(root)


def _clear_shadow_members(fields: list[str], *, database: str) -> None:
    if fields[0] != 'shadow':
        return
    if len(fields) != GROUP_FIELDS:
        message = 'Shadow group record is malformed.'
        raise ValueError(message)

    fields[3] = ''
    if database == 'gshadow':
        fields[2] = ''


def protect_password_databases(root: Path) -> None:
    """Remove access to Unix password hashes from optional daemon accounts."""
    for name in ('group', 'gshadow'):
        transform = partial(_clear_shadow_members, database=name)
        _rewrite_database(root / 'etc' / name, transform)

    for path in (root / 'usr/lib/sysusers.d').glob('*.conf'):
        if path.is_symlink() or not path.is_file():
            msg = 'System-user declaration is unsafe.'
            raise ValueError(msg)
        lines = [
            line for line in path.read_text().splitlines() if line.split()[:3:2] != ['m', 'shadow']
        ]
        path.write_text('\n'.join(lines) + '\n')
    for name in ('shadow', 'gshadow', 'shadow-', 'gshadow-'):
        path = root / 'etc' / name
        if not path.exists() and not path.is_symlink():
            continue
        if not path.is_file() or path.is_symlink():
            msg = 'Password database is unavailable or unsafe.'
            raise ValueError(msg)
        path.chmod(0o600)


def apply_root_access(root: Path, username: str, mode: str) -> None:
    """Remove every general operator elevation path when selected at build time."""
    if mode not in ('enabled', 'disabled'):
        msg = 'Unknown root-access finalization policy.'
        raise ValueError(msg)
    protect_password_databases(root)
    if mode == 'enabled':
        return
    _lock_root(root)
    _remove_sudo_membership(root, username)
    for relative in REMOVED:
        _remove(root, relative)
    _strip_file_privileges(root)
    verify_root_access_disabled(root, username)
