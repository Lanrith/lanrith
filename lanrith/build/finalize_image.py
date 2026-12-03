#!/usr/bin/python3
"""Verify persistent identities and the actual final boot transaction."""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path


def check_chrony(root: Path | str) -> None:
    """Check the installed daemon and parse its configuration with the required syscall filter."""
    chronyd = ['/usr/sbin/chroot', str(root), '/usr/sbin/chronyd']
    version = subprocess.run(
        [*chronyd, '-v'], check=True, capture_output=True, text=True, timeout=10
    )
    if '+SCFILTER' not in version.stdout.split():
        msg = 'The assembled chronyd must support the required level-one syscall filter.'
        raise ValueError(msg)
    subprocess.run(
        [*chronyd, '-F', '1', '-p', '-f', '/etc/chrony/chrony.conf'],
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        timeout=10,
    )


def enabled_socket_units(root: Path) -> list:
    """Verify vendor boot sockets explicitly, including their service pairing."""
    names = set()
    for prefix in ('etc/systemd/system', 'run/systemd/system', 'usr/lib/systemd/system'):
        for activation in ('sockets.target.wants', 'sockets.target.requires'):
            names.update(path.name for path in (root / prefix / activation).glob('*.socket'))
    result = []
    for name in sorted(names):
        overrides = [
            root / prefix / name for prefix in ('etc/systemd/system', 'run/systemd/system')
        ]
        override = next((path for path in overrides if path.exists() or path.is_symlink()), None)
        if (
            override is not None
            and override.is_symlink()
            and override.readlink() == Path('/dev/null')
        ):
            continue
        result.append(name)
    return result


def remove_obsolete_helpers(root: Path) -> None:
    """Old bases can retain unused Bind entrypoints with a missing TSIG module.

    Authoritative DNS now uses the compiled DNS runtime and systemd credentials.
    Remove only these retired files, including when assembling on an older base.
    """
    for name in (
        'bind-runtime',
        'bind_runtime.py',
        'credential_runtime.py',
        'snmp_service.py',
        'snmp_credentials.py',
        'systemd_service.py',
    ):
        path = root / 'usr/lib/lanrith' / name
        if path.is_symlink():
            path.unlink()
        elif path.exists():
            if not path.is_file():
                msg = 'Obsolete runtime path is not a regular file.'
                raise ValueError(msg)
            path.unlink()


def remove_vpp_hugepage_default(root: Path) -> None:
    """Remove the package sysctl that would override the boot-time huge-page allocation."""
    path = root / 'etc/sysctl.d/80-vpp.conf'
    if path.is_symlink():
        msg = 'Unexpected VPP sysctl symlink.'
        raise ValueError(msg)
    if path.exists():
        before = path.read_text()
        after = ''.join(
            line
            for line in before.splitlines(keepends=True)
            if not re.match(r'^\s*-?vm[./]nr_hugepages\s*=', line)
        )
        if after != before:
            path.write_text(after)


def policy_compiler_dependencies(root: Path) -> None:
    """Allow Debian's versioned interpreter link within the image's bin directory."""
    for relative in ('usr/bin/router-policy-profile', 'usr/sbin/nft', 'usr/bin/python3'):
        path = root / relative
        if relative == 'usr/bin/python3' and path.is_symlink():
            target = path.readlink()
            if not re.fullmatch(r'python3\.[0-9]+', target.as_posix()):
                msg = 'Policy profile interpreter link is unsafe.'
                raise ValueError(msg)
            path = path.parent / target
        if not path.is_file() or path.is_symlink():
            raise ValueError('Policy profile compiler dependency is unavailable: ' + relative)


def finalize_binding_worker(root: Path) -> None:
    """Select the collector interface actually shipped in the authenticated package."""
    marker = root / 'usr/share/router-policy-agent/binding-worker-v1'
    system = root / 'etc/systemd/system'
    current = system / 'lanrith-policy-bindings.service.d/65-lanrith-kea.conf'
    if not current.is_file() or not marker.exists():
        return
    supported_marker = b'binding-worker-v1\n'
    info = marker.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
        or info.st_size != len(supported_marker)
        or marker.read_bytes() != supported_marker
    ):
        msg = 'Binding worker capability has unsafe metadata or unsupported contents.'
        raise ValueError(msg)
    vendor = root / 'usr/lib/systemd/system'
    (vendor / 'lanrith-policy-evidence.socket').write_text(
        '[Unit]\nDescription=Accept a private policy ownership evidence request\n'
        '[Socket]\nListenStream=/run/lanrith-policy-evidence.sock\nSocketMode=0600\n'
        'Accept=yes\nMaxConnections=1\nRemoveOnStop=yes\n'
    )
    (vendor / 'lanrith-policy-evidence@.service').write_text(
        '[Unit]\nDescription=Collect local accounting, lease and placement evidence\n'
        '[Service]\nType=exec\nUser=lanrith-policy-evidence\nGroup=lanrith-policy-evidence\n'
        'SupplementaryGroups=systemd-journal\nUMask=0077\n'
        'ExecStart=/usr/bin/router-policy-collector -binding-worker\n'
        'StandardInput=socket\nStandardOutput=socket\nStandardError=journal\n'
        'RuntimeDirectory=lanrith-policy-evidence\nRuntimeDirectoryMode=0700\n'
        'RuntimeDirectoryPreserve=yes\nRuntimeMaxSec=32s\nTimeoutStopSec=1s\n'
        'CapabilityBoundingSet=\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n'
        'PrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n'
        'ProtectKernelLogs=yes\nProtectControlGroups=yes\nRestrictNamespaces=yes\n'
        'RestrictAddressFamilies=AF_UNIX AF_NETLINK\nIPAddressDeny=any\n'
        'InaccessiblePaths=-/run/kea -/run/lanrith-policy -/run/router-policy-reader '
        '-/var/lib/lanrith -/run/router-policy-ipc\nMemoryMax=128M\nMemorySwapMax=0\nTasksMax=32\n'
    )
    identity = root / 'usr/lib/sysusers.d/80-lanrith-policy-evidence.conf'
    identity.write_text(
        'u lanrith-policy-evidence - "Policy accounting evidence" /nonexistent /usr/sbin/nologin\n'
    )
    # The image's /etc may be immutable at boot. Provision the evidence
    # account while the image still permits writes to its account database.
    subprocess.run(
        [
            '/usr/sbin/chroot',
            str(root),
            '/usr/bin/systemd-sysusers',
            '/usr/lib/sysusers.d/80-lanrith-policy-evidence.conf',
        ],
        check=True,
        stdin=subprocess.DEVNULL,
        timeout=30,
    )
    worker = system / 'lanrith-policy-evidence@.service.d'
    worker.mkdir(exist_ok=True)
    current.replace(worker / current.name)
    current.with_name('70-lanrith-worker.conf').write_text(
        '[Unit]\nRequires=lanrith-policy-evidence.socket\nAfter=lanrith-policy-evidence.socket\n'
        '[Service]\nExecStart=\nExecStart=/usr/lib/lanrith/policy-runtime bindings-worker-loop\n'
        'SupplementaryGroups=\nRestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX\n'
        'InaccessiblePaths=-/run/kea -/run/lanrith-kea-leases -/run/lanrith-policy-evidence '
        '-/var/log/journal -/run/log/journal -/run/router-policy-reader -/run/router-policy-ipc\n'
    )


def finalize_policy(root: Path) -> None:
    """Compile and consume the policy baseline inside an isolated netns."""
    source = root / 'usr/lib/lanrith-build/policy-baseline.json'
    if not source.exists() and not source.is_symlink():
        return
    info = source.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        msg = 'Build-only policy compiler input has unsafe metadata.'
        raise ValueError(msg)
    policy_compiler_dependencies(root)
    finalize_binding_worker(root)
    scratch = root / 'run/lanrith-policy-build'
    if scratch.exists() or scratch.is_symlink():
        msg = 'Policy profile scratch path already exists.'
        raise ValueError(msg)
    scratch.mkdir(mode=0o700)
    _compile_policy_in_namespace(root)
    _install_policy_profile(root, scratch)

    shutil.rmtree(scratch)
    shutil.rmtree(root / 'usr/lib/lanrith-build')


def _compile_policy_in_namespace(root: Path) -> None:
    program = r"""
import json, pathlib, subprocess, sys
sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.policy.policy_runtime import load_contract, check_reader_configuration

check_reader_configuration(load_contract()['directory'])
root = pathlib.Path('/run/lanrith-policy-build')
backend = pathlib.Path('/usr/lib/lanrith-build/policy-backend')
selected = backend.read_text().strip()
if selected != 'tun':
    raise ValueError('Image finalization requires the supported TUN backend.')
interfaces = pathlib.Path('/usr/lib/lanrith-build/policy-interfaces.json')
for interface in json.loads(interfaces.read_text()):
    subprocess.run(['/usr/sbin/ip', 'link', 'add', 'dev', interface, 'type', 'dummy'], check=True)
extra = ['-guards', '/usr/lib/lanrith-build/policy-egress.nft']
# Loading and listing share this disposable namespace; numeric identifiers keep
# the immutable program pin independent of the builder's account database.
# The outer process already supplies /dev/null as fd 0. The unfinished image
# has no mounted /dev; inherit that descriptor instead of opening it in chroot.
subprocess.run(['/usr/sbin/nft', '-f', '/etc/nftables.conf'],
    check=True, stdin=0, capture_output=True)
subprocess.run(['/usr/sbin/nft', '-f', '/usr/lib/lanrith-build/policy-egress.nft'], check=True)
listing = subprocess.run(['/usr/sbin/nft', '-j', '-n', 'list', 'ruleset'],
    check=True, stdin=0, capture_output=True).stdout
(root/'ruleset.json').write_bytes(listing)
(root/'output').mkdir(mode=0o700)
subprocess.run(['/usr/bin/router-policy-profile', '-backend', selected,
    '-baseline', '/usr/lib/lanrith-build/policy-baseline.json',
    '-ruleset', '/run/lanrith-policy-build/ruleset.json',
    '-output-directory', '/run/lanrith-policy-build/output']+extra,
    check=True, stdin=0)
"""
    result = subprocess.run(
        [
            '/usr/bin/unshare',
            '--net',
            '--fork',
            '--',
            '/usr/sbin/chroot',
            str(root),
            '/usr/bin/python3',
            '-I',
            '-S',
            '-c',
            program,
        ],
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        env={'PATH': '/usr/sbin:/usr/bin'},
    )
    if result.returncode:
        msg = 'Policy profile compilation failed in its isolated namespace.'
        raise ValueError(msg)


def _install_policy_profile(root: Path, scratch: Path) -> None:
    output = scratch / 'output'
    expected = {'router-profile.json', 'router-guards.nft', 'router-profile-metadata.json'}
    if {path.name for path in output.iterdir()} != expected:
        msg = 'Policy profile compiler emitted an unexpected artifact set.'
        raise ValueError(msg)
    metadata = json.loads((output / 'router-profile-metadata.json').read_text())
    if (
        set(metadata) != {'schema_version', 'profile_sha256', 'floor_sha256', 'guards_sha256'}
        or metadata['schema_version'] != 1
    ):
        msg = 'Policy profile metadata is malformed.'
        raise ValueError(msg)
    profile = (output / 'router-profile.json').read_bytes()
    if not profile.endswith(b'\n') or profile.endswith(b'\n\n'):
        msg = 'Policy profile compiler emitted an ambiguous record terminator.'
        raise ValueError(msg)
    profile = profile[:-1]
    guards = (output / 'router-guards.nft').read_bytes()
    for data, key in ((profile, 'profile_sha256'), (guards, 'guards_sha256')):
        if hashlib.sha256(data).hexdigest() != metadata[key]:
            msg = 'Policy profile artifact differs from its compiler pin.'
            raise ValueError(msg)
    destination = root / 'etc/router-policy-agent/profile'
    if destination.exists() or destination.is_symlink():
        msg = 'Policy runtime profile destination already exists.'
        raise ValueError(msg)
    destination.mkdir(mode=0o700, parents=True)
    (destination / 'profile.json').write_bytes(profile)
    (destination / 'profile.json').chmod(0o400)
    (output / 'router-guards.nft').replace(destination / 'guards.nft')
    (destination / 'guards.nft').chmod(0o400)
    (output / 'router-profile.json').unlink()
    public = root / 'usr/share/lanrith/policy-profile-metadata.json'
    if public.exists() or public.is_symlink():
        msg = 'Policy profile metadata destination already exists.'
        raise ValueError(msg)
    (output / 'router-profile-metadata.json').replace(public)
    public.chmod(0o444)
    # Independent readers consume the image's compiled native objects. Never
    # give them the delegation model or let them learn a baseline at runtime.
    observed = root / 'usr/share/lanrith/policy-program.json'
    if observed.exists() or observed.is_symlink():
        msg = 'Native policy observation destination already exists.'
        raise ValueError(msg)
    listing = json.loads((scratch / 'ruleset.json').read_bytes())
    observed.write_text(
        json.dumps(
            {
                'schema_version': 1,
                'backend': 'tun',
                'program_sha256': metadata['floor_sha256'],
                'objects': [row for row in listing['nftables'] if 'metainfo' not in row],
            },
            sort_keys=True,
            separators=(',', ':'),
        )
        + '\n'
    )
    observed.chmod(0o444)


def _verify_service_configuration(root: Path) -> None:
    health_units = json.loads((root / 'usr/share/lanrith/health.json').read_bytes())['units']
    if 'chrony.service' in health_units:
        check_chrony(root)
    if 'unbound.service' in health_units:
        control = subprocess.run(
            ['/usr/sbin/chroot', str(root), '/usr/sbin/unbound-checkconf', '-o', 'control-enable'],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if control.stdout.strip() != 'no':
            msg = 'The assembled Unbound configuration must disable administrative control.'
            raise ValueError(msg)


def _brand_os_release(root: Path, installed: dict) -> None:
    os_release = root / 'usr/lib/os-release'
    lines = os_release.read_text().splitlines()
    branding = {
        'NAME': 'Lanrith',
        'PRETTY_NAME': 'Lanrith ' + installed['platform_version'],
        'ID': 'lanrith',
        'ID_LIKE': 'debian',
        'VERSION': installed['platform_version'],
        'VERSION_ID': installed['platform_version'],
        'IMAGE_ID': installed['image_id'],
        'IMAGE_VERSION': installed['platform_version'],
        'LANRITH_DEPLOYMENT_SEQUENCE': str(installed['deployment_sequence']),
    }
    lines = [line for line in lines if line.partition('=')[0] not in branding]
    os_release.write_text(
        '\n'.join(lines + [key + '=' + json.dumps(value) for key, value in branding.items()]) + '\n'
    )


def _rename_admin_account(root: Path, username: str) -> None:
    if any(
        line.split(':')[0] == username for line in (root / 'etc/passwd').read_text().splitlines()
    ):
        msg = 'Administrator account conflicts with a reserved service identity.'
        raise ValueError(msg)

    for name in ('passwd', 'shadow', 'group', 'gshadow'):
        path = root / 'etc' / name
        if not path.is_file():
            continue
        lines = []
        for line in path.read_text().splitlines():
            fields = line.split(':')
            if fields[0] == 'admin':
                fields[0] = username
                if name == 'passwd':
                    fields[5] = '/home/' + username
            if name in ('group', 'gshadow'):
                fields[-1] = ','.join(
                    username if member == 'admin' else member for member in fields[-1].split(',')
                )
            lines.append(':'.join(fields))
        path.write_text('\n'.join(lines) + '\n')


def _rename_sysusers_admin(root: Path, username: str) -> None:
    for path in (root / 'usr/lib/sysusers.d').glob('*.conf'):
        lines = []
        for line in path.read_text().splitlines():
            fields = line.split()
            if len(fields) > 1 and fields[0] in ('u', 'g', 'm') and fields[1] == 'admin':
                fields[1] = username
                lines.append(' '.join(fields))
            else:
                lines.append(line)
        path.write_text('\n'.join(lines) + '\n')


def _verify_accounts(root: Path, username: str, avahi_clients: list[str]) -> None:
    users = {
        row[0]: {'uid': int(row[2]), 'gid': int(row[3])}
        for line in (root / 'etc/passwd').read_text().splitlines()
        if line and (row := line.split(':'))
    }
    for client in avahi_clients:
        if (
            client not in users
            or sum(entry['uid'] == users[client]['uid'] for entry in users.values()) != 1
        ):
            msg = 'A selected local Avahi client needs a distinct installed Unix account.'
            raise ValueError(msg)
    expected = json.loads((root / 'usr/share/lanrith/service-identities.json').read_text())
    for name, identity in expected.items():
        account = username if name == 'admin' else name
        if users.get(account) != identity:
            msg = 'A persistent service identity changed during assembly.'
            raise ValueError(msg)
    home = root / 'home' / username
    ssh = home / '.ssh'
    authorized = ssh / 'authorized_keys'
    if home.is_symlink() or ssh.is_symlink() or authorized.is_symlink() or not authorized.is_file():
        msg = 'Administrator SSH identity has an unsafe final path.'
        raise ValueError(msg)
    for path, mode in ((home, 0o700), (ssh, 0o700), (authorized, 0o600)):
        path.chmod(mode)
        os.chown(path, users[username]['uid'], users[username]['gid'])

    _verify_integration_accounts(root, username, users)


def _verify_integration_accounts(root: Path, username: str, users: dict) -> None:
    integration_identities = root / 'usr/share/lanrith/integration-identities.json'
    if not integration_identities.exists():
        return

    extra = json.loads(integration_identities.read_text())
    groups = {
        row[0]: {'gid': int(row[2]), 'members': set(filter(None, row[3].split(',')))}
        for line in (root / 'etc/group').read_text().splitlines()
        if line and (row := line.split(':'))
    }
    for item in extra['users']:
        if users.get(item['name']) != {key: item[key] for key in ('uid', 'gid')}:
            msg = 'An integration service identity changed during assembly.'
            raise ValueError(msg)
    for item in extra['groups']:
        members = {username if name == 'admin' else name for name in item.get('members', [])}
        if groups.get(item['name']) != {'gid': item['gid'], 'members': members}:
            msg = 'An integration service group changed during assembly.'
            raise ValueError(msg)


def _verify_boot_transaction(root: Path, installed: dict) -> None:
    # An older admitted base can still carry the previous vendor activation link.
    for location in ('usr/lib', 'etc'):
        link = (
            root
            / location
            / 'systemd/system/boot-complete.target.requires/systemd-boot-check-no-failures.service'
        )
        if link.is_symlink():
            link.unlink()
    for parent, unit in (
        ('boot-complete.target.requires', 'lanrith-health.service'),
        ('multi-user.target.wants', 'lanrith-observation.service'),
    ):
        link = root / 'usr/lib/systemd/system' / parent / unit
        if not link.is_symlink() or link.readlink() != Path('/usr/lib/systemd/system') / unit:
            msg = 'Final assembly lost a required boot-acceptance activation.'
            raise ValueError(msg)
    required = [
        'default.target',
        'multi-user.target',
        'boot-complete.target',
        'lanrith-health.service',
        'lanrith-observation.service',
    ]
    required.extend(installed['integration_health_units'])
    # Verifying a target alone can miss a broken socket's implicit service link.
    # Include each unmasked boot socket so that pairing errors fail before VM boot.
    required.extend(enabled_socket_units(root))
    with tempfile.TemporaryDirectory(prefix='boot-transaction.', dir=root / 'run') as temporary:
        fixture = Path(temporary)
        fixture.chmod(0o755)
        (fixture / 'var.mount').write_text(
            '[Mount]\nWhat=/dev/mapper/state\nWhere=/var\nType=ext4\n'
        )
        result = subprocess.run(
            [
                '/usr/bin/systemd-analyze',
                '--root',
                str(root),
                '--man=no',
                'verify',
                '--',
                *required,
            ],
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            env={
                'PATH': '/usr/sbin:/usr/bin',
                'SYSTEMD_LOG_TARGET': 'console',
                'SYSTEMD_LOG_LEVEL': 'warning',
                'SYSTEMD_UNIT_PATH': '/run/'
                + fixture.name
                + ':/etc/systemd/system:/usr/lib/systemd/system',
            },
        )
        if result.returncode or result.stderr.strip():
            # Ordering-cycle warnings can have exit status zero and still drop a required job.
            raise ValueError('Final native boot transaction failed: ' + result.stderr.strip())


def finalize_image(
    verify_runtime: Callable[[Path, set[str]], None],
    apply_root_access: Callable[[Path, str, str], None],
    runtime_files: list[str],
    root_access: str,
    avahi_clients: list[str],
) -> None:
    """Finalize the device's identity and verify the installed boot transaction."""
    root = Path(os.environ['BUILDROOT']).resolve()
    root.chmod(0o755)
    remove_obsolete_helpers(root)
    remove_vpp_hugepage_default(root)
    finalize_policy(root)

    verify_runtime(root, set(runtime_files))
    _verify_service_configuration(root)
    administration = json.loads((root / 'usr/share/lanrith/administration.json').read_text())
    installed = json.loads((root / 'usr/share/lanrith/installed.json').read_text())
    _brand_os_release(root, installed)

    username = administration['username']
    if username != 'admin':
        _rename_admin_account(root, username)
        _rename_sysusers_admin(root, username)
    apply_root_access(root, username, root_access)
    _verify_accounts(root, username, avahi_clients)

    _verify_boot_transaction(root, installed)
    sys.stdout.write('Final identities and native boot transaction verified.\n')
