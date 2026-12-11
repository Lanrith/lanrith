"""Validate administrator access and render OpenSSH and PAM configuration."""

import base64
import ipaddress
import re
from pathlib import Path

from lanrith.compiler.validation import fields
from lanrith.contracts.release.release import ReleaseError, require

MAX_PORT = 65_535
MIN_SERIAL_IDLE_SECONDS = 30
MAX_SERIAL_IDLE_SECONDS = 3600
MIN_COOLDOWN_ATTEMPTS = 2
MAX_COOLDOWN_ATTEMPTS = 10
MAX_COOLDOWN_SECONDS = 300
MAX_SSH_LIMIT = 2_147_483_647
MAX_APPLICATION_LENGTH = 255
MIN_SECURITY_KEY_PAYLOAD_BYTES = 4 + 32 + 4 + 1

SSH_FORWARDING = {
    'agent': 'AllowAgentForwarding',
    'tcp': 'AllowTcpForwarding',
    'unix': 'AllowStreamLocalForwarding',
    'x11': 'X11Forwarding',
}
SSH_LIMITS = {
    'max_auth_tries': 'MaxAuthTries',
    'login_grace_seconds': 'LoginGraceTime',
    'client_alive_interval_seconds': 'ClientAliveInterval',
    'client_alive_count_max': 'ClientAliveCountMax',
}


def _validate_host_keys(administration: dict) -> None:
    host_key_state = administration.setdefault('host_key_state', '/var/lib/lanrith/ssh-host-keys')
    require(
        isinstance(host_key_state, str)
        and re.fullmatch(r'/var/lib/[A-Za-z0-9_/-]+', host_key_state)
        and all(part not in ('.', '..') for part in Path(host_key_state).parts)
        and not host_key_state.endswith('/'),
        'Host keys require a protected persistent state directory.',
    )
    rotation = administration.setdefault('host_key_rotation', 'retain')
    require(
        rotation == 'retain'
        or (isinstance(rotation, str) and re.fullmatch(r'[0-9a-f]{32}', rotation)),
        'Host-key rotation must be retain or a random 128-bit lowercase hexadecimal generation.',
    )
    if 'host_key_pin' in administration:
        pin = administration['host_key_pin']
        fields(pin, {'generation', 'fingerprint'}, {'generation', 'fingerprint'})
        require(
            isinstance(pin['generation'], str)
            and (pin['generation'] == 'retain' or re.fullmatch(r'[0-9a-f]{32}', pin['generation']))
            and rotation in ('retain', pin['generation'])
            and isinstance(pin['fingerprint'], str)
            and re.fullmatch(r'SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]', pin['fingerprint']),
            'Host-key recovery requires a matching generation and an OpenSSH SHA256 fingerprint.',
        )


def _validate_serial(administration: dict) -> None:
    serial = administration.setdefault('serial', {'enabled': False})
    fields(serial, {'enabled', 'tty', 'timeout_seconds', 'cooldown'}, {'enabled'})
    require(
        type(serial['enabled']) is bool
        and re.fullmatch(
            r'(ttyS[0-9]+|ttyUSB[0-9]+|ttyAMA[0-9]+|hvc[0-9]+)', serial.get('tty', 'ttyS0')
        )
        and type(serial.get('timeout_seconds', 300)) is int
        and MIN_SERIAL_IDLE_SECONDS
        <= serial.get('timeout_seconds', 300)
        <= MAX_SERIAL_IDLE_SECONDS,
        'Invalid serial administration policy.',
    )
    if 'cooldown' in serial:
        cooldown = serial['cooldown']
        fields(cooldown, {'attempts', 'seconds'}, {'attempts', 'seconds'})
        require(
            serial['enabled']
            and type(cooldown['attempts']) is int
            and MIN_COOLDOWN_ATTEMPTS <= cooldown['attempts'] <= MAX_COOLDOWN_ATTEMPTS
            and type(cooldown['seconds']) is int
            and 1 <= cooldown['seconds'] <= MAX_COOLDOWN_SECONDS,
            'Invalid serial cooldown policy.',
        )


def _validate_ssh_options(administration: dict) -> None:
    root_access = administration.setdefault('root_access', 'enabled')
    require(root_access in ('enabled', 'disabled'), 'Root access must be enabled or disabled.')
    forwarding = administration.get('ssh_forwarding', {})
    fields(forwarding, SSH_FORWARDING)
    require(
        all(type(allowed) is bool for allowed in forwarding.values()),
        'SSH forwarding choices must be booleans.',
    )
    require(
        root_access == 'enabled' or not forwarding.get('agent'),
        'Rootless SSH cannot forward an agent.',
    )
    limits = administration.get('ssh_limits', {})
    fields(limits, SSH_LIMITS)
    for key, limit in limits.items():
        minimum = 1 if key == 'max_auth_tries' else 0
        require(
            type(limit) is int and minimum <= limit <= MAX_SSH_LIMIT, f'Invalid SSH limit {key}.'
        )
    require(
        root_access == 'enabled' or not administration['serial']['enabled'],
        'Serial login requires root access to be enabled.',
    )


def _validate_public_key(key: str) -> None:
    require(
        isinstance(key, str)
        and re.fullmatch(
            r'(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh.com) '
            r'[A-Za-z0-9+/=]+(?: [^\r\n]+)?',
            key,
        ),
        'Invalid public-key line.',
    )
    parts = key.split(' ')
    try:
        encoded = base64.b64decode(parts[1], validate=True)
        length = int.from_bytes(encoded[:4], 'big')
        require(
            len(encoded) >= 4 + length and encoded[4 : 4 + length].decode('ascii') == parts[0],
            'Public-key encoding differs from its type.',
        )
        if parts[0] == 'sk-ssh-ed25519@openssh.com':
            remainder = encoded[4 + length :]
            require(
                len(remainder) >= MIN_SECURITY_KEY_PAYLOAD_BYTES
                and remainder[:4] == (32).to_bytes(4, 'big'),
                'Invalid security-key public-key encoding.',
            )
            application_length = int.from_bytes(remainder[36:40], 'big')
            require(
                1 <= application_length <= MAX_APPLICATION_LENGTH
                and len(remainder) == 40 + application_length
                and remainder[40:].startswith(b'ssh:'),
                'Invalid security-key application.',
            )
        if parts[0] == 'ssh-ed25519':
            require(
                encoded[4 + length : 8 + length] == b'\x00\x00\x00\x20'
                and len(encoded) == 8 + length + 32,
                'Invalid Ed25519 public-key encoding.',
            )
    except (ValueError, UnicodeDecodeError) as error:
        msg = 'Invalid public-key encoding.'
        raise ReleaseError(msg) from error


def normalize(administration: dict, networks: dict) -> None:
    """Apply host access defaults and validate serial, SSH and management network policy."""
    fields(
        administration,
        {
            'networks',
            'authorized_keys',
            'ssh_port',
            'username',
            'serial',
            'host_key_state',
            'host_key_rotation',
            'host_key_pin',
            'host_key_credential',
            'root_access',
            'ssh_forwarding',
            'ssh_limits',
        },
        {'networks', 'authorized_keys'},
    )
    if 'host_key_credential' in administration:
        key = administration['host_key_credential']
        require(
            isinstance(key, str) and re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', key),
            'Invalid SSH host key credential reference.',
        )
        require(
            administration.get('host_key_rotation', 'retain') == 'retain',
            'A supplied SSH host key is rotated by replacing the image credential.',
        )
    _validate_host_keys(administration)

    username = administration.setdefault('username', 'admin')
    require(
        isinstance(username, str)
        and re.fullmatch(r'[a-z][a-z0-9_-]{0,30}', username)
        and username not in ('root', 'nobody', 'daemon'),
        'Invalid administrator account.',
    )
    _validate_serial(administration)
    _validate_ssh_options(administration)

    require(
        isinstance(administration['networks'], list)
        and administration['networks']
        and all(
            isinstance(key, str) and key in networks and 'namespace' not in networks[key]
            for key in administration['networks']
        ),
        'SSH management networks must be attached in the host namespace.',
    )
    require(
        isinstance(administration['authorized_keys'], list) and administration['authorized_keys'],
        'At least one administrator public key is required.',
    )
    for key in administration['authorized_keys']:
        _validate_public_key(key)

    require(
        type(administration.get('ssh_port', 22)) is int
        and 1 <= administration.get('ssh_port', 22) <= MAX_PORT,
        'Invalid SSH port.',
    )


def _host_key_units(admin: dict, key_path: str) -> dict[str, str]:
    """Generate first-use identity creation or select the signed private key."""
    files = {}
    state = admin['host_key_state']
    key_unit = 'usr/lib/systemd/system/lanrith-ssh-host-key.service'
    if 'host_key_credential' in admin:
        files['etc/systemd/system/ssh.service.d/20-lanrith-persistent-host-key.conf'] = (
            '# This slot supplies its SSH host identity.\n'
        )
    elif admin['host_key_rotation'] == 'retain' and 'host_key_pin' not in admin:
        recovery = 'lanrith-ssh-identity-recovery.service'
        files['usr/lib/systemd/system/' + recovery] = (
            '[Unit]\nDescription=Finish an interrupted SSH identity transaction\n'
            f'RequiresMountsFor={state}\n'
            f'ConditionPathExists={state}/.host-key-pending\n'
            '[Service]\nType=oneshot\nExecStart=/usr/lib/lanrith/ensure-ssh-host-key\n'
        )
        files[key_unit] = (
            f'[Unit]\nDescription=Create the SSH host key on first use\nRequiresMountsFor={state}\n'
            f'Requires={recovery}\nAfter={recovery}\nBefore=ssh.service\n'
            f'ConditionPathExists=!{key_path}\n'
            f'AssertPathExists=!{state}/.host-key-identity\nAssertPathExists=!{key_path}.pub\n'
            f'AssertPathExistsGlob=!{state}/.rotation-*\n'
            '[Service]\nType=oneshot\nUMask=0077\n'
            f'StateDirectory={state.removeprefix("/var/lib/")}\nStateDirectoryMode=0700\n'
            f'ExecStartPre=/usr/bin/rm -f -- {key_path}.new {key_path}.new.pub\n'
            f'ExecStart=/usr/bin/ssh-keygen -q -t ed25519 -N "" -f {key_path}.new\n'
            f'ExecStart=/usr/bin/mv -T -- {key_path}.new {key_path}\n'
            f'ExecStart=/usr/bin/mv -T -- {key_path}.new.pub {key_path}.pub\n'
        )
    return files


def render(value: dict) -> dict[str, str]:
    """Generate the SSH listeners, operator keys and privilege policy for the host."""
    admin = value['administration']
    user, root_access = admin['username'], admin['root_access']
    port = admin.get('ssh_port', 22)
    ssh_interfaces = {}
    for key in admin['networks']:
        network = value['networks'][key]
        ssh_interfaces[network['name']] = [
            str(ipaddress.ip_interface(a).ip) for a in network['addresses']
        ]
    state = admin['host_key_state']
    supplied = 'host_key_credential' in admin
    key_path = '/etc/ssh/ssh_host_ed25519_key' if supplied else state + '/ssh_host_ed25519_key'
    ssh_policy = (
        'PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'
        f'AllowUsers {user}\nHostKey {key_path}\nPort {port}\n'
    )
    forwarding = dict(admin.get('ssh_forwarding', {}))
    if root_access == 'disabled':
        forwarding['agent'] = False
    for channel, allowed in forwarding.items():
        ssh_policy += f'{SSH_FORWARDING[channel]} {"yes" if allowed else "no"}\n'
    for key, limit in admin.get('ssh_limits', {}).items():
        ssh_policy += f'{SSH_LIMITS[key]} {limit}\n'
    for addresses in ssh_interfaces.values():
        ssh_policy += ''.join(f'ListenAddress {address}\n' for address in addresses)
    files = {
        'etc/ssh/sshd_config.d/00-lanrith.conf': ssh_policy,
        'usr/lib/systemd/system/lanrith-ssh.socket': (
            '[Unit]\nDescription=SSH on the configured management addresses\n'
            'Requires=lanrith-firewall-floor.service\nAfter=lanrith-firewall-floor.service\n'
            '[Socket]\nService=ssh.service\nAccept=no\nFreeBind=yes\nBindIPv6Only=ipv6-only\n'
            + ''.join(
                f'ListenStream=[{a}]:{port}\n' if ':' in a else f'ListenStream={a}:{port}\n'
                for addresses in ssh_interfaces.values()
                for a in addresses
            )
        ),
        'etc/systemd/system/ssh.service.d/30-lanrith-listeners.conf': (
            '[Unit]\nRequires=lanrith-ssh.socket\nAfter=lanrith-ssh.socket\n'
            '[Service]\nSockets=lanrith-ssh.socket\n'
        ),
        f'home/{user}/.ssh/authorized_keys': '\n'.join(value['administration']['authorized_keys'])
        + '\n',
    }
    files.update(_host_key_units(admin, key_path))
    if root_access == 'disabled':
        # The SSH master still needs a small capability set to authenticate and
        # enter the unprivileged operator account. NoNewPrivileges then follows
        # the session and makes the absence of sudo/su a kernel-enforced rule.
        files['etc/systemd/system/ssh.service.d/60-lanrith-rootless.conf'] = (
            '[Service]\nNoNewPrivileges=yes\n'
            'CapabilityBoundingSet=CAP_AUDIT_WRITE CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH '
            'CAP_FOWNER CAP_KILL CAP_NET_BIND_SERVICE CAP_SETGID CAP_SETUID CAP_SYS_CHROOT\n'
            'AmbientCapabilities=\nUMask=0077\nPrivateTmp=yes\nPrivateDevices=yes\n'
            'ProtectSystem=strict\nReadWritePaths=/var/tmp/lanrith-update\n'
            'BindPaths=/var/tmp/lanrith-update\nProtectHome=read-only\n'
            'InaccessiblePaths=-/var/lib/lanrith/secrets -/var/lib/lanrith/update-inbox\n'
            'ProtectHostname=yes\nProtectClock=yes\nProtectKernelTunables=yes\n'
            'ProtectKernelModules=yes\nProtectKernelLogs=yes\nProtectControlGroups=yes\n'
            'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\nRestrictNamespaces=yes\n'
            'RestrictRealtime=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n'
            'MemoryDenyWriteExecute=yes\nSystemCallArchitectures=native\n'
            'SystemCallFilter=~@cpu-emulation @debug @module @mount @obsolete @raw-io @reboot '
            '@swap\n'
            # OpenSSH uses chroot for privilege separation. Keep the remaining
            # mount operations denied; the declared capabilities do not change.
            'SystemCallFilter=chroot\n'
        )
    if root_access == 'enabled':
        files['etc/security/authorized_keys'] = (
            '\n'.join(value['administration']['authorized_keys']) + '\n'
        )
        auth = ['auth sufficient libpam_rssh.so auth_key_file=/etc/security/authorized_keys']
        if admin['serial']['enabled']:
            auth.append(
                'auth sufficient pam_exec.so quiet quiet_log seteuid expose_authtok '
                '/usr/lib/lanrith/verify-serial-passphrase'
            )
        files['etc/pam.d/lanrith-sudo-auth'] = '\n'.join([*auth, 'auth requisite pam_deny.so', ''])
        for service, session in (
            ('sudo', 'common-session-noninteractive'),
            ('sudo-i', 'common-session'),
        ):
            limits = 'session required pam_limits.so\n' if service == 'sudo-i' else ''
            files['etc/pam.d/' + service] = (
                '#%PAM-1.0\n' + limits + '@include lanrith-sudo-auth\n'
                '@include common-account\n@include ' + session + '\n'
            )
        files['etc/sudoers.d/60-lanrith'] = (
            f'{user} ALL=(ALL:ALL) ALL\nDefaults:{user} env_keep += "SSH_AUTH_SOCK"\n'
            f'Defaults:{user} timestamp_type=tty\nDefaults:{user} timestamp_timeout=5\n'
        )

    return files
