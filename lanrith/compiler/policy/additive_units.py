"""Separate read-only evidence, reconciliation and the fixed-authority writer."""

from lanrith.compiler.credentials.bindings import credential_path

UNITS = 'usr/lib/systemd/system/'
STATE = '/var/lib/router-policy-v3'
READER = 'router-policy-reader'
OWNER = 'router-policy-reconcile'
COLLECTOR = 'router-policy-collector'
HELPER = 'router-policy-helper'
FACTS = 'router-policy-facts'
CLOCK = 'router-policy-clock'
INSTALL = 'router-policy-extension'


def services(mode: str) -> list[str]:
    """Report worker health separately from independent system readiness."""
    names = [READER, COLLECTOR, OWNER, FACTS, CLOCK]
    if mode == 'enforce':
        names.extend([INSTALL, HELPER])
    return [name + '.service' for name in names]


def _restrictions(families: str, capabilities: str = '') -> str:
    return (
        'UMask=0077\nNoNewPrivileges=yes\nPrivateTmp=yes\nPrivateDevices=yes\n'
        'ProtectSystem=strict\nProtectHome=yes\nProtectKernelModules=yes\n'
        'ProtectKernelTunables=yes\nProtectKernelLogs=yes\nProtectControlGroups=yes\n'
        'RestrictNamespaces=yes\nRestrictRealtime=yes\nRestrictSUIDSGID=yes\n'
        'LockPersonality=yes\nMemoryDenyWriteExecute=yes\nSystemCallArchitectures=native\n'
        'TasksMax=16\nLimitNOFILE=128\nLimitCORE=0\nMemoryMax=384M\nMemorySwapMax=0\n'
        f'RestrictAddressFamilies={families}\nCapabilityBoundingSet={capabilities}\n'
        f'AmbientCapabilities={capabilities}\n'
        'LogRateLimitIntervalSec=30s\nLogRateLimitBurst=20\n'
    )


def _worker(name: str, program: str, config: str, *, dependencies: str = '') -> str:
    families = {READER: 'AF_UNIX AF_INET AF_INET6', HELPER: 'AF_UNIX AF_NETLINK'}.get(
        name, 'AF_UNIX'
    )
    return (
        f'[Unit]\nDescription=Lanrith {name}\nAfter=local-fs.target nftables.service\n'
        'StartLimitIntervalSec=0\n'
        + dependencies
        + f'\n[Service]\nType=exec\nUser={name}\nGroup=router-policy-ipc\n'
        f'ExecStart=/usr/bin/{program}\nRestart=on-failure\nRestartSec=2s\n'
        'TimeoutStopSec=3s\n'
        + config
        + _restrictions(families, 'CAP_NET_ADMIN' if name == HELPER else '')
    )


def _socket(name: str) -> str:
    return f'RuntimeDirectory={name}\nRuntimeDirectoryMode=0750\n'


def _writer() -> dict:
    return {
        'router-policy-before-sleep.service': (
            '[Unit]\nDescription=Withdraw temporary policy before suspend\n'
            'Before=sleep.target\nAfter=nftables.service\n'
            '[Service]\nType=oneshot\nTimeoutStartSec=10s\n'
            'ExecStart=/usr/bin/router-policy-recover disable\n'
            f'ReadWritePaths={STATE}\n' + _restrictions('AF_UNIX AF_NETLINK', 'CAP_NET_ADMIN')
        ),
        INSTALL + '.service': (
            '[Unit]\nDescription=Install signed inert policy fallback\n'
            'After=nftables.service systemd-networkd.service\nRequires=nftables.service\n'
            'PartOf=nftables.service\nStartLimitIntervalSec=0\n'
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nRestart=on-failure\nRestartSec=5s\n'
            'ExecStart=/usr/sbin/nft -f /usr/share/lanrith/policy-v3.nft\n'
            + _restrictions('AF_NETLINK AF_UNIX', 'CAP_NET_ADMIN')
        ),
        HELPER + '.service': _worker(
            HELPER,
            HELPER + ' serve',
            _socket(HELPER)
            + f'SupplementaryGroups={HELPER} lanrith-evidence\nReadWritePaths={STATE}/writer\n'
            'InaccessiblePaths=-/etc/router-policy-agent/reader-v1.json\n',
            dependencies='After=router-policy-extension.service\n'
            'Requires=router-policy-extension.service\n'
            f'ConditionPathExists={STATE}/armed\n',
        ),
    }


def _users() -> str:
    users = [OWNER, COLLECTOR, HELPER]
    return (
        'g router-policy-ipc -\ng router-policy-leases -\n'
        + ''.join(f'u {name} - "{name}" /nonexistent /usr/sbin/nologin\n' for name in users)
        + ''.join(f'm {name} router-policy-ipc\n' for name in [READER, *users])
        + 'm router-policy-collector lanrith-evidence\n'
        + 'm router-policy-collector lanrith-records\n'
    )


def render(value: dict, mode: str, directory: dict) -> dict:
    """Keep admission, DHCP, routing and boot independent of policy workers."""
    password = credential_path(value, directory['credential'])
    ca = '/usr/share/lanrith/' + directory['ca_file']
    units = {
        READER + '.service': _worker(
            READER,
            READER + ' serve',
            (_socket(READER) if mode == 'enforce' else '')
            + f'SupplementaryGroups={READER}\nLoadCredential=bind-password:{password}\n'
            f'LoadCredential=ca.pem:{ca}\n'
            'InaccessiblePaths=-/var/lib/lanrith -/run/lanrith-radius -/var/lib/router-policy-v3\n',
        ),
        COLLECTOR + '.service': _worker(
            COLLECTOR,
            COLLECTOR + ' serve',
            (_socket(COLLECTOR) if mode == 'enforce' else '')
            + 'SupplementaryGroups=lanrith-evidence lanrith-records router-policy-collector\n'
            'InaccessiblePaths=-/var/lib/lanrith -/var/lib/router-policy-v3 '
            '-/etc/router-policy-agent/reader-v1.json\n',
        ),
        OWNER + '.service': _worker(
            OWNER,
            COLLECTOR + ' reconcile',
            _socket(OWNER) + 'InaccessiblePaths=-/var/lib/lanrith -/run/lanrith-radius '
            '-/etc/router-policy-agent/reader-v1.json\n'
            + (
                f'ReadWritePaths={STATE}/history\n'
                if mode == 'enforce'
                else f'InaccessiblePaths=-{STATE} -/run/router-policy-helper\n'
            ),
        ),
        CLOCK + '.service': (
            '[Unit]\nDescription=Sample the local chrony tracking state\n'
            'After=chrony.service\nStartLimitIntervalSec=0\n'
            '[Service]\nType=exec\nUser=_chrony\nGroup=_chrony\n'
            'ExecStart=/usr/lib/lanrith/policy-facts clock\n'
            'RuntimeDirectory=router-policy-clock\nRuntimeDirectoryMode=0750\n'
            'ReadWritePaths=-/run/chrony\nRestart=on-failure\nRestartSec=2s\n'
            'InaccessiblePaths=-/var/lib/lanrith -/run/lanrith-radius -/etc/router-policy-agent\n'
            + _restrictions('AF_UNIX')
        ),
        FACTS + '.service': (
            '[Unit]\nDescription=Read local routing, time and ownership evidence\n'
            f'Wants={CLOCK}.service\n'
            'After=local-fs.target systemd-networkd.service\nStartLimitIntervalSec=0\n'
            '[Service]\nType=exec\nUser=root\n'
            'SupplementaryGroups=_chrony router-policy-leases router-policy-helper '
            'router-policy-collector\n'
            'ExecStart=/usr/lib/lanrith/policy-facts\nRuntimeDirectory=lanrith-policy\n'
            'RuntimeDirectoryMode=0755\nRestart=on-failure\nRestartSec=2s\n'
            'InaccessiblePaths=-/var/lib/lanrith -/etc/router-policy-agent/reader-v1.json\n'
            + _restrictions('AF_UNIX AF_NETLINK')
        ),
        'router-policy-start.timer': (
            '[Unit]\nDescription=Start optional policy observation after boot\n'
            '[Timer]\nOnBootSec=10s\nAccuracySec=1s\nUnit=router-policy-start.target\n'
        ),
        'router-policy-start.target': (
            '[Unit]\nDescription=Optional Lanrith policy component\nWants='
            + ' '.join(services(mode))
            + '\n'
        ),
    }
    if value['services'].get('dhcp4', {}).get('enabled'):
        units[FACTS + '.service'] = units[FACTS + '.service'].replace(
            '[Unit]\n', '[Unit]\nWants=router-policy-leases.service\n'
        )
        units['router-policy-leases.service'] = (
            '[Unit]\nDescription=Export current scoped Kea ownership\n'
            'After=kea-dhcp4-server.service\nStartLimitIntervalSec=0\n'
            '[Service]\nType=exec\nUser=_kea\nGroup=router-policy-leases\n'
            'SupplementaryGroups=_kea\n'
            'ExecStart=/usr/lib/lanrith/policy-facts leases\n'
            'RuntimeDirectory=router-policy-leases\n'
            'RuntimeDirectoryMode=0750\nRestart=on-failure\nRestartSec=2s\n'
            'InaccessiblePaths=-/var/lib/lanrith -/run/lanrith-radius -/var/lib/kea\n'
            + _restrictions('AF_UNIX')
        )
    files = {'usr/lib/sysusers.d/85-lanrith-additive.conf': _users()}
    if mode == 'enforce':
        units.update(_writer())
        files['usr/lib/tmpfiles.d/85-lanrith-additive.conf'] = (
            f'd {STATE} 0755 root root -\n'
            f'd {STATE}/history 0700 {OWNER} {OWNER} -\n'
            f'd {STATE}/writer 0700 {HELPER} {HELPER} -\n'
        )
    return files | {UNITS + name: body for name, body in units.items()}
