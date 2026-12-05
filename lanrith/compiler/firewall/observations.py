"""Build-only, explicitly admitted host default-deny observation wiring."""

import hashlib

from lanrith.compiler.extensions.extension_observations import validate_observer
from lanrith.compiler.firewall import instrumentation
from lanrith.contracts.release.release import canonical

CONFIG = 'usr/share/lanrith/firewall-observations.json'
ACCOUNT = 'lanrith-firewall-observer'
SERVICE = 'lanrith-firewall-observations.service'
RUNTIME = '/run/lanrith-firewall-observations'
RULESET = 'etc/nftables.conf'


def render(observer: dict, native_firewall: str) -> dict:
    """Instrument the ruleset and bind the observer to its rendered digest."""
    validate_observer(observer)
    observed, contract = instrumentation.instrument(native_firewall)
    contract.update(
        record_schema=1,
        observer=observer,
        firewall_sha256=hashlib.sha256(observed.encode()).hexdigest(),
    )
    return {
        RULESET: observed,
        CONFIG: canonical(contract).decode(),
        'usr/share/lanrith/alloy/firewall.alloy': """declare "firewall_tuple" {
  argument "forward_to" {}
  loki.process "tuple" {
    forward_to = argument.forward_to.value
    stage.json {
      drop_malformed = true
      expressions = {
        tuple = "to_string({source_ip: source_ip, destination_ip: destination_ip, " +
                "protocol: protocol, source_port: source_port, " +
                "destination_port: destination_port})",
      }
    }
    stage.output { source = "tuple" }
  }
  export "receiver" { value = loki.process.tuple.receiver }
}
""",
        'etc/modules-load.d/65-lanrith-firewall-observations.conf': 'nfnetlink_log\n',
        'etc/systemd/system/nftables.service.d/62-lanrith-observations.conf': '[Unit]\nWants='
        + SERVICE
        + '\n',
        'etc/systemd/system/' + SERVICE: (
            '[Unit]\nDescription=Bounded host default-deny observations\nAfter=nftables.service\n'
            'StartLimitIntervalSec=0\n'
            '[Service]\nType=simple\nUser=' + ACCOUNT + '\nGroup=' + str(observer['gid']) + '\n'
            'ExecStart=/usr/lib/lanrith/firewall-observations-runtime\n'
            'Restart=always\nRestartSec=5s\nSuccessExitStatus=1\nTimeoutStopSec=3s\n'
            'RuntimeDirectory=lanrith-firewall-observations\nRuntimeDirectoryMode=0750\n'
            'RuntimeDirectoryPreserve=restart\nUMask=0027\n'
            'BindReadOnlyPaths=/proc/sys/kernel/random/boot_id:/run/lanrith-firewall-boot-id\n'
            'CapabilityBoundingSet=CAP_NET_ADMIN\nAmbientCapabilities=CAP_NET_ADMIN\n'
            'NoNewPrivileges=yes\n'
            'PrivateTmp=yes\nPrivateDevices=yes\nRemoveIPC=yes\n'
            'ProtectSystem=strict\nProtectHome=yes\nProtectProc=invisible\nProcSubset=pid\n'
            'InaccessiblePaths=-/run/credentials -/run/router-policy-ipc -/run/lanrith-policy '
            '-/var/lib/lanrith -/usr/lib/lanrith-build -/var/log -/run/log\n'
            'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\n'
            'ProtectControlGroups=yes\nProtectClock=yes\nProtectHostname=yes\n'
            'RestrictAddressFamilies=AF_NETLINK AF_UNIX\nRestrictNamespaces=yes\n'
            'RestrictRealtime=yes\n'
            'RestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryDenyWriteExecute=yes\n'
            'SystemCallArchitectures=native\n'
            'SystemCallFilter=~@cpu-emulation @debug @module @mount @obsolete @raw-io @reboot '
            '@swap\n'
            'MemoryMax=64M\nMemorySwapMax=0\nCPUQuota=5%\nCPUWeight=10\nTasksMax=8\n'
            'LimitNOFILE=24\n'
            'LogRateLimitIntervalSec=30s\nLogRateLimitBurst=10\n'
        ),
        'usr/lib/lanrith/firewall-observations-runtime': (
            '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0, "/usr/lib/lanrith")\n'
            'from lanrith.runtime.observations.firewall_observations_runtime import main\n'
            'sys.exit(main())\n'
        ),
    }
