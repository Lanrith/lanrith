"""Generate an optional client-edge DNS observation channel from admitted intent."""

from lanrith.compiler.extensions.extension_observations import validate_observer
from lanrith.contracts.release.release import canonical

CONFIG = 'usr/share/lanrith/dns-observations.json'
RESOLVER = 'etc/unbound/unbound.conf.d/lanrith.conf'
SOCKET = 'lanrith-dns-observations.socket'
SERVICE = 'lanrith-dns-observations.service'
RUNTIME = '/run/lanrith-dns-observations'
TAP = '/run/lanrith-dns-tap.sock'
ACCOUNT = 'lanrith-dns-observer'


def render(observer: dict) -> dict:
    """Configure dnstap and the socket that receives client-side query observations."""
    validate_observer(observer)
    return {
        CONFIG: canonical({'schema': 1, 'record_schema': 1, 'observer': observer}).decode(),
        'etc/unbound/unbound.conf.d/62-lanrith-observations.conf': (
            'dnstap:\n  dnstap-enable: yes\n  dnstap-bidirectional: yes\n'
            '  dnstap-socket-path: "' + TAP + '"\n'
            '  dnstap-send-identity: no\n  dnstap-send-version: no\n'
            '  dnstap-log-client-query-messages: yes\n'
            '  dnstap-log-client-response-messages: yes\n'
            '  dnstap-log-resolver-query-messages: no\n'
            '  dnstap-log-resolver-response-messages: no\n'
            '  dnstap-log-forwarder-query-messages: no\n'
            '  dnstap-log-forwarder-response-messages: no\n'
        ),
        'etc/systemd/system/unbound.service.d/62-lanrith-observations.conf': (
            '[Unit]\nWants=' + SOCKET + '\nAfter=' + SOCKET + '\n'
        ),
        'etc/systemd/system/' + SOCKET: (
            '[Unit]\nDescription=Optional local DNS observation ingress\n'
            '[Socket]\nListenStream='
            + TAP
            + '\nFileDescriptorName=dns-tap\nSocketUser=unbound\nSocketGroup=unbound\n'
            'SocketMode=0600\nBacklog=1\nReceiveBuffer=16K\nSendBuffer=16K\n'
            'RemoveOnStop=yes\nTimeoutSec=5s\nService=' + SERVICE + '\n'
        ),
        'etc/systemd/system/' + SERVICE: (
            '[Unit]\nDescription=Bounded local DNS metadata observations\n'
            'Requires=' + SOCKET + '\nAfter=' + SOCKET + '\n'
            'StartLimitIntervalSec=0\n'
            '[Service]\nType=simple\nUser=' + ACCOUNT + '\n'
            'Group=' + str(observer['gid']) + '\n'
            'ExecStart=/usr/lib/lanrith/dns-observations-runtime\n'
            'Restart=always\nRestartSec=5s\nSuccessExitStatus=1\nTimeoutStopSec=3s\n'
            'RuntimeDirectory=lanrith-dns-observations\nRuntimeDirectoryMode=0750\n'
            'RuntimeDirectoryPreserve=restart\nUMask=0027\n'
            'BindReadOnlyPaths=/proc/sys/kernel/random/boot_id:/run/lanrith-dns-boot-id\n'
            'NoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\n'
            'PrivateNetwork=yes\nPrivateTmp=yes\nPrivateDevices=yes\nRemoveIPC=yes\n'
            'ProtectSystem=strict\nProtectHome=yes\nProtectProc=invisible\nProcSubset=pid\n'
            'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\n'
            'ProtectControlGroups=yes\nProtectClock=yes\nProtectHostname=yes\n'
            'RestrictAddressFamilies=AF_UNIX\nRestrictNamespaces=yes\nRestrictRealtime=yes\n'
            'RestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryDenyWriteExecute=yes\n'
            'SystemCallArchitectures=native\n'
            'SystemCallFilter=~@cpu-emulation @debug @module @mount @obsolete @raw-io @reboot '
            '@swap\n'
            'MemoryMax=64M\nMemorySwapMax=0\nTasksMax=16\nLimitNOFILE=32\n'
            'LogRateLimitIntervalSec=30s\nLogRateLimitBurst=10\n'
        ),
        'usr/lib/lanrith/dns-observations-runtime': (
            '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0, "/usr/lib/lanrith")\n'
            'from lanrith.runtime.observations.dns_observations_runtime import main\n'
            'sys.exit(main())\n'
        ),
    }
