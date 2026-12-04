"""Compile bounded journal redaction and authenticated OTLP delivery."""

import ipaddress as ip
import json
import re
from urllib.parse import urlsplit

from lanrith.compiler import intent
from lanrith.compiler.credentials import bindings
from lanrith.compiler.extensions.extension_observations import validate_observer
from lanrith.compiler.network import service_plane
from lanrith.compiler.validation import domain, service_fields, telemetry_username, text
from lanrith.contracts.release.release import ReleaseError, canonical, require

MAX_DNS_NAME_LENGTH = 253
MAX_USERNAME_LENGTH = 64
NAME = re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')


def validate(settings: dict) -> None:
    """Validate the log receiver, authentication and TLS settings."""
    service_fields(
        settings,
        {'endpoint', 'tls_server_name', 'authentication', 'username', 'credential'},
        {'endpoint', 'tls_server_name'},
    )
    authentication(settings)
    if 'credential' in settings:
        bindings.validate_reference(settings['credential'])
    if 'username' in settings:
        telemetry_username(settings['username'])
    if 'endpoint' in settings:
        url = urlsplit(text(settings['endpoint']))
        require(
            url.scheme == 'https'
            and url.hostname
            and not url.username
            and not url.password
            and not url.fragment
            and not url.query
            and url.port in (None, 443),
            'Log delivery requires HTTPS on port 443 without embedded secrets.',
        )
        try:
            intent.address(url.hostname)
        except ValueError:
            message = (
                'Log delivery requires an address literal to avoid a DNS bootstrap dependency.'
            )
            raise ReleaseError(message) from None
        domain(settings['tls_server_name'])


def active(value: dict) -> bool:
    """Check whether the owner enabled log forwarding."""
    return value.get('observability', {}).get('logs', {}).get('enabled', False)


def authentication(settings: dict) -> str:
    """Resolve and validate the authentication mode for the log sink."""
    fields = {'username', 'credential'} & settings.keys()
    mode = settings.get('authentication', 'basic' if fields else 'none')
    require(
        mode in ('none', 'basic')
        and (fields == {'username', 'credential'} if mode == 'basic' else not fields),
        'Log authentication requires either none without credentials or basic with username '
        'and credential.',
    )
    return mode


def validate_manifest(value: dict) -> dict:
    """Check log destinations, credentials and observer limits."""
    if not isinstance(value, dict):
        msg = 'Log delivery contract differs.'
        raise ReleaseError(msg)
    mode = value.get('authentication', 'basic')
    if mode not in ('none', 'basic'):
        msg = 'Log authentication mode differs.'
        raise ReleaseError(msg)
    auth_fields = {'username', 'credential_name'} if mode == 'basic' else set()
    keys = (
        {'schema_version', 'endpoint', 'target', 'source', 'tls_server_name'}
        | auth_fields
        | ({'authentication'} if 'authentication' in value else set())
        | ({'observer'} if 'observer' in value else set())
    )
    require(set(value) == keys, 'Log delivery fields differ.')
    if 'observer' in value:
        validate_observer(value['observer'])
    try:
        target = ip.ip_address(value['target'])
        source = ip.ip_address(value['source'])
        parsed = urlsplit(value['endpoint'])
    except (TypeError, ValueError) as error:
        msg = 'Log delivery address differs.'
        raise ReleaseError(msg) from error
    if (
        type(value['schema_version']) is not int
        or value['schema_version'] != 1
        or parsed.scheme != 'https'
        or parsed.hostname != str(target)
        or parsed.port not in (None, 443)
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or target.version != source.version
        or not isinstance(value['tls_server_name'], str)
        or not 1 <= len(value['tls_server_name']) <= MAX_DNS_NAME_LENGTH
    ):
        msg = 'Log delivery contract differs.'
        raise ReleaseError(msg)
    if mode == 'basic' and (
        not isinstance(value['username'], str)
        or not 1 <= len(value['username']) <= MAX_USERNAME_LENGTH
        or not isinstance(value['credential_name'], str)
        or not NAME.fullmatch(value['credential_name'])
    ):
        msg = 'Log authentication contract differs.'
        raise ReleaseError(msg)
    return value


def manifest(value: dict, *, observer: dict | None = None) -> dict:
    """Describe the log destination, authentication and optional observation source."""
    settings = value['observability']['logs']
    target = ip.ip_address(urlsplit(settings['endpoint']).hostname)
    source = next(
        address
        for address in intent.service_addresses(value, 'logs')
        if ip.ip_address(address).version == target.version
    )
    return validate_manifest(
        {
            **({'observer': observer} if observer is not None else {}),
            'schema_version': 1,
            'endpoint': settings['endpoint'],
            'target': str(target),
            'source': source,
            'tls_server_name': settings['tls_server_name'],
            'authentication': authentication(settings),
            **(
                {'username': settings['username'], 'credential_name': settings['credential']}
                if authentication(settings) == 'basic'
                else {}
            ),
        }
    )


# Alloy parses each regular expression from a quoted string before applying it to the log.
_JOURNAL_EXPRESSIONS = (
    '{ message = "MESSAGE || \'journal message absent\'", '
    'journal_boot = "_BOOT_ID", '
    'journal_time = "__REALTIME_TIMESTAMP", '
    'journal_transport = "_TRANSPORT" }'
)
_JOURNAL_VALUES = (
    '{ journal_boot = "journal_boot", '
    'journal_time = "journal_time", '
    'journal_transport = "journal_transport" }'
)

_REDACTED_FIELD_PATTERN = (
    r'(?:password|passwd|passphrase|secret|'
    r'(?:access[_-]?|refresh[_-]?|id[_-]?|api[_-]?)?token|'
    r'api[_-]?key|authpass|privpass|cryptopass|community)'
)
_FIELD_VALUE_PATTERN = r'("(?:[^"\\]|\\.)*"|\x27(?:[^\x27\\]|\\.)*\x27|[^\s,;&}\]]+)'


def _redaction_stages() -> str:
    patterns = (
        r'(?i)\b(?:proxy-)?authorization["\x27]?\s*[:=]\s*(.+)',
        r'(?i)\b[a-z][a-z0-9+.-]*://([^/@\s]+)@',
        r'(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/-]+=*)',
        r'(?i)\b' + _REDACTED_FIELD_PATTERN + r'["\x27]?\s*[:=]\s*' + _FIELD_VALUE_PATTERN,
        r'(?i)--' + _REDACTED_FIELD_PATTERN + r'\s+' + _FIELD_VALUE_PATTERN,
        r'(?:^|\s)-(?:A|X)\s+' + _FIELD_VALUE_PATTERN,
    )
    return '\n'.join(
        '  stage.replace {\n'
        f'    expression = {json.dumps(pattern)}\n'
        '    replace    = "[REDACTED]"\n'
        '  }'
        for pattern in patterns
    )


def configuration(value: dict, *, observer: dict | None = None) -> str:
    """Generate the Alloy pipeline for the configured log destination."""
    policy = manifest(value)
    quote = json.dumps
    auth_components = ''
    auth_handler = ''
    if policy['authentication'] == 'basic':
        auth_components = (
            'local.file "router_password" {\n'
            '  filename  = sys.env("LANRITH_LOG_PASSWORD")\n'
            '  is_secret = true\n}\n\n'
            'otelcol.auth.basic "router" {\n  username = ' + quote(policy['username']) + '\n'
            '  password = local.file.router_password.content\n}\n'
        )
        auth_handler = '    auth     = otelcol.auth.basic.router.handler\n'
    content = (
        """// Generated from admitted intent. No source configuration or secret is read at runtime.
// Journal bodies never become labels, and redaction runs before the persistent queue.
loki.relabel "router_journal" {
  forward_to = []
  rule {
    source_labels = ["__journal__systemd_unit"]
    regex         = "alloy\\\\.service"
    action        = "drop"
  }
  rule {
    source_labels = ["__journal__systemd_unit"]
    target_label  = "unit"
    regex         = "([A-Za-z0-9_.@:-]{1,128})"
  }
  rule {
    source_labels = ["__journal_priority"]
    target_label  = "priority"
    regex         = "([0-7])"
  }
  rule {
    action = "labelkeep"
    regex  = "^(host|job|unit|priority)$"
  }
}

loki.source.journal "router" {
  path           = "/var/log/journal"
  max_age        = "6h"
  format_as_json = true
  labels         = { host = HOSTNAME, job = "router-journal" }
  relabel_rules  = loki.relabel.router_journal.rules
  forward_to     = [loki.process.router_redaction.receiver]
}

loki.process "router_redaction" {
  forward_to = [otelcol.receiver.loki.router.receiver]
  stage.json {
    drop_malformed = true
    expressions = JOURNAL_EXPRESSIONS
  }
  stage.structured_metadata {
    values = JOURNAL_VALUES
  }
  stage.output { source = "message" }
  stage.drop {
    expression          = "-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    drop_counter_reason = "private_key_material"
  }
REDACTION_STAGES
}

otelcol.receiver.loki "router" {
  output { logs = [otelcol.processor.groupbyattrs.router.input] }
}

otelcol.processor.groupbyattrs "router" {
  keys = ["host", "job", "unit", "priority"]
  output { logs = [otelcol.exporter.otlphttp.router.input] }
}

otelcol.storage.file "router" {
  directory             = "/var/lib/lanrith-alloy/queue"
  directory_permissions = "0700"
  fsync                  = true
  compaction {
    on_start                      = true
    on_rebound                    = true
    rebound_needed_threshold_mib = 32
    rebound_trigger_threshold_mib = 8
  }
}

AUTH_COMPONENTS

otelcol.exporter.otlphttp "router" {
  client {
    endpoint = ENDPOINT
AUTH_HANDLER    timeout  = "15s"
    tls {
      server_name = SERVER_NAME
      min_version = "1.2"
    }
  }
  retry_on_failure {
    initial_interval = "1s"
    max_interval     = "30s"
    max_elapsed_time = "0s"
  }
  sending_queue {
    storage           = otelcol.storage.file.router.handler
    sizer             = "bytes"
    queue_size        = 67108864
    num_consumers     = 1
    block_on_overflow = false
    batch {
      sizer         = "bytes"
      min_size      = 65536
      max_size      = 524288
      flush_timeout = "1s"
    }
  }
}
""".replace('REDACTION_STAGES', _redaction_stages())
        .replace('JOURNAL_EXPRESSIONS', _JOURNAL_EXPRESSIONS)
        .replace('JOURNAL_VALUES', _JOURNAL_VALUES)
        .replace('HOSTNAME', quote(value['hostname']))
        .replace('ENDPOINT', quote(policy['endpoint']))
        .replace('SERVER_NAME', quote(policy['tls_server_name']))
        .replace('AUTH_COMPONENTS', auth_components)
        .replace('AUTH_HANDLER', auth_handler)
    )
    if value['observability'].get('ids', {}).get('forward_alerts'):
        projection = r"""  stage.match {
    selector = "{unit=\"lanrith-ids-observer.service\"} |~ \"^[{]\""
    stage.json {
      drop_malformed = true
      expressions = {
        alert = "to_string({sid: sid, interface: interface, event_time: event_time})",
      }
    }
    stage.output { source = "alert" }
  }"""
        content = content.replace(
            '  stage.output { source = "message" }',
            '  stage.output { source = "message" }\n' + projection,
        )
    if observer is not None:
        content = content.replace(
            'forward_to = [otelcol.receiver.loki.router.receiver]',
            'forward_to = [otelcol.receiver.loki.router.receiver, '
            'loki.process.router_observations.receiver]',
        )
        # Local readers get service metadata, never a journal body. The remote
        # branch retains its redacted message and independent persistent queue.
        content += '\n' + local_configuration()
    return content


def local_configuration() -> str:
    """Generate the Alloy pipeline for optional local observations."""
    return """// Optional local observations. No credential, raw body or dynamic filename.
loki.process "router_observations" {
  forward_to = [otelcol.receiver.loki.router_observations.receiver]
  stage.template {
    source   = "withheld_body"
    template = "journal message withheld"
  }
  stage.output { source = "withheld_body" }
}

otelcol.receiver.loki "router_observations" {
  output { logs = [otelcol.exporter.file.router_observations.input] }
}

otelcol.exporter.file "router_observations" {
  path           = "/run/lanrith-log-observations/events.jsonl"
  format         = "json"
  flush_interval = "1s"
  rotation {
    max_megabytes = 1
    max_backups   = 2
    max_days      = 1
  }
}
"""


def render(value: dict, *, observer: dict | None = None) -> dict:
    """Generate the log forwarding policy, Alloy configuration and service files."""
    if not active(value):
        return {}
    policy = manifest(value, observer=observer)
    # Resolving the target to exactly one declared attachment is both a
    # validation gate and the source of the firewall's outgoing interface.
    service_plane.destination_network(value, ip.ip_address(policy['target']))
    credential_binding = (
        'LoadCredential=password:/usr/lib/lanrith/credentials/native/alloy-password\n'
        'Environment=LANRITH_LOG_PASSWORD=%d/password\n'
        if 'credential_name' in policy
        else ''
    )
    prepare = 'ExecStartPre=+/usr/lib/lanrith/logs-runtime prepare-local\n' if observer else ''
    supervised = observer is not None or value.get('observability', {}).get('metrics', {}).get(
        'enabled'
    )
    launch = (
        '/usr/bin/alloy run --stability.level=public-preview --disable-reporting '
        '--server.http.listen-addr=127.0.0.1:12345 '
        '--storage.path=/var/lib/lanrith-alloy/state /etc/alloy/config.alloy'
    )
    unit = (
        '[Unit]\nDescription=Redact and export the router journal\n'
        'Requires=lanrith-services.service\nAfter=lanrith-services.service '
        'systemd-journald.service\n'
        'BindsTo=lanrith-services.service nftables.service\n'
        + ('Wants=lanrith-log-health.service\n' if supervised else '')
        + '\n[Service]\nType=exec\n'
        + 'User=alloy\nGroup=alloy\nSupplementaryGroups=systemd-journal\n'
        'NetworkNamespacePath=/run/netns/'
        + service_plane.NAMESPACE
        + '\n'
        + credential_binding
        + prepare
        + f'ExecStart=\nExecStart={launch}\nExecReload=\n'
        'EnvironmentFile=\nWorkingDirectory=/var/lib/lanrith-alloy\n'
        'TimeoutStartSec=70s\nTimeoutStopSec=20s\n'
        'StateDirectory=lanrith/alloy\nStateDirectoryMode=0750\n'
        'BindPaths=/var/lib/lanrith/alloy:/var/lib/lanrith-alloy\n'
        'RuntimeDirectory=lanrith-logs\nRuntimeDirectoryMode=0750\nUMask=0027\n'
        'ReadWritePaths=/var/lib/lanrith-alloy /run/lanrith-logs\n'
        'IPAddressDeny=any\nIPAddressAllow=' + policy['target'] + '\nIPAddressAllow=127.0.0.1/32\n'
        'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nNoNewPrivileges=yes\n'
        'PrivateTmp=yes\nPrivateDevices=yes\nProtectHome=yes\nProtectSystem=strict\n'
        'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\n'
        'ProtectControlGroups=yes\n'
        'Environment=GOMEMLIMIT=128MiB\nMemoryMax=512M\nMemorySwapMax=0\nTasksMax=64\n'
        'LimitNOFILE=1024\n'
        'Restart=on-failure\nRestartSec=10s\n'
    )
    if observer is not None:
        unit = unit.replace(
            'RuntimeDirectory=lanrith-logs\n',
            'RuntimeDirectory=lanrith-logs\nLogRateLimitIntervalSec=30s\nLogRateLimitBurst=50\n',
        ).replace(
            'ReadWritePaths=/var/lib/lanrith-alloy /run/lanrith-logs\n',
            'ReadWritePaths=/var/lib/lanrith-alloy /run/lanrith-logs '
            '-/run/lanrith-log-observations\n',
        )
    health_units = {}
    if supervised:
        health_units['usr/lib/systemd/system/lanrith-log-health.service'] = (
            '[Unit]\nDescription=Observe the Alloy component graph and delivery queue\n'
            'After=alloy.service\nBindsTo=alloy.service\nPartOf=alloy.service\n'
            'OnFailure=lanrith-log-restart.service\n'
            '[Service]\nType=notify\nNotifyAccess=main\nWatchdogSec=30s\nTimeoutStartSec=70s\n'
            'User=alloy\nGroup=alloy\nUMask=0027\n'
            f'NetworkNamespacePath=/run/netns/{service_plane.NAMESPACE}\n'
            'ExecStart=/usr/lib/lanrith/logs-runtime observe\n'
            'ProtectSystem=strict\nProtectHome=yes\nPrivateDevices=yes\nPrivateTmp=yes\n'
            'NoNewPrivileges=yes\nCapabilityBoundingSet=\nRestrictAddressFamilies=AF_UNIX AF_INET\n'
            'IPAddressDeny=any\nIPAddressAllow=127.0.0.1/32\nReadWritePaths=/run/lanrith-logs'
            + (' /run/lanrith-log-observations' if observer else '')
            + '\n'
        )
        health_units['usr/lib/systemd/system/lanrith-log-restart.service'] = (
            '[Unit]\nDescription=Restart Alloy after component graph failure\n'
            '[Service]\nType=oneshot\n'
            'ExecStart=/usr/bin/systemctl --no-block restart alloy.service\n'
        )
    if observer is not None:
        health_units['usr/lib/tmpfiles.d/79-lanrith-log-observations.conf'] = (
            'd /run/lanrith-log-observations :2700 :alloy :alloy -\n'
        )
    return {
        **health_units,
        'usr/share/lanrith/logs.json': canonical(policy).decode(),
        'etc/alloy/config.alloy': configuration(value, observer=observer),
        'etc/systemd/system/alloy.service.d/60-lanrith.conf': unit,
        'usr/lib/systemd/system/lanrith-telemetry-heartbeat.service': (
            '[Unit]\nDescription=Emit the remote telemetry liveness identity\n'
            'Requires=boot-complete.target alloy.service\n'
            'After=boot-complete.target alloy.service lanrith-observation.service\n\n'
            '[Service]\nType=oneshot\nDynamicUser=yes\nUser=_lanrith-heartbeat\n'
            'TimeoutStartSec=20s\nTimeoutStopSec=5s\n'
            'ExecCondition=/usr/bin/test -e /run/lanrith/committed-boot.json\n'
            'ExecStart=/usr/bin/lanrith-runtime telemetry\n'
            'NoNewPrivileges=yes\nPrivateTmp=yes\nPrivateDevices=yes\nProtectHome=yes\n'
            'ProtectSystem=strict\n'
            'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\n'
            'ProtectControlGroups=yes\n'
            'RestrictAddressFamilies=AF_UNIX\nMemoryDenyWriteExecute=yes\nLockPersonality=yes\n'
            'SystemCallArchitectures=native\nSystemCallFilter=@system-service\n'
        ),
        'usr/lib/systemd/system/lanrith-telemetry-heartbeat.timer': (
            '[Unit]\nDescription=Emit a bounded router heartbeat every minute\n\n'
            '[Timer]\nOnBootSec=60s\nOnUnitActiveSec=60s\nAccuracySec=5s\nRandomizedDelaySec=5s\n'
            'Unit=lanrith-telemetry-heartbeat.service\n\n[Install]\nWantedBy=timers.target\n'
        ),
    }
