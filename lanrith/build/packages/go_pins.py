"""Apply reviewed checksum pins to existing embedded Go dependencies."""

import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from subprocess import CompletedProcess

from lanrith.contracts.release.release import require

MODULES = frozenset(
    (
        'github.com/andybalholm/brotli',
        'github.com/klauspost/compress',
        'go.opentelemetry.io/otel',
        'go.opentelemetry.io/otel/sdk',
        'go.opentelemetry.io/otel/sdk/log',
        'go.opentelemetry.io/otel/trace',
        'golang.org/x/net',
        'github.com/go-jose/go-jose/v4',
        'go.opentelemetry.io/collector/config/configgrpc',
        'go.opentelemetry.io/collector/config/confighttp',
        'go.opentelemetry.io/collector/exporter/exporterhelper',
        'go.opentelemetry.io/collector/exporter/exporterhelper/xexporterhelper',
    )
)
# Update optional modules only in the upstream graphs that already import them.
OPTIONAL_MODULES = frozenset(
    (
        'github.com/go-jose/go-jose/v4',
        'go.opentelemetry.io/otel/sdk/log',
        'go.opentelemetry.io/collector/config/configgrpc',
        'go.opentelemetry.io/collector/config/confighttp',
        'go.opentelemetry.io/collector/exporter/exporterhelper',
        'go.opentelemetry.io/collector/exporter/exporterhelper/xexporterhelper',
    )
)
EXPORTER_MODULES = frozenset(('golang.org/x/net',))


def coverage(profile: str) -> frozenset[str]:
    """Keep each builder's reviewed dependency set explicit and closed."""
    require(profile in ('alloy', 'node-exporter', 'chrony-exporter'), 'Unknown Go pin profile.')
    return MODULES if profile == 'alloy' else EXPORTER_MODULES


def validate(value: dict, *, profile: str = 'alloy') -> dict:
    """Validate the pinned module set and the version and checksum of each dependency."""
    require(
        isinstance(value, dict) and set(value) == coverage(profile),
        'Embedded Go module coverage changed.',
    )
    for item in value.values():
        require(
            isinstance(item, dict)
            and set(item) == {'version', 'sum', 'go_mod_sum'}
            and isinstance(item['version'], str)
            and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', item['version'])
            and all(
                isinstance(item[k], str) and re.fullmatch(r'h1:[A-Za-z0-9+/]{43}=', item[k])
                for k in ('sum', 'go_mod_sum')
            ),
            'Embedded Go version or checksum is not a reviewed stable pin.',
        )
    return value


def apply(
    root: Path,
    value: dict,
    run: Callable[..., CompletedProcess[str]],
    *,
    profile: str = 'alloy',
) -> None:
    """Apply the admitted Go pins and verify their resolved module identities."""
    pins = validate(value, profile=profile)
    modules = coverage(profile)
    optional = OPTIONAL_MODULES if profile == 'alloy' else frozenset()
    environment = {
        **os.environ,
        'GOTOOLCHAIN': 'local',
        'GOENV': 'off',
        'GOFLAGS': '',
        'GOWORK': 'off',
        'GOPROXY': 'https://proxy.golang.org',
        'GOSUMDB': 'sum.golang.org',
        'GOPRIVATE': '',
        'GONOSUMDB': '',
        'GONOPROXY': '',
    }

    def command(*arguments: str) -> str:
        return run(
            'go', *arguments, cwd=root, env=environment, capture_output=True, text=True
        ).stdout

    manifest = json.loads(command('mod', 'edit', '-json'))
    existing = {r['Path']: r['Version'] for r in manifest['Require']}
    require(
        set(existing) >= modules - optional
        and not any(r['Old']['Path'] in modules for r in manifest.get('Replace') or []),
        'Embedded pins must update existing unreplaced dependencies, not add or redirect modules.',
    )
    pins = {name: item for name, item in pins.items() if name in existing}
    for name, item in pins.items():
        current = existing[name]
        require(
            re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', current)
            and tuple(map(int, current[1:].split('.')))
            <= tuple(map(int, item['version'][1:].split('.'))),
            'Embedded Go pin would downgrade an existing dependency.',
        )
    for name, item in sorted(pins.items()):
        resolved = json.loads(command('mod', 'download', '-json', name + '@' + item['version']))
        require(
            not resolved.get('Error')
            and resolved.get('Path') == name
            and resolved.get('Version') == item['version']
            and resolved.get('Sum') == item['sum']
            and resolved.get('GoModSum') == item['go_mod_sum'],
            'Embedded Go module differs from its reviewed checksum-database identity.',
        )
    # A manifest edit alone does not materialize new indirect requirements.
    # Resolve only these exact existing roots after authenticating every pin;
    # Go's minimum-version selection supplies their declared dependencies.
    command('get', *(name + '@' + pins[name]['version'] for name in sorted(pins)))
    for name, item in sorted(pins.items()):
        selected = json.loads(command('list', '-mod=mod', '-m', '-json', name))
        require(
            selected.get('Path') == name
            and selected.get('Version') == item['version']
            and not selected.get('Replace'),
            'Embedded Go graph did not select the reviewed fixed dependency.',
        )
