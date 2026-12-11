"""Validate complete Go scans and keep only confirmed upstream-unfixed findings nonblocking."""

import json
import re

from lanrith.build.packages import remediation
from lanrith.contracts.release.release import require, unique


def findings(raw: bytes, *, mode: str = 'binary') -> list:
    """Collect reachable vulnerabilities from the published Go binary scan."""
    require(
        0 < len(raw) <= 16 * 1024 * 1024, 'Published binary scanner output is empty or excessive.'
    )
    decoder, text, offset, records = json.JSONDecoder(object_pairs_hook=unique), raw.decode(), 0, []
    while offset < len(text):
        if text[offset].isspace():
            offset += 1
            continue
        value, offset = decoder.raw_decode(text, offset)
        require(isinstance(value, dict) and len(value) == 1, 'Invalid binary scanner message.')
        records.append(value)
    configs = [r['config'] for r in records if 'config' in r]
    inventories = [r['SBOM'] for r in records if 'SBOM' in r]
    require(
        len(configs) == len(inventories) == 1
        and configs[0].get('scanner_name') == 'govulncheck'
        and configs[0].get('scan_mode') == mode
        and configs[0].get('scan_level') == 'symbol'
        and configs[0].get('db') == 'https://vuln.go.dev',
        'Binary scan coverage is not complete symbol analysis.',
    )
    modules = {m['path']: m.get('version', '') for m in inventories[0]['modules']}
    modules['stdlib'] = inventories[0]['go_version'].removeprefix('go')
    result = set()
    for message in records:
        if 'finding' not in message:
            continue
        value = message['finding']
        require(value.get('trace'), 'Binary finding lacks its affected subject.')
        frame = value['trace'][0]
        if not frame.get('function'):
            continue  # Inventory/package overlap is not a reachable-symbol finding.
        module = frame['module']
        # Go nested modules can be attributed to their parent by the binary
        # scanner. Resolve the most specific actual SBOM owner of the package.
        owners = [
            m
            for m in modules
            if frame.get('package') == m or frame.get('package', '').startswith(m + '/')
        ]
        if owners:
            module = max(owners, key=len)
        require(
            module in modules and re.fullmatch(r'GO-[0-9]{4}-[0-9]+', value['osv']),
            'Reachable finding is not bound to the binary inventory.',
        )
        result.add((value['osv'], module, modules[module]))
    return sorted(result)


def _closed_range_before(interval: dict, selected: tuple) -> bool:
    events = interval.get('events', [])
    if (
        interval.get('type') != 'SEMVER'
        or len(events) != len(('introduced', 'fixed'))
        or set(events[0]) != {'introduced'}
        or set(events[1]) != {'fixed'}
    ):
        return False
    introduced = events[0]['introduced'].removeprefix('v')
    fixed = events[1]['fixed'].removeprefix('v')
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', fixed) or not (
        introduced == '0' or re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-0)?', introduced)
    ):
        return False
    boundary = tuple(map(int, fixed.split('.')))
    lower = (
        (0, 0, 0)
        if introduced == '0'
        else tuple(map(int, introduced.removesuffix('-0').split('.')))
    )
    return lower <= boundary <= selected


def _already_fixed(advisory: dict, query: dict) -> bool:
    # A parent-module binary finding can refer to a newer, fixed nested module.
    # Only complete, closed SEMVER ranges with stable upper bounds prove that
    # all affected versions precede the exact installed version. Any other shape
    # keeps the finding in admission; no approximate prerelease comparison.
    current = query['version'].removeprefix('v')
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', current):
        return False
    selected = tuple(map(int, current.split('.')))
    affected = [
        item
        for item in advisory.get('affected', [])
        if item.get('package', {}).get('ecosystem') == 'Go'
        and item['package']['name'] == query['package']['name']
    ]
    if not affected or advisory.get('withdrawn'):
        return False
    for item in affected:
        if current in {value.removeprefix('v') for value in item.get('versions', [])}:
            return False
        if not item.get('ranges'):
            return False
        if not all(_closed_range_before(interval, selected) for interval in item['ranges']):
            return False
    return True


def assess(raw: bytes, *, mode: str = 'binary', compiler: str | None = None) -> dict:
    """Classify symbol findings using the same complete OSV records emitted by the scanner."""
    observed = findings(raw, mode=mode)
    decoder, text, offset, records = json.JSONDecoder(object_pairs_hook=unique), raw.decode(), 0, {}
    modules = {}
    while offset < len(text):
        if text[offset].isspace():
            offset += 1
            continue
        value, offset = decoder.raw_decode(text, offset)
        if 'SBOM' in value:
            modules = {item['path']: item.get('version', '') for item in value['SBOM']['modules']}
            modules['stdlib'] = value['SBOM']['go_version'].removeprefix('go')
            require(
                compiler is None or modules['stdlib'] == compiler.removeprefix('go'),
                'Scanner inventory differs from the selected compiler.',
            )
        if 'osv' in value:
            item = value['osv']
            require(
                item['id'] not in records or records[item['id']] == item,
                'Conflicting scanner advisory evidence.',
            )
            records[item['id']] = item
    require(all(identity in records for identity, _, _ in observed), 'Scanner advisory is missing.')
    normalized, corrections = set(), []
    for identity, name, version in observed:
        affected = {
            item.get('package', {}).get('name')
            for item in records[identity]['affected']
            if item.get('package', {}).get('ecosystem') == 'Go'
        }
        if name not in affected:
            # The binary scanner matches parent namespaces as well as actual modules.
            # Bind this symbol to the advisory's explicit module and its own SBOM
            # version; never interpret the parent's textual N/A as an absent fix.
            candidates = [
                item for item in affected if item in modules and name.startswith(item + '/')
            ]
            require(candidates, 'Scanner advisory does not cover an inventoried module owner.')
            owner = max(candidates, key=len)
            corrections.append(
                {
                    'id': identity,
                    'reported_owner': name,
                    'reported_version': version,
                    'advisory_owner': owner,
                    'installed_version': modules[owner],
                }
            )
            normalized.add((identity, owner, modules[owner]))
        else:
            normalized.add((identity, name, version))
    value = {
        'findings': [
            {
                'query': {'package': {'ecosystem': 'Go', 'name': name}, 'version': version},
                'advisories': [identity],
            }
            for identity, name, version in sorted(normalized)
        ]
    }
    fixed = [
        finding
        for finding in value['findings']
        if _already_fixed(records[finding['advisories'][0]], finding['query'])
    ]
    pending = [finding for finding in value['findings'] if finding not in fixed]
    decision = remediation.classify({'findings': pending}, read=records.__getitem__)
    return {
        **decision,
        'findings': value['findings'],
        'module_attribution_corrections': corrections,
        'already_fixed_findings': [
            {**finding, 'advisory': records[finding['advisories'][0]]} for finding in fixed
        ],
    }
