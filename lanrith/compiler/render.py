"""Compile router intent without depending on a particular household or NIC."""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING, NamedTuple

from lanrith.compiler import intent, loader, runtime_plan
from lanrith.compiler.credentials import bindings, credential_config
from lanrith.compiler.credentials.sources import sources
from lanrith.compiler.dhcp import dhcp4 as dhcp4_config
from lanrith.compiler.directory import directory_config
from lanrith.compiler.discovery import discovery
from lanrith.compiler.dns import authoritative, dns64, resolver
from lanrith.compiler.fancontrol import fancontrol_config
from lanrith.compiler.firewall import access as access_rules
from lanrith.compiler.firewall import firewall
from lanrith.compiler.hardware import declaration as hardware_declaration
from lanrith.compiler.hardware import hardware_config as hardware_policy
from lanrith.compiler.host_access import administration
from lanrith.compiler.ids import ids
from lanrith.compiler.journal import journal
from lanrith.compiler.logs import logs
from lanrith.compiler.metrics import metrics
from lanrith.compiler.network import declaration as network_declaration
from lanrith.compiler.network import live, networkd, service_plane
from lanrith.compiler.network.selectors import validate_groups
from lanrith.compiler.ntp import upstreams
from lanrith.compiler.policy import additive, policy_agent
from lanrith.compiler.radius import radius
from lanrith.compiler.routing import routing
from lanrith.compiler.snmp import snmp
from lanrith.compiler.translation import nat46, nat64, translation, tun_policy
from lanrith.compiler.validation import fields
from lanrith.contracts.release.release import (
    MAX_DEPLOYMENT_SEQUENCE,
    canonical,
    require,
)

if TYPE_CHECKING:
    from pathlib import Path

MAX_RULE_PORTS = 64
MAX_PORT = 65_535
MAX_EXTENSIONS = 32


FEATURES = {
    'dns',
    'dhcp4',
    'ntp',
    'discovery',
    'radius',
    'policy',
    'bgp',
    'nat64',
    'nat46',
    'ids',
    'metrics',
    'logs',
    'snmp',
    'vpp',
}
SERVICE_FIELDS = {
    'dns': {
        'domain',
        'upstreams',
        'blocked_domains',
        'authoritative',
        'tls_forwarding',
        'private_dns64_startup',
    },
    'ntp': {'upstreams', 'total_sources', 'require_numeric_source', 'ratelimit'},
    'discovery': {
        'domain',
        'alias_prefix',
        'networks',
        'additional_sources',
        'browse',
        'external_publishers',
        'sharing',
        'workload_readers',
        'revision',
        'exclude',
        'views',
        'default_view',
        'direct_readers',
        'local_clients',
    },
}


def load(path: Path) -> dict:
    """Read and normalize the router configuration at the supplied path."""
    return normalize(loader.load(path))


def inline_inputs(value: dict) -> dict:
    """Collect optional owner declarations consumed by the hardware and translation compilers."""
    options = {}
    hardware = value['hardware']
    nat64_settings = value.get('translation', {}).get('nat64', {})
    for section, key, option in (
        (hardware, 'facts', 'target_facts'),
        (nat64_settings, 'retained_allocations', 'retained_allocations'),
    ):
        if key in section:
            require(isinstance(section[key], dict), f'{key} requires a mapping.')
            options[option] = section[key]
    return options


class BuildIdentityInputs(NamedTuple):
    """Admitted hardware, boot, credential and network inputs included in the effective digest."""

    target_facts: dict | None = None
    retained_allocations: dict | None = None
    boot_inputs: dict | None = None
    access_backend: str = 'tun'
    credential_digest: str | None = None


_BUILD_IDENTITY_INPUTS_DEFAULTS = BuildIdentityInputs()


def effective_digest(
    value: dict,
    integrations: dict,
    serial_provisioning_sha256: str | None = None,
    *,
    binding: BuildIdentityInputs = _BUILD_IDENTITY_INPUTS_DEFAULTS,
) -> str:
    """Bind normalized intent, admitted integrations and selected serial material."""
    value = normalize(value)
    require(
        isinstance(integrations, dict)
        and set(integrations) == set(value['extensions'])
        and all(
            isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest)
            for digest in integrations.values()
        ),
        'Effective integration digests differ from configuration.',
    )
    enabled = value['administration']['serial']['enabled']
    require(
        (serial_provisioning_sha256 is not None) == enabled
        and (
            serial_provisioning_sha256 is None
            or (
                isinstance(serial_provisioning_sha256, str)
                and re.fullmatch(r'[0-9a-f]{64}', serial_provisioning_sha256)
            )
        ),
        'Effective serial provisioning differs from configuration.',
    )
    inputs = {
        'configuration': value,
        'integrations': integrations,
        'serial_provisioning_sha256': serial_provisioning_sha256,
    }
    inline = inline_inputs(value)
    binding = binding._replace(
        **{key: item for key, item in inline.items() if getattr(binding, key) is None}
    )
    require(binding.access_backend in ('legacy', 'tun'), 'Unknown access compiler.')
    if binding.access_backend != 'legacy':
        inputs['access_backend'] = binding.access_backend
    if binding.credential_digest is not None:
        require(
            isinstance(binding.credential_digest, str)
            and re.fullmatch(r'[0-9a-f]{64}', binding.credential_digest),
            'Invalid image credential digest.',
        )
        inputs['credential_digest'] = binding.credential_digest
    if binding.target_facts is not None:
        inputs['hardware_ownership'] = hardware_policy.ownership_manifest(
            value, binding.target_facts
        )
    if binding.retained_allocations is not None:
        inputs.update(translation.allocation_inputs(value, binding.retained_allocations))
    if binding.boot_inputs:
        require(
            isinstance(binding.boot_inputs, dict)
            and set(binding.boot_inputs)
            <= {'pcr_public_key_sha256', 'recovery_credential_sha256', 'fallback_binding'},
            'Invalid effective boot inputs.',
        )
        require(
            all(
                isinstance(item, str) and re.fullmatch(r'[0-9a-f]{64}', item)
                for name, item in binding.boot_inputs.items()
                if name != 'fallback_binding'
            ),
            'Invalid effective boot digest.',
        )
        inputs['boot_inputs'] = binding.boot_inputs
    return hashlib.sha256(canonical(inputs)).hexdigest()


def _validate_access(value: dict) -> None:
    networks = value['networks']
    interfaces = value['hardware']['interfaces']
    uplink = value['uplink']
    access = value.setdefault('access', {})
    require(isinstance(access, dict), 'Access configuration must be a mapping.')
    if 'rules' in access or 'default' in access:
        access_rules.render(
            intent.access(value),
            networks,
            interfaces,
            uplink,
            translated=lambda rule: nat46.supports(value, rule) or nat64.supports(value, rule),
        )
    else:
        # Admit existing owner files without mixing their implicit ordering
        # with the new explicit, first-match policy.
        fields(access, {'internet', 'between_networks'})
        require(
            isinstance(access.get('internet', []), list)
            and all(key in networks for key in access.get('internet', [])),
            'Unknown internet-access network.',
        )
        require(isinstance(access.get('between_networks', []), list), 'Invalid connection rules.')
        for rule in access.get('between_networks', []):
            fields(rule, {'from', 'to', 'protocol', 'ports'}, {'from', 'to', 'protocol', 'ports'})
            require(
                rule['from'] in networks and rule['to'] in networks and rule['from'] != rule['to'],
                'Connection rule references invalid networks.',
            )
            require(
                rule['protocol'] in ('tcp', 'udp')
                and isinstance(rule['ports'], list)
                and 1 <= len(rule['ports']) <= MAX_RULE_PORTS
                and all(type(port) is int and 1 <= port <= MAX_PORT for port in rule['ports']),
                'Invalid connection ports.',
            )


def _validate_services(value: dict) -> None:
    networks = value['networks']
    services = value.setdefault('services', {})
    fields(services, FEATURES)
    for feature, settings in services.items():
        fields(
            settings, {'enabled', 'configuration'} | SERVICE_FIELDS.get(feature, set()), {'enabled'}
        )
        require(type(settings['enabled']) is bool, 'Service enable flags must be booleans.')

        # Native integration modules must be explicitly admitted until their typed compiler is
        # qualified.
        if settings['enabled'] and feature not in {'dns', 'dhcp4', 'ntp', 'discovery'}:
            require(
                isinstance(settings.get('configuration'), str)
                and re.fullmatch(r'[a-z][a-z0-9-]{0,47}', settings['configuration']),
                'Advanced service requires a declared, admitted configuration extension.',
            )
    extensions = value.setdefault('extensions', [])
    require(
        isinstance(extensions, list)
        and len(extensions) <= MAX_EXTENSIONS
        and all(
            isinstance(item, str) and re.fullmatch(r'[a-z][a-z0-9-]{0,47}', item)
            for item in extensions
        )
        and len(extensions) == len(set(extensions)),
        'Invalid or duplicate extension identity.',
    )
    for feature, settings in services.items():
        if settings['enabled'] and feature not in {'dns', 'dhcp4', 'ntp', 'discovery'}:
            require(
                settings['configuration'] in extensions,
                'Enabled advanced service has no admitted extension declaration.',
            )
    if 'release' in value:
        fields(value['release'], {'image_id', 'sequence_floor'})
        require(
            isinstance(value['release'].get('image_id', 'lanrith'), str)
            and re.fullmatch(r'[a-z][a-z0-9-]{0,47}', value['release'].get('image_id', 'lanrith')),
            'Invalid release image identity.',
        )
        require(
            type(value['release'].get('sequence_floor', 0)) is int
            and 0 <= value['release'].get('sequence_floor', 0) <= MAX_DEPLOYMENT_SEQUENCE,
            'Invalid release deployment sequence.',
        )
    require(
        not any(network.get('dns') for network in networks.values())
        or services.get('dns', {}).get('enabled', False),
        'Network DNS requires the DNS service.',
    )
    require(
        not any('dhcp4' in network for network in networks.values())
        or services.get('dhcp4', {}).get('enabled', False),
        'DHCP pools require the DHCP service.',
    )


def normalize(value: dict) -> dict:
    """Expand and validate the declared router configuration."""
    declaration = value
    value = intent.prepare(value)

    sources(value)
    fields(
        value,
        {
            'schema',
            'hostname',
            'hardware',
            'uplink',
            'networks',
            'access',
            'services',
            'administration',
            'release',
            'extensions',
            'addressing',
            'groups',
            'routing',
            'translation',
            'identity',
            'observability',
            'runtime',
            'credentials',
        },
        {'schema', 'hostname', 'hardware', 'uplink', 'networks', 'administration'},
    )
    require(
        type(value['schema']) is int and value['schema'] == 1, 'Unsupported configuration schema.'
    )
    hostname = value['hostname']
    require(
        isinstance(hostname, str)
        and re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', hostname),
        'Hostname must be a simple DNS label.',
    )
    interface_names = hardware_declaration.normalize(value['hardware'])
    network_declaration.normalize(value, interface_names)
    _validate_access(value)
    administration.normalize(value['administration'], value['networks'])
    _validate_services(value)

    intent.validate_allocations(value)
    validate_groups(value)
    routing.validate(value)
    live.validate(value)
    identity = value.get('identity', {})
    intent.fields(identity, {'directories', 'radius', 'policy', 'additive'})
    directory_config.validate(identity)
    policy_agent.validate_identity(value)
    if any(rule.get('allow_unbound_destination') for rule in value['access'].get('rules', [])):
        tun_policy.reserved_connections(tun_policy.Compiler(value))
    radius.validate(value)
    additive.validate(value)

    resolver.validate(value)
    upstreams.validate(value)
    discovery.validate(value)
    authoritative.validate(value)
    dns64.validate_startup(value)

    observability = value.get('observability', {})
    intent.fields(observability, {'metrics', 'logs', 'snmp', 'ids', 'journal'})
    if 'journal' in observability:
        journal.validate(observability['journal'], value['hardware']['storage']['state_mib'])
    if 'logs' in observability:
        logs.validate(observability['logs'])
    ids.validate(observability)
    metrics.validate(value)
    snmp.validate(value)
    policy_agent.validate_delegation(value)
    if 'ntp' not in declaration.get('services', {}):
        require(
            not value.get('identity', {}).get('policy', {}).get('enabled'),
            'Directory policy requires synchronized time. Configure services.ntp with site '
            'upstreams '
            'or explicitly disable it when providing synchronized kernel time independently.',
        )
        require(
            not any(lan.get('ntp') for lan in declaration['networks'].values()),
            'LAN NTP access requires explicit services.ntp with site upstreams or an explicit '
            'global disable.',
        )
    bindings.validate(value)
    networkd.validate(value)
    return value


def render(
    value: dict,
    *,
    target_facts: dict | None = None,
    retained_allocations: dict | None = None,
    access_backend: str = 'tun',
) -> dict:
    """Generate the image files selected by the configuration and hardware facts."""
    require(access_backend in ('legacy', 'tun'), 'Unknown build access backend.')
    value = normalize(value)
    inline = inline_inputs(value)
    if target_facts is None:
        target_facts = inline.get('target_facts')
    if retained_allocations is None:
        retained_allocations = inline.get('retained_allocations')
    runtime_plan.require_runtime(value, target_facts)
    files = {
        'etc/hostname': value['hostname'] + '\n',
        'etc/hosts': '127.0.0.1 localhost\n127.0.1.1 ' + value['hostname'] + '\n'
        '::1 localhost ip6-localhost ip6-loopback\n',
    }
    files.update(administration.render(value))

    files.update(networkd.render(value))
    files.update(live.render(value))
    files['etc/hosts'] += directory_config.hosts(value)
    files.update(firewall.activation(value))
    files['etc/nftables.conf'] = firewall.render(
        value, access_backend=access_backend, retained_allocations=retained_allocations
    )
    if value['services'].get('dhcp4', {}).get('enabled'):
        files.update(dhcp4_config.render(value))
    files.update(service_plane.render(value))
    files.update(authoritative.render(value))
    files.update(routing.render(value))
    if access_backend == 'tun':
        files.update(translation.render_native(value, retained_allocations))
    else:
        files.update(nat46.render(value))
        files.update(nat64.render(value, retained_allocations))
    files.update(ids.render(value))
    if metrics.active(value):
        files.update(
            metrics.render(
                value,
                rules=(files['etc/nftables.conf'], files['etc/lanrith/services.nft']),
                access_backend=access_backend,
            )
        )
    files.update(directory_config.render(value))
    files.update(radius.render(value))
    files.update(
        additive.render(value, files['etc/nftables.conf'], access_backend, retained_allocations)
    )
    files.update(journal.render(value))
    files.update(logs.render(value))
    files.update(discovery.render(value, retained_allocations))
    files.update(snmp.render(value))
    files.update(bindings.render(value))
    files.update(credential_config.render(value))
    files.update(hardware_policy.ownership_files(value, target_facts))
    files.update(fancontrol_config.render(value))
    if value.get('identity', {}).get('policy', {}).get('enabled', False):
        # This strict JSON is an intermediate compiler input. The finalizer
        # consumes and removes it after producing the pinned runtime profile.
        files['usr/lib/lanrith-build/policy-baseline.json'] = canonical(
            policy_agent.baseline(value, retained_allocations, access_backend=access_backend)
        ).decode()
        files.update(policy_agent.render(value, access_backend=access_backend))
        if access_backend == 'tun':
            files['usr/lib/lanrith-build/policy-backend'] = 'tun\n'
            files['usr/lib/lanrith-build/policy-egress.nft'] = tun_policy.identity_egress(value)
            files['usr/lib/lanrith-build/policy-interfaces.json'] = canonical(
                tun_policy.guard_interfaces(value)
            ).decode()
    files.update(
        runtime_plan.render(value, target_facts=target_facts, access_backend=access_backend)
    )
    files['usr/share/lanrith/configuration.sha256'] = (
        rendered_digest(
            value,
            target_facts,
            retained_allocations=retained_allocations,
            access_backend=access_backend,
        )
        + '\n'
    )
    return files


def rendered_digest(
    value: dict,
    target_facts: dict | None = None,
    *,
    retained_allocations: dict | None = None,
    access_backend: str = 'tun',
) -> str:
    """Hash the canonical inputs that identify this rendered configuration."""
    require(access_backend in ('legacy', 'tun'), 'Unknown access compiler.')
    inline = inline_inputs(value)
    if target_facts is None:
        target_facts = inline.get('target_facts')
    if retained_allocations is None:
        retained_allocations = inline.get('retained_allocations')
    inputs = (
        value
        if target_facts is None
        else {
            'configuration': value,
            'hardware_ownership': hardware_policy.ownership_manifest(value, target_facts),
        }
    )
    if retained_allocations is not None:
        if target_facts is None:
            inputs = {'configuration': value}
        inputs.update(translation.allocation_inputs(value, retained_allocations))
    if access_backend != 'legacy':
        if inputs is value:
            inputs = {'configuration': value}
        inputs['access_backend'] = access_backend
    return hashlib.sha256(canonical(inputs)).hexdigest()


def write(
    value: dict,
    directory: Path,
    *,
    target_facts: dict | None = None,
    retained_allocations: dict | None = None,
    access_backend: str = 'tun',
) -> str:
    """Write the rendered files to the destination and return their configuration digest."""
    require(
        not directory.exists() and not directory.is_symlink(), 'Output directory must not exist.'
    )
    value = normalize(value)
    files = render(
        value,
        target_facts=target_facts,
        retained_allocations=retained_allocations,
        access_backend=access_backend,
    )
    directory.mkdir(mode=0o700)
    for name, text in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        private_policy = name.startswith(('etc/router-policy-agent/', 'usr/lib/lanrith-build/'))
        path.chmod(
            0o600 if private_policy else 0o440 if name.startswith('etc/sudoers.d/') else 0o644
        )
        if private_policy:
            path.parent.chmod(0o700)
    return rendered_digest(
        value,
        target_facts,
        retained_allocations=retained_allocations,
        access_backend=access_backend,
    )
