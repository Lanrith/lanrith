"""Compile component and boot contracts; no source intent is installed."""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING

from lanrith.compiler import intent
from lanrith.compiler.discovery import discovery
from lanrith.compiler.dns import authoritative, authoritative_migration, dns64
from lanrith.compiler.fancontrol import fancontrol_config
from lanrith.compiler.hardware import hardware_config
from lanrith.compiler.journal import journal
from lanrith.compiler.network import live, networkd, pppoe, selectors
from lanrith.compiler.network import uplink as wan_config
from lanrith.compiler.ntp import upstreams
from lanrith.compiler.policy import additive_units
from lanrith.compiler.validation import enabled
from lanrith.contracts.release.release import canonical, require

if TYPE_CHECKING:
    from collections.abc import Iterable


def require_runtime(value: dict, target_facts: dict | None = None) -> None:
    """Keep contracts from being mistaken for admitted runtime implementations."""
    missing = []
    if value.get('routing', {}).get('asymmetric_replies') and not value.get('identity', {}).get(
        'policy', {}
    ).get('enabled', False):
        missing.append('asymmetric replies without the policy guard runtime')
    if any(
        interface.get('owner') == 'vpp' for interface in value['hardware']['interfaces'].values()
    ):
        if target_facts is None:
            missing.append('verified VPP hardware binding')
        else:
            hardware_config.ownership_manifest(value, target_facts)
    if any(
        enabled(s)
        for name, s in value.get('observability', {}).items()
        if name not in ('ids', 'metrics', 'snmp', 'logs', 'journal')
    ):
        missing.append('observability integration')
    require(not missing, 'Runtime implementation is not admitted for: ' + ', '.join(missing) + '.')


def policy_services(value: dict) -> list[str]:
    """Monitor the policy stack separately from mandatory boot readiness."""
    mode = value.get('identity', {}).get('additive', {}).get('mode')
    if mode in ('shadow', 'enforce'):
        workers = additive_units.services(mode)
        if value['services'].get('dhcp4', {}).get('enabled'):
            workers.append('router-policy-leases.service')
        return workers
    if not value.get('identity', {}).get('policy', {}).get('enabled'):
        return []
    return [
        'lanrith-policy-guards.service',
        'lanrith-policy-bootstrap.service',
        'lanrith-policy-bindings.service',
        'lanrith-policy-helper.service',
        'lanrith-policy-reader.service',
    ]


def _routing_and_identity_units(value: dict) -> list[str]:
    units = []
    if value.get('routing', {}).get('bgp', {}).get('enabled'):
        units.append('frr.service')
    if value.get('identity', {}).get('radius', {}).get('enabled'):
        units.append('freeradius.service')
    if authoritative.active(value):
        units.append('named.service')
    return units


def _translation_units(value: dict) -> list[str]:
    units = []
    if value.get('translation', {}).get('nat46', {}).get('enabled'):
        units.append('lanrith-nat46.service')
    if value.get('translation', {}).get('nat64', {}).get('enabled'):
        units += ['lanrith-nat64.service', 'lanrith-nat64-internal.service']
        if dns64.private_active(value):
            units.append('lanrith-dns64-private.service')
            if dns64.reverse_stubs(value):
                units.append('lanrith-dns64-reverse.service')
    return units


def _observability_units(value: dict) -> list[str]:
    units = []
    if value.get('observability', {}).get('ids', {}).get('enabled'):
        units.append('lanrith-ids.service')
    if value.get('observability', {}).get('metrics', {}).get('enabled'):
        units += ['lanrith-metrics.service', 'prometheus-node-exporter.service']
    if value.get('observability', {}).get('snmp', {}).get('enabled'):
        units.append('snmpd.service')
    if value.get('observability', {}).get('logs', {}).get('enabled'):
        units.append('alloy.service')
        if value['observability'].get('metrics', {}).get('enabled'):
            units.append('lanrith-log-health.service')
    return units


def _wan_units(value: dict) -> list[str]:
    wan = value['uplink']
    units = []
    if live.active(value):
        units.append(live.UNIT)
    if wan.get('required_for_online'):
        units.append('systemd-networkd-wait-online.service')
        if 'pppoe' in wan:
            units.append(pppoe.UNIT)
    return units


def required_units(
    value: dict, *, target_facts: dict | None = None, integrations: Iterable[str] = ()
) -> list:
    """List the systemd units that must be healthy for this configuration."""
    units = [
        'nftables.service',
        'ssh.service',
        'systemd-networkd.service',
        journal.FLUSH,
        *integrations,
    ]
    receiver = journal.settings(value).get('syslog_receiver_unit')
    if receiver:
        units.append(receiver)
    units.extend(_wan_units(value))
    units += [
        f'lanrith-pref64-{name}.service'
        for name in {n['pref64'] for n in value['networks'].values() if 'pref64' in n}
    ]
    if fancontrol_config.active(value):
        units.append('fancontrol.service')
    for feature, unit in (
        ('dns', 'unbound.service'),
        ('dhcp4', 'kea-dhcp4-server.service'),
        ('ntp', 'chrony.service'),
    ):
        if value['services'].get(feature, {}).get('enabled'):
            units.append(unit)
    if value['administration']['serial']['enabled']:
        units.append('lanrith-serial-idle-watchdog.service')
    if (
        any(value['services'].get(f, {}).get('enabled') for f in ('dns', 'ntp'))
        or value.get('identity', {}).get('radius', {}).get('enabled')
        or any(
            value.get('observability', {}).get(f, {}).get('enabled')
            for f in ('metrics', 'snmp', 'logs')
        )
    ):
        units.append('lanrith-services.service')
    units.extend(_routing_and_identity_units(value))
    units.extend(_translation_units(value))
    if target_facts is not None:
        units.append('lanrith-hardware-ownership.service')
    units.extend(_observability_units(value))
    if discovery.active(value):
        units += [
            'avahi-daemon.service',
            'discovery-bridge-publisher.service',
            'discovery-bridge-collector.service',
        ]
        if discovery.dns_active(value):
            units.append('discovery-bridge-dns.service')
    return sorted(set(units))


def advisory_timers(value: dict) -> list:
    """List the timers observed without making them mandatory for readiness."""
    timers = []
    if value.get('identity', {}).get('additive', {}).get('mode') in ('shadow', 'enforce'):
        timers.append('router-policy-start.timer')
    elif policy_services(value):
        timers.append('lanrith-policy-start.timer')
    observability = value.get('observability', {})
    if observability.get('ids', {}).get('enabled'):
        timers.append('lanrith-ids-rotate.timer')
    if observability.get('metrics', {}).get('enabled'):
        timers.append('lanrith-router-metrics.timer')
        if value.get('identity', {}).get('policy', {}).get('enabled'):
            timers.append('lanrith-directory-health.timer')
    if observability.get('logs', {}).get('enabled'):
        timers.append('lanrith-telemetry-heartbeat.timer')
    return sorted(timers)


def enabled_units(value: dict, required: Iterable[str]) -> list[str]:
    """Include optional daemons and timers in activation and monitoring."""
    units = set(required) | set(advisory_timers(value))
    if 'pppoe' in value['uplink']:
        units.add(pppoe.UNIT)
    return sorted(units)


def _uplink_routes(wan: dict, *, required: bool) -> list[dict]:
    routes = []
    for family in (4, 6):
        destination = '0.0.0.0/0' if family == intent.IPV4 else '::/0'
        gateway = next(
            (g for g in wan.get('gateways', []) if ipaddress.ip_address(g).version == family), None
        )
        mode = wan.get(f'ipv{family}', 'dhcp' if family == intent.IPV4 else 'ra')
        if 'pppoe' in wan and family == intent.IPV4 and mode != 'disabled':
            routes.append({'to': destination})
        elif gateway:
            routes.append({'to': destination, 'via': gateway})
        elif required and (mode in ('dhcp', 'ipcp', 'ra') or ('pppoe' in wan and mode == 'static')):
            routes.append({'to': destination})
    return routes


def network_requirements(value: dict) -> list:
    """Derive the interfaces and address families required for readiness."""
    interfaces = []
    for key, lan in value['networks'].items():
        addresses = intent.gateway_addresses(lan)
        item = {'name': lan['name'], 'addresses': addresses}
        if not networkd.requires_carrier(lan):
            item['carrier_optional'] = True
        if 'namespace' in lan:
            item['namespace'] = lan['namespace']
        routes = [
            str(p)
            for route in value.get('routing', {}).get('static_routes', [])
            if route['network'] == key
            for p in selectors.prefixes(value, route['to'])
        ]
        if routes:
            item['routes'] = [{'to': prefix} for prefix in routes]
        interfaces.append(item)
    wan = value['uplink']
    required = wan.get('required_for_online', False)
    if required or wan.get('addresses'):
        item = {
            'name': wan_config.links(value).logical,
            'addresses': wan.get('addresses', []),
        }
        if required:
            item['routable_families'] = [
                int(family[-1]) for family in networkd.required_addresses(wan)
            ]
        else:
            item['optional'] = True
        item['routes'] = _uplink_routes(wan, required=required)
        interfaces.append(item)
    return interfaces


def dns_requirements(value: dict) -> dict:
    """Derive the DNS checks needed for the configured resolver."""
    resolver = intent.service_addresses(value, 'dns')
    needs_ntp_dns = False
    if value['services']['ntp']['enabled']:
        for server in upstreams.ntp_upstreams(value):
            try:
                ipaddress.ip_address(server['address'])
            except ValueError:
                needs_ntp_dns = True
                break
    dns = {'listeners': resolver, 'ntp_client': needs_ntp_dns}
    if not authoritative.active(value):
        blocked = {
            name.lower().rstrip('.') for name in value['services']['dns'].get('blocked_domains', [])
        }
        dns['queries'] = [
            ['localhost.', 'A', 'NXDOMAIN' if 'localhost' in blocked else ['127.0.0.1']]
        ]
        return dns
    settings = authoritative.settings(value)
    records = authoritative.zone_records(value)
    # Ordinary seed records in a persistent zone belong to its operator. Limit
    # boot work to zone loading, declared service endpoints and signed transitions.
    expected = {(zone + '.', 'SOA'): 'present' for zone in settings['zones']}
    for name, rrsets in authoritative.service_records(value).items():
        for kind, answer in rrsets.items():
            expected[(name + '.' + settings['primary_zone'] + '.', kind)] = [answer]
    changes = authoritative_migration.managed_rrsets(settings['zones'], records)
    for transitions in changes.values():
        for record in transitions:
            expected[(record['name'], record['type'])] = record['desired']
    queries = [[name, kind, data] for (name, kind), data in sorted(expected.items())]
    source, target = authoritative.resolver_path(value)
    dns.update(authority=target, source=source, queries=queries)
    return dns


def health(
    value: dict,
    *,
    target_facts: dict | None = None,
    integrations: Iterable[str] = (),
    access_backend: str = 'tun',
) -> dict:
    """Build the device health plan for the configuration and target hardware."""
    require(access_backend in ('legacy', 'tun'), 'Unknown boot health translation backend.')
    probes = []
    if value.get('translation', {}).get('nat46', {}).get('enabled'):
        probes.append('nat46')
    if value.get('translation', {}).get('nat64', {}).get('enabled'):
        probes += ['nat64', 'nat64-internal']
    if target_facts is not None:
        probes.append('ownership')
    plan = {
        'schema': 2,
        'units': required_units(value, target_facts=target_facts, integrations=integrations),
        'interfaces': network_requirements(value),
        'probes': probes,
    }
    if access_backend == 'tun':
        plan['native_translation'] = True
    if value['services']['dns']['enabled']:
        plan['dns'] = dns_requirements(value)
    return plan


def render(value: dict, *, target_facts: dict | None = None, access_backend: str = 'tun') -> dict:
    """Serialize the device health plan into its installed manifest."""
    admin = value['administration']
    return {
        'usr/share/lanrith/health.json': canonical(
            health(value, target_facts=target_facts, access_backend=access_backend)
        ).decode(),
        'usr/share/lanrith/administration.json': canonical(
            {
                'schema': 1,
                **{
                    k: admin[k]
                    for k in (
                        'username',
                        'host_key_state',
                        'host_key_rotation',
                        'serial',
                        'root_access',
                        'host_key_pin',
                    )
                    if k in admin
                },
            }
        ).decode(),
        'usr/share/lanrith/hardware.json': canonical(hardware_config.manifest(value)).decode(),
    }
