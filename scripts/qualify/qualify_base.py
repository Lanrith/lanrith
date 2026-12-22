#!/usr/bin/env python3
"""Bind successful native evidence and the reviewed build-platform assessment."""

import argparse
import datetime as dt
import json
import os
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build.qualification import dns_qualification, firewall_qualification, ids_qualification
from lanrith.build.qualification.assessment import (
    validate_platform,
)
from lanrith.contracts.release.release import (
    ReleaseError,
    canonical,
    document,
    file_record,
    read,
    require,
    unique,
)

FACTORY_PARTITIONS = 4
EXPANDED_PARTITIONS = 8
LOG_QUEUE_CAPACITY_BYTES = 67_108_864
EXPECTED_HEARTBEAT_RECEIPTS = 2
MIN_LOCAL_LOG_FILES = 2
MAX_LOCAL_LOG_FILES = 3


CHECKS = {
    'tpm2-ab': {
        'factory-install-readback',
        'native-seed-refresh-and-private-write-window',
        'shared-update-from-two-baselines',
        'protected-single-file-upgrade',
        'skipped-release-automatic-fallback',
        'accepted-boot-readiness',
        'secure-boot',
        'dm-verity',
        'tpm2-state-encryption',
        'recovery-enrollment',
        'ssh-pam-administration',
        'automatic-boot-observation',
        'networkd-preserves-foreign-routes-and-nexthops',
        'optional-services-inactive',
        'one-shot-upgrade',
        'fallback-protection',
        'unaccepted-reboot-fallback',
        'explicit-acceptance',
        'replay-rejection',
        'tamper-rejection',
        'interrupted-staging',
        'failed-health-fallback',
        'populated-state-upgrade-and-rollback',
        'firewall-listener-failure-boundary',
        'unprivileged-control-boundary',
    },
    'tpm2-provisioning-failure': {'initrd-provisioning-failure-boundary'},
    'manual-encryption': {
        'protected-installer-unlock',
        'accepted-boot-readiness',
        'secure-boot',
        'dm-verity',
        'manual-state-encryption',
        'recovery-enrollment',
        'ssh-pam-administration',
        'automatic-boot-observation',
        'networkd-preserves-foreign-routes-and-nexthops',
        'persistent-state-reboot',
        'optional-services-inactive',
        'unprivileged-control-boundary',
    },
    'rootless-administration': {
        'secure-boot',
        'dm-verity',
        'tpm2-state-encryption',
        'recovery-enrollment',
        'automatic-boot-observation',
        'unprivileged-ssh-administration',
        'root-login-absent',
        'elevation-tools-absent',
        'privileged-file-paths-absent',
        'source-configuration-absent',
        'unprivileged-upload-staging',
    },
}
LOG_CHECKS = {
    'field-only-queue-and-receiver',
    'permanent-auth-rejection-and-recovery',
    'receiver-observed-exporter-source',
    'generated-graph-readiness',
    'exited-exporter-not-ready',
    'real-journal-ingestion',
    'own-journal-exclusion',
    'redaction-before-queue',
    'authenticated-verified-https',
    'unauthenticated-verified-https',
    'collector-outage',
    'bounded-nonblocking-overflow',
    'persistent-queue-crash-restart',
    'collector-return-delivery',
    'private-state-directory-boundary',
    'exporter-loss-observations',
    'local-metadata-body-withheld',
    'local-reader-and-credential-boundary',
    'local-bounded-rotation',
    'local-filesystem-failure-independent-delivery',
    'local-producer-restart-identity',
}
DIRECTORY_CHECKS = {
    'ldaps-ipv4-ipv6',
    'starttls-ipv4-ipv6',
    'hostname-and-authority-validation',
    'expired-certificate-rejection',
    'no-plaintext-fallback-or-bind',
    'bounded-slow-peer',
    'reader-and-observer-exact-egress',
    'managed-source-return',
    'other-identities-destination-port-source-interface-denied',
    'independent-observer-identity',
    'private-fresh-observation',
    'installed-trust-overlap-and-rotation',
    'disabled-components-remove-paths',
    'radius-exact-group-vlans-and-wired-fallback',
}
DIRECTORY_IMPLEMENTATION = {
    'lanrith/compiler/directory/directory_config.py',
    'lanrith/runtime/directory/directory_runtime.py',
    'lanrith/runtime/directory/placement.py',
    'tests/native/radius/placement_native.py',
    'tests/native/radius/freeradius_native.py',
    'tests/native/policy/policy_service_graph_native.py',
    'lanrith/runtime/metrics/query.py',
    'lanrith/compiler/firewall/firewall.py',
    'lanrith/compiler/firewall/sets.py',
    'lanrith/contracts/release/release.py',
    'lanrith/build/release/signing.py',
    'lanrith/compiler/metrics/metrics.py',
    'lanrith/runtime/metrics/router_metrics_runtime.py',
    'lanrith/runtime/observations/log_health.py',
    'lanrith/runtime/observations/directory_health.py',
    'lanrith/runtime/observations/ids_health.py',
    'lanrith/compiler/network/selectors.py',
    'lanrith/compiler/routing/routing.py',
    'lanrith/compiler/dns/records.py',
    'lanrith/compiler/dns/resolver.py',
    'lanrith/compiler/dns/authoritative.py',
    'lanrith/compiler/radius/radius.py',
    'lanrith/compiler/radius/placement.py',
    'lanrith/compiler/policy/policy_agent.py',
    'lanrith/compiler/discovery/discovery.py',
    'lanrith/compiler/credentials/bindings.py',
    'lanrith/compiler/ids/ids.py',
    'lanrith/compiler/logs/logs.py',
    'lanrith/compiler/extensions/extension_observations.py',
    'lanrith/compiler/snmp/snmp.py',
    'lanrith/compiler/validation.py',
    'lanrith/compiler/ntp/upstreams.py',
    'lanrith/contracts/directory/directory_settings.py',
    'lanrith/compiler/hardware/declaration.py',
    'lanrith/compiler/network/declaration.py',
    'lanrith/compiler/network/uplink.py',
    'lanrith/compiler/network/pppoe.py',
    'lanrith/compiler/network/live.py',
    'lanrith/contracts/network/wan.py',
    'lanrith/runtime/network/wan_runtime.py',
    'lanrith/compiler/host_access/__init__.py',
    'lanrith/compiler/host_access/administration.py',
    'lanrith/compiler/render.py',
    'lanrith/compiler/loader.py',
    'lanrith/compiler/dns/dns64.py',
    'lanrith/build/assembly.py',
    'lanrith/build/executables.py',
    'lanrith/build/runtime_files.py',
    'lanrith/build/runtime_boundary.py',
    'lanrith/build/root_access.py',
    'lanrith/compiler/runtime_plan.py',
    'tests/unit/runtime/directory/test_directory.py',
    'tests/support/checks.py',
    'tests/support/directory/declarations.py',
    'tests/unit/compiler/radius/test_radius.py',
    'tests/support/radius/declarations.py',
    'tests/unit/compiler/policy/test_policy_agent.py',
    'tests/support/policy/policy_agent.py',
    'tests/unit/compiler/test_intent.py',
    'tests/support/network/intent.py',
}
CREDENTIAL_CHECKS = {
    'basic-router-no-credential-requirement',
    'dns-authority-without-writer-credentials',
    'radius-proxy-without-directory-credentials',
    'radius-native-cold-start-restart-and-readonly-fragments',
    'all-radius-nas-clients-reach-authenticated-proxy',
    'radius-readonly-image-config',
    'radius-slot-rotation-and-nested-credentials',
    'dns64-native-sandbox-cold-start-restart',
    'enabled-log-without-authentication',
    'generated-log-credential-binding',
    'image-set-rotation-and-fallback-selection',
    'fresh-log-peer-authentication-through-retirement',
    'missing-and-malformed-input-fast-failure',
    'private-image-inputs-validated-before-boot',
    'optional-credential-current-boot-commit',
    'native-loadcredential-unprivileged-reader',
    'nine-native-credentials-at-first-start',
    'no-secret-in-journal',
    'no-upload-or-mutable-credential-store',
    'operator-and-unrelated-user-read-denial',
    'pid1-named-user-acl-and-owning-group-denial',
    'required-and-optional-extension-image-credentials',
    'snmp-image-input-with-separate-engine-state',
    'snmp-fresh-engine-directory-before-sandbox',
}
CREDENTIAL_IMPLEMENTATION = {
    'lanrith/compiler/dns/authoritative.py',
    'lanrith/compiler/credentials/bindings.py',
    'lanrith/build/assembly.py',
    'lanrith/build/executables.py',
    'lanrith/build/runtime_files.py',
    'lanrith/build/runtime_boundary.py',
    'lanrith/build/root_access.py',
    'lanrith/compiler/hardware/declaration.py',
    'lanrith/compiler/network/declaration.py',
    'lanrith/compiler/network/uplink.py',
    'lanrith/compiler/network/pppoe.py',
    'lanrith/compiler/network/live.py',
    'lanrith/contracts/network/wan.py',
    'lanrith/runtime/network/wan_runtime.py',
    'lanrith/compiler/host_access/__init__.py',
    'lanrith/compiler/host_access/administration.py',
    'lanrith/compiler/render.py',
    'lanrith/compiler/loader.py',
    'lanrith/compiler/dns/dns64.py',
    'lanrith/compiler/credentials/credential_config.py',
    'lanrith/build/credential_image.py',
    'lanrith/compiler/credentials/sources.py',
    'lanrith/contracts/credentials/credential_values.py',
    'lanrith/compiler/credentials/units.py',
    'lanrith/compiler/extensions/extension_credential_config.py',
    'lanrith/contracts/credentials/extension_credential_values.py',
    'lanrith/compiler/extensions/extension_observations.py',
    'lanrith/build/extension_observations.py',
    'lanrith/build/extensions.py',
    'lanrith/contracts/release/archive.py',
    'lanrith/runtime/factory/payload.py',
    'lanrith/runtime/update/upgrade.py',
    'lanrith/runtime/update/image_operation.py',
    'lanrith/compiler/network/selectors.py',
    'lanrith/compiler/routing/routing.py',
    'lanrith/compiler/dns/records.py',
    'lanrith/compiler/dns/resolver.py',
    'lanrith/compiler/directory/directory_config.py',
    'lanrith/compiler/discovery/discovery.py',
    'lanrith/compiler/ids/ids.py',
    'lanrith/compiler/metrics/metrics.py',
    'lanrith/compiler/validation.py',
    'lanrith/compiler/ntp/upstreams.py',
    'lanrith/contracts/directory/directory_settings.py',
    'lanrith/build/local.py',
    'lanrith/compiler/logs/logs.py',
    'lanrith/runtime/logs/logs_runtime.py',
    'lanrith/runtime/observations/log_health.py',
    'lanrith/compiler/policy/policy_agent.py',
    'lanrith/runtime/policy/policy_runtime.py',
    'lanrith/runtime/records.py',
    'lanrith/compiler/radius/radius.py',
    'lanrith/runtime/update/operations.py',
    'lanrith/runtime/update/slot_state.py',
    'lanrith/runtime/update/update.py',
    'lanrith/compiler/runtime_plan.py',
    'lanrith/compiler/snmp/snmp.py',
    'lanrith/compiler/radius/native.py',
    'lanrith/build/finalize_image.py',
    'lanrith/contracts/snmp/credentials.py',
    'scripts/build/assemble_offline.py',
    'scripts/build/consumer.py',
    'lanrith/build/qualification/receipts.py',
    'scripts/qualify/credentials/qualify_credentials.py',
    'tests/native/extensions/extension_credentials_native.py',
    'tests/unit/compiler/dns/test_authoritative.py',
    'tests/support/dns/authoritative.py',
    'tests/unit/compiler/credentials/test_credential_catalog.py',
    'tests/support/credentials/catalog.py',
    'tests/unit/build/test_credential_image.py',
    'tests/support/checks.py',
    'tests/support/credentials/credential_image.py',
    'tests/unit/compiler/test_intent.py',
    'tests/support/network/intent.py',
    'tests/unit/build/test_local.py',
    'tests/unit/compiler/logs/test_logs.py',
    'tests/support/logs/declarations.py',
    'tests/unit/runtime/logs/test_logs_runtime.py',
    'tests/unit/compiler/radius/test_radius.py',
    'tests/support/radius/declarations.py',
    'tests/support/radius/radius_proxy_fixture.py',
    'tests/unit/compiler/routing/test_routing.py',
    'tests/support/routing/declarations.py',
    'tests/unit/runtime/credentials/test_systemd_credential.py',
}


def value(path: Path) -> dict:
    """Read a bounded qualification document while rejecting duplicate JSON keys."""
    return json.loads(read(path, 4 * 1024 * 1024), object_pairs_hook=unique)


def publish(path: Path, data: bytes) -> None:
    """Publish evidence bytes by replacing the destination with a completed temporary file."""
    # Container-created evidence can be root-owned and read-only to this job.
    # Replace it inside the job-owned output directory without changing ownership
    # or making the original evidence writable.
    descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        Path(temporary).replace(path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def combine_vm_profiles(directory: Path, project: Path) -> None:
    """Join same-run profile reports after verifying each image, probe and timestamp."""
    now = dt.datetime.now(dt.UTC)
    expected = {
        'schema': 1,
        'test': 'x86-64-uefi-factory-ab',
        'result': 'pass',
        'filesystem_sha256': file_record(directory / 'lanrith-base.tar.gz')['sha256'],
        'initrd_sha256': file_record(directory / 'lanrith-initrd-base.tar.gz')['sha256'],
        'source_sha256': file_record(project / 'tests/vm/platform/vm.py')['sha256'],
        'readiness_sha256': file_record(project / 'tests/vm/platform/readiness.py')['sha256'],
    }
    profiles = []
    combined = dict(expected)
    stamps = []
    for name in ('consoles', 'tpm2', 'tpm2-provisioning-failure', 'manual', 'rootless'):
        record = value(directory / f'vm-{name}.json')
        require(
            all(record.get(key) == val for key, val in expected.items()),
            'VM shard has different inputs or failed.',
        )
        stamp = dt.datetime.fromisoformat(record['assessed_at'])
        require(
            stamp.tzinfo and dt.timedelta(0) <= now - stamp <= dt.timedelta(hours=6),
            'VM shard is stale.',
        )
        stamps.append(stamp)
        if name == 'consoles':
            combined['factory_consoles'] = record['factory_consoles']
        else:
            (profile,) = record['profiles']
            require(
                profile['profile']
                == {
                    'tpm2': 'tpm2-ab',
                    'tpm2-provisioning-failure': 'tpm2-provisioning-failure',
                    'manual': 'manual-encryption',
                    'rootless': 'rootless-administration',
                }[name],
                'Unexpected VM shard profile.',
            )
            profiles.append(profile)
    combined.update(profiles=profiles, assessed_at=min(stamps).isoformat())
    publish(directory / 'native-qualification.json', canonical(combined))


def _check_native(directory: Path, project: Path, now: dt.datetime) -> None:
    native = value(directory / 'native-qualification.json')
    require(
        native.get('schema') == 1
        and native.get('result') == 'pass'
        and native.get('test') == 'x86-64-uefi-factory-ab',
        'Native UEFI qualification did not pass.',
    )
    for field, name in (
        ('filesystem_sha256', 'lanrith-base.tar.gz'),
        ('initrd_sha256', 'lanrith-initrd-base.tar.gz'),
    ):
        require(
            native.get(field) == file_record(directory / name)['sha256'],
            'Native qualification describes a different filesystem.',
        )
    require(
        native.get('source_sha256') == file_record(project / 'tests/vm/platform/vm.py')['sha256']
        and native.get('readiness_sha256')
        == file_record(project / 'tests/vm/platform/readiness.py')['sha256'],
        'Native qualification used a different test implementation.',
    )
    consoles = native.get('factory_consoles')
    require(
        isinstance(consoles, dict)
        and consoles.get('implementation_sha256')
        == file_record(project / 'lanrith/runtime/factory/factory_console.py')['sha256']
        and consoles.get('wizard_sha256')
        == file_record(project / 'lanrith/runtime/factory/wizard.py')['sha256']
        and consoles.get('payload_sha256')
        == file_record(project / 'lanrith/runtime/factory/payload.py')['sha256']
        and consoles.get('test_sha256')
        == file_record(project / 'tests/vm/recovery/qualify_factory_consoles_vm.py')['sha256']
        and consoles.get('profiles')
        == [
            {
                'owner': owner,
                'result': 'pass',
                'choices_visible_on_monitor_and_serial': True,
                'private_output_on_selected_console_only': True,
            }
            for owner in ('serial', 'monitor')
        ],
        'Native qualification lacks matching monitor and serial provisioning checks.',
    )
    stamp = dt.datetime.fromisoformat(native['assessed_at'])
    require(
        stamp.tzinfo is not None and dt.timedelta(0) <= now - stamp <= dt.timedelta(hours=6),
        'Native qualification is stale or future-dated.',
    )
    profiles = native.get('profiles')
    require(
        isinstance(profiles, list)
        and len(profiles) == len(CHECKS)
        and {item.get('profile') for item in profiles} == set(CHECKS)
        and all(
            item.get('result') == 'pass'
            and isinstance(item.get('checks'), list)
            and set(item['checks']) == CHECKS[item['profile']]
            and (
                item['profile'] != 'tpm2-ab'
                or re.fullmatch(r'[a-f0-9]{64}', item.get('shared_update_sha256', ''))
            )
            for item in profiles
        ),
        'Native qualification has incomplete profile or failure-path coverage.',
    )


def _check_logs(directory: Path, project: Path, now: dt.datetime) -> None:
    logs = value(directory / 'logs-qualification.json')
    custom = value(directory / 'custom-security.json')
    require(
        logs.get('schema') == 1
        and logs.get('result') == 'pass'
        and logs.get('test') == 'offline-journal-https-outage'
        and set(logs.get('checks', [])) == LOG_CHECKS
        and logs.get('source_sha256')
        == file_record(project / 'tests/native/logs/logs_native.py')['sha256']
        and logs.get('alloy_sha256')
        == custom.get('components', {}).get('alloy', {}).get('binary_sha256')
        and logs.get('queue_capacity_bytes') == LOG_QUEUE_CAPACITY_BYTES
        and logs.get('overflow_records', 0) > 0
        and 0 < logs.get('queue_physical_bytes', 0) <= 160 * 1024 * 1024
        and logs.get('delivered_batches', 0) > 0
        and logs.get('fresh_heartbeat_receipts') == EXPECTED_HEARTBEAT_RECEIPTS
        and type(logs.get('auth_rejection_failed_records')) is int
        and logs['auth_rejection_failed_records'] > 0
        and all(
            type(logs.get(field)) is int
            for field in ('local_output_bytes', 'local_output_files', 'local_failed_records')
        )
        and 0 < logs.get('local_output_bytes', 0) <= 3 * 1024 * 1024
        and MIN_LOCAL_LOG_FILES <= logs.get('local_output_files', 0) <= MAX_LOCAL_LOG_FILES
        and logs.get('local_failed_records', 0) > 0,
        'Native journal delivery qualification is incomplete or describes another exporter.',
    )
    stamp = dt.datetime.fromisoformat(logs['assessed_at'])
    require(
        stamp.tzinfo is not None and dt.timedelta(0) <= now - stamp <= dt.timedelta(hours=6),
        'Native journal delivery qualification is stale or future-dated.',
    )
    implementation = logs.get('implementation_sha256', {})
    require(
        set(implementation)
        == {
            'tests/support/checks.py',
            'lanrith/compiler/logs/logs.py',
            'lanrith/runtime/logs/logs_runtime.py',
            'lanrith/runtime/observations/log_health.py',
            'lanrith/compiler/network/service_plane.py',
            'lanrith/compiler/network/uplink.py',
            'lanrith/compiler/network/pppoe.py',
            'lanrith/compiler/network/live.py',
            'lanrith/contracts/network/wan.py',
            'lanrith/runtime/network/wan_runtime.py',
            'lanrith/compiler/dns/resolver.py',
            'lanrith/compiler/ntp/chrony.py',
            'lanrith/compiler/extensions/extension_observations.py',
            'lanrith/build/extension_observations.py',
            'lanrith/runtime/observations/dns_metadata.py',
        }
        and all(
            file_record(project / name)['sha256'] == expected
            for name, expected in implementation.items()
        ),
        'Log delivery implementation changed after native qualification.',
    )


def _check_directory(directory: Path, project: Path, now: dt.datetime) -> None:
    directory_tls = value(directory / 'directory-qualification.json')
    require(
        directory_tls.get('schema') == 1
        and directory_tls.get('result') == 'pass'
        and directory_tls.get('test') == 'offline-directory-tls-egress'
        and set(directory_tls.get('checks', [])) == DIRECTORY_CHECKS
        and directory_tls.get('external_network') is False
        and directory_tls.get('source_sha256')
        == file_record(project / 'tests/native/directory/directory_native.py')['sha256'],
        'Native directory qualification is incomplete or describes different tests.',
    )
    stamp = dt.datetime.fromisoformat(directory_tls['assessed_at'])
    require(
        stamp.tzinfo is not None and dt.timedelta(0) <= now - stamp <= dt.timedelta(hours=6),
        'Native directory qualification is stale or future-dated.',
    )
    implementation = directory_tls.get('implementation_sha256', {})
    require(
        set(implementation) == DIRECTORY_IMPLEMENTATION
        and all(
            file_record(project / name)['sha256'] == expected
            for name, expected in implementation.items()
        ),
        'Directory implementation changed after native qualification.',
    )


def _check_credentials(directory: Path, project: Path, now: dt.datetime) -> None:
    credentials = value(directory / 'credential-qualification.json')
    require(
        type(credentials.get('schema')) is int
        and credentials['schema'] == 1
        and credentials.get('result') == 'pass'
        and credentials.get('test') == 'offline-systemd-credential-provisioning'
        and isinstance(credentials.get('checks'), list)
        and all(isinstance(check, str) for check in credentials['checks'])
        and set(credentials['checks']) == CREDENTIAL_CHECKS
        and credentials.get('external_network') is False
        and credentials.get('container_cleanup') == 'removed'
        and credentials.get('private_image_qualified') is False
        and isinstance(credentials.get('container_runtime'), str)
        and credentials['container_runtime'] in ('docker', 'podman')
        and isinstance(credentials.get('builder_image_sha256'), str)
        and re.fullmatch(r'[0-9a-f]{64}', credentials['builder_image_sha256'])
        and credentials.get('source_sha256')
        == file_record(project / 'tests/native/credentials/credentials_native.py')['sha256'],
        'Native credential qualification is incomplete or describes different tests.',
    )
    try:
        stamp = dt.datetime.fromisoformat(credentials['assessed_at'])
    except (KeyError, TypeError, ValueError):
        message = 'Native credential qualification timestamp is invalid.'
        raise ReleaseError(message) from None
    require(
        stamp.tzinfo is not None and dt.timedelta(0) <= now - stamp <= dt.timedelta(hours=6),
        'Native credential qualification is stale or future-dated.',
    )
    implementation = credentials.get('implementation_sha256', {})
    require(
        isinstance(implementation, dict)
        and set(implementation) == CREDENTIAL_IMPLEMENTATION
        and all(
            file_record(project / name)['sha256'] == expected
            for name, expected in implementation.items()
        ),
        'Credential implementation changed after native qualification.',
    )


def qualify(
    directory: Path, project: Path, environment: dict, *, now: dt.datetime | None = None
) -> bool:
    """Validate the platform evidence and publish the qualified release records."""
    assessment = validate_platform(project)
    now = now or dt.datetime.now(dt.UTC)
    _check_native(directory, project, now)
    storage = value(directory / 'storage-qualification.json')
    require(
        storage.get('result') == 'pass'
        and storage.get('test') == 'factory-slot-expansion'
        and storage.get('initial_partitions') == FACTORY_PARTITIONS
        and storage.get('expanded_partitions') == EXPANDED_PARTITIONS,
        'Matching-builder signed storage expansion did not pass.',
    )
    _check_logs(directory, project, now)
    _check_directory(directory, project, now)
    _check_credentials(directory, project, now)
    ids_qualification.validate(
        value(directory / 'ids-qualification.json'),
        file_record(directory / 'lanrith-base.tar.gz')['sha256'],
        project=project,
        now=now,
    )
    dns_qualification.validate(
        value(directory / 'dns-qualification.json'),
        file_record(directory / 'lanrith-base.tar.gz')['sha256'],
        project=project,
        now=now,
    )
    firewall_qualification.validate(
        value(directory / 'firewall-qualification.json'),
        file_record(directory / 'lanrith-base.tar.gz')['sha256'],
        project=project,
        now=now,
    )
    security = value(directory / 'security.json')
    require(
        security.get('production_qualified') is False
        and security.get('custom', {}).get('result') == 'pass'
        and security.get('inventory_sha256') == file_record(directory / 'inventory.json')['sha256'],
        'Base security evidence is incomplete or was already promoted.',
    )
    # A PR/local test can qualify behavior but cannot make a production claim.
    hosted_main = (
        environment.get('GITHUB_ACTIONS') == 'true'
        and environment.get('GITHUB_REPOSITORY') == 'Lanrith/lanrith'
        and environment.get('GITHUB_REF') == 'refs/heads/main'
        and environment.get('GITHUB_WORKFLOW_REF')
        == 'Lanrith/lanrith/.github/workflows/release.yml@refs/heads/main'
        and environment.get('LANRITH_REUSABLE_WORKFLOW_REPOSITORY') == 'Lanrith/lanrith'
        and environment.get('LANRITH_REUSABLE_WORKFLOW_SHA') == environment.get('GITHUB_SHA')
        and environment.get('RUNNER_ENVIRONMENT') == 'github-hosted'
    )
    if not hosted_main:
        return False
    require(
        security.get('debian_feed', {}).get('mode', 'current') == 'current',
        'Production qualification requires current Debian coverage; PR snapshots are ineligible.',
    )
    commit, run_id, attempt = (
        environment.get(name, '') for name in ('GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT')
    )
    require(
        re.fullmatch(r'[0-9a-f]{40}', commit)
        and re.fullmatch(r'[1-9][0-9]*', run_id)
        and re.fullmatch(r'[1-9][0-9]*', attempt),
        'Hosted build identity is incomplete.',
    )
    record = {
        'schema': 1,
        'result': 'pass',
        'specification': 'SLSA v1.2',
        'build_level': 3,
        'scope': [
            'x86-64-qemu-uefi-core-tpm2',
            'x86-64-qemu-uefi-core-manual-encryption',
            'x86-64-qemu-uefi-core-rootless-administration',
        ],
        'source_commit': commit,
        'workflow': 'Lanrith/lanrith/.github/workflows/build-base.yml',
        'run_id': run_id,
        'run_attempt': attempt,
        'runner_environment': 'github-hosted',
        'assessed_at': now.isoformat(),
        'assessment': assessment,
        'native_sha256': file_record(directory / 'native-qualification.json')['sha256'],
        'storage_sha256': file_record(directory / 'storage-qualification.json')['sha256'],
        'logs_sha256': file_record(directory / 'logs-qualification.json')['sha256'],
        'directory_sha256': file_record(directory / 'directory-qualification.json')['sha256'],
        'credentials_sha256': file_record(directory / 'credential-qualification.json')['sha256'],
        'ids_sha256': file_record(directory / 'ids-qualification.json')['sha256'],
        'dns_sha256': file_record(directory / 'dns-qualification.json')['sha256'],
        'firewall_sha256': file_record(directory / 'firewall-qualification.json')['sha256'],
        'filesystem_sha256': file_record(directory / 'lanrith-base.tar.gz')['sha256'],
        'initrd_sha256': file_record(directory / 'lanrith-initrd-base.tar.gz')['sha256'],
        'requires_consumer_verified_file_and_oci_provenance': True,
    }
    publish(directory / 'qualification.json', canonical(record))
    security.update(
        production_qualified=True,
        slsa_spec='1.2',
        slsa_build_level=3,
        qualification={
            'result': 'pass',
            'scope': record['scope'],
            'record_sha256': file_record(directory / 'qualification.json')['sha256'],
        },
    )
    publish(directory / 'security.json', canonical(security))
    manifest = document(read(directory / 'release.json', 65536))
    artifact = next(item for item in manifest['artifacts'] if item['role'] == 'security')
    actual = file_record(directory / artifact['name'])
    artifact.update(size=actual['size'], sha256=actual['sha256'])
    publish(directory / 'release.json', canonical(document(canonical(manifest))))
    return True


def main() -> None:
    """Combine native qualification evidence with the build platform assessment."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--combine-vm-profiles', action='store_true')
    args = parser.parse_args()
    if args.combine_vm_profiles:
        combine_vm_profiles(args.directory, Path(__file__).resolve().parents[2])
    qualified = qualify(args.directory, Path(__file__).resolve().parents[2], os.environ)
    sys.stdout.write(
        (
            str(
                'Hosted main native/SLSA qualification passed.'
                if qualified
                else 'Native qualification passed; this is not an eligible hosted main release.'
            )
        )
        + '\n'
    )


if __name__ == '__main__':
    main()
