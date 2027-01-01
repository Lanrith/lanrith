"""Describe installed packages and the locked dependencies of custom components."""

import hashlib
from urllib.parse import quote

from lanrith.build.packages import policy_cargo
from lanrith.contracts.release.release import canonical, require


def go_modules(metadata: dict) -> list:
    """Extract Go module identities and their replacements from binary metadata."""
    require(
        isinstance(metadata, dict)
        and metadata.get('GoVersion', '').startswith('go')
        and isinstance(metadata.get('Deps'), list),
        'Go binary dependency metadata is incomplete.',
    )
    result = [{'module': 'stdlib', 'version': metadata['GoVersion'].removeprefix('go')}]
    for dependency in metadata['Deps']:
        actual = dependency.get('Replace', dependency)
        require(
            isinstance(actual.get('Path'), str)
            and actual['Path']
            and isinstance(actual.get('Version'), str)
            and actual['Version']
            and not actual['Version'].startswith('('),
            'Go dependency has no immutable version.',
        )
        result.append({'module': actual['Path'], 'version': actual['Version']})
    return result


class _PackageGraph:
    def __init__(self) -> None:
        self.packages = {}
        self.relationships = set()

    def add(
        self,
        ecosystem: str,
        name: str,
        selected: str,
        *,
        license_name: str = 'NOASSERTION',
        description: str | None = None,
    ) -> str:
        require(
            all(isinstance(item, str) and item for item in (ecosystem, name, selected)),
            'SBOM dependency identity is incomplete.',
        )
        identity = (ecosystem, name, selected)
        identifier = 'SPDXRef-' + hashlib.sha256(canonical(identity)).hexdigest()[:32]
        if identity not in self.packages:
            purl = {
                'Go': 'golang',
                'npm': 'npm',
                'crates.io': 'cargo',
                'Maven': 'maven',
                'Debian': 'deb/debian',
            }.get(ecosystem)
            record = {
                'SPDXID': identifier,
                'name': name,
                'versionInfo': selected,
                'downloadLocation': 'NOASSERTION',
                'filesAnalyzed': False,
                'licenseConcluded': 'NOASSERTION',
                'licenseDeclared': license_name or 'NOASSERTION',
                'copyrightText': 'NOASSERTION',
            }
            if description:
                record['comment'] = description
            if purl:
                path = name.replace(':', '/') if ecosystem == 'Maven' else name
                record['externalRefs'] = [
                    {
                        'referenceCategory': 'PACKAGE-MANAGER',
                        'referenceType': 'purl',
                        'referenceLocator': 'pkg:'
                        + purl
                        + '/'
                        + quote(path, safe='/')
                        + '@'
                        + quote(selected, safe=''),
                    }
                ]
            self.packages[identity] = record
        return identifier

    def depends(self, parent: str, ecosystem: str, name: str, selected: str, **options: str) -> str:
        child = self.add(ecosystem, name, selected, **options)
        if parent != child:
            self.relationships.add((parent, 'DEPENDS_ON', child))
        return child

    def go_binaries(self, parent: str, graphs: dict) -> None:
        for modules in graphs.values():
            require(modules, 'A custom binary has no dependency inventory.')
            for module in modules:
                self.depends(parent, 'Go', module['module'], module['version'])

    def alloy(self, parent: str, report: dict) -> None:
        for module in report['modules']:
            self.depends(parent, 'Go', module['module'], module['version'])
        if 'toolchains' in report:
            self.depends(parent, 'Go', 'stdlib', report['toolchains']['go'])
            self.depends(parent, 'Build tool', 'Node.js', report['toolchains']['node'])
        beyla = self.depends(
            parent, 'Git', 'https://github.com/grafana/beyla', report['beyla']['commit']
        )
        self.depends(
            beyla,
            'Git',
            'https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation',
            report['beyla']['obi_commit'],
        )
        for module in report['beyla']['modules']:
            self.depends(beyla, 'Go', module['module'], module['version'])
        for module in report['npm_modules']:
            self.depends(
                parent,
                'npm',
                module['name'],
                module['version'],
                license_name=module.get('license'),
                description='UI build dependency'
                if module.get('development', False)
                else 'UI dependency',
            )
        for query in report['java_agent']['queries']:
            self.depends(beyla, 'Maven', query['package']['name'], query['version'])

    def component(self, component: str, parent: str, report: dict, required: set) -> None:
        if (
            component in policy_cargo.COMMANDS
            and report.get('distribution') == policy_cargo.DISTRIBUTION
        ):
            self.policy(parent, report)
            return
        graphs = report.get('go_modules', {})
        if component in required - {'alloy', 'pam-rssh'}:
            require(graphs, 'A required custom component has no Go dependency inventory.')
        self.go_binaries(parent, graphs)
        if component == 'alloy':
            self.alloy(parent, report)
        if component == 'pam-rssh':
            self.cargo(parent, report)

    def policy(self, parent: str, report: dict) -> None:
        require(
            report['crates'] and len(report['crates']) == len(report['queries']),
            'Missing Rust policy dependencies.',
        )
        self.depends(parent, 'Build tool', 'rustc', report['rustc'])
        for crate in report['crates']:
            name, version = crate['name'], crate['version']
            self.depends(parent, 'crates.io', name, version, license_name=crate['license'])
            record = self.packages['crates.io', name, version]
            record['licenseDeclared'] = crate['license']
            record['checksums'] = [{'algorithm': 'SHA256', 'checksumValue': crate['sha256']}]

    def cargo(self, parent: str, report: dict) -> None:
        for query in report['queries']:
            if 'package' in query:
                self.depends(
                    parent,
                    query['package']['ecosystem'],
                    query['package']['name'],
                    query['version'],
                )
            else:
                self.depends(parent, 'Git', 'Locked Cargo Git source', query['commit'])


def document(inventory: dict, custom: dict, version: str, digest: str, stamp: str) -> dict:
    """Generate the release SBOM from the package inventory and custom build records."""
    graph = _PackageGraph()
    identities = {}

    for package in inventory['packages']:
        identities[package['name']] = graph.add('Debian', package['name'], package['version'])
    components = custom['components']
    required = {
        'alloy',
        'node-exporter',
        'pam-rssh',
        'discovery-bridge',
        'router-policy-reader',
        'router-policy-helper',
        'router-policy-collector',
    }
    if 'prometheus-chrony-exporter' in identities:
        required.add('chrony-exporter')
    require(required <= components.keys(), 'Custom dependency SBOM coverage is incomplete.')
    for component, report in sorted(components.items()):
        package_name = (
            'prometheus-' + component
            if component in ('node-exporter', 'chrony-exporter')
            else component
        )
        parent = identities.get(package_name)
        if parent is None:
            # PAM is installed as a reviewed file rather than a Debian package.
            if component != 'pam-rssh':
                continue
            parent = graph.add('Git', 'https://github.com/z4yx/pam_rssh', report['source_commit'])
        graph.component(component, parent, report, required)
    for identifier in identities.values():
        graph.relationships.add(('SPDXRef-DOCUMENT', 'DESCRIBES', identifier))
    identity = hashlib.sha256(
        canonical({'inventory': digest, 'custom': custom, 'version': version, 'created': stamp})
    ).hexdigest()
    return {
        'spdxVersion': 'SPDX-2.3',
        'dataLicense': 'CC0-1.0',
        'SPDXID': 'SPDXRef-DOCUMENT',
        'name': 'Lanrith ' + version,
        'documentNamespace': 'https://github.com/Lanrith/lanrith/sbom/' + identity,
        'creationInfo': {'creators': ['Tool: Lanrith'], 'created': stamp.replace('+00:00', 'Z')},
        'packages': sorted(graph.packages.values(), key=lambda item: item['SPDXID']),
        'relationships': [
            {'spdxElementId': parent, 'relationshipType': relation, 'relatedSpdxElement': child}
            for parent, relation, child in sorted(graph.relationships)
        ],
    }
