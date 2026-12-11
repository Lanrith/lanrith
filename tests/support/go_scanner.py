"""Complete govulncheck protocol fixtures, including reachable and inventory-only findings."""

from lanrith.contracts.release.release import canonical


def output(
    *, mode: str = 'source', findings: tuple = (), advisories: tuple = (), compiler: str = '1.27.4'
) -> bytes:
    """Bind synthetic scanner findings to a fixed compiler and nested-module inventory."""
    records = [
        {
            'config': {
                'scanner_name': 'govulncheck',
                'scanner_version': 'v1.9.0',
                'scan_mode': mode,
                'scan_level': 'symbol',
                'db': 'https://vuln.go.dev',
            }
        },
        {
            'SBOM': {
                'go_version': 'go' + compiler,
                'modules': [
                    {'path': 'example.org/a', 'version': 'v1.2.0'},
                    {'path': 'example.org/a/nested', 'version': 'v1.3.0'},
                ],
            }
        },
        *({'osv': value} for value in advisories),
        *({'finding': value} for value in findings),
    ]
    return b'\n'.join(canonical(record) for record in records)
