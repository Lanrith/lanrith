"""Check imports at the boundaries between compiler, build, and device code."""

import ast
import sys
from importlib.util import resolve_name
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAYERS = {
    'build': {'build', 'compiler', 'contracts', 'runtime'},
    'compiler': {'compiler', 'contracts'},
    'runtime': {'runtime', 'contracts'},
    'contracts': {'contracts'},
}


def dependencies(node: ast.AST, package: str) -> tuple[str, ...]:
    """Resolve module imports, including relative and dormant imports."""
    if isinstance(node, ast.Import):
        return tuple(alias.name for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        module = '.' * node.level + (node.module or '')
        module = resolve_name(module, package) if node.level else module
        return tuple(f'{module}.{alias.name}' for alias in node.names)
    return ()


def violations(root: Path) -> list[str]:
    """Return import edges that cross an execution boundary."""
    issues = []
    for path in sorted((root / 'lanrith').rglob('*.py')):
        relative = path.relative_to(root)
        layer = relative.parts[1]
        package = '.'.join(relative.parts[:-1])
        for node in ast.walk(ast.parse(path.read_bytes(), filename=str(path))):
            for dependency in dependencies(node, package):
                first, _, rest = dependency.partition('.')
                allowed = (
                    (
                        rest.partition('.')[0] in LAYERS.get(layer, LAYERS['build'])
                        or (package == 'lanrith' and rest == 'cli.main')
                    )
                    if first == 'lanrith'
                    else first in sys.stdlib_module_names
                    or (first == 'yaml' and layer not in {'contracts', 'runtime'})
                )
                if not allowed:
                    issues.append(f'{relative}:{node.lineno} imports {dependency}')
    return issues


def main() -> int:
    """Print each invalid import and fail if one is present."""
    issues = violations(ROOT)
    if issues:
        sys.stderr.write('\n'.join(issues) + '\n')
    return int(bool(issues))


if __name__ == '__main__':
    raise SystemExit(main())
