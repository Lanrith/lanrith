"""Verify an image's Python inventory and its dormant imports."""

import ast
import sys
from collections.abc import Iterator
from importlib.util import resolve_name
from pathlib import Path

HELPERS = {'service_namespace'}
PRIVATE_INPUTS = {
    'resolved.json',
    'configuration.json',
    'hardware-facts.json',
    'translation-allocations.json',
}


def _require_image(detail: str, *, condition: bool) -> None:
    if not condition:
        raise ValueError(detail)


def _imports(source: Path, package: str, packages: set[str]) -> Iterator[str]:
    for node in ast.walk(ast.parse(source.read_bytes(), filename=str(source))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            name = '.' * node.level + (node.module or '')
            if node.level:
                try:
                    name = resolve_name(name, package)
                except ImportError as error:
                    message = 'The image runtime imports outside its package.'
                    raise ValueError(message) from error
            if name in packages:
                yield from (name + '.' + alias.name for alias in node.names)
            else:
                yield name
        elif isinstance(node, ast.Call) and ast.unparse(node.func) == 'runpy.run_module':
            _require_image(
                'A runtime configuration launcher requires a fixed module name.',
                condition=(
                    bool(node.args)
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                ),
            )
            yield node.args[0].value


def _check_image_inputs(root: Path) -> None:
    build_inputs = root / 'usr/lib/lanrith-build'
    _require_image(
        'The image contains unconsumed compiler inputs.',
        condition=(not build_inputs.exists() and not build_inputs.is_symlink()),
    )
    for relative in ('usr/bin/ruff', 'usr/bin/pytest', 'usr/bin/py.test'):
        tool = root / relative
        _require_image(
            f'The runtime configuration includes the developer tool {relative}.',
            condition=not tool.exists() and not tool.is_symlink(),
        )
    for packages in (root / 'usr/lib').glob('python*/[ds]*-packages'):
        _require_image(
            'The runtime configuration includes a private compiler or developer dependency.',
            condition=not any(
                (packages / name).exists() or (packages / name).is_symlink()
                for name in ('yaml', 'pytest', '_pytest', 'ruff')
            ),
        )
    for relative in ('usr/lib/lanrith', 'etc/lanrith', 'usr/share/lanrith'):
        files = (root / relative).rglob('*')
        _require_image(
            'The image contains source configuration input.',
            condition=(
                not any(p.suffix in ('.yaml', '.yml') or p.name in PRIVATE_INPUTS for p in files)
            ),
        )


def _inventory(library: Path, expected: set[str]) -> tuple[dict[str, Path], set[str]]:
    paths = (library.parent, library, *library.rglob('*'))
    _require_image(
        'The image has a symlink in its runtime configuration.',
        condition=(not any(path.is_symlink() for path in paths)),
    )
    sources = {p.relative_to(library).as_posix(): p for p in library.rglob('*.py')}
    modules = {p.stem: p for p in library.parent.glob('*.py')}
    _require_image(
        'The image has an incomplete runtime or unexpected compiler code.',
        condition=(set(sources) == expected and modules.keys() <= HELPERS),
    )

    packages = set()
    for relative, path in sources.items():
        name = 'lanrith.' + relative[:-3].replace('/', '.')
        if path.name == '__init__.py':
            name = name.removesuffix('.__init__')
            packages.add(name)
        modules[name] = path
    return modules, packages


def verify_runtime(root: Path, expected: set[str]) -> None:
    """Check the exact package inventory and dependencies before signing an image."""
    _check_image_inputs(root)
    library = root / 'usr/lib/lanrith'
    modules, packages = _inventory(library / 'lanrith', expected)
    # Extensionless entry points from systemd, PAM and the operator shell also import modules.
    for path in (*library.iterdir(), *(root / 'usr/bin').glob('lanrith-*')):
        if path.is_file() and not path.is_symlink() and path.suffix != '.py':
            with path.open('rb') as stream:
                interpreter = stream.readline(128)
            if interpreter.startswith(b'#!') and b'python' in interpreter:
                modules[str(path.relative_to(root))] = path

    for name, path in modules.items():
        _require_image(
            'The runtime configuration contains an unsafe Python source.',
            condition=(path.is_file() and not path.is_symlink()),
        )
        package = name if name in packages else name.rpartition('.')[0]
        for dependency in _imports(path, package, packages):
            _require_image(
                f'{name} imports an unavailable runtime or compiler module: {dependency}.',
                condition=(
                    dependency in modules or dependency.partition('.')[0] in sys.stdlib_module_names
                ),
            )
