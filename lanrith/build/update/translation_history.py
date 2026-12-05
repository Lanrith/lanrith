"""Carry complete private NAT64 reservations from an accepted, verified image root."""

import argparse
import fcntl
import json
import os
import tempfile
from pathlib import Path

import yaml

from lanrith.compiler import intent, loader
from lanrith.compiler.translation import translation
from lanrith.contracts.release import release


def read_object(path: Path) -> dict:
    """Read a bounded NAT64 record and reject duplicate JSON keys."""
    value = json.loads(release.read(path, 1024 * 1024), object_pairs_hook=release.unique)
    release.require(isinstance(value, dict), 'Expected an object in the NAT64 handover.')
    return value


def promote(root: Path, destination: Path, *, initialize: bool = False) -> None:
    """Advance the private build input while retaining every previously accepted alias."""
    metadata = root / 'usr/share/lanrith'
    installed = read_object(metadata / 'installed.json')
    manifest = read_object(metadata / 'nat64-internal.json')
    release.require(
        manifest.get('interface') == 'nat64-internal' and manifest.get('component') == 'nat64',
        'Expected the private NAT64 translator manifest.',
    )
    pool = intent.network(manifest.get('pool'), 4)
    release.require(
        pool.is_private
        and intent.MIN_NAT64_POOL_PREFIXLEN <= pool.prefixlen <= intent.MAX_NAT64_POOL_PREFIXLEN,
        'Invalid NAT64 source pool.',
    )
    release.require(
        intent.address(manifest.get('ipv6'), 6)
        not in intent.network(manifest.get('prefix'), 6, 96),
        'Private NAT64 control address overlaps the synthesis prefix.',
    )

    allocations = manifest.get('source_allocations')
    release.require(
        isinstance(allocations, dict)
        and set(allocations) == {'active', 'reserved'}
        and isinstance(allocations['active'], dict),
        'Private NAT64 manifest lacks its complete reservation map.',
    )
    reserved = translation.reservations(manifest, allocations['reserved'])
    release.require(
        all(
            source in reserved and reserved[source] == alias
            for source, alias in allocations['active'].items()
        ),
        'Active NAT64 source differs from the complete reservation map.',
    )

    record = {
        key: installed.get(key)
        for key in ('image_id', 'machine_id', 'deployment_sequence', 'configuration_sha256')
    }
    record.update(schema=1, pool=str(pool), reserved=reserved)
    translation.validate_history(record, record['image_id'], record['machine_id'], str(pool))

    release.require(
        destination.parent.resolve() == destination.parent.absolute(),
        'Reservation history needs a canonical private directory.',
    )
    directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        if not destination.exists() and not destination.is_symlink():
            release.require(
                initialize,
                'Latest reservation history is missing. Use --initialize only for the first '
                'handover.',
            )
        else:
            release.require(not initialize, 'A reservation history already exists.')
            previous = read_object(destination)
            if 'schema' in previous:
                translation.validate_history(
                    previous, record['image_id'], record['machine_id'], str(pool)
                )
                if previous == record:
                    os.fsync(directory)
                    return
                release.require(
                    previous['deployment_sequence'] < record['deployment_sequence'],
                    'Retain the latest reservation history across rollback.',
                )
                previous = previous['reserved']
            previous = translation.reservations(manifest, previous)
            release.require(
                all(reserved.get(source) == alias for source, alias in previous.items()),
                'The accepted image dropped or changed an existing reservation.',
            )

        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(release.canonical(record))
                stream.flush()
                os.fsync(stream.fileno())
                temporary.replace(destination)
                os.fsync(directory)
            finally:
                temporary.unlink(missing_ok=True)
    finally:
        os.close(directory)


def _entry(mapping: yaml.MappingNode, name: str) -> yaml.Node | None:
    for key, item in mapping.value:
        if key.value == name:
            return item
    return None


def _last_byte(node: yaml.Node) -> int:
    """Locate the end of the value while preserving following comments and indentation."""
    if isinstance(node, yaml.MappingNode) and not node.flow_style:
        return _last_byte(node.value[-1][1])
    if isinstance(node, yaml.SequenceNode) and not node.flow_style:
        return _last_byte(node.value[-1])
    return node.end_mark.index


def promote_inline(root: Path, path: Path, *, initialize: bool = False) -> None:
    """Advance the YAML reservation record using the accepted image and original file lock."""
    release.require(path.resolve() == path.absolute(), 'Expected a canonical owner config path.')
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        original = release.read(path, 1024 * 1024).decode()
        config = loader.load(path)
        declaration = config.get('translation', {}).get('nat64')
        release.require(
            isinstance(declaration, dict) and declaration.get('enabled'),
            'Owner config requires an enabled NAT64 declaration.',
        )
        installed = read_object(root / 'usr/share/lanrith/installed.json')
        release.require(
            installed.get('machine_id') == config['hardware']['machine_id']
            and installed.get('image_id') == config.get('release', {}).get('image_id', 'lanrith'),
            'Accepted image identity differs from owner config.',
        )
        document = yaml.compose(original, Loader=yaml.SafeLoader)
        section = _entry(_entry(document, 'translation'), 'nat64')
        prior = _entry(section, 'retained_allocations')
        with tempfile.TemporaryDirectory(dir=path.parent) as temporary:
            record = Path(temporary) / 'history'
            if prior is not None:
                record.write_bytes(release.canonical(declaration['retained_allocations']))
            promote(root, record, initialize=initialize)
            updated = read_object(record)
            release.require(
                updated['pool'] == declaration.get('private_pool', '10.255.208.0/20'),
                'Accepted reservation pool differs from owner config.',
            )
            if declaration.get('retained_allocations') == updated:
                return
            literal = json.dumps(updated, sort_keys=True)
            if prior is not None:
                text = original[: prior.start_mark.index] + literal + original[_last_byte(prior) :]
            elif section.flow_style:
                index = section.end_mark.index - 1
                text = original[:index] + ', retained_allocations: ' + literal + original[index:]
            else:
                index = original.find('\n', _last_byte(section))
                index = len(original) if index < 0 else index
                insert = '\n' + ' ' * section.start_mark.column + 'retained_allocations: ' + literal
                text = original[:index] + insert + original[index:]
            stage = Path(temporary) / 'config.yaml'
            stage.write_text(text)
            stage.chmod(path.stat().st_mode & 0o777)
            declaration['retained_allocations'] = updated
            release.require(
                loader.load(stage) == config and path.read_text() == original,
                'Owner config changed during allocation handover.',
            )
            stage.replace(path)
    finally:
        os.close(directory)


def main() -> None:
    """Promote reservation history from a verified release into the private build directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--accepted-root',
        required=True,
        type=Path,
        help='Read-only root of the independently verified accepted release',
    )
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument(
        '--owner-config', type=Path, help='Update inline NAT64 reservation history'
    )
    destination.add_argument(
        '--history',
        type=Path,
        help='Current reviewed translation-allocations.json in a private build directory',
    )
    parser.add_argument(
        '--initialize',
        action='store_true',
        help='Create the first history when no migration map exists',
    )
    args = parser.parse_args()
    try:
        if args.owner_config:
            promote_inline(args.accepted_root, args.owner_config, initialize=args.initialize)
        else:
            promote(args.accepted_root, args.history, initialize=args.initialize)
    except (ValueError, OSError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
