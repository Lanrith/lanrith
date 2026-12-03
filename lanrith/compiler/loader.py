"""Read owner YAML and reject duplicate mapping keys."""

from pathlib import Path

import yaml

from lanrith.contracts.release.release import ReleaseError, require

MAX_DOCUMENT_BYTES = 1024 * 1024


class Loader(yaml.SafeLoader):
    """Use safe YAML constructors with unique string keys for every mapping."""


def mapping(loader: Loader, node: yaml.MappingNode) -> dict[str, object]:
    """Build a mapping while detecting duplicate keys before they are overwritten."""
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        require(isinstance(key, str) and key not in result, 'Duplicate or invalid YAML field.')
        result[key] = loader.construct_object(value_node)
    return result


Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)


def load(path: Path) -> object:
    """Parse one size-bounded owner document before service validation."""
    with path.open('rb') as stream:
        data = stream.read(MAX_DOCUMENT_BYTES + 1)
    require(0 < len(data) <= MAX_DOCUMENT_BYTES, 'Configuration exceeds its size limit.')
    require(b'\x00' not in data, 'Configuration contains invalid bytes.')

    try:
        for token in yaml.scan(data):
            require(
                not isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken)),
                'YAML anchors and aliases are not supported.',
            )
        loader = Loader(data)
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()
    except (yaml.YAMLError, RecursionError) as error:
        message = 'Invalid YAML configuration.'
        raise ReleaseError(message) from error
