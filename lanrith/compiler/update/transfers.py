"""Compile the native sysupdate transfers for one immutable deployment."""

from lanrith.contracts.release.partitions import GUIDS, PARTITION_ROLES, UPDATE_DISK


def layout_limits(storage: dict) -> dict:
    """Compute the artifact size limits from the declared disk layout."""
    return {
        'root': storage['root_mib'] * 1024**2,
        'verity': max(64, storage['root_mib'] // 16) * 1024**2,
        'verity-sig': 16384,
        'uki': (storage['esp_mib'] - 32) * 1024**2,
    }


def definitions(image: str, sequence: int) -> dict[str, str]:
    """Protect this slot and read the successor from the admitted offline source."""
    source = (
        f'[Transfer]\nProtectVersion={sequence}\n'
        '[Source]\nType=regular-file\nPath=/\nPathRelativeTo=explicit\n'
    )
    result = {}
    for index, role in enumerate(PARTITION_ROLES, 51):
        result[f'{index}-{role}.transfer'] = (
            f'{source}MatchPattern={image}_@v_@u.{role}.raw\n'
            f'[Target]\nType=partition\nPath={UPDATE_DISK}\nMatchPartitionType={GUIDS[role]}\n'
            f'ReadOnly=yes\nMatchPattern=l_@v_{role.replace("-", "_")}\n'
        )
    result['59-uki.transfer'] = (
        f'{source}MatchPattern={image}_@v.efi\n'
        '[Target]\nType=regular-file\nPath=/EFI/Linux\nPathRelativeTo=esp\n'
        f'MatchPattern={image}_@v+@l-@d.efi {image}_@v+@l.efi {image}_@v.efi\n'
        'TriesLeft=3\nTriesDone=0\nInstancesMax=2\n'
    )
    return result
