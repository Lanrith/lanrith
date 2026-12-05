"""Partition types and UUID format of the signed image."""

from pathlib import Path

UPDATE_DISK = Path('/run/lanrith-image-locks/transfer-disk')
PARTITION_ROLES = ('verity-sig', 'verity', 'root')

GUIDS = {
    'root': '4f68bce3-e8cd-4db1-96e7-fbcaf984b709',
    'verity': '2c7357ed-ebd2-46d9-aec1-23d437ec2bf5',
    'verity-sig': '41092b05-9fc8-4523-994f-2def0408b176',
}
UUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
