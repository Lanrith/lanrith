"""Exercise the complete image's payload layout using disposable regular files."""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from lanrith.build.media import distribution, downloads, media

REPART = shutil.which('systemd-repart')


class MediaWriterTests(unittest.TestCase):
    """Check the GPT and payload that an ordinary raw-image writer receives."""

    def test_only_hosted_downloads_split_the_flashable_image(self) -> None:
        """Keep a large local image ready to flash and bind each hosted part in order."""
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / 'provisioning.raw'
            source.write_bytes(b'abcdefghijkl')
            local, hosted = directory / 'local', directory / 'hosted'
            local.mkdir()
            hosted.mkdir()

            complete = distribution.publish_file(source, local, 'installer.img', None)
            split = distribution.publish_file(source, hosted, 'installer.img', 4)

            self.assertEqual((local / 'installer.img').read_bytes(), source.read_bytes())
            self.assertEqual(len(complete['parts']), 1)
            self.assertEqual(len(split['parts']), 3)
            self.assertEqual(split['sha256'], complete['sha256'])
            downloads.collect(hosted, split)

    @unittest.skipUnless(
        REPART and shutil.which('mkfs.ext4') and shutil.which('sfdisk'),
        'native repart and ext4 tools are required',
    )
    def test_payload_partition_preserves_the_existing_boot_partitions(self) -> None:
        """The complete flashable image includes its payload before flashing."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'payload'
            source.mkdir()
            (source / 'profile').write_bytes(b'x' * 4096)
            (source / 'disk').write_bytes(b'y' * 17)
            definitions = root / 'boot'
            definitions.mkdir()
            (definitions / '10-root.conf').write_text(
                '[Partition]\nType=root-x86-64\nSizeMinBytes=4M\nSizeMaxBytes=4M\n'
            )
            image = root / 'installer.img'
            subprocess.run(
                [
                    REPART,
                    '--empty=create',
                    '--dry-run=no',
                    '--offline=yes',
                    '--size=auto',
                    '--definitions=' + str(definitions),
                    str(image),
                ],
                check=True,
                capture_output=True,
            )
            before = json.loads(media.command('sfdisk', '--json', image))['partitiontable']

            distribution.append_partition(image, source, root)

            after = json.loads(media.command('sfdisk', '--json', image))['partitiontable']
            parts, payload = media.partitions(before, after)
            self.assertEqual(len(parts), 1)
            self.assertEqual(payload['name'], 'lanrith-factory-media')
