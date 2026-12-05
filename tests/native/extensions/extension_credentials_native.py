"""Synthetic extension cases for the offline systemd credential qualification.

Boot acceptance is a controlled fixture observation, not a boot qualification.
The generated sockets, sandboxes, gates and unprivileged readers run unchanged.
"""

from pathlib import Path

from lanrith.contracts.release import release

IDS = ('example-addon', 'example-critical')


def prepare(root: Path) -> dict:
    """Stage the synthetic extensions and record their selected credential consumers."""
    selected = {}
    for index, identity in enumerate(IDS):
        directory = root / identity
        tree = directory / 'root'
        unit = identity + '.service'
        name = 'fixture-app' if index == 0 else 'fixture-critical'
        script = (
            'import hashlib,json,os,pathlib\n'
            'raw=(pathlib.Path(os.environ["CREDENTIALS_DIRECTORY"])/"bootstrap").read_bytes()\n'
            'json.loads(raw)\n'
            'status=pathlib.Path("/proc/self/status").read_text().splitlines()\n'
            'fields={k:next(x.split(":",1)[1].strip() for x in status if x.startswith(k+":")) '
            'for k in ("CapEff","CapBnd","NoNewPrivs")}\n'
            'fields.update(uid=os.getuid(),sha256=hashlib.sha256(raw).hexdigest())\n'
            'pathlib.Path(os.environ["STATE_DIRECTORY"],"observed.json").write_text(json.dumps(fields))\n'
        )
        files = {
            'opt/' + identity + '/reader.py': script,
            'usr/lib/systemd/system/' + unit: (
                '[Service]\nType=oneshot\nRemainAfterExit=yes\nUser='
                + name
                + '\nGroup='
                + name
                + '\n'
                'StateDirectory=fixture-' + identity + '\nStateDirectoryMode=0700\n'
                'ExecStart=/usr/bin/python3 -I /opt/' + identity + '/reader.py\n'
                'CapabilityBoundingSet=\nAmbientCapabilities=\nNoNewPrivileges=yes\n'
                'ProtectSystem=strict\nProtectHome=yes\nPrivateNetwork=yes\nPrivateDevices=yes\n'
                'RestrictAddressFamilies=AF_UNIX\n'
            ),
        }
        inventory = {}
        for path, text in files.items():
            target = tree / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
            target.chmod(0o644)
            inventory[path] = {
                key: release.file_record(target)[key] for key in ('sha256', 'size')
            } | {'mode': 0o644}
        manifest = {
            'schema': 1,
            'id': identity,
            'features': [],
            'files': inventory,
            'health_units': [unit] if index else [],
            'start_units': [unit],
            'identities': {
                'users': [{'name': name, 'uid': 1703 + index, 'gid': 1703 + index}],
                'groups': [{'name': name, 'gid': 1703 + index}],
            },
            'credentials': [{'name': 'bootstrap', 'format': 'json', 'consumers': [unit]}],
        }
        path = directory / 'extension.json'
        path.write_bytes(release.canonical(manifest))
        selected[identity] = (directory, release.file_record(path)['sha256'])
    return selected
