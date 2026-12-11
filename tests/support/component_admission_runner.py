"""Execute the copied component gate in a fresh interpreter with recorded I/O."""

import importlib.util
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError

loader_path, policy_root, raw_path, status, legacy = sys.argv[1:]
policy_root = Path(policy_root)
spec = importlib.util.spec_from_file_location('portable_admission', loader_path)
loader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(loader)
original = loader.load_policy


def read(url: str) -> bytes:
    """Return the exact manifest and source, without exposing the workspace as an import."""
    name = url.split('/' + 'a' * 40 + '/', 1)[1]
    if legacy == 'yes' and name == loader.MANIFEST:
        raise HTTPError(url, loader.NOT_FOUND, 'not found', {}, None)
    return (policy_root / name).read_bytes()


def recorded_scan(command: list, **kwargs: object) -> subprocess.CompletedProcess:
    """Verify the invocation and return the complete recorded scanner protocol."""
    loader.require(
        command[1:3] == ['run', 'golang.org/x/vuln/cmd/govulncheck@v1.9.0'], 'Wrong tool.'
    )
    loader.require(('-json' in command) == (legacy != 'yes'), 'Wrong protocol.')
    loader.require(kwargs['env']['GOTOOLCHAIN'] == 'go1.27.4', 'Wrong compiler.')
    loader.require(kwargs.get('shell') is not True, 'Unexpected shell.')
    return subprocess.CompletedProcess(
        command, int(status), Path(raw_path).read_bytes(), b'diagnostic'
    )


loader.load_policy = lambda source, directory: original(source, directory, read=read)
loader.subprocess.run = recorded_scan
loader.shutil.which = lambda name: '/verified-toolchain/' + name
sys.argv = ['check-go-security.py', '--output', 'result.json', './...']
loader.main()
