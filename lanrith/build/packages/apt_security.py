"""Stage checksum-locked Debian APT fixes before a builder's first network use."""

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from lanrith.build.executables import build_tool
from lanrith.build.packages import frozen_apt
from lanrith.contracts.release.release import ReleaseError, canonical, require, unique

MAX_SECURITY_LOCK_BYTES = 16_384


HOSTS = ('snapshot.debian.org', 'snapshot-cloudflare.debian.org')
PACKAGES = {'trixie': {'apt', 'libapt-pkg7.0', 'apt-utils'}, 'bookworm': {'apt', 'libapt-pkg6.0'}}


def selected(project: Path, distribution: str) -> dict:
    """Validate the APT bootstrap package selection for the requested distribution."""
    require(distribution in PACKAGES, 'Unsupported APT bootstrap distribution.')
    raw = (project / 'builders/apt-security.json').read_bytes()
    require(len(raw) <= MAX_SECURITY_LOCK_BYTES, 'APT security lock exceeds its bound.')
    value = json.loads(raw, object_pairs_hook=unique)
    require(
        set(value) == {'schema', 'advisory', 'memory_bug', 'distributions'}
        and value['schema'] == 1
        and set(value['distributions']) == set(PACKAGES),
        'Invalid reviewed APT security lock.',
    )
    pin = value['distributions'][distribution]
    require(
        set(pin) == {'version', 'inrelease_sha256', 'package_index_sha256', 'packages'}
        and re.fullmatch(r'[0-9]+(?:\.[0-9]+){2}', pin['version'])
        and all(
            re.fullmatch(r'[0-9a-f]{64}', pin[k])
            for k in ('inrelease_sha256', 'package_index_sha256')
        )
        and set(pin['packages']) == PACKAGES[distribution],
        'Invalid reviewed APT package set.',
    )
    for name, item in pin['packages'].items():
        require(
            set(item) == {'filename', 'sha256', 'size', 'locator'}
            and item['filename'] == name + '_' + pin['version'] + '_amd64.deb'
            and re.fullmatch(r'[0-9a-f]{64}', item['sha256'])
            and re.fullmatch(r'[0-9a-f]{40}', item['locator'])
            and type(item['size']) is int
            and 0 < item['size'] <= 4 * 1024**2,
            'APT package identity differs from the reviewed stable lock.',
        )
    return pin


def download(item: dict, destination: Path, *, debian_pool_path: str | None = None) -> None:
    """Fetch a digest-bound package from its authenticated Debian pool or snapshot."""
    require(
        not destination.exists() and not destination.is_symlink(),
        'APT bootstrap download must be new.',
    )
    require(
        re.fullmatch(r'[a-z0-9][a-z0-9+._~-]*\.deb', item['filename'])
        and re.fullmatch(r'[0-9a-f]{40}', item['locator'])
        and re.fullmatch(r'[0-9a-f]{64}', item['sha256'])
        and type(item['size']) is int
        and 0 < item['size'] <= 16 * 1024**2,
        'Invalid checksum-locked Debian package download.',
    )
    sources = [
        (host, 'https://' + host + '/file/' + item['locator'] + '/' + item['filename'])
        for host in HOSTS
    ]
    if debian_pool_path is not None:
        require(
            re.fullmatch(
                r'pool/main/[a-z0-9][a-z0-9+.-]*/[a-z0-9][a-z0-9+.-]*/'
                + re.escape(item['filename']),
                debian_pool_path,
            )
            and '..' not in debian_pool_path.split('/'),
            'Invalid authenticated Debian pool path.',
        )
        sources.insert(0, ('deb.debian.org', frozen_apt.ORIGINS['debian'] + '/' + debian_pool_path))
    failures = []
    for host, url in sources:
        with tempfile.TemporaryDirectory(
            prefix='.apt-security.', dir=destination.parent
        ) as temporary:
            output = Path(temporary) / 'package.deb'
            try:
                result = subprocess.run(
                    [
                        build_tool('curl'),
                        '--disable',
                        '--proto',
                        '=https',
                        '--tlsv1.2',
                        '--fail',
                        '--silent',
                        '--show-error',
                        '--connect-timeout',
                        '5',
                        '--max-time',
                        '30',
                        '--retry',
                        '1',
                        '--retry-max-time',
                        '35',
                        '--max-filesize',
                        str(item['size']),
                        '--output',
                        str(output),
                        '--write-out',
                        '%{http_code}',
                        '--url',
                        url,
                    ],
                    check=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=70,
                )
            except subprocess.TimeoutExpired:
                failures.append(host + ': transport timeout')
                continue
            require(
                re.fullmatch(r'[0-9]{3}', result.stdout),
                'Malformed Debian package transport status.',
            )
            diagnostic = host + ': curl=' + str(result.returncode) + ', HTTP=' + result.stdout
            if result.returncode == 0 and result.stdout == '200':
                require(
                    output.is_file()
                    and not output.is_symlink()
                    and output.stat().st_size == item['size']
                    and hashlib.sha256(output.read_bytes()).hexdigest() == item['sha256'],
                    'APT security package differs from its authenticated reviewed SHA-256 lock.',
                )
                output.replace(destination)
                return
            require(
                result.returncode in (5, 6, 7, 18, 22, 28, 52, 55, 56)
                and result.stdout
                in ('000', '403', '404', '410', '429', '500', '502', '503', '504', '200'),
                'APT security bootstrap failed a permanent HTTP or TLS check (' + diagnostic + ').',
            )
            failures.append(diagnostic)
    raise ReleaseError(
        'Pinned APT security packages unavailable; no unpatched builder is admitted. '
        + '; '.join(failures),
    )


def stage(project: Path, context: Path, distribution: str) -> str:
    """Stage the pinned APT packages and snapshot configuration in the build context."""
    pin = selected(project, distribution)
    directory = context / 'lanrith-apt-bootstrap'
    require(
        context.resolve() == context and not directory.exists() and not directory.is_symlink(),
        'APT bootstrap requires a new canonical context directory.',
    )
    directory.mkdir()
    for item in pin['packages'].values():
        download(item, directory / item['filename'])
    (directory / 'SHA256SUMS').write_text(
        ''.join(
            item['sha256'] + '  ' + item['filename'] + '\n'
            for name, item in sorted(pin['packages'].items())
        )
    )
    shutil.copyfile(project / 'builders/install-apt-security.sh', directory / 'install.sh')
    shutil.copyfile(
        project / 'builders/configure-apt-snapshots.sh', directory / 'configure-snapshots.sh'
    )
    (directory / 'distribution').write_text(distribution + '\n')
    (directory / 'version').write_text(pin['version'] + '\n')
    (directory / 'packages').write_text(' '.join(sorted(pin['packages'])) + '\n')
    locks = {}
    for line in (project / 'builders/build-inputs.lock').read_text().splitlines():
        if line and not line.startswith('#'):
            key, separator, value = line.partition('=')
            require(separator and key not in locks, 'Invalid snapshot build lock.')
            locks[key] = value
    prefix = 'DEBIAN_BOOKWORM' if distribution == 'bookworm' else 'DEBIAN'
    tree = directory / 'sandbox/etc/apt'
    (tree / 'mirrors').mkdir(parents=True)
    (tree / 'sources.list.d').mkdir()
    (tree / 'apt.conf.d').mkdir()
    (tree / 'apt.conf.d/80-lanrith-transport').write_text(
        'Acquire::Retries "5";\nAPT::Update::Error-Mode "any";\nAcquire::Languages "none";\n'
    )
    sources = []
    for archive, suffix in [('debian', ''), ('debian-security', '_SECURITY')]:
        stamp = locks[prefix + suffix + '_SNAPSHOT']
        require(re.fullmatch(r'[0-9]{8}T[0-9]{6}Z', stamp), 'Invalid locked APT snapshot date.')
        (directory / (archive + '.snapshot')).write_text(stamp + '\n')
        suite = distribution + ('-security' if suffix else '')
        expected = locks[prefix + suffix + '_RELEASE_SHA256']
        signed, index, _ = frozen_apt.repository(str(project), archive, stamp, suite, expected)
        repository = tree / 'lanrith-repositories' / archive / 'dists' / suite
        (repository / 'main/binary-amd64').mkdir(parents=True)
        (repository / 'InRelease').write_bytes(signed)
        (tree / 'lanrith-repositories' / archive / 'suite').write_text(suite + '\n')
        (tree / 'lanrith-repositories' / archive / 'inrelease.sha256').write_text(
            hashlib.sha256(signed).hexdigest() + '\n'
        )
        (repository / 'main/binary-amd64/Packages.xz').write_bytes(index)
        mirrors = (
            'file:/etc/apt/lanrith-repositories/'
            + archive
            + '/\tpriority:1 type:index\n'
            + frozen_apt.ORIGINS[archive]
            + '/\tpriority:2 type:deb\n'
            + ''.join(
                'https://'
                + host
                + '/archive/'
                + archive
                + '/'
                + stamp
                + '/\tpriority:'
                + str(number + 3)
                + ' type:deb\n'
                for number, host in enumerate(HOSTS)
            )
        )
        (directory / (archive + '.mirrors')).write_text(mirrors)
        (tree / 'mirrors' / (archive + '.mirrors')).write_text(mirrors)
        sources.append(
            'Types: deb\nURIs: mirror+file:/etc/apt/mirrors/'
            + archive
            + '.mirrors\nSuites: '
            + suite
            + '\nComponents: main\nSigned-By: '
            '/usr/share/keyrings/debian-archive-keyring.gpg\nCheck-Valid-Until: no\n'
            'By-Hash: no\n'
        )
    shutil.copyfile(project / 'builders/verify-apt-snapshots.sh', tree / 'verify-lanrith-snapshots')
    with (tree / 'apt.conf.d/80-lanrith-transport').open('a') as stream:
        stream.write(
            'APT::Update::Post-Invoke-Success { "/bin/sh /etc/apt/verify-lanrith-snapshots"; };\n'
        )
    (tree / 'sources.list.d/mkosi.sources').write_text('\n'.join(sources))
    (directory / 'sources.list').write_text(
        ''.join(
            'deb [check-valid-until=no by-hash=no '
            'signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] '
            'mirror+file:/etc/apt/mirrors/'
            + archive
            + '.mirrors '
            + distribution
            + suffix
            + ' main\n'
            for archive, suffix in [('debian', ''), ('debian-security', '-security')]
        )
    )
    (directory / 'snapshot.pref').write_text(
        'Package: *\nPin: release o=Debian\nPin-Priority: 1001\n'
    )
    return hashlib.sha256(
        canonical(
            {
                p.relative_to(directory).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(directory.rglob('*'))
                if p.is_file()
            }
        )
    ).hexdigest()
