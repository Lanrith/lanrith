"""Shared mkosi recipes for the neutral runtime and its boot filesystem."""

from collections.abc import Sequence


def base_configuration(
    snapshot: str, version: str, packages: Sequence[str], package_manager_tree: str | None = None
) -> str:
    """Render mkosi's base configuration for the pinned snapshot and package selection."""
    return (
        '[Distribution]\nDistribution=debian\nRelease=trixie\nArchitecture=x86-64\n'
        f'Snapshot={snapshot}\n\n[Output]\nFormat=tar\n'
        f'ImageId=lanrith\nImageVersion={version}\nOutput=lanrith-base\n'
        'OutputDirectory=/work/output\n'
        'ManifestFormat=json\nCompressOutput=gz\n\n[Content]\nBootable=no\n'
        'WithRecommends=no\nCleanPackageMetadata=yes\nPackages='
        + ','.join(packages)
        + '\n'
        + '\n[Build]\nEnvironment=VPP_INSTALL_SKIP_SYSCTL=1\n'
        + (f'SandboxTrees={package_manager_tree}\n' if package_manager_tree else '')
    )


def initrd_configuration(snapshot: str, package_manager_tree: str | None = None) -> str:
    """Render mkosi's initrd configuration with the factory's boot dependencies."""
    # Reset mkosi-initrd's filesystem-tool defaults. Kernel modules remain
    # hardware-neutral; userspace tools cover only the supported disk layout.
    packages = (
        'systemd',
        'udev',
        'bash',
        'less',
        'whiptail',
        'ncurses-base',
        'gzip',
        'kmod',
        'dmsetup',
        'libcryptsetup12',
        'libfido2-1',
        'dosfstools',
        'linux-image-amd64',
        'python3',
        'openssl',
        'coreutils',
        'diffutils',
        'util-linux',
        'fdisk',
        'e2fsprogs',
        'cryptsetup-bin',
        'systemd-cryptsetup',
        'systemd-repart',
        'tpm2-tools',
    )
    return (
        '[Include]\nInclude=mkosi-initrd\n'
        '[Distribution]\nDistribution=debian\nRelease=trixie\nArchitecture=x86-64\n'
        f'Snapshot={snapshot}\n'
        '[Output]\nFormat=tar\nOutput=lanrith-initrd-base\nOutputDirectory=/work/output\n'
        'CompressOutput=gz\nManifestFormat=json\n'
        '[Content]\nWithRecommends=no\nWithDocs=no\nCleanPackageMetadata=yes\nRemovePackages=\n'
        'RemoveFiles=/usr/share/locale /usr/share/man /usr/share/info /usr/share/groff '
        '/usr/share/gtk-doc '
        '/usr/lib/python3.*/test /usr/lib/python3.*/idlelib '
        '/boot /vmlinuz* /initrd.img* **/__pycache__ /usr/bin/dpkg* /usr/sbin/dpkg* '
        '/usr/lib/dpkg /usr/share/dpkg\n'
        'Packages=\nPackages='
        + ','.join(packages)
        + '\n'
        + (f'\n[Build]\nSandboxTrees={package_manager_tree}\n' if package_manager_tree else '')
    )
