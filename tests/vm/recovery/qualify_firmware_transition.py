#!/usr/bin/env python3
"""Cold-boot isolated signed fixture UKIs with disposable OVMF variables, disks and TPM2."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

sys.path.insert(0, str(PROJECT := Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.build.executables import build_tool
from lanrith.build.runtime_files import RECOVERY_MODULES, install_modules
from lanrith.contracts.boot import pcr
from lanrith.contracts.release import release
from lanrith.runtime.boot import device

try:
    from virt.firmware.efi import efijson, efivar
except ModuleNotFoundError as error:
    if error.name != 'virt':
        raise
    efivar = None

if TYPE_CHECKING:
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


OWNER = '33777b74-9386-42fb-822a-f4e381ff3aa1'
INIT = """#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mkdir -p /sys/firmware/efi/efivars /run/systemd /sysroot /mnt
mount -t efivarfs efivarfs /sys/firmware/efi/efivars
for module in virtio_pci virtio_blk tpm_crb dm_mod dm_verity dm_crypt ext4; do
    modprobe "$module"
done
/usr/lib/systemd/systemd-udevd --daemon
udevadm trigger --action=add
udevadm settle --timeout=30
python3 /fixture/guest.py || true
sync
echo o > /proc/sysrq-trigger
while :; do sleep 1; done
"""


def run(*args: str | bytes | Path, **kwargs: Unpack[RunOptions]) -> subprocess.CompletedProcess:
    """Run a firmware transition qualification step and require success."""
    return subprocess.run(args, check=True, **kwargs)


def disk(path: Path, mib: int, table: str) -> None:
    """Create a disposable disk of the requested size with the supplied partition table."""
    with path.open('xb') as stream:
        stream.truncate(mib * 1024**2)
    run('sfdisk', path, input='label: gpt\n' + table, text=True, stdout=subprocess.DEVNULL)


def certificate(root: Path, name: str) -> tuple:
    """Create a fixture signing certificate and its private key."""
    crt, key = root / (name + '.crt'), root / (name + '.key')
    run(
        'openssl',
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '1',
        '-subj',
        '/CN=Test ' + name,
        '-keyout',
        key,
        '-out',
        crt,
        capture_output=True,
    )
    return crt, key


class _BootFiles(NamedTuple):
    kernel: Path
    initrd: Path


class _SigningKeys(NamedTuple):
    public: Path
    private: Path
    certificate: Path


def build_uki(root: Path, files: _BootFiles, mode: str, cfg: dict, keys: _SigningKeys) -> Path:
    """Build the signed UKI for the requested firmware transition profile."""
    supplement = root / 'supplement'
    supplement.mkdir(exist_ok=True)
    library = supplement / 'fixture/lanrith'
    library.mkdir(parents=True, exist_ok=True)
    install_modules(
        library,
        (
            *RECOVERY_MODULES,
            'contracts/boot/pcr.py',
            'runtime/boot/measured_boot.py',
            'runtime/recovery/recovery_slot.py',
            'runtime/recovery/recovery_key.py',
            'runtime/recovery/token_inspection.py',
            'runtime/recovery/firmware_recovery.py',
            'runtime/recovery/recovery_authority.py',
            'runtime/recovery/recovery_state.py',
            'runtime/recovery/recovery_inputs.py',
        ),
    )
    shutil.copyfile(
        PROJECT / 'tests/vm/recovery/firmware_transition_guest.py', supplement / 'fixture/guest.py'
    )
    (supplement / 'test-config.json').write_bytes(
        release.canonical({'mode': mode, 'uuid': cfg['state_uuid']})
    )
    (supplement / 'firmware-test-init').write_text(INIT)
    (supplement / 'firmware-test-init').chmod(0o755)
    if mode == 'recover':
        dest = supplement / 'usr/share/lanrith/recovery-console.json'
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(release.canonical(cfg))
    archive = root / 'supplement.cpio'
    with archive.open('wb') as out:
        names = [str(p.relative_to(supplement)).encode() for p in supplement.rglob('*')]
        run(
            'cpio',
            '--null',
            '--quiet',
            '-o',
            '-H',
            'newc',
            '--owner=0:0',
            cwd=supplement,
            input=b'\x00'.join(names) + b'\x00',
            stdout=out,
        )
    result = root / (mode + '.efi')
    cmdline = (
        'console=ttyS0 rdinit=/firmware-test-init loglevel=3 panic=-1 qa_roothash='
        + (root / 'roothash').read_text().strip()
    )
    run(
        'ukify',
        'build',
        '--linux=' + str(files.kernel),
        '--initrd=' + str(files.initrd),
        '--initrd=' + str(archive),
        '--cmdline=' + cmdline,
        '--os-release=@/etc/os-release',
        '--uname=' + mode,
        '--secureboot-private-key=' + str(keys.private),
        '--secureboot-certificate=' + str(keys.certificate),
        '--pcr-private-key=' + str(keys.private),
        '--pcr-public-key=' + str(keys.public),
        '--pcr-banks=sha256',
        '--phases=enter-initrd',
        '--output=' + str(result),
    )
    return result


def _wait_for_tpm_socket(sock: Path) -> None:
    for _ in range(100):
        if sock.exists():
            break
        time.sleep(0.03)
    if not sock.exists():
        raise AssertionError


def _boot_result(log: Path, label: str, *, negative: bool) -> dict:
    data = log.read_text(errors='replace')
    for line in data.splitlines():
        if line.startswith('FIRMWARE-TEST ') and not negative:
            return json.loads(line.split(' ', 1)[1])
    raise RuntimeError(label + ' failed\n' + data[-4500:])


def boot(root: Path, variables: Path, label: str, *, negative: bool = False) -> dict | None:
    """Cold-boot the transition fixture with its selected EFI variables and emulated TPM."""
    sys.stdout.write('Cold boot ' + label + '\n')
    sys.stdout.flush()
    sock = root / 'tpm.sock'
    sock.unlink(missing_ok=True)
    state = root / 'tpm'
    state.mkdir(exist_ok=True)
    tpm = subprocess.Popen(
        [
            build_tool('swtpm'),
            'socket',
            '--tpm2',
            '--tpmstate',
            'dir=' + str(state),
            '--ctrl',
            'type=unixio,path=' + str(sock),
        ]
    )
    try:
        _wait_for_tpm_socket(sock)
        args = [
            'qemu-system-x86_64',
            '-nodefaults',
            '-no-user-config',
            '-no-reboot',
            '-display',
            'none',
            '-nic',
            'none',
            '-serial',
            'stdio',
            '-monitor',
            'none',
            '-machine',
            'q35,smm=on,accel=tcg',
            '-cpu',
            'max',
            '-smp',
            '2',
            '-m',
            '1536',
            '-global',
            'driver=cfi.pflash01,property=secure,value=on',
            '-drive',
            'if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd',
            '-drive',
            'if=pflash,format=raw,unit=1,file=' + str(variables),
            '-chardev',
            'socket,id=tpm,path=' + str(sock),
            '-tpmdev',
            'emulator,id=t,chardev=tpm',
            '-device',
            'tpm-crb,tpmdev=t',
        ]
        for index, name in enumerate(('vda', 'vdb'), 1):
            args += [
                '-drive',
                'if=none,format=raw,id=' + name + ',file=' + str(root / name),
                '-device',
                'virtio-blk-pci,drive='
                + name
                + ',serial=transition-'
                + name
                + ',bootindex='
                + str(index),
            ]
        log = root / (label + '.log')
        with log.open('wb') as out:
            vm = subprocess.Popen(
                args, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT
            )
            try:
                deadline = time.monotonic() + 160
                while vm.poll() is None and time.monotonic() < deadline:
                    data = log.read_bytes()
                    if b'Access Denied' in data or b'Security Violation' in data:
                        if not negative:
                            break
                        if b'FIRMWARE-TEST' in data:
                            raise AssertionError
                        return None
                    if b'Kernel panic' in data or b'Traceback (most recent call last)' in data:
                        time.sleep(1)
                        break
                    time.sleep(0.25)
            finally:
                if vm.poll() is None:
                    vm.terminate()
                vm.wait(timeout=10)
        return _boot_result(log, label, negative=negative)
    finally:
        tpm.terminate()
        tpm.wait(timeout=10)


def _write_firmware_variables(template: str, cert: Path, dest: Path, *extra: str | Path) -> None:
    run(
        'virt-fw-vars',
        '-i',
        template,
        '-o',
        dest,
        '--enroll-cert',
        cert,
        '--no-microsoft',
        '--microsoft-kek=none',
        '--add-db',
        OWNER,
        cert,
        '--secure-boot',
        *extra,
    )


def _prepare_firmware_disks(root: Path, public: Path) -> tuple[str, str]:
    part = str(uuid.uuid4())
    disk(
        root / 'vdb',
        80,
        'start=2048,size=131072,type='
        + device.VAR_GUID
        + ',name=var,uuid='
        + part
        + '\nstart=133120,size=8192,type=L,name=spare\n',
    )
    disk(
        root / 'vda',
        230,
        'start=2048,size=409600,type=U\nstart=411648,size=16384,type=L\n'
        'start=428032,size=8192,type=L\n',
    )
    esp = str(root / 'vda') + '@@1048576'
    run('mformat', '-F', '-i', esp, '-T', '409600', '::')
    for name in ('EFI', 'EFI/BOOT', 'EFI/Linux', 'EFI/systemd', 'loader'):
        run('mmd', '-i', esp, '::/' + name)
    (root / 'loader.conf').write_text('timeout 0\neditor no\n')
    run('mcopy', '-i', esp, root / 'loader.conf', '::/loader/loader.conf')
    fs = root / 'fs'
    (fs / 'usr/lib/systemd').mkdir(parents=True)
    (fs / 'usr/share/lanrith').mkdir(parents=True)
    shutil.copyfile(public, fs / 'usr/lib/systemd/tpm2-pcr-public-key.pem')
    (fs / 'usr/share/lanrith/installed.json').write_bytes(
        release.canonical({'tpm_policy': pcr.policy(public.read_bytes())})
    )
    run('mkfs.ext4', '-q', '-b', '4096', '-d', fs, '-F', root / 'root.ext4', '8192k')
    with (root / 'verity').open('wb') as out:
        out.truncate(4 * 1024**2)
    run(
        'veritysetup',
        'format',
        '--root-hash-file',
        root / 'roothash',
        root / 'root.ext4',
        root / 'verity',
        capture_output=True,
    )
    with (root / 'vda').open('r+b') as out:
        for offset, name in ((411648, 'root.ext4'), (428032, 'verity')):
            out.seek(offset * 512)
            with (root / name).open('rb') as inp:
                shutil.copyfileobj(inp, out)
    return part, esp


def _check_revoked_signer(root: Path, cert: Path, variables: Path, template: str) -> None:
    if efivar is None:
        message = 'Firmware qualification requires the virt-firmware Python package.'
        raise ModuleNotFoundError(message)

    dbx = efivar.EfiVarList()
    dbx.add_cert('dbx', OWNER, str(cert))
    revoked = root / 'revoked.json'
    revoked.write_text(json.dumps(dbx, cls=efijson.EfiJSONEncoder))
    _write_firmware_variables(template, cert, variables, '--set-json', revoked)
    boot(root, variables, 'revoked-removable', negative=True)


def _check_unrelated_signer(
    root: Path, variables: Path, loader: Path, esp: str, removable: str
) -> None:
    other_crt, other_key = certificate(root, 'unrelated')
    other = root / 'unrelated.efi'
    run(
        'sbsign',
        '--key',
        other_key,
        '--cert',
        other_crt,
        '--output',
        other,
        '/usr/lib/systemd/boot/efi/systemd-bootx64.efi',
    )
    run('mcopy', '-o', '-i', esp, other, removable)
    boot(root, variables, 'unapproved-removable', negative=True)
    run('mcopy', '-o', '-i', esp, loader, removable)


def _check_transition_recovery(root: Path, variables: Path, cert: Path, template: str) -> None:
    other_vars = root / 'unapproved-destination.fd'
    _write_firmware_variables(template, cert, other_vars)
    if boot(root, other_vars, 'unapproved-destination')['result'] != 'destination-refused':
        raise AssertionError
    if boot(root, variables, 'interrupted-transition')['result'] != 'interrupted-retirement':
        raise AssertionError
    if boot(root, variables, 'resumed-transition')['result'] != 'recovered':
        raise AssertionError


def _sign_transition_loader(root: Path, key: Path, cert: Path) -> Path:
    loader = root / 'loader.efi'
    run(
        'sbsign',
        '--key',
        key,
        '--cert',
        cert,
        '--output',
        loader,
        '/usr/lib/systemd/boot/efi/systemd-bootx64.efi',
    )
    return loader


def _prepare_transition_keys(root: Path) -> tuple[Path, Path, Path, Path]:
    cert, key = certificate(root, 'owner')
    new_db, _ = certificate(root, 'db-change')
    public = root / 'pcr.pub'
    run('openssl', 'pkey', '-in', key, '-pubout', '-out', public)
    return cert, key, new_db, public


def _install_signed_loader(root: Path, cert: Path, key: Path, esp: Path) -> tuple[Path, str]:
    loader = _sign_transition_loader(root, key, cert)
    removable = '::/EFI/BOOT/BOOTX64.EFI'
    for entry in (removable, '::/EFI/systemd/systemd-bootx64.efi'):
        run('mcopy', '-i', esp, loader, entry)
    return loader, removable


def _install_vendor_shim(esp: str, removable: str, loader: Path, cert: Path) -> str:
    shim = Path('/usr/lib/shim/shimx64.efi.signed')
    pin = hashlib.sha256(shim.read_bytes()).hexdigest()
    run('mcopy', '-i', esp, shim, removable)
    run('mcopy', '-i', esp, '/usr/lib/shim/mmx64.efi.signed', '::/EFI/BOOT/mmx64.efi')
    run('mcopy', '-i', esp, loader, '::/EFI/BOOT/grubx64.efi')

    enrollment = cert.with_name('LANRITH.CER')
    run('openssl', 'x509', '-in', cert, '-outform', 'DER', '-out', enrollment)
    run('mcopy', '-i', esp, enrollment, '::/LANRITH.CER')
    return pin


def _check_factory_trust(root: Path, variables: Path, cert: Path) -> None:
    """Require factory firmware to start shim while only an enrolled MOK admits the owner."""
    factory = Path('/usr/share/OVMF/OVMF_VARS_4M.ms.fd')
    shutil.copyfile(factory, variables)
    boot(root, variables, 'before-mok', negative=True)
    if b'Verification failed' not in (root / 'before-mok.log').read_bytes():
        message = 'Factory firmware did not reach shim verification.'
        raise AssertionError(message)

    # Model physical confirmation by adding just the MOK. Giving the owner
    # direct firmware trust here would mask a missing shim on the disk.
    run('virt-fw-vars', '-i', factory, '-o', variables, '--add-mok', OWNER, cert)
    if boot(root, variables, 'explicit-vendor-shim')['result'] != 'denied-offline-access':
        raise AssertionError


def qualify(root: Path, kernel: Path, initrd: Path) -> None:
    """Exercise permitted and rejected firmware transitions using the disposable authority."""
    cert, key, new_db, public = _prepare_transition_keys(root)
    cfg = {
        'schema': 1,
        'image_id': 'firmware-test',
        'tty': 'ttyS0',
        'disk_by_id': '/dev/disk/by-id/virtio-transition-vdb',
        'state_uuid': str(uuid.uuid4()),
    }
    part, esp = _prepare_firmware_disks(root, public)
    loader, removable = _install_signed_loader(root, cert, key, esp)
    variables = root / 'vars.fd'
    template = '/usr/share/OVMF/OVMF_VARS_4M.fd'

    _write_firmware_variables(template, cert, variables)
    files = _BootFiles(kernel, initrd)
    keys = _SigningKeys(public, key, cert)
    installed = build_uki(root, files, 'installed', cfg, keys)
    entry = '::/EFI/Linux/firmware-test.efi'
    run('mcopy', '-i', esp, installed, entry)
    scratch = root / 'scratch.efi'
    shutil.copyfile(installed, scratch)
    build.verify_efi_entries(esp, cert, {}, scratch)
    _check_unrelated_signer(root, variables, loader, esp, removable)
    _check_revoked_signer(root, cert, variables, template)
    _write_firmware_variables(template, cert, variables)
    first = boot(root, variables, 'owner-removable')
    if first['result'] != 'unlocked-then-denied':
        raise AssertionError
    _write_firmware_variables(template, cert, variables, '--add-db', OWNER, new_db)
    denied = boot(root, variables, 'changed-firmware')
    if not (denied['result'] == 'denied-offline-access' and denied['pcr7'] != first['pcr7']):
        raise AssertionError
    fallback = build_uki(root, files, 'fallback', cfg, keys)
    binding = {k: first[k] for k in ('inventory', 'old_token', 'old_slot')}
    cfg.update(
        operations=['reenroll-tpm'],
        firmware_transition={**binding, 'pcr7_sha256': denied['pcr7'], 'state_partuuid': part},
    )
    recovery = build_uki(root, files, 'recover', cfg, keys)
    run('mcopy', '-o', '-i', esp, recovery, entry)
    _check_transition_recovery(root, variables, cert, template)
    for label, uki in (
        ('retained-cold-boot-one', installed),
        ('retained-cold-boot-two-fallback', fallback),
    ):
        run('mcopy', '-o', '-i', esp, uki, entry)
        result = boot(root, variables, label)
        if not (result['result'] == 'unlocked-then-denied' and result['pcr7'] == denied['pcr7']):
            raise AssertionError
        if not (
            result['old_token'] != first['old_token'] and result['old_slot'] != first['old_slot']
        ):
            raise AssertionError
    # Remove the removable entry to force the declared installed device path.
    run('mdel', '-i', esp, removable)
    _write_firmware_variables(
        template,
        cert,
        variables,
        '--add-db',
        OWNER,
        new_db,
        '--append-boot-filepath',
        r'\EFI\systemd\systemd-bootx64.efi',
    )
    if boot(root, variables, 'direct-systemd-boot')['result'] != 'unlocked-then-denied':
        raise AssertionError
    # Qualify an explicit Debian shim profile with its own firmware authorities.
    pin = _install_vendor_shim(esp, removable, loader, cert)
    shutil.copyfile(fallback, scratch)
    build.verify_efi_entries(esp, cert, {'removable_shim_sha256': pin}, scratch)
    _check_factory_trust(root, variables, cert)
    sys.stdout.write(
        'PASS owner-only removable and installed entries, dbx and unrelated signer refusal, '
        'pinned vendor shim, offline recovery and two cold boots including a second signed '
        'fallback.\n'
    )


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--kernel', required=True, type=Path)
    parser.add_argument('--initrd', required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='firmware-qualification.') as temporary:
        qualify(Path(temporary), args.kernel, args.initrd)
