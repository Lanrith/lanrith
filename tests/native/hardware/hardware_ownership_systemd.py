#!/usr/bin/python3
"""Exercise PCI detach recovery only inside the isolated QEMU e1000e fixture."""

import json
import mmap
import os
import shutil
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.runtime.boot import boot_health
from lanrith.runtime.hardware import hardware
from tests.native.host_access.ssh_listeners_systemd import run, write
from tests.native.host_access.ssh_listeners_systemd import stage as stage_ssh
from tests.support.checks import check_fixture

EXPECTED_HUGEPAGES = 1024
ETHERNET_MTU = 1500


ROOT = Path(__file__).resolve().parents[3]
BDF = '0000:01:00.0'
MAC = '02:00:00:00:00:51'
DEVICE = Path('/sys/bus/pci/devices') / BDF
UNIT = 'lanrith-hardware-ownership.service'
STATUS = '/usr/lib/lanrith/router-network-status'


def guard() -> None:
    """Require the designated disposable guest before changing device ownership."""
    if (
        os.geteuid() != 0
        or 'rdinit=/fixture-init' not in Path('/proc/cmdline').read_text()
        or run('systemd-detect-virt', '--vm').stdout.strip() != 'qemu'
        or not Path('/opt/fixture-platform').is_mount()
        or Path('/usr/share/lanrith/installed.json').exists()
        or (DEVICE / 'vendor').read_text().strip() != '0x8086'
    ):
        msg = 'Requires the isolated QEMU fixture.'
        raise RuntimeError(msg)


def injected(mode: str) -> None:
    """Inject an interruption at the selected device ownership transition."""
    guard()
    original = hardware.Reservation.driver_write

    def inject(reservation: hardware.Reservation, driver: str, operation: str) -> None:
        check_fixture(reservation.bdf == BDF and reservation.mac == MAC)
        if mode == '--fail-vfio' and (driver, operation) == ('vfio-pci', 'bind'):
            msg = 'Synthetic failed VFIO probe'
            raise OSError(msg)
        original(reservation, driver, operation)
        if mode == '--interrupt' and operation == 'unbind':
            os._exit(77)

    with patch.object(hardware.Reservation, 'driver_write', inject):
        hardware.bind_owned(json.loads(Path('/usr/share/lanrith/ownership.json').read_bytes()))


def details(*, check: bool = True) -> dict:
    """Read detailed device ownership status from the installed command."""
    return json.loads(run(STATUS, '--details', check=check).stdout)


def _start() -> None:
    outcome = run('systemctl', 'start', UNIT, check=False)
    if outcome.returncode:
        raise RuntimeError(
            run('journalctl', '-b', '-u', UNIT, '-u', 'nftables', '-n', '35', '-o', 'cat').stdout
        )


def _check_failed_binding(drop: Path, mode: str) -> None:
    write(
        drop,
        '[Service]\nExecStart=\nExecStart=/usr/bin/python3 '
        + str(Path(__file__).resolve())
        + ' '
        + mode
        + '\n'
        'Environment=PYTHONPATH=/source:/source/tests\n',
    )
    run('systemctl', 'daemon-reload')
    check_fixture(run('systemctl', 'start', UNIT, check=False).returncode)
    check_fixture(run('systemctl', 'is-failed', UNIT).stdout.strip() == 'failed')
    log = run('journalctl', '-b', '-u', UNIT, '-n', '18', '-o', 'cat').stdout
    if not (hardware.STATE / (BDF + '.json')).is_file():
        raise AssertionError(log)
    if mode == '--interrupt':
        if run('systemctl', 'show', '-P', 'ExecMainStatus', UNIT).stdout.strip() != '77':
            raise AssertionError(log)
    elif json.loads((hardware.STATE / (BDF + '.json')).read_text())['phase'] != 'restored':
        raise AssertionError(log)


def _install_guest_image(value: dict, files: dict, facts: dict) -> Path:
    work = Path('/run/hardware-fixture')
    work.mkdir()
    base = work / 'base.tar'
    base.write_bytes(b'synthetic')
    build.assembly(value, base, work / 'image', version='0.1.0', sequence=7, target_facts=facts)
    overlay = work / 'image/mkosi.extra'
    shutil.copytree(overlay / 'usr/lib/lanrith', '/usr/lib/lanrith', dirs_exist_ok=True)
    for path in (
        'usr/share/lanrith/ownership.json',
        'usr/share/lanrith/hardware.json',
        'etc/nftables.conf',
    ):
        write('/' + path, files[path])
    units = Path('/run/systemd/system')
    write(units / UNIT, files['usr/lib/systemd/system/' + UNIT])
    write(
        units / 'nftables.service',
        Path('/opt/fixture-platform/usr/lib/systemd/system/nftables.service').read_text(),
    )
    write('/etc/systemd/network/10-core.link', files['etc/systemd/network/10-core.link'])
    run('udevadm', 'control', '--reload')
    stage_ssh(files)
    write(
        units / 'lanrith-ssh-host-key.service',
        '[Service]\nType=oneshot\nRemainAfterExit=yes\n'
        'ExecStart=/usr/bin/test -s /var/lib/lanrith/ssh-host-keys/ssh_host_ed25519_key\n',
    )
    run('systemctl', 'mask', '--runtime', 'ssh.socket')
    return units


def _check_binding_failure_recovery(drop: Path, plan: dict) -> None:
    _check_failed_binding(drop, '--fail-vfio')
    check_fixture(hardware.driver_name(DEVICE) == 'e1000e' and hardware.override(DEVICE) == '')
    (restored,) = hardware.netdevs(DEVICE)
    check_fixture(not int((DEVICE / 'net' / restored / 'flags').read_text(), 16) & 1)
    check_fixture(run(STATUS, check=False).returncode)
    sys.stdout.write(
        'Two failed VFIO binds restored e1000e, its empty override and a down netdev.\n'
    )
    sys.stdout.flush()
    run('udevadm', 'settle')
    _check_failed_binding(drop, '--interrupt')
    check_fixture(hardware.driver_name(DEVICE) is None and hardware.netdevs(DEVICE) == [])
    check_fixture(hardware.override(DEVICE) == 'vfio-pci')
    check_fixture(details(check=False)['pci'][0]['driver'] == 'unbound')
    try:
        boot_health.check_features(plan)
    except boot_health.LocalRequirementError:
        pass
    else:
        msg = 'Core ownership check accepted a detached device.'
        raise AssertionError(msg)
    drop.unlink()
    run('systemctl', 'daemon-reload')
    _start()


def _check_reserved_device(group: int, plan: dict, ports: dict) -> None:
    run('systemctl', 'start', 'systemd-networkd.service', 'ssh.service')
    boot_health.check(plan)
    check_fixture(
        all(
            (Path('/sys/class/net') / port / 'ifindex').read_text() == index
            for port, index in ports.items()
        )
    )
    check_fixture(run(STATUS).stdout.strip() == 'Declared router hardware verified.')
    first = details()
    sys.stdout.write(json.dumps(first, sort_keys=True) + '\n')
    sys.stdout.flush()
    (row,) = first['pci']
    check_fixture(
        first['mode'] == 'dormant-reservation'
        and row['driver'] == 'vfio-pci'
        and row['netdevs'] == []
    )
    check_fixture(row['pre_bind']['mac'] == MAC and row['pre_bind']['driver'] == 'e1000e')
    check_fixture(row['pre_bind']['phase'] == 'bound' and row['iommu_members'] == [BDF])
    check_fixture(all(port['mtu'] == ETHERNET_MTU for port in first['linux_ports']))
    check_fixture(
        row['vfio_descriptors']['scan'] == 'complete'
        and row['vfio_descriptors']['observed_pids'] == []
    )
    run('systemctl', 'restart', UNIT)
    check_fixture(details()['pci'][0]['pre_bind'] == row['pre_bind'])
    with Path('/dev/vfio/' + str(group)).open('rb+', buffering=0):
        check_fixture(os.getpid() in details()['pci'][0]['vfio_descriptors']['observed_pids'])
    check_fixture(details()['pci'][0]['vfio_descriptors']['observed_pids'] == [])
    for entry in (DEVICE / 'vfio-dev').glob('vfio*'):
        cdev = Path('/dev/vfio/devices') / entry.name
        if cdev.exists():
            with cdev.open('rb+', buffering=0):
                check_fixture(
                    os.getpid() in details()['pci'][0]['vfio_descriptors']['observed_pids']
                )
            sys.stdout.write('Selected VFIO device cdev descriptor observed.\n')
            sys.stdout.flush()
    pool = first['hugepages']
    with mmap.mmap(
        -1, 2 * 1024 * 1024, flags=mmap.MAP_ANONYMOUS | mmap.MAP_PRIVATE | 0x40000
    ) as page:
        reserved = details()['hugepages']
        check_fixture(reserved['resv_hugepages'] == pool['resv_hugepages'] + 1)
        page[0] = 1
        allocated = details()['hugepages']
        check_fixture(allocated['free_hugepages'] == pool['free_hugepages'] - 1)
        check_fixture(allocated['nr_hugepages'] == pool['nr_hugepages'] == EXPECTED_HUGEPAGES)


def _check_acceleration_modes(
    ownership_path: Path, hardware_path: Path, linux: dict, group: int, name: str
) -> None:
    ownership_path.unlink()
    accel = {'pci': [BDF], 'hugepages_mib': 2048}
    hardware_path.write_text(json.dumps({**linux, 'acceleration': accel}))
    page_only = details()
    check_fixture(page_only['mode'] == 'page-reservation' and page_only['pci'] == [])
    hardware_path.write_text(json.dumps({**linux, 'acceleration': accel, 'vpp_enabled': True}))
    active = details()
    check_fixture(active['mode'] == 'active-vpp' and active['pci'][0]['pre_bind'] is None)
    # Exercise the explicit bind CLI from the original active VPP integration.
    drivers = Path('/sys/bus/pci/drivers')
    (drivers / 'vfio-pci/unbind').write_text(BDF + '\n')
    (DEVICE / 'driver_override').write_text('\n')
    (drivers / 'e1000e/bind').write_text(BDF + '\n')
    run('udevadm', 'settle')
    run(
        '/usr/bin/python3',
        '-m',
        'lanrith.runtime.hardware.hardware',
        'bind',
        '--bdf',
        BDF,
        '--group',
        str(group),
        '--interface',
        name,
        '--mac',
        MAC,
        '--driver',
        'e1000e',
    )
    active = details()
    check_fixture(
        active['pci'][0]['driver'] == 'vfio-pci' and active['pci'][0]['pre_bind']['mac'] == MAC
    )
    sys.stdout.write('Linux-only, page-only and explicit VPP binding modes passed.\n')
    sys.stdout.flush()


def qualify() -> None:
    """Verify ownership transitions, recovery and the resulting systemd service state."""
    guard()
    run('modprobe', 'e1000e')
    run('udevadm', 'settle')
    (name,) = hardware.netdevs(DEVICE)
    check_fixture((DEVICE / 'net' / name / 'address').read_text().strip() == MAC)
    check_fixture(hardware.driver_name(DEVICE) == 'e1000e')
    group = int((DEVICE / 'iommu_group').resolve(strict=True).name)
    hardware.pci_device(BDF, group)
    check_fixture(
        int(Path('/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages').read_text())
        == EXPECTED_HUGEPAGES
    )
    value = config.load(ROOT / 'examples/minimal.yaml')
    value['hardware']['interfaces']['core'] = {
        'name': name,
        'owner': 'vpp',
        'state': 'down',
        'match': {'mac': MAC},
    }
    value['networks']['home'].pop('dhcp4')
    value['networks']['home'].update(dns=False, ra=False)
    value['services'].update(dns={'enabled': False}, dhcp4={'enabled': False})
    value['administration']['serial'] = {'enabled': False}
    facts = {
        'interfaces': [
            {
                'name': name,
                'mac': MAC,
                'pci': BDF,
                'driver': 'e1000e',
                'iommu_group': group,
                'iommu_members': [BDF],
            }
        ],
        'hugepages': {'page_size_mib': 2, 'pages': 1024},
    }
    value = config.normalize(value)
    files = config.render(value, target_facts=facts)
    units = _install_guest_image(value, files, facts)
    for port in ('wan', 'lan'):
        run(
            'ip',
            'link',
            'add',
            port,
            'address',
            value['hardware']['interfaces'][port]['match']['mac'],
            'type',
            'dummy',
        )
        run('ip', 'link', 'set', port, 'up')
    for address in value['networks']['home']['addresses']:
        run('ip', 'address', 'add', address, 'dev', 'lan', *(['nodad'] if ':' in address else []))
    ports = {
        port: (Path('/sys/class/net') / port / 'ifindex').read_text() for port in ('wan', 'lan')
    }
    plan = json.loads(files['usr/share/lanrith/health.json'])

    drop = units / (UNIT + '.d') / 'fixture.conf'

    ownership_path = Path('/usr/share/lanrith/ownership.json')
    hardware_path = Path('/usr/share/lanrith/hardware.json')
    linux = json.loads(hardware_path.read_bytes())
    ownership_path.unlink()
    hardware_path.write_text(
        json.dumps(
            {**linux, 'interfaces': linux['interfaces'] + [{'name': name, 'match': {'mac': MAC}}]}
        )
    )
    baseline = details()
    check_fixture(
        baseline['mode'] == 'linux' and baseline['pci'] == [] and baseline['hugepages'] is None
    )
    check_fixture({'name': name, 'driver': 'e1000e', 'mtu': 1500} in baseline['linux_ports'])
    denied = run(
        'setpriv',
        '--reuid=65534',
        '--regid=65534',
        '--clear-groups',
        STATUS,
        '--details',
        check=False,
    )
    check_fixture(denied.returncode and not denied.stdout and 'require root' in denied.stderr)
    hardware_path.write_text(json.dumps(linux))
    ownership_path.write_text(files['usr/share/lanrith/ownership.json'])
    _check_binding_failure_recovery(drop, plan)
    _check_reserved_device(group, plan, ports)
    # Simulate an already-VFIO function bound outside this binder.
    (hardware.STATE / (BDF + '.json')).unlink()
    run('systemctl', 'restart', UNIT)
    check_fixture(details()['pci'][0]['pre_bind'] is None)
    boot_health.check(plan)
    _check_acceleration_modes(ownership_path, hardware_path, linux, group, name)
    sys.stdout.write(
        'Normal unit restart recovered the interrupted bind. The compiled core gate passed '
        'with real nftables, networkd and SSH. Matching group FD open/close and HugeTLB '
        'reserve/fault were visible.\n'
    )
    sys.stdout.flush()


if __name__ == '__main__':
    if sys.argv[1:] in (['--fail-vfio'], ['--interrupt']):
        sys.exit(injected(sys.argv[1]))
    if sys.argv[1:] != ['--disposable-systemd']:
        msg = 'Requires --disposable-systemd and the emulated PCI fixture.'
        raise SystemExit(msg)
    qualify()
