#!/usr/bin/env bash
# Run from a checkout using rootless Podman and QEMU software emulation.
set -euo pipefail
cd "$(dirname "$0")/../../.."

if ((EUID == 0)); then
    echo "Run this test as an unprivileged user." >&2
    exit 2
fi
if (($# == 0)); then
    mapfile -t cases < <(python3 -c 'from tests.native.network.wan_native import CASES; print(*CASES, sep="\n")')
    set -- "${cases[@]}"
fi
(($# > 0))
for name in "$@"; do
    [[ "$name" =~ ^[a-z0-9-]+$ ]] || exit 2
done

mkdir -p work
scratch=$(mktemp -d "$PWD/work/wan-guest.XXXXXXXX")
cleanup_guest() {
    if [[ -n "${container:-}" ]]; then
        podman rm "$container" >/dev/null
    fi
    rm -rf -- "$scratch"
}
trap cleanup_guest EXIT

base=$(python3 -c 'import json; print(json.load(open("build-inputs.json"))["builder_base"])')
podman build --build-arg "DEBIAN_IMAGE=$base" --iidfile "$scratch/image" tests/native/network/wan-vm
container=$(podman create --network none "$(cat "$scratch/image")")
podman unshare bash -euc '
    root=$(podman mount "$1")
    cp "$root"/boot/vmlinuz-* "$2/kernel"
    cp "$root"/boot/initrd.img-* "$2/initrd"
    mkfs.ext4 -F -q -m 0 -d "$root" "$2/root.ext4" 2500M
    podman unmount "$1"
' -- "$container" "$scratch"

# Only the synthetic fixtures and code travel to the guest. There are no
# shared folders, external interfaces, persistent disks or host credentials.
tar cf "$scratch/tests.tar" --exclude=__pycache__ --exclude='*.pyc' \
    lanrith examples/minimal.yaml examples/pppoe.yaml tests/__init__.py tests/native/__init__.py \
    tests/native/network tests/support

for name in "$@"; do
    echo "Testing WAN $name"
    boot="root=/dev/vda rw quiet console=ttyS0 loglevel=3 systemd.mask=serial-getty@ttyS0.service"
    boot+=" systemd.wants=wan-tests.service systemd.setenv=LANRITH_WAN_CASE=$name"
    TMPDIR="$scratch" timeout 750 qemu-system-x86_64 \
        -no-user-config -nodefaults -machine q35,accel=tcg -cpu max -m 1200 -smp 2 \
        -nic none -no-reboot -display none -serial stdio -monitor none \
        -kernel "$scratch/kernel" -initrd "$scratch/initrd" -append "$boot" \
        -drive "if=virtio,format=raw,file=$scratch/root.ext4,snapshot=on" \
        -drive "if=virtio,format=raw,file=$scratch/tests.tar,readonly=on" \
        -device virtio-rng-pci 2>&1 | tee "$scratch/console"
    grep -Fq "WAN $name passed" "$scratch/console"
done
