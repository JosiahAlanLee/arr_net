#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="${RNET_VM_PREFIX:-/usr}/bin:$PATH:/usr/sbin"
export CARGO_TARGET_DIR="$PWD/target"
export RUSTFLAGS="--remap-path-prefix=$HOME=/build"
target=x86_64-unknown-uefi
mkdir -p target/uefi
cd target/uefi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
case "${1:-preflight}" in
  preflight)
    name=arrnet-preflight
    dir=files
    features=()
    ;;
  stack)
    name=arrnet-stack
    dir=stack-files
    features=(--features stack)
    ;;
  router)
    name=arrnet-router
    dir=router-files
    features=(--features router)
    ;;
  *) echo "Expected preflight, stack or router" >&2; exit 2 ;;
esac
cargo build --profile efi --locked --target "$target" -p rnet-efi --bin arrnet-probe "${features[@]}"
mkdir -p "$dir/EFI/BOOT"
cp "../$target/efi/arrnet-probe.efi" "$dir/EFI/BOOT/BOOTX64.EFI"
printf '%s' ARRNET-DIAG-1 > "$dir/RNET.TAG"
img="$tmp/$name.img"
truncate -s 96M "$img"
sgdisk -n 1:2048:194559 -t 1:EF00 -c 1:ARRNET "$img" >/dev/null
mkfs.fat -F32 -h 2048 -n ARRNET -C "$tmp/esp.fat" 96256
mmd -i "$tmp/esp.fat" ::/EFI ::/EFI/BOOT
mcopy -i "$tmp/esp.fat" "$dir/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/
mcopy -i "$tmp/esp.fat" "$dir/RNET.TAG" ::/
if [ "$name" = arrnet-router ]; then
  mcopy -i "$tmp/esp.fat" ../../scripts/uefi/RNET.FW ::/RNET.FW
fi
dd if="$tmp/esp.fat" of="$img" bs=1M seek=1 conv=notrunc,sparse status=none
sgdisk -v "$img"
mdir -i "$img@@1048576" ::/EFI/BOOT
mv "$img" "$name.img"
gzip -n -9 -c "$name.img" > "$name.img.gz"
if [ "$name" = arrnet-preflight ]; then
  (cd "$dir" && zip -Xq "$tmp/arrnet-usb.zip" EFI/BOOT/BOOTX64.EFI RNET.TAG)
  mv "$tmp/arrnet-usb.zip" .
fi
