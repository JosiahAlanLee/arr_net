#!/usr/bin/env bash
set -eu -o pipefail
cd "$(dirname "$0")/../../target/uefi"
root="${RNET_VM_PREFIX:-/usr}"
export PATH="$root/bin:$PATH"
ulimit -c 0
mkdir -p test
gzip -dc arrnet-preflight.img.gz > test/usb.img
for name in RNET.TAG EFI/BOOT/BOOTX64.EFI; do
  unzip -p arrnet-usb.zip "$name" > test/entry.bin
  mtype -i test/usb.img@@1048576 "::/$name" | cmp - test/entry.bin
done
cp "$root/share/OVMF/OVMF_VARS_4M.fd" test/vars.fd
boot(){
 timeout 35 "$root/bin/qemu-system-x86_64" -L "$root/share/qemu" -machine q35,accel=tcg -cpu max,vendor=AuthenticAMD -m 256 -nodefaults -no-reboot -display none -monitor none -nic none -serial file:test/serial-$1.log -drive if=pflash,format=raw,readonly=on,file="$root/share/OVMF/OVMF_CODE_4M.fd" -drive if=pflash,format=raw,file=test/vars.fd -device qemu-xhci,id=xhci -drive file=test/usb.img,format=raw,if=none,id=stick -device usb-storage,bus=xhci.0,drive=stick,bootindex=1 "${@:2}"
}
readlog(){
 mtype -i test/usb.img@@1048576 "::/RNET$1.TXT" |tr -d '\r' |tee "test/run-$1.txt"
 grep -q '\[06\] COMPLETE' "test/run-$1.txt"
 grep -q 'PASS pattern 4/4' "test/run-$1.txt"
}
boot 1
readlog 0001
grep -q GOP=false test/run-0001.txt
boot 2 -device VGA,romfile="$root/share/seabios/vgabios-stdvga.bin" -netdev hubport,id=a,hubid=0 -device e1000e,netdev=a,romfile= -netdev hubport,id=b,hubid=1 -device e1000,netdev=b,romfile=
readlog 0002
grep -q GOP=true test/run-0002.txt
grep -q 'Ethernet=2' test/run-0002.txt
mtype -i test/usb.img@@1048576 ::/RNET0001.TXT |tr -d '\r' |cmp - test/run-0001.txt

# Stop our VM immediately after a flushed RAM pattern marker.
trap 'if [[ -n "${pid:-}" ]]; then kill -TERM "$pid" 2>/dev/null || true; fi' EXIT
truncate -s0 test/serial-cut.log
boot cut &
pid=$!
for i in {1..4000}; do
  if grep -q 'BEGIN pattern 1/4' test/serial-cut.log; then break; fi
  sleep .005
done
grep -q 'BEGIN pattern 1/4' test/serial-cut.log
# boot runs in a subshell. Forward SIGTERM via its timeout process.
pkill -TERM -P "$pid" -x timeout
wait "$pid" || true
pid=
mtype -i test/usb.img@@1048576 ::/RNET0003.TXT |tr -d '\r' |tee test/interrupted.txt
grep -q 'BEGIN pattern 1/4' test/interrupted.txt
if grep -q 'COMPLETE' test/interrupted.txt; then exit 1; fi

# A missing marker must not result in a log anywhere on the boot volume.
mdel -i test/usb.img@@1048576 ::/RNET.TAG
truncate -s0 test/serial-untagged.log
boot untagged &
pid=$!
for i in {1..150}; do
  if grep -q 'cannot open log' test/serial-untagged.log; then break; fi
  sleep .1
done
grep -q 'cannot open log' test/serial-untagged.log
pkill -TERM -P "$pid" -x timeout || true
wait "$pid" || true
pid=
if mdir -i test/usb.img@@1048576 ::/RNET0004.TXT >/dev/null 2>&1; then exit 1; fi
echo 'Verified both boots, partial log and marker refusal'
