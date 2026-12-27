# Arr-net on x86-64 UEFI

[Boot files and test evidence](../../artifacts/uefi) were built against rnet-core from `15bb7ea`. The guest runs as a UEFI application and uses boot services until shutdown. No guest operating system is installed.

## Choose an image

| File | Use |
| --- | --- |
| [arrnet-usb.zip](../../artifacts/uefi/arrnet-usb.zip) | Two diagnostic files for an existing empty FAT32 boot volume |
| [arrnet-preflight.img.gz](../../artifacts/uefi/arrnet-preflight.img.gz) | The same diagnostic on a complete 96 MiB GPT disk with a FAT32 EFI system partition |
| [arrnet-stack.img.gz](../../artifacts/uefi/arrnet-stack.img.gz) | QEMU only. Adds the isolated Ethernet test after preflight |

The files are unsigned. Secure Boot can prevent startup. Verify the archives against [SHA256SUMS](../../artifacts/uefi/SHA256SUMS). Raw imaging would overwrite the entire destination drive.

### Headless USB diagnostic

Extract the ZIP at the root of a spare, empty, writable FAT32 USB boot volume. Preserve both `EFI/BOOT/BOOTX64.EFI` and `RNET.TAG`. Choose the stick in the x64 UEFI boot menu. The application never changes boot order. It opens only its own marked boot volume for logging, creates a new numbered file starting at `RNET0001.TXT`, and flushes each line before displaying it. It requests shutdown roughly three seconds after finishing. Read the log after power-off.

| Last checkpoint | What it establishes |
| --- | --- |
| 00 | Firmware loaded the application and the log opened |
| 01 | CPU vendor and firmware graphics protocol availability |
| 02 | Available conventional memory at boot, distinct from installed capacity |
| 03 | Selected ACPI table presence |
| 04 | PCI inventory and candidate Ethernet IDs |
| 05 | Four patterns over 16 MiB of allocated scratch RAM |
| 06 | Procedure finished. Check earlier lines for FAIL or SKIP |

A hard power cut can still lose cached writes. An absent log is inconclusive. The utility cannot run before firmware initializes memory and loads the boot volume. A scratch pass cannot rule out a bad DIMM or identify a faulty slot.

## Replay the checked-in images

Use a Linux host with Bash, Python 3, coreutils, procps, gzip, unzip, mtools, QEMU x86, SeaBIOS VGA ROMs and OVMF with the 4M firmware pair. The scripts use the Debian/Ubuntu layout under `/usr`. Set `RNET_VM_PREFIX` to an absolute alternative prefix with matching bin and share directories if necessary. Run from the repository root without root privileges.

```sh
(cd artifacts/uefi && sha256sum -c SHA256SUMS)
mkdir -p target/uefi
cp artifacts/uefi/arrnet-* target/uefi/
bash scripts/uefi/vm-test.sh
python3 scripts/uefi/vm-stack.py
```

The scripts replace disposable files under `target/uefi/test`. Run one copy of each at a time. The diagnostic test compares the ZIP entries with their disk counterparts, boots twice with different virtual hardware and checks that the first log survives. A third boot is interrupted during the RAM check. A fourth verifies refusal to create a log without the marker.

The network test attaches VirtIO to a private Unix socket pair. It uses no TAP device, host network port or uplink. The guest requests exclusive access to the [UEFI Simple Network Protocol](https://uefi.org/specs/UEFI/2.10/24_Network_Protocols_SNP_PXE_BIS.html). Firmware handles the NIC. `rnet-eth` handles Ethernet II and ARP. `rnet-core` handles IPv4, ICMP, UDP and TCP. The Python peer checks fresh random payloads, checksums, sequence numbers and acknowledgments. The test also reads the guest's final TCP acknowledgment checkpoint from the USB image after shutdown.

The test uses a fixed MAC, 192.0.2.2, a deterministic TCP seed, a bounded one-shot heap and an approximate poll clock. It requires the peer to resolve ARP first. It does not establish routing, physical NIC support or DMA isolation. The [direct hardware harness](../../crates/rnet-efi) is a separate opt-in binary.

## Rebuild from source

The build also uses Rust, gdisk, dosfstools and zip. Files are generated in `target/uefi`. Disk GUIDs, timestamps and FAT volume IDs can vary. Rerun the VM commands above directly on the build outputs.

```sh
rustup target add x86_64-unknown-uefi
bash scripts/uefi/build.sh
bash scripts/uefi/build.sh stack
bash scripts/uefi/vm-test.sh
for run in 1 2 3 4 5; do python3 scripts/uefi/vm-stack.py || exit 1; done
```

## Recorded results

The [host and peer report](../../artifacts/uefi/results.txt) includes build versions, host test names and five independent cold boots. See the [guest log](../../artifacts/uefi/stack-boot.txt), [peer checks](../../artifacts/uefi/peer.txt), [headless log](../../artifacts/uefi/run-0001.txt), [graphics and two NICs](../../artifacts/uefi/run-0002.txt) and [interrupted checkpoint](../../artifacts/uefi/interrupted.txt).

## Downstream devices in the media router

The v0.2 media router uses `scan_ecam_for_nics` with space for two adapters.
`BounceArenaLayout::for_port` assigns 4 MiB strides starting at 0x10000000.
The table builders accept up to four ordered NICs plus a separate auxiliary
window at 0x11000000. A different domain is assigned to each device.
Only the first HDA page allows writes. Activate translation only after
successful population, while bus mastering is disabled. The caller must check
that one remapping unit covers all selected devices.

The optional reclaiming allocator stores free-list entries in unused RAM.
Nine size classes cache blocks from 16 to 4096 bytes. Larger or over-aligned
allocations use a sorted free list with coalescing. Under pressure cached
blocks are returned to that list. Statistics count charged bytes including
rounding. Allocation is serialized and must never run in interrupt context.
The original bump allocator is still available.

Run `cargo test -p rnet-efi --test multi_port` to check mixed-size heap
reuse, PCI discovery and simulated Intel and AMD mappings. These checks
do not exercise physical DMA or establish hardware isolation.
