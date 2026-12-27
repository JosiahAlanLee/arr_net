# Arr-net on x86-64 UEFI

The [preflight and single-port archives](../../artifacts/uefi) were built against rnet-core from `15bb7ea`. The router archive adds configurable source NAT to the stateful two-port demo from `0beac2a`. The guest runs as a UEFI application and uses boot services until shutdown. No guest operating system is installed.

## Choose an image

| File | Use |
| --- | --- |
| [arrnet-usb.zip](../../artifacts/uefi/arrnet-usb.zip) | Two diagnostic files for an existing empty FAT32 boot volume |
| [arrnet-preflight.img.gz](../../artifacts/uefi/arrnet-preflight.img.gz) | The same diagnostic on a complete 96 MiB GPT disk with a FAT32 EFI system partition |
| [arrnet-stack.img.gz](../../artifacts/uefi/arrnet-stack.img.gz) | QEMU only. Adds the isolated Ethernet test after preflight |
| [arrnet-router.img.gz](../../artifacts/uefi/arrnet-router.img.gz) | QEMU only. Routes IPv4 between two isolated VirtIO links |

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

## Two-port routing

```text
192.0.2.17  -----  192.0.2.1 [ UEFI ] 198.51.100.1  -----  198.51.100.23
   peer A            port A             port B                peer B
```

Use the checked-in image after copying the archives as above. The runner also builds a Rust host example with Cargo.

```sh
python3 scripts/uefi/vm-router.py
python3 scripts/uefi/vm-router.py --connections 1000
python3 scripts/uefi/vm-router.py --connections 1000 --reverse
python3 scripts/uefi/vm-router.py --connections 1000 --seconds 60
python3 scripts/uefi/vm-router.py --connections 1000 --seconds 60 --plain
python3 scripts/uefi/vm-router.py --policy-test swap
python3 scripts/uefi/vm-router.py --policy-test invalid
python3 scripts/uefi/vm-router.py --policy-test missing
```

Each VirtIO link uses its own private socket pair. The guest matches NICs by MAC, so the same policy applies when PCI enumeration is reversed. Each link has its own four-entry ARP cache. The first ping waits for the router to resolve B. Each pending entry holds only the latest packet during resolution.

### Outbound NAT

The supplied image enables `masquerade A` in [RNET.FW](RNET.FW). This optional directive may appear once. It maps permitted flows initiated on A to 198.51.100.1 on B, using a distinct port or ICMP echo identifier in 49152–51199 per live entry. Both inside hosts can use the same source port. The router validates checksums before translation, preserves omitted IPv4 UDP checksums and recomputes changed checksums. Time Exceeded quotes use the sender's original addresses and ports.

The reverse path requires the outside address, mapped port or echo ID, protocol, remote address, and remote port or echo sequence to match. The firewall then checks connection state. Direct traffic from B to inside addresses is blocked even when a B rule exists. Slots are recycled on close or expiry. There is no port forwarding or delayed slot reuse. The allocator rotates deterministically, so a late UDP reply from the same remote endpoint could match a reused slot.

Remove the directive for ordinary stateful routing. The `--plain` comparison does this on a disposable copy of the supplied image, leaving the EFI executable unchanged. Applications using the Rust core must call `Firewall::route` for translation. The boolean-only `permits` interface refuses traffic when NAT is enabled.

### Policy

The router reads [RNET.FW](RNET.FW) from the root of its marked boot volume at startup. Edit the file before building, or replace it in an uncompressed test image with mtools. The VM test extracts a fresh copy of the compressed image on every run. Use the policy tests above to change the disposable copy without rebuilding.

Each allow or deny rule has four fields. The first matching rule decides whether a new flow may start. The default is deny. For example, these rules allow new TCP connections from A to port 8080 on B, allow their replies, and block new connections from B. They also deny UDP/9001 from A and permit other UDP destinations from A.

```text
allow A tcp 8080
deny A udp 9001
allow A udp *
```

| Field | Values |
| --- | --- |
| Action | `allow` or `deny` |
| Ingress | `A` or `B` |
| Protocol | `tcp`, `udp` or `echo` |
| Destination port | 1 through 65535 or `*`. Echo requires `*` |

The supplied test policy is narrower for UDP and also allows echo from A and, only in plain routing mode, UDP/9001 from B. Rules are case sensitive. Blank lines and text after `#` are ignored. The UTF-8 file can contain up to 64 rules and 4096 bytes. An empty policy denies all new IPv4 flows. A missing, oversized or invalid policy stops startup. ARP is handled separately on each interface.

### Connection tracking

The guest reserves 2,048 slots shared by both links. Existing flows continue at capacity. New flows are denied until space becomes available. TCP entries track the opening handshake, check sequence and acknowledgment progress, and retire on a matching reset or both FINs being acknowledged. UDP replies must match the reverse tuple. Echo replies must match both identifier and sequence and consume the entry. Denied traffic and packets expiring at this hop cannot refresh entries.

Idle limits are five seconds for echo, 30 seconds for UDP, unfinished handshakes and closing TCP, and five minutes for established TCP. A calibrated TSC supplies time. The VM demo itself exits after two seconds idle following two-way traffic, with a three-minute overall limit. Longer lifetimes are tested with a supplied clock on the host.

This lab covers directly attached IPv4 unicast on two /24s. It rejects off-link sources, fragments, IP options and unsupported protocols. The TCP tracker uses a bounded sequence tolerance and does not reconstruct streams or model the full advertised window. There is no general ICMP error tracking, default route or physical NIC validation.

### What the workload measures

The [host example](../../crates/rnet-core/examples/router_peers.rs) runs two Rust TCP stacks. All clients and all accepted server sockets must be established together before any data is sent. Every segment crosses the VM. By default, a single connection carries 64 KiB each way. For 2–1,000 connections each stream carries its own 1,024-byte random payload and echo. Both ends verify the bytes, drain their send queues and complete the FIN exchange. The test checks the guest's peak and remaining connections against the host result.

Use `--seconds 1` through `--seconds 120` for sustained transfers. Each connection sends and echoes 8,192 bytes per round. The first round uses random data, with subsequent rounds tagged by a counter. All sockets must remain established and all bytes must be verified before another round starts. Wall-clock payload timing begins at the establishment barrier and ends after the last full round. The reported aggregate sums both directions of the echo workload. It excludes headers, handshakes and teardown. Per-direction numbers average over that same interval.

The runner compares Ethernet addresses, decrement of TTL, header checksums, transport bytes and zero padding. It also exercises UDP up to the 1,500-byte IP MTU, ICMP Time Exceeded, ARP resolution, denied flows and invalid packets. See the [guest log](../../artifacts/uefi/router-boot.txt) and [test report](../../artifacts/uefi/router-results.txt). A separate total TCP time includes setup, transfer and close. Endpoints use simulated TCP timers and exchange batches of up to 16 packets. All timings include host processes, per-frame checks and QEMU software emulation. They measure this harness and cannot establish a physical NIC's throughput or the router's maximum forwarding rate.

## Rebuild from source

The build also uses Rust, gdisk, dosfstools and zip. Files are generated in `target/uefi`. Disk GUIDs, timestamps and FAT volume IDs can vary. Rerun the VM commands above directly on the build outputs.

```sh
rustup target add x86_64-unknown-uefi
bash scripts/uefi/build.sh
bash scripts/uefi/build.sh stack
bash scripts/uefi/build.sh router
python3 scripts/uefi/vm-router.py
bash scripts/uefi/vm-test.sh
for run in 1 2 3 4 5; do python3 scripts/uefi/vm-stack.py || exit 1; done
```

## Recorded results

The [host and peer report](../../artifacts/uefi/results.txt) includes build versions, host test names and five independent cold boots. See the [guest log](../../artifacts/uefi/stack-boot.txt), [peer checks](../../artifacts/uefi/peer.txt), [headless log](../../artifacts/uefi/run-0001.txt), [graphics and two NICs](../../artifacts/uefi/run-0002.txt) and [interrupted checkpoint](../../artifacts/uefi/interrupted.txt).
