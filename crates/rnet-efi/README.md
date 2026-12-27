# rnet-efi

The [USB boot experiment](../../scripts/uefi/README.md) is the tested entry point. All three images run inside x86-64 UEFI with boot services available. None takes over the physical NIC or the IOMMU.

| Target | What runs | Evidence |
| --- | --- | --- |
| `arrnet-probe` | USB checkpoints, firmware inventory and four patterns over 16 MiB of scratch RAM | Headless, graphics, interrupted and unmarked virtual USB boots |
| `arrnet-probe --features stack` | Same checks followed by a short Ethernet exchange using the firmware Simple Network Protocol and `rnet-core` | QEMU VirtIO, independent Python peer, five cold boots |
| `arrnet-probe --features router` | Two-port IPv4 forwarding, outbound NAT, independent ARP caches and a stateful filter configured by [RNET.FW](../../scripts/uefi/RNET.FW) | Two QEMU VirtIO links and a pair of Rust TCP endpoints |
| `rnet-efi --features hardware` | Experimental direct device access and standalone packet responder | Cross-build and host simulations only |

## Experimental hardware harness

The separate hardware binary contains unsafe hardware-specific code. It attempts to leave boot services, configure DMA translation, drive a NIC directly and issue an intentional DMA fault as a negative control. Its assumptions about the device, firmware mappings, memory ownership and isolation have not been validated on physical machines. It is excluded from the distributed images.

- `acpi`, `pci`, `uefi_ffi` and `gop_hud` cover firmware discovery, PCI address lookup and display output.
- `iommu` and `dma` contain Intel VT-d and AMD-Vi setup and descriptor buffer layouts.
- `i225`, `rtl8125` and `nic` contain the Intel and Realtek polled driver experiments.
- `pmd` contains the standalone ICMP and UDP responder. `core_bridge` supplies an adapter for other layer 3 implementations.
- `alloc_arena` provides a bounded bump allocator. The network probe uses it for one short session. Freed allocations are not recycled.

Run the simulated device tests and compile the opt-in binary from the repository root.

```sh
cargo test --locked -p rnet-efi
cargo build --locked --profile efi -p rnet-efi --features hardware --bin rnet-efi --target x86_64-unknown-uefi
```
