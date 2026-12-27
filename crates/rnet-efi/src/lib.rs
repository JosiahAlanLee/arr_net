#![no_std]
#![deny(unsafe_op_in_unsafe_fn, missing_debug_implementations)]

//! Minimal freestanding `x86_64-unknown-uefi` bare-metal network harness for `rnet`:
//! - Zero external crates beyond `rnet-eth` (clean-room UEFI 2.10 C-ABI + GOP bindings in [`uefi_ffi`]).
//! - Safe byte-slice ACPI `RSDP` / `XSDT` / `MCFG` / `DMAR` (VT-d) / `IVRS` (AMD-Vi) discovery in [`acpi`].
//! - Non-identity 2 MiB DMA Bounce Arena (`IOVA 0x1000_0000`) with Read-Only TX payload pages in [`dma`].
//! - Dual-platform Intel VT-d and AMD-Vi MMIO + Command/Event-ring controllers and unified [`iommu::ActiveIommu`].
//! - Zero-flicker, volatile-MMIO UEFI GOP linear framebuffer dashboard and dual-sink console in [`gop_hud`].
//! - Boot-time `0xDEAD_0000` unmapped-IOVA DMA fault negative control before enabling live traffic.
//! - Dual NIC Queue-0 PMDs: Intel I225/I226 (`BAR0`, [`i225`]) and Realtek RTL8125/8126/8127 (`BAR2`, [`rtl8125`]),
//!   unified under [`nic::ActiveNicPmd`] and [`pmd::NicDriver`].
//! - Standalone ICMP + UDP `:7` Echo + UDP `:9100` wire telemetry responder ([`pmd::BringupNetEngine`]) and
//!   zero-`unsafe` `rnet-core` entropy + closure bridge ([`core_bridge::BareMetalRng`], [`core_bridge::FnL3Bridge`]).

pub mod acpi;
pub mod alloc_arena;
pub mod clock;
pub mod core_bridge;
pub mod dma;
pub mod gop_hud;
pub mod i225;
pub mod iommu;
pub mod nic;
pub mod pci;
pub mod pmd;
pub mod rtl8125;
pub mod serial;
pub mod uefi_ffi;
