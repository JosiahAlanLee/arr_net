//! USB preflight. The optional stack feature adds a fixed QEMU network test.
#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

#[cfg(all(target_os = "uefi", not(target_arch = "x86_64")))]
compile_error!("The probe uses the x86-64 UEFI ABI and CPUID.");

#[cfg(target_os = "uefi")]
mod firmware;

#[cfg(not(target_os = "uefi"))]
fn main() {
    eprintln!("Use scripts/uefi/build.sh to create the x86-64 UEFI images.");
}
