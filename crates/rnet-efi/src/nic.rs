//! Unified polymorphic NIC handle ([`ActiveNicPmd`]) dispatching across [`I225Pmd`] and [`Rtl8125Pmd`].

use rnet_eth::MacAddr;

use crate::dma::BounceArenaLayout;
use crate::i225::{I225Error, I225Pmd};
use crate::iommu::ActiveIommu;
use crate::pci::{DiscoveredNic, NicKind};
use crate::pmd::NicDriver;
use crate::rtl8125::{Rtl8125Error, Rtl8125Pmd};

/// Combined initialization, negative-control, and TX submission error across supported NIC backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveNicError {
    I225(I225Error),
    Rtl8125(Rtl8125Error),
}

/// Runtime-dispatched Queue-0 bare-metal PMD supporting Intel I225/I226 and Realtek RTL8125/8126/8127.
#[derive(Debug)]
pub enum ActiveNicPmd {
    I225(I225Pmd),
    Rtl8125(Rtl8125Pmd),
}

impl ActiveNicPmd {
    /// Initializes whichever NIC hardware [`DiscoveredNic`] matched during PCIe ECAM scanning.
    ///
    /// # Safety
    /// `nic.mmio_bar_phys()` must point to the identity-mapped MMIO BAR of `nic`, and `arena` must
    /// point to exclusively-owned physical pages.
    pub unsafe fn init_discovered(
        nic: DiscoveredNic,
        arena: BounceArenaLayout,
        max_spins: u32,
    ) -> Result<Self, ActiveNicError> {
        let bar = nic.mmio_bar_phys() as usize;
        match nic.kind {
            // SAFETY: Caller guarantees valid I225 BAR0 MMIO and arena pages.
            NicKind::IntelI225 => {
                unsafe { I225Pmd::init(bar, arena, max_spins) }.map(Self::I225).map_err(ActiveNicError::I225)
            }
            // SAFETY: Caller guarantees valid RTL8125 BAR2 MMIO and arena pages.
            NicKind::RealtekRtl8125 => {
                unsafe { Rtl8125Pmd::init(bar, arena, max_spins) }.map(Self::Rtl8125).map_err(ActiveNicError::Rtl8125)
            }
        }
    }

    #[inline]
    pub const fn driver_label(&self) -> &'static str {
        match self {
            Self::I225(_) => "Intel-I225/I226",
            Self::Rtl8125(_) => "Realtek-RTL8125",
        }
    }

    /// Executes the mandatory boot-time `0xDEAD_0000` unmapped-IOVA DMA fault negative control.
    pub fn verify_iommu_negative_control(
        &mut self,
        iommu: &ActiveIommu,
        expected_source_id: u16,
        fault_poll_spins: u32,
        step_hw_hook: impl FnMut(),
    ) -> Result<(), ActiveNicError> {
        match self {
            Self::I225(d) => d
                .verify_iommu_negative_control(iommu, expected_source_id, fault_poll_spins, step_hw_hook)
                .map_err(ActiveNicError::I225),
            Self::Rtl8125(d) => d
                .verify_iommu_negative_control(iommu, expected_source_id, fault_poll_spins, step_hw_hook)
                .map_err(ActiveNicError::Rtl8125),
        }
    }
}

impl NicDriver for I225Pmd {
    type Error = I225Error;

    #[inline]
    fn driver_name(&self) -> &'static str {
        "Intel-I225/I226"
    }

    #[inline]
    fn mac_addr(&self) -> MacAddr {
        I225Pmd::mac_addr(self)
    }

    #[inline]
    fn is_link_up(&self) -> bool {
        I225Pmd::is_link_up(self)
    }

    #[inline]
    fn poll_rx(&mut self, out_frame: &mut [u8]) -> Option<usize> {
        I225Pmd::poll_rx(self, out_frame)
    }

    #[inline]
    fn submit_tx(&mut self, frame: &[u8]) -> Result<(), Self::Error> {
        I225Pmd::submit_tx(self, frame)
    }
}

impl NicDriver for Rtl8125Pmd {
    type Error = Rtl8125Error;

    #[inline]
    fn driver_name(&self) -> &'static str {
        "Realtek-RTL8125"
    }

    #[inline]
    fn mac_addr(&self) -> MacAddr {
        Rtl8125Pmd::mac_addr(self)
    }

    #[inline]
    fn is_link_up(&self) -> bool {
        Rtl8125Pmd::is_link_up(self)
    }

    #[inline]
    fn poll_rx(&mut self, out_frame: &mut [u8]) -> Option<usize> {
        Rtl8125Pmd::poll_rx(self, out_frame)
    }

    #[inline]
    fn submit_tx(&mut self, frame: &[u8]) -> Result<(), Self::Error> {
        Rtl8125Pmd::submit_tx(self, frame)
    }
}

impl NicDriver for ActiveNicPmd {
    type Error = ActiveNicError;

    #[inline]
    fn driver_name(&self) -> &'static str {
        self.driver_label()
    }

    #[inline]
    fn mac_addr(&self) -> MacAddr {
        match self {
            Self::I225(d) => d.mac_addr(),
            Self::Rtl8125(d) => d.mac_addr(),
        }
    }

    #[inline]
    fn is_link_up(&self) -> bool {
        match self {
            Self::I225(d) => d.is_link_up(),
            Self::Rtl8125(d) => d.is_link_up(),
        }
    }

    #[inline]
    fn poll_rx(&mut self, out_frame: &mut [u8]) -> Option<usize> {
        match self {
            Self::I225(d) => d.poll_rx(out_frame),
            Self::Rtl8125(d) => d.poll_rx(out_frame),
        }
    }

    #[inline]
    fn submit_tx(&mut self, frame: &[u8]) -> Result<(), Self::Error> {
        match self {
            Self::I225(d) => d.submit_tx(frame).map_err(ActiveNicError::I225),
            Self::Rtl8125(d) => d.submit_tx(frame).map_err(ActiveNicError::Rtl8125),
        }
    }
}
