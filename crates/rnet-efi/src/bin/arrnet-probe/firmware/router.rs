//! Two directly attached links in an isolated QEMU session.
extern crate alloc;
use super::*;
use alloc::vec::Vec;
use rnet_core::forward::{route24, Action};

pub(super) const SECOND: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x57];
const IPS: [[u8; 4]; 2] = [[192, 0, 2, 1], [198, 51, 100, 1]];

fn link(i: usize) -> Result<EthInterface<4>> {
    EthInterface::new(InterfaceConfig {
        local_mac: MacAddr([MAC, SECOND][i]),
        local_ip: rnet_eth::Ipv4Addr(IPS[i]),
        netmask: rnet_eth::Ipv4Addr([255, 255, 255, 0]),
        gateway: None,
        rx_policy: Default::default(),
        arp: Default::default(),
    })
    .map_err(|_| BAD)
}

// Both interfaces are exclusively held until this bounded session returns.
// The timer counts poll intervals, not calibrated wall time.
pub(super) unsafe fn run(nics: [*mut Nic; 2], bs: &Boot, l: &Log) -> Result<()> {
    let mut links = [link(0)?, link(1)?];
    let (mut rx, mut tx) = ([0u8; 2048], [0u8; 1514]);
    let mut packet = Vec::with_capacity(1500);
    let mut forwarded = [0usize; 2];
    let (mut expired, mut dropped, mut last) = (0, 0, 0);
    log!(l, "[ROUTE] READY A 192.0.2.1/24 B 198.51.100.1/24");
    for ms in 0..10000 {
        for i in 0..2 {
            let n = nics[i];
            if let Some(len) = links[i].poll_tx(ms, &mut tx).map_err(|_| BAD)? {
                transmit(n, bs, &tx[..len])?;
            }
            let mut len = rx.len();
            let status = ((*n).recv)(n, null_mut(), &mut len, rx.as_mut_ptr(), null_mut(), null_mut(), null_mut());
            if status == (ERROR | 6) {
                continue;
            }
            check(status)?;
            last = ms;
            let j = 1 - i;
            let frame = rx.get(..len).ok_or(BAD)?;
            match links[i].rx_frame(frame, ms, &mut tx) {
                Ok(RxOutcome::ArpHandled { tx_reply_len: len, .. }) => {
                    if len != 0 {
                        transmit(n, bs, &tx[..len])?;
                    }
                }
                Ok(RxOutcome::Ipv4Packet { dst_mac, payload, .. }) if dst_mac == links[i].config().local_mac => {
                    let deny = (i == 0).then_some(9001);
                    let port = match route24(IPS[i].into(), IPS[j].into(), payload, deny, &mut packet) {
                        Action::Forward => {
                            forwarded[i] += 1;
                            j
                        }
                        Action::TimeExceeded => {
                            expired += 1;
                            i
                        }
                        Action::Drop => {
                            dropped += 1;
                            continue;
                        }
                    };
                    match links[port].tx_ipv4(&packet, ms, &mut tx).map_err(|_| BAD)? {
                        TxOutcome::FrameReady(len) | TxOutcome::ArpRequestSent(len) => {
                            transmit(nics[port], bs, &tx[..len])?
                        }
                        TxOutcome::QueuedAwaitingArp => {}
                    }
                }
                _ => dropped += 1,
            }
        }
        if forwarded.iter().all(|&x| x > 0) && ms - last >= 1500 {
            break;
        }
        (bs.stall)(1000);
    }
    log!(l, "[ROUTE] accepted A->B={} B->A={} expired={expired} dropped={dropped}", forwarded[0], forwarded[1]);
    log!(
        l,
        "[ROUTE] ARP queue flushes A={} B={}",
        links[0].stats().arp_pending_flushed,
        links[1].stats().arp_pending_flushed
    );
    if forwarded.contains(&0) {
        return Err(ERROR | 18);
    }
    Ok(())
}
