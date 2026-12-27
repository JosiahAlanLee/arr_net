//! Two directly attached links in an isolated QEMU session.
extern crate alloc;
use super::*;
use alloc::vec::Vec;
use rnet_core::firewall::{Firewall, Side};
use rnet_core::forward::{route24, Action};
use rnet_efi::clock::TscClock;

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

unsafe fn load_policy(bs: &Boot, image: Handle, l: &Log) -> Result<Firewall> {
    let file = boot_volume(bs, image)?.open(b"RNET.FW", 1)?;
    let mut buf = [0; 4097];
    let mut used = 0;
    loop {
        let tail = buf.get_mut(used..).ok_or(BAD)?;
        if tail.is_empty() {
            return Err(BAD);
        }
        let mut n = tail.len();
        check(((*file.0).read)(file.0, &mut n, tail.as_mut_ptr()))?;
        if n == 0 {
            break;
        }
        if n > tail.len() {
            return Err(BAD);
        }
        used += n;
    }
    let text = core::str::from_utf8(&buf[..used]).map_err(|_| BAD)?;
    match Firewall::parse(text, 2048) {
        Ok(fw) => Ok(fw),
        Err(line) => {
            log!(l, "[FW] invalid RNET.FW line {line}");
            Err(BAD)
        }
    }
}

pub(super) unsafe fn run(nics: [*mut Nic; 2], bs: &Boot, l: &Log, image: Handle) -> Result<()> {
    let mut fw = match load_policy(bs, image, l) {
        Ok(fw) => fw,
        Err(e) => {
            log!(l, "[FW] stopped before forwarding, check RNET.FW");
            return Err(e);
        }
    };
    log!(l, "[FW] RNET.FW rules={} default=deny capacity=2048", fw.rules());
    let start = TscClock::read_tsc();
    check((bs.stall)(50000))?;
    let origin = TscClock::read_tsc();
    let clock = TscClock::from_calibration(origin, origin.saturating_sub(start) / 50);
    let mut links = [link(0)?, link(1)?];
    let (mut rx, mut tx) = ([0u8; 2048], [0u8; 1514]);
    let mut packet = Vec::with_capacity(1500);
    let mut forwarded = [0usize; 2];
    let (mut expired, mut dropped, mut last) = (0, 0, 0);
    log!(l, "[ROUTE] READY A 192.0.2.1/24 B 198.51.100.1/24");
    loop {
        let ms = clock.now_ms();
        if ms >= 180000 {
            return Err(ERROR | 18);
        }
        fw.expire(ms);
        let mut busy = false;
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
            busy = true;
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
                    let action = route24(IPS[i].into(), IPS[j].into(), payload, None, &mut packet);
                    if action != Action::Drop && !fw.permits([Side::A, Side::B][i], payload, ms) {
                        dropped += 1;
                        continue;
                    }
                    let port = match action {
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
        if forwarded.iter().all(|&x| x > 0) && ms.saturating_sub(last) >= 2000 {
            break;
        }
        if !busy {
            (bs.stall)(50);
        }
    }
    let s = fw.stats();
    log!(
        l,
        "[FW] tcp peak={} live={} closed={} table={} expired={} full={}",
        s.peak,
        s.established,
        s.closed,
        fw.tracked(),
        s.expired,
        s.full
    );
    log!(l, "[FW] denied={} invalid={} replies={}", s.denied, s.invalid, s.replies);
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
