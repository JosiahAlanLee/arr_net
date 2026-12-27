//! Deterministic 50,000-round mutation fuzzer and L2 impairment stress test for `rnet-eth`.

use rnet_eth::{
    ArpConfig, EthInterface, EtherType, InterfaceConfig, Ipv4Addr, MacAddr, RxOutcome, RxPolicy, TxOutcome,
    ETH_MAX_FRAME_LEN, ETH_MIN_FRAME_LEN, ETH_STANDARD_MTU,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
    }
}

#[test]
fn deterministic_50k_frame_fuzzer_never_panics_or_leaks_canary_bytes() {
    let local_mac = MacAddr::new(0x02, 0x11, 0x22, 0x33, 0x44, 0x55);
    let local_ip = Ipv4Addr::new(10, 0, 0, 2);
    let gw_ip = Ipv4Addr::new(10, 0, 0, 1);

    let mut iface = EthInterface::<16, ETH_STANDARD_MTU>::new(InterfaceConfig {
        local_mac,
        local_ip,
        netmask: Ipv4Addr::new(255, 255, 255, 0),
        gateway: Some(gw_ip),
        rx_policy: RxPolicy { reject_runt_frames: true, promiscuous: false, accept_ipv4_multicast: true },
        arp: ArpConfig { reachable_ttl_ms: 10_000, retransmit_interval_ms: 1_000, max_retries: 2 },
    })
    .unwrap();

    let mut rng = SplitMix64(0x2612_4092_2DEC_2026);
    let mut rx_buf = [0u8; 1600];
    let mut tx_buf = [0xDEu8; 1600];
    let mut now_ms = 0u64;

    for round in 0..50_000u32 {
        now_ms = now_ms.wrapping_add((rng.next_u64() % 75) + 1);
        let len = (rng.next_u64() as usize) % 1600;
        rng.fill_bytes(&mut rx_buf[..len]);

        // Bias half the fuzz inputs toward semi-structured Ethernet II ARP and IPv4 headers
        // so deep parser and ARP state transitions are heavily exercised.
        if len >= 14 && (round & 1) == 0 {
            if (rng.next_u64() & 1) == 0 {
                rx_buf[0..6].copy_from_slice(&local_mac.octets());
            } else {
                rx_buf[0..6].copy_from_slice(&MacAddr::BROADCAST.octets());
            }
            rx_buf[6] &= 0xfe;
            if rx_buf[6..12] == [0; 6] {
                rx_buf[11] = 1;
            }
            let et = if (rng.next_u64() & 1) == 0 { EtherType::ARP.0 } else { EtherType::IPV4.0 };
            rx_buf[12..14].copy_from_slice(&et.to_be_bytes());

            if et == EtherType::ARP.0 && len >= 42 {
                rx_buf[14..16].copy_from_slice(&1u16.to_be_bytes());
                rx_buf[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
                rx_buf[18] = 6;
                rx_buf[19] = 4;
                let op = ((rng.next_u64() % 3) as u16) + 1;
                rx_buf[20..22].copy_from_slice(&op.to_be_bytes());
                rx_buf.copy_within(6..12, 22);
                if (rng.next_u64() & 3) == 0 {
                    rx_buf[38..42].copy_from_slice(&local_ip.octets());
                }
            } else if et == EtherType::IPV4.0 && len >= 34 {
                rx_buf[14] = 0x45;
                let ip_len = ((rng.next_u64() as usize) % (len - 13)).max(20) as u16;
                rx_buf[16..18].copy_from_slice(&ip_len.to_be_bytes());
            }
        }

        tx_buf.fill(0xDE);
        if let Ok(outcome) = iface.rx_frame(&rx_buf[..len], now_ms, &mut tx_buf) {
            match outcome {
                RxOutcome::Ipv4Packet { payload, .. } => {
                    assert!(payload.len() >= 20 && payload.len() <= len - 14);
                }
                RxOutcome::ArpHandled { tx_reply_len, .. } => {
                    if tx_reply_len > 0 {
                        assert_eq!(tx_reply_len, ETH_MIN_FRAME_LEN);
                        assert!(tx_buf[42..60].iter().all(|&b| b == 0));
                    }
                }
                RxOutcome::Ignored => {}
            }
        }

        if round % 5 == 0 {
            let pkt_len = 20 + ((rng.next_u64() as usize) % 60);
            let mut ipv4 = vec![0x33u8; pkt_len];
            ipv4[0] = 0x45;
            ipv4[2..4].copy_from_slice(&(pkt_len as u16).to_be_bytes());
            ipv4[12..16].copy_from_slice(&local_ip.octets());
            let host = ((rng.next_u64() % 24) as u8).saturating_add(1);
            ipv4[16..20].copy_from_slice(&[10, 0, 0, host]);

            tx_buf.fill(0xBE);
            if let Ok(TxOutcome::FrameReady(n) | TxOutcome::ArpRequestSent(n)) =
                iface.tx_ipv4(&ipv4, now_ms, &mut tx_buf)
            {
                assert!((ETH_MIN_FRAME_LEN..=ETH_MAX_FRAME_LEN).contains(&n));
                if pkt_len + 14 < ETH_MIN_FRAME_LEN {
                    assert!(!tx_buf[..n].contains(&0xBE));
                }
            }
        }

        tx_buf.fill(0xEF);
        if let Ok(Some(n)) = iface.poll_tx(now_ms, &mut tx_buf) {
            assert!((ETH_MIN_FRAME_LEN..=ETH_MAX_FRAME_LEN).contains(&n));
        }
    }
}
