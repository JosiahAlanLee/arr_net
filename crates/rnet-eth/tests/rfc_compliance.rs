//! RFC traceability, padding/Etherleak security regression, and bounded ARP state-machine tests.

use rnet_eth::{
    encode_ethernet_ii, parse_ethernet_ii, ArpConfig, ArpOperation, ArpPacket, EthHeader, EthInterface, EtherType,
    InterfaceConfig, Ipv4Addr, MacAddr, RxOutcome, RxPolicy, SendError, TxOutcome, WireError, ETH_HEADER_LEN,
    ETH_MAX_FRAME_LEN, ETH_MIN_FRAME_LEN, ETH_STANDARD_MTU,
};

const LOCAL_MAC: MacAddr = MacAddr::new(0x02, 0x42, 0xac, 0x11, 0x00, 0x02);
const PEER_MAC: MacAddr = MacAddr::new(0x02, 0x42, 0xac, 0x11, 0x00, 0x09);
const GW_MAC: MacAddr = MacAddr::new(0x02, 0x42, 0xac, 0x11, 0x00, 0x01);
const STRANGER_MAC: MacAddr = MacAddr::new(0x02, 0x42, 0xac, 0x11, 0x00, 0xfe);

const LOCAL_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 2);
const PEER_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 9);
const GW_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 1);
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

fn default_iface<const CAP: usize>() -> EthInterface<CAP, ETH_STANDARD_MTU> {
    let cfg = InterfaceConfig {
        local_mac: LOCAL_MAC,
        local_ip: LOCAL_IP,
        netmask: NETMASK,
        gateway: Some(GW_IP),
        rx_policy: RxPolicy::default(),
        arp: ArpConfig::default(),
    };
    match EthInterface::new(cfg) {
        Ok(iface) => iface,
        Err(e) => panic!("valid test config failed: {:?}", e),
    }
}

/// Builds a minimal valid syntactically-correct IPv4 packet of `total_len` (`>= 20`) bytes.
fn build_dummy_ipv4(src: Ipv4Addr, dst: Ipv4Addr, total_len: usize, fill_byte: u8) -> Vec<u8> {
    assert!((20..=ETH_STANDARD_MTU).contains(&total_len));
    let mut pkt = vec![fill_byte; total_len];
    pkt[0] = 0x45; // Version 4, IHL 5 (20 bytes)
    pkt[1] = 0x00;
    let len_be = (total_len as u16).to_be_bytes();
    pkt[2] = len_be[0];
    pkt[3] = len_be[1];
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt
}

#[test]
fn cve_2003_0001_etherleak_tx_bounce_buffer_is_zero_padded() {
    let mut iface = default_iface::<16>();
    let _ = iface.arp_cache_mut().insert_reachable(PEER_IP, PEER_MAC, 100);

    // Simulate a dirty bare-metal TX DMA bounce slot previously holding secret key material (0xAA).
    let mut dirty_dma_slot = [0xAAu8; 128];
    let tiny_ipv4 = build_dummy_ipv4(LOCAL_IP, PEER_IP, 20, 0x55);

    let outcome = iface.tx_ipv4(&tiny_ipv4, 100, &mut dirty_dma_slot);
    assert_eq!(outcome, Ok(TxOutcome::FrameReady(ETH_MIN_FRAME_LEN)));

    // Bytes 0..14 = Ethernet II header, 14..34 = 20-byte IPv4 packet, 34..60 = MUST be 0x00!
    assert!(
        dirty_dma_slot[34..ETH_MIN_FRAME_LEN].iter().all(|&b| b == 0x00),
        "TX minimum-frame padding leaked non-zero bytes from reused DMA bounce buffer!"
    );
    assert_eq!(iface.stats().tx_zero_padded_frames, 1);

    // Verify outbound ARP Requests (14 + 28 = 42 bytes -> padded to 60) ALSO zero bytes 42..60.
    let mut dirty_arp_slot = [0xCCu8; 128];
    let unknown_peer = Ipv4Addr::new(192, 168, 10, 77);
    let miss_pkt = build_dummy_ipv4(LOCAL_IP, unknown_peer, 28, 0x11);
    let arp_out = iface.tx_ipv4(&miss_pkt, 200, &mut dirty_arp_slot);
    assert_eq!(arp_out, Ok(TxOutcome::ArpRequestSent(ETH_MIN_FRAME_LEN)));
    assert!(
        dirty_arp_slot[42..ETH_MIN_FRAME_LEN].iter().all(|&b| b == 0x00),
        "ARP Request padding leaked stale DMA bounce buffer bytes!"
    );
    assert_eq!(iface.stats().tx_zero_padded_frames, 2);
}

#[test]
fn inbound_l2_padding_and_surplus_trailers_are_stripped_with_telemetry() {
    let mut iface = default_iface::<16>();
    let mut reply_buf = [0u8; 128];

    // Case 1: Standard 60-byte wire frame carrying a 28-byte IPv4 packet + 18 bytes of zero pad.
    let ipv4_28 = build_dummy_ipv4(PEER_IP, LOCAL_IP, 28, 0x42);
    let mut wire_60 = [0u8; 60];
    let hdr = EthHeader { dst: LOCAL_MAC, src: PEER_MAC, ethertype: EtherType::IPV4 };
    let (n, _) = encode_ethernet_ii(hdr, &ipv4_28, ETH_STANDARD_MTU, &mut wire_60).unwrap();
    assert_eq!(n, 60);

    // Inject one dirty non-zero pad byte from peer (peer Etherleak) at byte 59.
    wire_60[59] = 0xFE;

    match iface.rx_frame(&wire_60, 500, &mut reply_buf) {
        Ok(RxOutcome::Ipv4Packet { payload, .. }) => {
            assert_eq!(payload.len(), 28);
            assert_eq!(payload, ipv4_28.as_slice());
        }
        other => panic!("expected sanitized 28-byte IPv4 packet, got {:?}", other),
    }
    assert_eq!(iface.stats().rx_l2_pad_stripped, 1);
    assert_eq!(iface.stats().rx_nonzero_l2_pad, 1);
    assert_eq!(iface.stats().rx_l2_surplus_stripped, 0);

    // Case 2: 96-byte frame carrying a 40-byte TCP ACK + 42 surplus trailer bytes beyond 60B floor.
    let ipv4_40 = build_dummy_ipv4(PEER_IP, LOCAL_IP, 40, 0x77);
    let mut wire_96 = vec![0u8; 96];
    wire_96[0..6].copy_from_slice(&LOCAL_MAC.octets());
    wire_96[6..12].copy_from_slice(&PEER_MAC.octets());
    wire_96[12..14].copy_from_slice(&EtherType::IPV4.0.to_be_bytes());
    wire_96[14..54].copy_from_slice(&ipv4_40);
    wire_96[54..96].fill(0x99);

    match iface.rx_frame(&wire_96, 510, &mut reply_buf) {
        Ok(RxOutcome::Ipv4Packet { payload, .. }) => {
            assert_eq!(payload.len(), 40);
            assert_eq!(payload, ipv4_40.as_slice());
        }
        other => panic!("expected 40-byte IPv4 slice, got {:?}", other),
    }
    assert_eq!(iface.stats().rx_l2_surplus_stripped, 1);
}

#[test]
fn ieee8023_length_vlan_runt_and_invalid_mac_rejections() {
    let mut iface = default_iface::<16>();
    let mut reply_buf = [0u8; 128];

    // 1. Runt frame (< 60 bytes when reject_runt_frames == true).
    let runt = [0u8; 59];
    assert_eq!(iface.rx_frame(&runt, 0, &mut reply_buf), Err(WireError::RuntFrame { len: 59 }));
    assert_eq!(iface.stats().rx_runt_drops, 1);

    // 2. Broadcast / multicast source MAC rejection (RFC 1812 §3.3.2).
    let mut bad_src = [0u8; 60];
    bad_src[0..6].copy_from_slice(&LOCAL_MAC.octets());
    bad_src[6..12].copy_from_slice(&MacAddr::BROADCAST.octets());
    bad_src[12..14].copy_from_slice(&EtherType::IPV4.0.to_be_bytes());
    assert_eq!(iface.rx_frame(&bad_src, 0, &mut reply_buf), Err(WireError::InvalidSourceMac(MacAddr::BROADCAST)));
    assert_eq!(iface.stats().rx_invalid_src_mac, 1);

    // 3. IEEE 802.3 length frame (<= 1500) vs undefined gap (1501..=1535) vs 802.1Q VLAN (0x8100).
    let mut frame = [0u8; 60];
    frame[0..6].copy_from_slice(&LOCAL_MAC.octets());
    frame[6..12].copy_from_slice(&PEER_MAC.octets());

    frame[12..14].copy_from_slice(&1500u16.to_be_bytes());
    assert_eq!(iface.rx_frame(&frame, 0, &mut reply_buf), Err(WireError::NonEthernet2Length(1500)));

    frame[12..14].copy_from_slice(&1520u16.to_be_bytes());
    assert_eq!(iface.rx_frame(&frame, 0, &mut reply_buf), Err(WireError::InvalidEtherType(1520)));

    frame[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    assert_eq!(iface.rx_frame(&frame, 0, &mut reply_buf), Err(WireError::VlanTaggedUnsupported(0x8100)));
    assert_eq!(iface.stats().rx_vlan_drops, 1);

    // 4. Foreign unicast destination MAC is cleanly filtered without error.
    frame[0..6].copy_from_slice(&STRANGER_MAC.octets());
    frame[12..14].copy_from_slice(&EtherType::IPV4.0.to_be_bytes());
    assert_eq!(iface.rx_frame(&frame, 0, &mut reply_buf), Ok(RxOutcome::Ignored));
    assert_eq!(iface.stats().rx_dest_filtered, 1);
}

#[test]
fn rfc826_and_rfc1122_arp_resolution_latest_packet_overwrite_and_gateway_routing() {
    let mut iface = default_iface::<16>();
    let mut tx_buf = [0u8; ETH_MAX_FRAME_LEN];
    let mut reply_buf = [0u8; 128];

    // Off-subnet packet to 8.8.8.8 must trigger ARP for GW_IP (192.168.10.1), NOT 8.8.8.8!
    let pkt_v1 = build_dummy_ipv4(LOCAL_IP, REMOTE_IP, 48, 0x11);
    let pkt_v2 = build_dummy_ipv4(LOCAL_IP, REMOTE_IP, 64, 0x22);

    let out1 = iface.tx_ipv4(&pkt_v1, 1_000, &mut tx_buf).unwrap();
    assert_eq!(out1, TxOutcome::ArpRequestSent(60));

    // Inspect transmitted ARP Request on wire: target must be GW_IP.
    let decoded_req = parse_ethernet_ii(&tx_buf[..60], GW_MAC, RxPolicy::default()).unwrap();
    assert_eq!(decoded_req.header.dst, MacAddr::BROADCAST);
    assert_eq!(decoded_req.header.ethertype, EtherType::ARP);
    let arp_req = ArpPacket::parse(decoded_req.payload).unwrap();
    assert_eq!(arp_req.oper, ArpOperation::Request);
    assert_eq!(arp_req.tpa, GW_IP);

    // Sending a second packet 200 ms later (inside 1-Hz window) overwrites pending pkt_v1 with pkt_v2 silently.
    let out2 = iface.tx_ipv4(&pkt_v2, 1_200, &mut tx_buf).unwrap();
    assert_eq!(out2, TxOutcome::QueuedAwaitingArp);
    assert_eq!(iface.stats().arp_pending_overwrites, 1);

    // At t = 1_500 ms (< 1_000 ms interval), poll_tx sends nothing.
    assert_eq!(iface.poll_tx(1_500, &mut tx_buf), Ok(None));

    // At t = 2_000 ms (>= 1_000 ms interval), poll_tx emits 1-Hz ARP Request retry #1.
    assert_eq!(iface.poll_tx(2_000, &mut tx_buf), Ok(Some(60)));
    assert_eq!(iface.stats().arp_tx_requests, 2);

    // Now simulate GW_IP replying with GW_MAC at t = 2_050 ms.
    let gw_reply = ArpPacket::new_reply(GW_MAC, GW_IP, LOCAL_MAC, LOCAL_IP);
    let mut raw_arp = [0u8; 28];
    gw_reply.encode(&mut raw_arp).unwrap();
    let mut gw_wire = [0u8; 60];
    encode_ethernet_ii(
        EthHeader { dst: LOCAL_MAC, src: GW_MAC, ethertype: EtherType::ARP },
        &raw_arp,
        ETH_STANDARD_MTU,
        &mut gw_wire,
    )
    .unwrap();

    let rx_res = iface.rx_frame(&gw_wire, 2_050, &mut reply_buf).unwrap();
    assert_eq!(rx_res, RxOutcome::ArpHandled { tx_reply_len: 0, flushed_ipv4_ready: true });

    // Next poll_tx flushes pkt_v2 (14 + 64 = 78 bytes) addressed to GW_MAC with dst_ip = 8.8.8.8!
    let flushed_len = iface.poll_tx(2_050, &mut tx_buf).unwrap();
    assert_eq!(flushed_len, Some(ETH_HEADER_LEN + 64));
    assert_eq!(&tx_buf[0..6], &GW_MAC.octets());
    assert_eq!(&tx_buf[14..78], pkt_v2.as_slice());
    assert_eq!(iface.stats().arp_pending_flushed, 1);
}

#[test]
fn rfc826_merge_flag_blocks_unsolicited_arp_pollution_and_rfc5227_acd_defends_ip() {
    let mut iface = default_iface::<4>();
    let mut reply_buf = [0u8; 128];

    // 1. Broadcast ARP Request between two unrelated hosts on the LAN (PEER_IP -> 192.168.10.99)
    // MUST NOT allocate an entry in our 4-slot ARP cache!
    let chatter = ArpPacket::new_request(PEER_MAC, PEER_IP, Ipv4Addr::new(192, 168, 10, 99));
    let mut payload = [0u8; 28];
    chatter.encode(&mut payload).unwrap();
    let mut wire = [0u8; 60];
    encode_ethernet_ii(
        EthHeader { dst: MacAddr::BROADCAST, src: PEER_MAC, ethertype: EtherType::ARP },
        &payload,
        ETH_STANDARD_MTU,
        &mut wire,
    )
    .unwrap();

    let res = iface.rx_frame(&wire, 100, &mut reply_buf).unwrap();
    assert_eq!(res, RxOutcome::ArpHandled { tx_reply_len: 0, flushed_ipv4_ready: false });
    assert!(iface.arp_cache().is_empty(), "Unsolicited third-party ARP chatter polluted the ARP cache!");

    // 2. RFC 5227 ACD probe: spa == 0.0.0.0, tpa == LOCAL_IP.
    // Must defend LOCAL_IP with a broadcast reply AND must NOT cache 0.0.0.0!
    let acd_probe = ArpPacket::new_request(STRANGER_MAC, Ipv4Addr::UNSPECIFIED, LOCAL_IP);
    acd_probe.encode(&mut payload).unwrap();
    encode_ethernet_ii(
        EthHeader { dst: MacAddr::BROADCAST, src: STRANGER_MAC, ethertype: EtherType::ARP },
        &payload,
        ETH_STANDARD_MTU,
        &mut wire,
    )
    .unwrap();

    let acd_res = iface.rx_frame(&wire, 200, &mut reply_buf).unwrap();
    assert_eq!(acd_res, RxOutcome::ArpHandled { tx_reply_len: 60, flushed_ipv4_ready: false });
    assert!(iface.arp_cache().is_empty());
    assert_eq!(iface.stats().arp_acd_probes_seen, 1);
    assert_eq!(iface.stats().arp_tx_replies, 1);

    // 3. Direct IP conflict (STRANGER_MAC sends ARP with spa == LOCAL_IP): flagged and not cached!
    let conflict = ArpPacket::new_announcement(STRANGER_MAC, LOCAL_IP);
    conflict.encode(&mut payload).unwrap();
    encode_ethernet_ii(
        EthHeader { dst: MacAddr::BROADCAST, src: STRANGER_MAC, ethertype: EtherType::ARP },
        &payload,
        ETH_STANDARD_MTU,
        &mut wire,
    )
    .unwrap();
    let _ = iface.rx_frame(&wire, 300, &mut reply_buf).unwrap();
    assert_eq!(iface.stats().arp_ip_conflicts, 1);
    assert!(iface.arp_cache().is_empty());
}

#[test]
fn table_full_subnet_scan_dos_protects_inflight_resolutions_and_expires_cleanly() {
    let mut iface = default_iface::<4>();
    let mut tx_buf = [0u8; ETH_MAX_FRAME_LEN];

    // Seed 1 Reachable entry (gateway) at t = 100.
    iface.arp_cache_mut().insert_reachable(GW_IP, GW_MAC, 100).unwrap();

    // Start 3 legitimate Incomplete resolutions -> evicts nothing yet except filling the 3 Empty slots.
    for host in 10u8..13u8 {
        let dst = Ipv4Addr::new(192, 168, 10, host);
        let pkt = build_dummy_ipv4(LOCAL_IP, dst, 24, host);
        assert_eq!(iface.tx_ipv4(&pkt, 500, &mut tx_buf), Ok(TxOutcome::ArpRequestSent(60)));
    }

    // 4th Incomplete resolution evicts the older Reachable entry (GW_IP), filling all 4 slots with Incomplete.
    let dst4 = Ipv4Addr::new(192, 168, 10, 14);
    let pkt4 = build_dummy_ipv4(LOCAL_IP, dst4, 24, 14);
    assert_eq!(iface.tx_ipv4(&pkt4, 500, &mut tx_buf), Ok(TxOutcome::ArpRequestSent(60)));

    // 5th distinct target during the same burst MUST return Err(SendError::ArpTableFull)
    // rather than thrashing the 4 active in-flight ARP handshakes!
    let dst5 = Ipv4Addr::new(192, 168, 10, 15);
    let pkt5 = build_dummy_ipv4(LOCAL_IP, dst5, 24, 15);
    assert_eq!(iface.tx_ipv4(&pkt5, 500, &mut tx_buf), Err(SendError::ArpTableFull));
    assert_eq!(iface.stats().arp_table_full_drops, 1);

    // Advance through 3 retransmit intervals (t = 1500, 2500, 3500) + final timeout (t = 4500).
    for &t in &[1_500u64, 2_500, 3_500] {
        while let Some(len) = iface.poll_tx(t, &mut tx_buf).unwrap() {
            assert_eq!(len, 60);
        }
    }
    assert_eq!(iface.poll_tx(4_500, &mut tx_buf), Ok(None));
    assert_eq!(iface.stats().arp_resolution_timeouts, 4);
    assert!(iface.arp_cache().is_empty());
}
