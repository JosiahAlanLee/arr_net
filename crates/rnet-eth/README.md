# `rnet-eth`

Clean-room `#![no_std]`, zero-allocation, zero-dependency, `#![forbid(unsafe_code)]` Layer-2 Ethernet II framing, padding sanitizer, and bounded RFC 826 / RFC 1122 / RFC 5227 ARP state machine for `rnet`.

Designed to sit directly between a bare-metal NIC DMA bounce-buffer driver (e.g., polled Intel I225/I226 or Realtek RTL8125 inside a VT-d / AMD-Vi IOMMU arena) and `rnet-core`.

## Invariants & Security Hardening

- **Zero `unsafe`, zero heap allocations, zero panicking indexing:** Enforces `#![forbid(unsafe_code)]` and denies `clippy::indexing_slicing`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, and `clippy::unreachable`. All wire cursors use checked `.get(..)` / `.get_mut(..)` slices and `checked_add` arithmetic.
- **Outbound Etherleak (CVE-2003-0001) zero-padding:** `encode_ethernet_ii` explicitly zero-fills bytes `[14 + payload.len() .. 60]` on every frame shorter than `60` bytes (`64` bytes minus 4-byte NIC FCS), guaranteeing reused TX DMA bounce slots never leak stale memory onto the LAN.
- **Inbound L2 padding & surplus sanitization:** `sanitize_ipv4_payload` validates IPv4 version/IHL/`Total Length`, slices L3 payloads strictly to `Total Length`, strips 60-byte IEEE 802.3 minimum-frame padding as well as oversized L2 surplus trailers, and flags non-zero peer padding (`rx_nonzero_l2_pad`).
- **IEEE 802.3 & MAC sanity:** Disambiguates IEEE 802.3 LLC lengths (`<= 1500`), undefined EtherTypes (`1501..=1535`), and unsupported `802.1Q`/`802.1ad` VLAN tags, and rejects all-zero, multicast, or broadcast sender MACs (RFC 1812 §3.3.2).
- **Bounded RFC 826 / RFC 1122 / RFC 5227 ARP state machine (`ArpCache<CAP, MTU>`):**
  - Strictly follows RFC 826 `Merge_flag` discipline: unsolicited broadcast ARP traffic between third-party LAN hosts never allocates new cache slots, while existing neighbors still update cleanly on gratuitous announcements.
  - Handles RFC 5227 Address Conflict Detection (`spa == 0.0.0.0`) probes and duplicate-IP conflicts without poisoning the cache.
  - Retains the latest outbound IPv4 packet per `Incomplete` entry (RFC 1122 §2.3.2.1), enforces a 1-Hz per-target request floor and bounded retry timeout, and protects active `Incomplete` resolutions from eviction during subnet-scan floods.

## Workspace Integration with `rnet`

The [UEFI probe](../rnet-efi/src/bin/arrnet-probe/firmware/network.rs) shows the firmware packet path. A direct NIC loop also needs to handle pending ARP requests.
   - **RX:** Copy each completed descriptor frame out of the RX DMA bounce slot into a stack buffer, call `eth.rx_frame(&rx_copy[..len], now_ms, &mut arp_reply_slot)`, immediately submit `arp_reply_slot[..tx_reply_len]` if `tx_reply_len > 0`, and pass `RxOutcome::Ipv4Packet { payload, .. }` directly into `rnet-core`.
   - **TX:** Pass each outbound IPv4 packet from `rnet-core` to `eth.tx_ipv4(pkt, now_ms, &mut tx_bounce_copy)`, and drain `while let Some(len) = eth.poll_tx(now_ms, &mut tx_bounce_copy)?` to flush ARP-unlocked packets and 1-Hz ARP retries.

## Running Verification Suites

```sh
cargo test
cargo test --release
cargo clippy --all-targets -- -D warnings
```
