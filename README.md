# rnet

`rnet` is an experimental, clean-room TCP/IP stack in Rust. It runs as an ordinary unprivileged process on a Linux TUN interface (`IFF_TUN | IFF_NO_PI`), beside the kernel's stack. A [UEFI boot experiment](scripts/uefi/README.md) runs the same core over a virtual Ethernet adapter in QEMU, with no guest OS.

> **Not for production.** This project has not been externally audited. TCP/IP stacks accumulate subtle state-machine and security edge cases over decades, and Rust's type system only eliminates memory-safety classes of bugs.

## A musical application

[Leviathan Media Router](https://github.com/JosiahAlanLee/leviathan_media_router) boots a [Leviathan](https://github.com/JosiahAlanLee/Leviathan) synthesizer in UEFI. It uses `rnet-efi` for firmware support, `rnet-eth` for Ethernet and ARP, and `rnet-core` for IPv4 and UDP. A [ByteBus LAN](https://github.com/JosiahAlanLee/Leviathan/blob/main/docs/BYTEBUS_LAN.md) datagram changes a register in the synth. The machine generates audio locally.

The isolated QEMU example exchanges state and health messages with a test peer and captures Intel HD Audio output to a WAV file. The audio driver and test harness live in the media router repository. This stack has no dependency on the synthesizer.

## Clean-Room Policy

- Normative inputs are published IETF RFCs and their errata, public operating-system API documentation (such as Linux TUN/TAP documentation), and black-box interoperability tests.
- Implementation logic is not copied, ported, or derived from existing TCP/IP stack source code.
- The Linux kernel is used strictly as a TUN packet transport and as a black-box protocol peer in `scripts/interop.sh`, never as an implementation reference.
- The core's protocol tests live in `crates/rnet-core`. Ethernet and firmware have separate test suites. Simulation cannot establish hardware DMA isolation.

## Architecture

| Path | Responsibility |
| --- | --- |
| `crates/rnet-core` | Sans-I/O protocol codecs (`Reader`, `WireError`, `Checksum`), IPv4, ICMPv4, UDP, TCP state machine, out-of-order reassembly, timers, and bounded queues. `no_std` + `alloc`, zero dependencies, `#![forbid(unsafe_code)]`, and `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable)]`. |
| `crates/rnet-tun` | Linux TUN device attachment, `poll` event loop, monotonic clock, kernel CSPRNG (`getrandom`), and demo client/server (`serve` and `get`). All `unsafe` OS calls are isolated in `crates/rnet-tun/src/sys.rs`. |
| [`crates/rnet-eth`](crates/rnet-eth) | Allocation-free Ethernet II framing, IPv4 padding removal and bounded ARP resolution. |
| [`crates/rnet-efi`](crates/rnet-efi) | x86-64 USB preflight, virtual NIC test and separate experimental hardware harness. |
| `crates/rnet-core/tests/` | Deterministic loss/reordering/corruption two-stack simulator (`sim.rs`), in-process fuzz harness (`fuzz`), and specification traceability / CVE regression suite (`rfc_compliance.rs`). |
| `scripts/interop.sh` | Black-box interoperability suite against the host Linux kernel inside a disposable network and mount namespace (`unshare --net --mount`) with exit cleanup traps. |

The TUN data path is:

```text
Local application
      |
      v
Linux sockets and routing
      |
      v
TUN interface (IP packets only)
      |
      v
rnet IPv4 / ICMPv4 / UDP / TCP
      |
      v
TUN interface
      |
      v
Linux networking and peer
```

Linux TUN interfaces carry raw IP packets rather than Ethernet frames, so Ethernet, ARP, and DHCP are not part of the TUN milestone (TAP, `AF_XDP`, or user-space NIC drivers would be separate milestones). Because packets traverse the kernel's TUN driver and routing code, `rnet` is not independent of the kernel's networking C code.

Existing local programs can communicate **with** an `rnet` endpoint directly through standard kernel sockets routed over TUN. Making existing unmodified programs **originate** their outbound connections through `rnet` requires an application proxy, `LD_PRELOAD` shim, or custom socket integration.

## Implemented Capability Profile

All capabilities below are implemented in `crates/rnet-core` and verified by deterministic unit, RFC-compliance, and simulated-impairment tests (`cargo test --release`). Live kernel interoperability is exercised separately via `scripts/interop.sh` on Linux hosts with namespace privileges.

| Area | Implemented Profile |
| --- | --- |
| Internet checksum | Streaming parity-safe RFC 1071 ones'-complement `Checksum` over arbitrary even and odd byte slices, including IPv4 transport pseudo-headers. |
| IPv4 | RFC 791 and RFC 1122 validation: version, IHL, total length, header checksum, IPv4 option TLV/length/pointer checks, configurable non-zero outbound TTL (`>= 1`), inbound `< 2` TTL acceptance (RFC 1122 §3.2.1.7), Don't Fragment atomic datagrams (RFC 6864), martian/Class-E/broadcast address filtering, and explicit drop + counting (`Stats::fragments`) for fragmented packets. |
| ICMPv4 | Echo Request/Reply, Destination Unreachable generation (Port Unreachable) and reception, embedded-packet validation rejecting non-initial fragments (`WireError::FragmentedQuote`), explicit suppression and counting (`Stats::icmp_deprecated`) of deprecated message types (RFC 6633 Source Quench, RFC 6918 Timestamp/Info/Address Mask), and randomized reply rate limiting. |
| UDP | Port, length, and checksum (`0x0000` uncomputed and `0xffff` zero-equivalent) validation plus a demo echo service. **UDP Options (RFC 9868) are excluded**: trailing surplus-area octets past `udp.length` are isolated in `Udp::surplus`, safely ignored for legacy payload delivery, and counted in `Stats::udp_surplus`. |
| TCP base | RFC 9293 state machine: active and passive open, two-stack 1-RTT simultaneous open (RFC 9293 §3.5 Figure 8), payload on `SYN+ACK`, sequence/window validation (including full-window pure-ACK edge acceptance), out-of-order reassembly, retransmission, orderly close, half-close, and `TIME-WAIT` assassination/reuse handling. |
| TCP timers | RFC 6298 RTT sampling (Karn's algorithm), SRTT/RTTVAR smoothing, exponential RTO backoff (`200 ms ..= 60 s`), §5.7 3-second initial data RTO fallback after `SYN` retransmission, and isolated zero-window persist backoff. |
| TCP congestion control | RFC 5681 slow start and byte-counted congestion avoidance, RFC 5681 §3.2 (RFC 3042) Limited Transmit, fast retransmit, and RFC 6675 recovery with RFC 6582 NewReno fallback. **CUBIC (RFC 9438, which updates RFC 5681) is not implemented** and remains a separate future profile. |
| TCP extensions | Delayed ACKs (`40 ms` / 2 SMSS), zero-window probes, RFC 7323 window scaling (**timestamps and PAWS in RFC 7323 are excluded**), and classical ICMPv4 Type 3 Code 4 Path MTU Discovery hardened per RFC 1191 and RFC 5927 (`>= 576`-byte floor). Stateful PLPMTUD/DPLPMTUD (RFC 4821 / RFC 8899) is not claimed. |
| Demo application | Minimal `rnet serve` (TCP/UDP echo on 7, TCP discard on 9, minimal HTTP fixture on 80 for `curl`) and `rnet get` HTTP/1.0 download client. Not a claim of full HTTP compliance. |

## Security and Resource-Hardening Profile

- **Initial sequence numbers (RFC 9293 §3.4.1):** Keyed SipHash-2-4 over `(local_ip, local_port, remote_ip, remote_port)` plus a `4 us` monotonic clock (`RFC 6528` is historical, obsoleted by `RFC 9293`).
- **Ephemeral port selection (RFC 6056):** Keyed-PRF randomized starting offset across `32768..=65535`, preserving 4-tuple uniqueness and avoiding active listener ports.
- **Blind in-window attack defences (RFC 5961 as updated by RFC 9293):** Stronger profile challenging all synchronized `SYN` segments, in-window `RST` segments where `SEG.SEQ != RCV.NXT` (silently dropping out-of-window `RST`), and `ACK` values outside `[SND.UNA - MAX.SND.WND, SND.MAX]`.
- **Per-connection Challenge-ACK isolation (CVE-2016-5696):** Challenge-ACK throttling is configurable (`Config::challenge_ack_limit` / `--challenge-limit`, default `100/s`) and accounted strictly per connection, with per-TCB immediate-ACK fallback if the shared unbound reply queue saturates during a large packet batch—preventing cross-connection side channels. Unbound closed-port `RST` and ICMP replies use a separate per-second randomized quota (`100..=200/s`, mitigating SAD DNS / CVE-2020-25705).
- **ICMP attack hardening (RFC 5927):** Non-Code-4 ICMP Destination Unreachable messages only abort `SYN-SENT` connections matching `ISS` and are ignored in synchronized states; Code-4 Packet Too Big updates require an in-flight sequence number `[SND.UNA, SND.MAX)` and clamp PMTU to `>= 576` bytes.
- **Bounded memory & CPU:** Explicit caps on total connections, half-open `SYN-RECEIVED` handshakes (evicting oldest half-open or released `TIME-WAIT` entries first), per-listener accept queues, per-connection out-of-order reassembly intervals (`32`), lazy receive-buffer allocation (allocated only after validated payload arrives), and per-port UDP byte + per-datagram bookkeeping charges.
- **Stealth mode:** `--stealth` suppresses closed-port `RST` and ICMP Port Unreachable replies.
- **Checked parsing & arithmetic:** `rnet-core` forbids `unsafe` and denies slice/array indexing, `unwrap`, `expect`, `panic!`, and `unreachable!` outside tests; `overflow-checks = true` is enabled in `[profile.release]`.

### Selective acknowledgments

The stack negotiates [RFC 2018](https://www.rfc-editor.org/rfc/rfc2018) on SYNs. ACKs can report four reassembly ranges, most recent first. The sender tracks up to 32 ranges and limits retransmissions to missing bytes. It retains data until cumulative acknowledgment and discards selective reports on retransmission timeout. [RFC 6675](https://www.rfc-editor.org/rfc/rfc6675) recovery uses new SACK evidence, loss inference, pipe accounting, prioritized retransmission and a single rescue per recovery episode. The 32-range scoreboard ignores extra disjoint reports until space becomes available. Peers without SACK use NewReno. Use `..Default::default()` when constructing `TcpOptions` without the new fields.

The `sack_*` tests in `crates/rnet-core/tests/rfc_compliance.rs` cover negotiation, fallback, wraparound, gap merging, option sizes, fast retransmission and timeout behavior.

## Explicit Non-Goals for This Release

- Production deployment or independence from the Linux kernel's TUN and routing stack
- Ethernet, ARP, and DHCP on the TUN path
- Replacing the system POSIX socket API
- IPv6
- IPv4 fragment reassembly
- RFC 9868 UDP Options parsing or generation (beyond safe legacy surplus-area ignoring)
- RFC 7323 timestamps/PAWS, keepalive, ECN, and RFC 9438 CUBIC
- Stateful Packetization Layer PMTUD (RFC 4821 / RFC 8899)
- DNS, TLS, and general packet filtering
- SYN cookies
- `O(1)` timer wheels for 100,000+ concurrent connections

## Verification and Usage

Run the deterministic unit, RFC-compliance, simulator, and lint checks (requires Rust `1.88` or newer):

```sh
cargo test
cargo test --release
cargo clippy --workspace --all-targets -- -D warnings
```

Run a longer in-process fuzz soak campaign:

```sh
FUZZ_SEED=9 FUZZ_ROUNDS=50000000 cargo test -p rnet-core --release fuzz
```

Run black-box kernel interoperability tests inside a disposable network namespace (requires Linux with `iproute2`, `iputils-ping`, `curl`, `python3`, `util-linux`, and `sudo` / `CAP_SYS_ADMIN` for `unshare --net --mount`):

```sh
scripts/interop.sh
```

Manual TUN session (cleaned up when `rnet0` is deleted):

```sh
cargo build --release
sudo ip tuntap add dev rnet0 mode tun user "$USER"
sudo ip addr add 10.77.0.1/24 dev rnet0
sudo ip link set rnet0 up

target/release/rnet serve          # runs unprivileged
ping -c 3 10.77.0.2
curl http://10.77.0.2/

sudo ip link del rnet0
```

## RFC Traceability Matrix

| Capability | Primary References | Automated Verification |
| --- | --- | --- |
| Internet checksum | [RFC 1071](https://www.rfc-editor.org/info/rfc1071/) | `wire::tests::rfc1071_and_odd_chunk_invariance` |
| IPv4 header, options, TTL, fragments | [RFC 791](https://www.rfc-editor.org/info/rfc791/), [RFC 1122](https://www.rfc-editor.org/info/rfc1122/), [RFC 6864](https://www.rfc-editor.org/info/rfc6864/) | `wire::tests::hostile_tcp_and_ipv4_options`, `rfc_compliance::ipv4_ttl_fragments_and_address_filtering` |
| ICMPv4 echo, errors, deprecated types | [RFC 792](https://www.rfc-editor.org/info/rfc792/), [RFC 6633](https://www.rfc-editor.org/info/rfc6633/), [RFC 6918](https://www.rfc-editor.org/info/rfc6918/) | `rfc_compliance::icmp_deprecated_types_and_fragmented_quotes_ignored`, `scripts/interop.sh` |
| UDP & surplus-area behavior | [RFC 768](https://www.rfc-editor.org/info/rfc768/), [RFC 9868](https://www.rfc-editor.org/info/rfc9868/) | `wire::tests::udp_round_trip_and_rfc9868_surplus`, `rfc_compliance::udp_rfc9868_surplus_and_port_zero_rules` |
| TCP base state machine & simultaneous open | [RFC 9293](https://www.rfc-editor.org/info/rfc9293/), [RFC 1122](https://www.rfc-editor.org/info/rfc1122/) | `sim::clean_link`, `sim::hostile_links`, `sim::simultaneous_open`, `rfc_compliance::full_window_pure_ack_and_finwait2_zero_window_stability` |
| Retransmission timer & §5.7 SYN fallback | [RFC 6298](https://www.rfc-editor.org/info/rfc6298/) | `sim::dead_peer_times_out`, `rfc_compliance::rfc6298_section_5_7_retransmitted_syn_sets_3s_rto_floor` |
| SACK recovery | [RFC 6675](https://www.rfc-editor.org/rfc/rfc6675) | `tcp::recovery::tests`, `rfc_compliance::rfc6675_*` |
| NewReno congestion control & Limited Transmit | [RFC 5681](https://www.rfc-editor.org/info/rfc5681/), [RFC 6582](https://www.rfc-editor.org/info/rfc6582/), [RFC 3042](https://www.rfc-editor.org/info/rfc3042/) (note: [RFC 9438](https://www.rfc-editor.org/info/rfc9438/) CUBIC is deferred) | `rfc_compliance::newreno_back_to_back_recovery_and_limited_transmit`, `sim::hostile_links` |
| Window scaling (timestamps/PAWS excluded) | [RFC 7323](https://www.rfc-editor.org/info/rfc7323/) | `rfc_compliance::rfc6056_ephemeral_ports_and_rfc7323_window_scaling`, `sim::sequence_numbers_wrap` |
| Classical ICMP PMTUD & ICMP hardening | [RFC 1191](https://www.rfc-editor.org/info/rfc1191/), [RFC 5927](https://www.rfc-editor.org/info/rfc5927/) (note: [RFC 4821](https://www.rfc-editor.org/info/rfc4821/) / [RFC 8899](https://www.rfc-editor.org/info/rfc8899/) PLPMTUD is deferred) | `rfc_compliance::pmtud_and_rfc5927_icmp_validation` |
| Blind in-window attacks & challenge-ACK side channel | [RFC 5961](https://www.rfc-editor.org/info/rfc5961/), [CVE-2016-5696](https://access.redhat.com/security/cve/cve-2016-5696) | `sim::blind_reset_and_syn_are_challenged`, `sim::blind_data_injection_needs_a_plausible_ack`, `sim::challenge_acks_are_limited`, `rfc_compliance::cve_2016_5696_cross_connection_challenge_ack_isolation` |
| Ephemeral port randomization | [RFC 6056](https://www.rfc-editor.org/info/rfc6056/) | `rfc_compliance::rfc6056_ephemeral_ports_and_rfc7323_window_scaling` |
| Linux TUN boundary | [Linux TUN/TAP documentation](https://docs.kernel.org/networking/tuntap.html) | `crates/rnet-tun/src/sys.rs`, `scripts/interop.sh` |

## License

Licensed under either of:

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

at your option.
