//! Short isolated QEMU test only. Firmware owns virtio and all DMA.
use super::*;
#[cfg(not(feature = "router"))]
use rnet_core::{Instant, Stack};
#[cfg(feature = "router")]
#[path = "router.rs"]
mod router;
use rnet_eth::{EthInterface, InterfaceConfig, MacAddr, RxOutcome, TxOutcome};
#[global_allocator]
static HEAP: rnet_efi::alloc_arena::StaticArenaAllocator = rnet_efi::alloc_arena::StaticArenaAllocator::uninitialized();

const MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
#[cfg(not(feature = "router"))]
const IP: [u8; 4] = [192, 0, 2, 2];
const SNP: Guid = Guid(0xa19832b9, 0xac25, 0x11d3, [0x9a, 0x2d, 0, 0x90, 0x27, 0x3f, 0xc1, 0x4d]);
// UEFI 2.10 §24.1, prefix of EFI_SIMPLE_NETWORK_MODE.
#[repr(C)]
struct Mode {
    state: u32,
    hw: u32,
    header: u32,
    other: [u32; 7],
    multicast: [[u8; 32]; 16],
    current: [u8; 32],
}
type Simple = unsafe extern "efiapi" fn(*mut Nic) -> Status;
#[repr(C)]
struct Nic {
    rev: u64,
    start: Simple,
    stop: Simple,
    init: unsafe extern "efiapi" fn(*mut Nic, usize, usize) -> Status,
    reset: Word,
    shutdown: Simple,
    filters: unsafe extern "efiapi" fn(*mut Nic, u32, u32, u8, usize, Handle) -> Status,
    misc: [Word; 4],
    status: unsafe extern "efiapi" fn(*mut Nic, *mut u32, *mut Handle) -> Status,
    send: unsafe extern "efiapi" fn(*mut Nic, usize, usize, *mut u8, Handle, Handle, *mut u16) -> Status,
    recv: unsafe extern "efiapi" fn(*mut Nic, *mut usize, *mut usize, *mut u8, Handle, Handle, *mut u16) -> Status,
    wait: Word,
    mode: *mut Mode,
}
const _: () = {
    assert!(offset_of!(Mode, current) == 552 && offset_of!(Nic, mode) == 120 && offset_of!(Boot, connect) == 264);
};

unsafe fn connect(bs: &Boot, l: &Log) -> Result<()> {
    if core::arch::x86_64::__cpuid(1).ecx & (1 << 31) == 0 {
        return Err(NOT_FOUND);
    }
    let (mut count, mut handles) = (0, null_mut());
    check((bs.handles)(2, &PCI, null_mut(), &mut count, &mut handles))?;
    if handles.is_null() || count > 65536 {
        return Err(BAD);
    }
    let mut connected = 0;
    for &h in slice::from_raw_parts(handles, count) {
        let Ok(p) = bs.get::<Pci>(h, &PCI) else {
            continue;
        };
        let mut id = 0u32;
        if ((*p).read)(p, 2, 0, 1, &mut id) == 0 && matches!(id, 0x10001af4 | 0x10411af4) {
            if (bs.connect)(h, null_mut(), null_mut(), 0) == 0 {
                connected += 1;
            }
        }
    }
    (bs.free_pool)(handles.cast());
    log!(l, "[NET] virtio-net controllers connected={connected}");
    if connected == 0 {
        return Err(NOT_FOUND);
    }
    Ok(())
}
unsafe fn find(bs: &Boot, mac: [u8; 6]) -> Result<Handle> {
    let mut count = 0;
    let mut list = null_mut();
    check((bs.handles)(2, &SNP, null_mut(), &mut count, &mut list))?;
    if list.is_null() {
        return Err(BAD);
    }
    // SNP may live on a child handle. Never assign ingress by enumeration order.
    let mut h = null_mut();
    if count > 0 && count < 1024 {
        for &candidate in slice::from_raw_parts(list, count) {
            let Ok(n) = bs.get::<Nic>(candidate, &SNP) else { continue };
            let Some(m) = (*n).mode.as_ref() else { continue };
            if m.hw == 6 && m.header == 14 && m.current[..6] == mac {
                h = candidate;
                break;
            }
        }
    }
    (bs.free_pool)(list.cast());
    if h.is_null() {
        return Err(NOT_FOUND);
    }
    Ok(h)
}

// Keep the buffer allocated until firmware recycles it, including on timeout.
unsafe fn transmit(n: *mut Nic, bs: &Boot, bytes: &[u8]) -> Result<()> {
    let page = pages(bs, 1)?;
    if bytes.len() > 1514 {
        return Err(BAD);
    }
    let p = page.base as *mut u8;
    ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
    check(((*n).send)(n, 0, bytes.len(), p, null_mut(), null_mut(), null_mut()))?;
    for _ in 0..2000 {
        let mut recycled = null_mut();
        let s = ((*n).status)(n, null_mut(), &mut recycled);
        if s != 0 {
            core::mem::forget(page);
            return Err(s);
        }
        if recycled == p.cast() {
            return Ok(());
        }
        (bs.stall)(100);
    }
    core::mem::forget(page);
    Err(ERROR | 18)
}
pub(super) unsafe fn probe(bs: &Boot, l: &Log, image: Handle) -> Result<()> {
    log!(l, "[NET] BEGIN Arr-net VM test (boot services active)");
    connect(bs, l)?;
    let arena = pages(bs, 4096)?;
    HEAP.init(arena.base as usize, 4096 * 4096);
    core::mem::forget(arena);
    let first = find(bs, MAC)?;
    #[cfg(feature = "router")]
    let second = find(bs, router::SECOND)?;
    with_nic(bs, l, image, first, |a| {
        #[cfg(feature = "router")]
        {
            with_nic(bs, l, image, second, |b| router::run([a, b], bs, l, image))
        }
        #[cfg(not(feature = "router"))]
        {
            exchange(a, bs, l)
        }
    })
}

unsafe fn with_nic(
    bs: &Boot,
    l: &Log,
    image: Handle,
    h: Handle,
    run: impl FnOnce(*mut Nic) -> Result<()>,
) -> Result<()> {
    // An already running UEFI managed network driver may drain our RX queue.
    // Request exclusive access on the test NIC for the duration of this test.
    let mut ptr = null_mut();
    check((bs.open_protocol)(h, &SNP, &mut ptr, image, null_mut(), 0x20))?;
    let result = run_nic(l, ptr.cast(), run);
    check((bs.close_protocol)(h, &SNP, image, null_mut()))?;
    result
}

unsafe fn run_nic(l: &Log, n: *mut Nic, run: impl FnOnce(*mut Nic) -> Result<()>) -> Result<()> {
    if n.is_null() || (*n).mode.is_null() {
        return Err(BAD);
    }
    let m = (*n).mode;
    log!(l, "[NET] exclusive SNP acquired, state={}", (*m).state);
    if (*m).state == 0 {
        check(((*n).start)(n))?;
    }
    if (*m).state == 1 {
        check(((*n).init)(n, 0, 0))?;
    }
    if (*m).state != 2 {
        return Err(BAD);
    }
    let result = check(((*n).filters)(n, 5, 0, 0, 0, null_mut())).and_then(|_| run(n));
    check(((*n).shutdown)(n))?;
    check(((*n).stop)(n))?;
    result
}

#[cfg(not(feature = "router"))]
unsafe fn exchange(n: *mut Nic, bs: &Boot, l: &Log) -> Result<()> {
    let mut eth = EthInterface::<4>::new(InterfaceConfig {
        local_mac: MacAddr(MAC),
        local_ip: rnet_eth::Ipv4Addr(IP),
        netmask: rnet_eth::Ipv4Addr([255, 255, 255, 0]),
        gateway: None,
        rx_policy: Default::default(),
        arp: Default::default(),
    })
    .map_err(|_| BAD)?;
    let mut cfg = rnet_core::Config::new(IP.into());
    cfg.max_connections = 2;
    cfg.max_half_open = 2;
    cfg.send_buffer = 8192;
    cfg.recv_buffer = 8192;
    // Fixed seed only for reproducibility in the socketpair lab.
    let mut stack = Stack::new(cfg, [0x42; 16]);
    stack.udp_bind(7).map_err(|_| BAD)?;
    if !stack.tcp_listen(7) {
        return Err(BAD);
    }
    let (mut rx, mut tx, mut buf) = ([0u8; 2048], [0u8; 1514], [0u8; 1024]);
    let (mut conn, mut udp, mut tcp, mut arp, mut icmp) = (None, false, false, false, false);
    log!(l, "[NET] READY rnet-eth + rnet-core 192.0.2.2 ICMP UDP/7 TCP/7");
    for ms in 0..10000 {
        let now = Instant(ms * 1000);
        let mut size = rx.len();
        let s = ((*n).recv)(n, null_mut(), &mut size, rx.as_mut_ptr(), null_mut(), null_mut(), null_mut());
        if s == 0 {
            match eth.rx_frame(rx.get(..size).ok_or(BAD)?, ms, &mut tx) {
                Ok(RxOutcome::ArpHandled { tx_reply_len: len, .. }) if len > 0 => {
                    transmit(n, bs, &tx[..len])?;
                    if !arp {
                        log!(l, "[NET] ARP reply transmitted");
                        arp = true;
                    }
                }
                Ok(RxOutcome::Ipv4Packet { payload, .. }) => {
                    log!(l, "[NET] RX {} IP bytes protocol {}", payload.len(), payload[9]);
                    stack.receive(now, payload);
                    if stack.stats().malformed > 0 {
                        log!(l, "[NET] malformed packet");
                        return Err(BAD);
                    }
                }
                Err(e) => {
                    log!(l, "[NET] Ethernet error {e:?}");
                    return Err(BAD);
                }
                _ => {}
            }
        } else if s != (ERROR | 6) {
            return Err(s);
        }
        if let Ok((peer, data)) = stack.udp_recv(7) {
            stack.udp_send(7, peer, &data).map_err(|_| BAD)?;
            log!(l, "[NET] UDP echo {} bytes", data.len());
            udp = true;
        }
        if let Some((id, peer)) = stack.tcp_accept(7) {
            log!(l, "[NET] TCP accepted {peer}");
            conn = Some(id);
        }
        if let Some(id) = conn {
            if stack.tcp_can_recv(id) {
                let len = stack.tcp_recv(id, &mut buf).map_err(|_| BAD)?;
                if len > 0 {
                    if stack.tcp_send(id, &buf[..len]).map_err(|_| BAD)? != len {
                        return Err(BAD);
                    }
                    log!(l, "[NET] TCP echo {len} bytes");
                    tcp = true;
                }
            }
        }
        let mut sent = Ok(());
        stack.poll(now, |pkt| {
            if sent.is_err() {
                return;
            }
            sent = match eth.tx_ipv4(pkt, ms, &mut tx) {
                Ok(TxOutcome::FrameReady(len)) => {
                    if pkt.get(9) == Some(&1) {
                        icmp = true;
                    }
                    transmit(n, bs, &tx[..len])
                }
                _ => Err(BAD),
            };
        });
        sent?;
        if arp
            && icmp
            && udp
            && tcp
            && conn.is_some_and(|id| {
                stack.tcp_state(id) == Some(rnet_core::State::Established) && stack.tcp_pending(id) == 0
            })
        {
            log!(l, "[NET] PASS ARP ICMP UDP TCP - TCP data acknowledged");
            return Ok(());
        }
        (bs.stall)(1000);
    }
    Err(ERROR | 18)
}
