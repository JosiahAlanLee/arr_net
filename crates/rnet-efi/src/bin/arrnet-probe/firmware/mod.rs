//! UEFI 2.10 sections 4, 7-9, 13 and 14. Keep boot services alive.
//! No port I/O, MMIO, disk enumeration or writes through the PCI protocol.
use core::{
    fmt::{self, Write},
    mem::{offset_of, size_of},
    ptr::{self, null_mut},
    slice,
};
type Word = usize;
type Handle = *mut ();
type Status = usize;
const ERROR: usize = 1 << 63;
const NOT_FOUND: usize = ERROR | 14;
const BAD: usize = ERROR | 7;
type Result<T> = core::result::Result<T, Status>;

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct Guid(u32, u16, u16, [u8; 8]);
const LOADED: Guid = Guid(0x5b1b31a1, 0x9562, 0x11d2, [0x8e, 0x3f, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
const FS: Guid = Guid(0x964e5b22, 0x6459, 0x11d2, [0x8e, 0x39, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b]);
const PCI: Guid = Guid(0x4cf5b200, 0x68b8, 0x4ca5, [0x9e, 0xec, 0xb2, 0x3e, 0x3f, 0x50, 0x02, 0x9a]);
const GOP: Guid = Guid(0x9042a9de, 0x23dc, 0x4a38, [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a]);
const ACPI: Guid = Guid(0x8868e871, 0xe4f1, 0x11d3, [0xbc, 0x22, 0, 0x80, 0xc7, 0x3c, 0x88, 0x81]);
#[repr(C)]
struct Config {
    guid: Guid,
    address: usize,
}
#[repr(C)]
struct System {
    header: [u64; 3],
    vendor: usize,
    fw_rev: usize,
    cin_handle: usize,
    cin: usize,
    cout_handle: usize,
    cout: *mut Console,
    err: [usize; 2],
    runtime: *mut Runtime,
    boot: *mut Boot,
    entries: usize,
    tables: *const Config,
}
#[repr(C)]
struct Console {
    reset: Word,
    output: unsafe extern "efiapi" fn(*mut Console, *const u16) -> Status,
}
#[repr(C)]
struct Runtime {
    prefix: [Word; 13],
    reset: unsafe extern "efiapi" fn(u32, Status, usize, Handle),
}
#[repr(C)]
struct Boot {
    prefix: [Word; 5],
    alloc: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    free: unsafe extern "efiapi" fn(u64, usize) -> Status,
    map: unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    pool: Word,
    free_pool: unsafe extern "efiapi" fn(Handle) -> Status,
    events: [Word; 9],
    protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut Handle) -> Status,
    image: [Word; 11],
    stall: unsafe extern "efiapi" fn(usize) -> Status,
    watchdog: Word,
    connect: unsafe extern "efiapi" fn(Handle, Handle, Handle, u8) -> Status,
    disconnect: Word,
    open_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut Handle, Handle, Handle, u32) -> Status,
    close_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, Handle, Handle) -> Status,
    info: [Word; 2],
    handles: unsafe extern "efiapi" fn(u32, *const Guid, Handle, *mut usize, *mut *mut Handle) -> Status,
    locate: unsafe extern "efiapi" fn(*const Guid, Handle, *mut Handle) -> Status,
}
#[repr(C)]
struct Image {
    prefix: [Word; 3],
    device: Handle,
}
#[repr(C)]
struct Fs {
    rev: u64,
    volume: unsafe extern "efiapi" fn(*mut Self, *mut *mut File) -> Status,
}
#[repr(C)]
struct File {
    rev: u64,
    open: unsafe extern "efiapi" fn(*mut Self, *mut *mut Self, *const u16, u64, u64) -> Status,
    close: unsafe extern "efiapi" fn(*mut Self) -> Status,
    delete: Word,
    read: unsafe extern "efiapi" fn(*mut Self, *mut usize, *mut u8) -> Status,
    write: unsafe extern "efiapi" fn(*mut Self, *mut usize, *const u8) -> Status,
    info: [Word; 4],
    flush: unsafe extern "efiapi" fn(*mut Self) -> Status,
}
#[repr(C)]
struct Pci {
    pre: [Word; 6],
    read: unsafe extern "efiapi" fn(*mut Self, u32, u32, usize, *mut u32) -> Status,
    rest: [Word; 7],
    location: unsafe extern "efiapi" fn(*mut Self, *mut usize, *mut usize, *mut usize, *mut usize) -> Status,
}
const _: () = {
    assert!(size_of::<Word>() == 8);
    assert!(offset_of!(System, boot) == 96 && offset_of!(System, tables) == 112);
    assert!(offset_of!(Boot, protocol) == 152 && offset_of!(Boot, stall) == 248);
    assert!(offset_of!(Boot, handles) == 312 && offset_of!(Boot, locate) == 320);
    assert!(offset_of!(Runtime, reset) == 104);
    assert!(offset_of!(File, flush) == 80 && offset_of!(Pci, location) == 112);
    assert!(offset_of!(Image, device) == 24);
};
fn check(s: Status) -> Result<()> {
    if s == 0 {
        Ok(())
    } else {
        Err(s)
    }
}
impl Boot {
    // Only use the protocol type paired with its UEFI GUID.
    unsafe fn get<T>(&self, h: Handle, id: &Guid) -> Result<*mut T> {
        let mut p = null_mut();
        check((self.protocol)(h, id, &mut p))?;
        if p.is_null() {
            Err(BAD)
        } else {
            Ok(p.cast())
        }
    }
}
struct Open(*mut File);
impl Drop for Open {
    fn drop(&mut self) {
        unsafe {
            ((*self.0).close)(self.0);
        }
    }
}
impl Open {
    fn open(&self, name: &[u8], flags: u64) -> Result<Self> {
        let mut wide = [0u16; 16];
        if name.len() >= wide.len() {
            return Err(BAD);
        }
        for (o, &c) in wide.iter_mut().zip(name) {
            *o = c as u16;
        }
        let mut p = null_mut();
        unsafe {
            check(((*self.0).open)(self.0, &mut p, wide.as_ptr(), flags, 0))?;
        }
        if p.is_null() {
            Err(BAD)
        } else {
            Ok(Self(p))
        }
    }
}
const MARKER: &[u8] = b"ARRNET-DIAG-1";
unsafe fn boot_volume(bs: &Boot, h: Handle) -> Result<Open> {
    let image = bs.get::<Image>(h, &LOADED)?;
    let fs = bs.get::<Fs>((*image).device, &FS)?;
    let mut root = null_mut();
    check(((*fs).volume)(fs, &mut root))?;
    if root.is_null() {
        return Err(BAD);
    }
    Ok(Open(root))
}
unsafe fn log_file(bs: &Boot, h: Handle) -> Result<(Open, usize)> {
    let root = boot_volume(bs, h)?;
    // Require explicit opt-in on the exact volume that supplied this executable.
    let tag = root.open(b"RNET.TAG", 1)?;
    let mut buf = [0; 32];
    let mut n = buf.len();
    check(((*tag.0).read)(tag.0, &mut n, buf.as_mut_ptr()))?;
    if buf.get(..n) != Some(MARKER) {
        return Err(BAD);
    }
    for i in 1..=9999 {
        let mut name = *b"RNET0000.TXT";
        let mut k = i;
        for d in name[4..8].iter_mut().rev() {
            *d += (k % 10) as u8;
            k /= 10;
        }
        match root.open(&name, 1) {
            Ok(_) => continue,
            Err(NOT_FOUND) => return Ok((root.open(&name, 0x8000_0000_0000_0003)?, i)),
            Err(s) => return Err(s),
        }
    }
    Err(BAD)
}
struct Line {
    buf: [u8; 512],
    n: usize,
}
impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.n + s.len();
        self.buf.get_mut(self.n..end).ok_or(fmt::Error)?.copy_from_slice(s.as_bytes());
        self.n = end;
        Ok(())
    }
}
struct Log {
    file: Open,
    con: *mut Console,
}
fn console(con: *mut Console, b: &[u8]) {
    if con.is_null() {
        return;
    }
    let mut s = [0u16; 513];
    for (c, &a) in s.iter_mut().zip(b) {
        *c = a as u16;
    }
    unsafe {
        ((*con).output)(con, s.as_ptr());
    }
}
impl Log {
    fn line(&self, args: fmt::Arguments) -> Result<()> {
        let mut b = Line { buf: [0; 512], n: 0 };
        write!(b, "{}\r\n", args).map_err(|_| BAD)?;
        let p = self.file.0;
        let mut n = b.n;
        unsafe {
            check(((*p).write)(p, &mut n, b.buf.as_ptr()))?;
            if n != b.n {
                return Err(BAD);
            }
            check(((*p).flush)(p))?;
        }
        console(self.con, &b.buf[..n]);
        Ok(())
    }
}
macro_rules! log {($l:expr, $($a:tt)*)=>{$l.line(format_args!($($a)*))?}}
#[cfg(feature = "stack")]
mod network;

// Read only firmware-described ACPI tables, never arbitrary physical addresses.
fn u32at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
struct Map<'a> {
    raw: &'a [u8],
    stride: usize,
}
impl Map<'_> {
    unsafe fn table(&self, p: usize, n: usize) -> Option<&[u8]> {
        let end = p.checked_add(n)?;
        if p < 4096 || n > 1024 * 1024 {
            return None;
        }
        for d in self.raw.chunks_exact(self.stride) {
            if !matches!(u32at(d, 0), 3 | 4 | 9 | 10) {
                continue;
            }
            let start = u64at(d, 8) as usize;
            let stop = start.checked_add((u64at(d, 24) as usize).checked_mul(4096)?)?;
            if p >= start && end <= stop {
                return Some(slice::from_raw_parts(p as *const u8, n));
            }
        }
        None
    }
    unsafe fn acpi(&self, st: &System) -> Option<(bool, bool, bool, usize)> {
        if st.tables.is_null() || st.entries > 4096 {
            return None;
        }
        let p = slice::from_raw_parts(st.tables, st.entries).iter().find(|x| x.guid == ACPI)?.address;
        let rsdp = self.table(p, 36)?;
        if &rsdp[..8] != b"RSD PTR "
            || rsdp[15] < 2
            || u32at(rsdp, 20) != 36
            || !checksum(rsdp)
            || !checksum(&rsdp[..20])
        {
            return None;
        }
        let x = u64at(rsdp, 24) as usize;
        let h = self.table(x, 36)?;
        let n = u32at(h, 4) as usize;
        if &h[..4] != b"XSDT" || !(36..=32804).contains(&n) || (n - 36) % 8 != 0 {
            return None;
        }
        let t = self.table(x, n)?;
        if !checksum(t) {
            return None;
        }
        let (mut ivrs, mut dmar, mut mcfg, mut skipped) = (false, false, false, 0);
        for entry in t[36..].chunks_exact(8) {
            let a = u64at(entry, 0) as usize;
            let Some(s) = self.table(a, 36) else {
                skipped += 1;
                continue;
            };
            if !matches!(&s[..4], b"IVRS" | b"DMAR" | b"MCFG") {
                continue;
            }
            let len = u32at(s, 4) as usize;
            if len < 36 || !self.table(a, len).is_some_and(checksum) {
                skipped += 1;
                continue;
            }
            match &s[..4] {
                b"IVRS" => ivrs = true,
                b"DMAR" => dmar = true,
                b"MCFG" => mcfg = true,
                _ => (),
            }
        }
        Some((ivrs, dmar, mcfg, skipped))
    }
}
fn checksum(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, x| a.wrapping_add(*x)) == 0
}
struct Pages<'a> {
    base: u64,
    n: usize,
    bs: &'a Boot,
}
impl Drop for Pages<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.bs.free)(self.base, self.n);
        }
    }
}
fn pages(bs: &Boot, n: usize) -> Result<Pages<'_>> {
    let mut base = 0;
    unsafe {
        check((bs.alloc)(0, 2, n, &mut base))?;
    }
    let pages = Pages { base, n, bs };
    if base == 0 || base % 4096 != 0 {
        return Err(BAD);
    }
    Ok(pages)
}
unsafe fn inventory(st: &System, bs: &Boot, l: &Log) -> Result<()> {
    log!(l, "[02] BEGIN firmware memory map");
    let Ok(buf) = pages(bs, 64) else {
        log!(l, "[02] SKIP no memory-map buffer");
        return Ok(());
    };
    let data = buf.base as *mut u8;
    let cap = buf.n * 4096;
    ptr::write_bytes(data, 0, cap);
    let (mut len, mut key, mut stride, mut ver) = (cap, 0, 0, 0);
    let status = (bs.map)(&mut len, data, &mut key, &mut stride, &mut ver);
    if status != 0 || len > cap || stride < 40 || len % stride != 0 {
        log!(l, "[02] SKIP memory map status {status:#x}");
        return Ok(());
    }
    let map = Map { raw: slice::from_raw_parts(data, len), stride };
    let free = map
        .raw
        .chunks_exact(stride)
        .filter(|d| u32at(d, 0) == 7)
        .fold(0u64, |total, d| total.saturating_add(u64at(d, 24)));
    log!(l, "[02] Free conventional memory {} MiB (not installed capacity)", free / 256);
    log!(l, "[03] BEGIN ACPI inventory");
    match map.acpi(st) {
        Some((ivrs, dmar, mcfg, skipped)) => {
            log!(l, "[03] Tables seen: IVRS={ivrs} DMAR={dmar} MCFG={mcfg} skipped={skipped}")
        }
        None => log!(l, "[03] SKIP ACPI inventory unavailable"),
    }
    Ok(())
}
unsafe fn pci(bs: &Boot, l: &Log) -> Result<()> {
    log!(l, "[04] BEGIN firmware PCI inventory (read only)");
    let (mut handles, mut count) = (null_mut(), 0);
    let status = (bs.handles)(2, &PCI, null_mut(), &mut count, &mut handles);
    if status != 0 || handles.is_null() || count > 65536 {
        log!(l, "[04] SKIP no usable PCI list, status {status:#x}");
        return Ok(());
    }
    let result = (|| -> Result<()> {
        let (mut ethernet, mut candidates, mut skipped) = (0, 0, 0);
        for &h in slice::from_raw_parts(handles, count) {
            let Ok(p) = bs.get::<Pci>(h, &PCI) else {
                skipped += 1;
                continue;
            };
            let (mut seg, mut bus, mut dev, mut fun) = (0, 0, 0, 0);
            let mut data = [0u32; 3];
            if ((*p).location)(p, &mut seg, &mut bus, &mut dev, &mut fun) != 0
                || ((*p).read)(p, 2, 0, data.len(), data.as_mut_ptr()) != 0
            {
                skipped += 1;
                continue;
            }
            let vendor = data[0] as u16;
            let id = (data[0] >> 16) as u16;
            let class = data[2] >> 16;
            if class == 0x0200 {
                ethernet += 1;
                let label = match (vendor, id) {
                    (0x8086, 0x15f2 | 0x15f3 | 0x15f7 | 0x15f8 | 0x3100 | 0x125b | 0x125c | 0x125d) => "Intel ID match",
                    (0x10ec, 0x8125 | 0x8126 | 0x8127 | 0x3000) => "Realtek ID match",
                    _ => "unlisted",
                };
                if label != "unlisted" {
                    candidates += 1
                }
                log!(l, "  Ethernet {seg:04x}:{bus:02x}:{dev:02x}.{fun:x} {vendor:04x}:{id:04x} {label}");
            } else if class >> 8 == 3 || class >> 8 == 2 {
                log!(l, "  PCI {seg:04x}:{bus:02x}:{dev:02x}.{fun:x} {vendor:04x}:{id:04x} class={class:04x}");
            }
        }
        log!(l, "[04] PCI handles={count} skipped={skipped} Ethernet={ethernet} rnet ID matches={candidates}");
        Ok(())
    })();
    (bs.free_pool)(handles.cast());
    result
}
unsafe fn scratch(bs: &Boot, l: &Log) -> Result<()> {
    log!(l, "[05] BEGIN 16 MiB scratch RAM check. Cannot identify or clear a DIMM.");
    let Ok(buf) = pages(bs, 4096) else {
        log!(l, "[05] SKIP 16 MiB allocation failed");
        return Ok(());
    };
    let p = buf.base as *mut u64;
    let words = buf.n * 512;
    for pass in 0..4 {
        let value = |i: usize| match pass {
            0 => 0xaaaaaaaaaaaaaaaa,
            1 => 0x5555555555555555,
            2 => (i as u64).wrapping_mul(0x9e3779b97f4a7c15),
            _ => !(i as u64).wrapping_mul(0x9e3779b97f4a7c15),
        };
        log!(l, "[05] BEGIN pattern {}/4", pass + 1);
        for i in 0..words {
            ptr::write_volatile(p.add(i), value(i));
        }
        for i in 0..words {
            let got = ptr::read_volatile(p.add(i));
            if got != value(i) {
                log!(l, "[05] FAIL pattern {} word {} expected {:016x} read {:016x}", pass + 1, i, value(i), got);
                return Ok(());
            }
        }
        log!(l, "[05] PASS pattern {}/4", pass + 1);
    }
    Ok(())
}
unsafe fn run(st: &System, bs: &Boot, l: &Log, num: usize, _image: Handle) -> Result<()> {
    log!(l, "[00] ARRNET PREFLIGHT v1 entered x64 UEFI - RNET{num:04}.TXT");
    log!(l, "[01] BEGIN CPU and graphics");
    let cpu = core::arch::x86_64::__cpuid(0);
    let mut id = [0u8; 12];
    id[..4].copy_from_slice(&cpu.ebx.to_le_bytes());
    id[4..8].copy_from_slice(&cpu.edx.to_le_bytes());
    id[8..].copy_from_slice(&cpu.ecx.to_le_bytes());
    let name = core::str::from_utf8(&id).unwrap_or("unknown");
    let mut g = null_mut();
    let gop = (bs.locate)(&GOP, null_mut(), &mut g) == 0 && !g.is_null();
    log!(l, "[01] CPU vendor={name} firmware graphics GOP={gop}");
    inventory(st, bs, l)?;
    pci(bs, l)?;
    scratch(bs, l)?;
    #[cfg(feature = "stack")]
    if let Err(status) = network::probe(bs, l, _image) {
        log!(l, "[NET] FAIL {status:#x}");
        return Err(status);
    }
    log!(l, "[06] COMPLETE - check earlier FAIL/SKIP lines. Requesting shutdown.");
    Ok(())
}
#[no_mangle]
unsafe extern "efiapi" fn efi_main(image: Handle, st: *const System) -> Status {
    if st.is_null() || (*st).boot.is_null() {
        return BAD;
    }
    let st = &*st;
    let bs = &*st.boot;
    let (file, num) = match log_file(bs, image) {
        Ok(pair) => pair,
        Err(status) => {
            console(st.cout, b"Arr-net: cannot open log on marked boot volume.\r\n");
            return status;
        }
    };
    let l = Log { file, con: st.cout };
    let result = run(st, bs, &l, num, image);
    drop(l);
    if result.is_err() {
        console(st.cout, b"Arr-net: preflight failed. Check USB log.\r\n");
    }
    (bs.stall)(3_000_000);
    if !st.runtime.is_null() {
        ((*st.runtime).reset)(2, 0, 0, null_mut());
    }
    result.err().unwrap_or(0)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop()
    }
}
