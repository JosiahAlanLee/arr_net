//! Every `unsafe` block in the project is in this file: three system calls
//! that std doesn't wrap. Linux only.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::Duration;

/// `struct ifreq`, limited to the fields TUNSETIFF reads. 40 bytes on 64-bit Linux.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: libc::c_short,
    _pad: [u8; 22],
}
const _: () = assert!(std::mem::size_of::<IfReq>() == 40);

/// Attach to TUN interface `name`, creating it if we have the privilege to.
/// If it already exists and belongs to this user, no privilege is needed.
pub fn open_tun(name: &str) -> io::Result<File> {
    if name.is_empty() || name.len() > 15 || name.bytes().any(|b| b == 0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name must be 1 to 15 bytes"));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    let mut req = IfReq { name: [0; 16], flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short, _pad: [0; 22] };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: the descriptor is open for the whole call, and `req` is a live,
    // writable buffer of the size the kernel copies, checked above.
    let r = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut req as *mut IfReq) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

/// Wait until `file` is readable or the timeout passes. `None` waits forever.
pub fn wait_readable(file: &File, timeout: Option<Duration>) -> io::Result<()> {
    // Round up, or a sub-millisecond wait would turn into a busy loop.
    let ms = timeout.map_or(-1, |t| t.as_micros().div_ceil(1000).min(60_000) as libc::c_int);
    let mut fd = libc::pollfd { fd: file.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: `fd` is a valid array of exactly one pollfd for the whole call.
    let r = unsafe { libc::poll(&mut fd, 1, ms) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(())
}

/// 16 bytes from the kernel's random number generator.
pub fn secret() -> io::Result<[u8; 16]> {
    let mut key = [0u8; 16];
    let mut filled = 0;
    while filled < key.len() {
        let tail = &mut key[filled..];
        // SAFETY: the pointer and length describe `tail`, which outlives the call.
        let r = unsafe { libc::getrandom(tail.as_mut_ptr().cast(), tail.len(), 0) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if r == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "getrandom returned 0 bytes"));
        }
        filled += r as usize;
    }
    Ok(key)
}
