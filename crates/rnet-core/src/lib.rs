//! A small IPv4 / ICMP / UDP / TCP stack that performs no I/O of its own.
//!
//! The caller feeds raw IP packets in with [`Stack::receive`], passes the
//! current time in, and collects outgoing packets from [`Stack::poll`]. There
//! are no threads, clocks, sockets or system calls in here, so every behaviour
//! can be reproduced in a test.
//!
//! Rules enforced at compile time or by clippy:
//! * `forbid(unsafe_code)`: nothing in this crate can opt out.
//! * No slice indexing, `unwrap`, `expect` or `panic!` outside tests, because a
//!   remotely triggered panic is a denial of service.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable)]

extern crate alloc;

mod buffer;
pub mod firewall;
pub mod forward;
mod hash;
mod seq;
mod stack;
mod tcp;
mod time;
pub mod wire;

pub use seq::Seq;
pub use stack::{Config, ConnId, Stack, Stats, UdpError};
pub use tcp::{State, TcpError};
pub use time::Instant;
pub use wire::WireError;
