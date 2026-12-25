use std::fs::File;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant as Clock};

use rnet_core::{Config, Instant, Stack};

use crate::sys;

/// Owns a TUN device and the stack attached to it.
pub struct Runner {
    pub stack: Stack,
    tun: File,
    start: Clock,
    /// Percentage of packets to discard in each direction, for testing.
    loss: u32,
    dice: u64,
}

impl Runner {
    pub fn new(dev: &str, cfg: Config, loss: u32) -> io::Result<Self> {
        let tun = sys::open_tun(dev)?;
        Ok(Runner {
            stack: Stack::new(cfg, sys::secret()?),
            tun,
            start: Clock::now(),
            loss,
            dice: 0x2545_f491_4f6c_dd1d,
        })
    }

    pub fn now(&self) -> Instant {
        Instant::from_micros(self.start.elapsed().as_micros() as u64)
    }

    /// Run until `app` returns true. `app` is called after each batch of
    /// packets, and must do all the work it can before returning.
    pub fn run(&mut self, mut app: impl FnMut(&mut Stack, Instant) -> bool) -> io::Result<()> {
        let mut buf = vec![0u8; 65536];
        loop {
            // Limited batches, so a flood can't starve timers or the application.
            let mut idle = true;
            for _ in 0..64 {
                match self.tun.read(&mut buf) {
                    Ok(n) => {
                        idle = false;
                        if !self.lose() {
                            let now = self.now();
                            self.stack.receive(now, buf.get(..n).unwrap_or(&[]));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            let now = self.now();
            let done = app(&mut self.stack, now);
            // The demo client services its only socket directly. Consume
            // any unused hints before looking for new timer notifications.
            while self.stack.tcp_next_event().is_some() {}
            self.flush(now);
            if done {
                return Ok(());
            }
            // Timers run in flush, after the application callback. Deliver
            // any resulting errors before sleeping on an idle interface.
            if idle && !self.stack.has_tcp_events() {
                let now = self.now();
                let wait = self.stack.poll_at().map(|t| Duration::from_micros(t.0.saturating_sub(now.0)));
                sys::wait_readable(&self.tun, wait)?;
            }
        }
    }

    fn flush(&mut self, now: Instant) {
        let (loss, dice, mut tun) = (self.loss, &mut self.dice, &self.tun);
        self.stack.poll(now, |p| {
            // A full or missing interface counts as packet loss, which TCP repairs.
            if roll(dice) >= loss {
                let _ = tun.write(p);
            }
        });
    }
    fn lose(&mut self) -> bool {
        roll(&mut self.dice) < self.loss
    }
}

/// xorshift, 0 to 99. Only decides which packets the test option drops.
fn roll(s: &mut u64) -> u32 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    ((*s >> 32) % 100) as u32
}
