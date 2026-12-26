//! One TCP connection: RFC 9293 state machine, RFC 6298 retransmission timing,
//! RFC 5681/6582 NewReno congestion control, RFC 7323 window scaling, classical
//! RFC 1191/5927 path MTU discovery, and RFC 5961 per-connection defences
//! against blind reset and injection attacks.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::net::SocketAddrV4;

mod recovery;
use crate::buffer::RecvBuffer;
use crate::seq::Seq;
use crate::time::{Instant, MS, SEC};
use crate::wire::{Tcp, TcpOptions, ACK, FIN, IPV4_HEADER, PSH, RST, SYN, TCP_HEADER};
use recovery::{Map, Send as RecoverySend};

const RTO_INITIAL: u64 = SEC;
const RTO_HANDSHAKE_FALLBACK: u64 = 3 * SEC;
const RTO_MIN: u64 = 200 * MS;
const RTO_MAX: u64 = 60 * SEC;
const DELAYED_ACK: u64 = 40 * MS;
/// How long a connection the application has let go of may make no progress.
const ORPHAN_TIMEOUT: u64 = 60 * SEC;
const SYN_RETRIES: u32 = 4;
const DATA_RETRIES: u32 = 10;
const DEFAULT_PEER_MSS: u16 = 536;
/// Below this a peer could make us send floods of nearly empty packets.
const MIN_MSS: u32 = 88;
/// Lowest path MTU accepted from an ICMP message (RFC 791 / RFC 1191 / RFC 5927).
const MIN_PATH_MTU: u32 = 576;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpError {
    /// Nothing to read, or no room to write, right now.
    WouldBlock,
    /// The write side has already been shut down.
    WriteClosed,
    Reset,
    Refused,
    TimedOut,
    Aborted,
    /// No such connection.
    NotFound,
    /// Connection limit reached, or no free local port.
    NoResources,
}

/// What the stack must do right after a segment has been processed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    None,
    /// Send an ACK now without merging it with others: duplicate ACKs are how
    /// the peer notices a loss.
    AckNow,
    /// Send a bare RST with this sequence number.
    Reset(Seq),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AckDue {
    No,
    At(Instant),
    Now,
}

pub(crate) struct TcpParams {
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub iss: Seq,
    pub mtu: u16,
    pub ttl: u8,
    pub send_buffer: usize,
    pub recv_buffer: usize,
    pub time_wait: u64,
    pub challenge_ack_limit: u32,
}

pub(crate) struct Tcb {
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub state: State,
    pub error: Option<TcpError>,
    /// The application has given up its handle; clean up without it.
    pub released: bool,
    time_wait: u64,
    ttl: u8,

    // Sending. `tx` holds every byte from `snd_una` onwards, sent or not.
    iss: Seq,
    snd_una: Seq,
    /// Next to send. Moves back to `snd_una` after a timeout.
    snd_nxt: Seq,
    /// Highest ever sent.
    snd_max: Seq,
    snd_wnd: u32,
    max_snd_wnd: u32,
    snd_wl1: Seq,
    snd_wl2: Seq,
    snd_scale: u8,
    mss: u32,
    our_mss: u16,
    tx: VecDeque<u8>,
    tx_cap: usize,
    fin_queued: bool,
    pending_rst: bool,

    // Receiving.
    rcv_nxt: Seq,
    /// Right edge of the window we've advertised. Never moves left.
    rcv_edge: Seq,
    rcv_scale: u8,
    scaling: bool,
    sack: bool,
    reported: [Option<(Seq, Seq)>; 4],
    // Sorted, disjoint offsets from SND.UNA. Never release data on SACK alone.
    scoreboard: Vec<(u32, u32)>,
    rx: RecvBuffer,
    peer_fin: Option<Seq>,
    peer_done: bool,
    ack_due: AckDue,
    unacked_bytes: u32,
    challenge_window: Instant,
    challenge_count: u32,
    challenge_limit: u32,

    // Timers.
    retransmit_at: Option<Instant>,
    persist_at: Option<Instant>,
    persist_backoff: u64,
    expire_at: Option<Instant>,
    probe_now: bool,
    retries: u32,
    rto: u64,
    srtt: Option<(u64, u64)>,
    /// Segment being timed: its end and when it left (Karn's algorithm).
    timing: Option<(Seq, Instant)>,

    // Congestion control.
    cwnd: u32,
    ssthresh: u32,
    ca_bytes: u32,
    dup_acks: u32,
    recovering: bool,
    recover: Seq,
    resend_head: bool,
    // RFC 6675 markers are exclusive ends, like snd_max and recover.
    high_rxt: Seq,
    rescue_rxt: Seq,
    pipe: u32,
    limited_bytes: u32,

    pub retransmits: u64,
}

fn scale_for(cap: usize) -> u8 {
    (0..14).find(|s| cap >> s <= 0xffff).unwrap_or(14)
}

impl Tcb {
    fn new(p: TcpParams, state: State) -> Self {
        let our_mss = p.mtu.saturating_sub((IPV4_HEADER + TCP_HEADER) as u16);
        let now = Instant(0);
        Tcb {
            local: p.local,
            remote: p.remote,
            state,
            error: None,
            released: false,
            time_wait: p.time_wait,
            ttl: p.ttl.max(1),
            iss: p.iss,
            snd_una: p.iss,
            snd_nxt: p.iss,
            snd_max: p.iss,
            snd_wnd: 0,
            max_snd_wnd: 0,
            snd_wl1: Seq(0),
            snd_wl2: Seq(0),
            snd_scale: 0,
            mss: u32::from(DEFAULT_PEER_MSS.min(our_mss)),
            our_mss,
            tx: VecDeque::new(),
            tx_cap: p.send_buffer,
            fin_queued: false,
            pending_rst: false,
            rcv_nxt: Seq(0),
            rcv_edge: Seq(0),
            rcv_scale: scale_for(p.recv_buffer),
            scaling: false,
            sack: false,
            reported: [None; 4],
            scoreboard: Vec::new(),
            rx: RecvBuffer::new(p.recv_buffer),
            peer_fin: None,
            peer_done: false,
            ack_due: AckDue::No,
            unacked_bytes: 0,
            challenge_window: now,
            challenge_count: 0,
            challenge_limit: p.challenge_ack_limit,
            retransmit_at: None,
            persist_at: None,
            persist_backoff: RTO_INITIAL,
            expire_at: None,
            probe_now: false,
            retries: 0,
            rto: RTO_INITIAL,
            srtt: None,
            timing: None,
            cwnd: 0,
            ssthresh: u32::MAX,
            ca_bytes: 0,
            dup_acks: 0,
            recovering: false,
            recover: p.iss,
            resend_head: false,
            high_rxt: p.iss,
            rescue_rxt: p.iss,
            pipe: 0,
            limited_bytes: 0,
            retransmits: 0,
        }
    }

    pub fn connect(p: TcpParams) -> Self {
        Tcb::new(p, State::SynSent)
    }

    pub fn accept(p: TcpParams, syn: &Tcp) -> Self {
        let mut t = Tcb::new(p, State::SynReceived);
        t.learn_syn(syn);
        t
    }

    fn learn_syn(&mut self, syn: &Tcp) {
        self.rcv_nxt = syn.seq.add(1);
        self.rcv_edge = self.rcv_nxt.add(self.rx.free().min(0xffff) as u32);
        self.mss = u32::from(syn.options.mss.unwrap_or(DEFAULT_PEER_MSS).min(self.our_mss)).max(MIN_MSS);
        // RFC 7323 window scaling only; timestamps/PAWS are excluded from this profile.
        self.sack = syn.options.sack_permitted;
        self.scaling = syn.options.window_scale.is_some();
        self.snd_scale = syn.options.window_scale.unwrap_or(0);
        self.snd_wnd = u32::from(syn.window); // never scaled on a SYN (RFC 7323 §2.2)
        self.max_snd_wnd = self.snd_wnd;
        self.snd_wl1 = syn.seq;
        self.snd_wl2 = self.iss;
        self.cwnd = (10 * self.mss).min((2 * self.mss).max(14_600));
    }

    /// RFC 6298 section 5.7: if a SYN timer expired during handshake setup,
    /// initialize the data-phase RTO to at least 3 seconds.
    fn finish_handshake_rto(&mut self) {
        if self.srtt.is_none() && self.retransmits > 0 {
            self.rto = self.rto.max(RTO_HANDSHAKE_FALLBACK);
        }
    }

    pub fn schedule_ack_now(&mut self) {
        self.ack_due = AckDue::Now;
    }

    // ---- application side ----

    pub fn send(&mut self, data: &[u8]) -> Result<usize, TcpError> {
        if let Some(e) = self.error {
            return Err(e);
        }
        if self.fin_queued {
            return Err(TcpError::WriteClosed);
        }
        match self.state {
            State::Established | State::CloseWait => {}
            State::SynSent | State::SynReceived => return Err(TcpError::WouldBlock),
            _ => return Err(TcpError::WriteClosed),
        }
        let n = data.len().min(self.tx_cap.saturating_sub(self.tx.len()));
        if n == 0 && !data.is_empty() {
            return Err(TcpError::WouldBlock);
        }
        self.tx.extend(data.iter().take(n));
        Ok(n)
    }

    /// `Ok(0)` means the peer has finished sending.
    pub fn recv(&mut self, out: &mut [u8]) -> Result<usize, TcpError> {
        let n = self.rx.read(out);
        if n > 0 {
            // Tell the peer once reading has opened the window by a useful amount.
            if !self.peer_done && self.window_growth() >= self.window_step() {
                self.ack_due = AckDue::Now;
            }
            return Ok(n);
        }
        if self.peer_done {
            return Ok(0);
        }
        Err(self.error.unwrap_or(TcpError::WouldBlock))
    }

    /// Finish sending: everything already queued goes out, then a FIN.
    pub fn shutdown(&mut self) {
        match self.state {
            State::Established | State::SynReceived => self.state_after_fin(State::FinWait1),
            State::CloseWait => self.state_after_fin(State::LastAck),
            State::SynSent => self.fail(TcpError::Aborted, false),
            _ => {}
        }
    }
    fn state_after_fin(&mut self, s: State) {
        self.fin_queued = true;
        // During the handshake the move happens once the handshake completes.
        if self.state != State::SynReceived {
            self.state = s;
        }
    }

    /// The application no longer wants this connection.
    pub fn release(&mut self, now: Instant) {
        self.released = true;
        if self.rx.readable() > 0 && self.state != State::Closed {
            // Unread data is being thrown away, so say so (RFC 2525 section 2.17).
            return self.abort();
        }
        self.shutdown();
        if self.state != State::TimeWait {
            self.expire_at = Some(now.after(ORPHAN_TIMEOUT));
        }
    }

    pub fn abort(&mut self) {
        let synchronized = !matches!(self.state, State::SynSent | State::TimeWait | State::Closed);
        self.fail(TcpError::Aborted, synchronized);
    }

    fn fail(&mut self, e: TcpError, send_rst: bool) {
        if self.state == State::Closed {
            return;
        }
        self.error = Some(e);
        self.pending_rst = send_rst;
        self.enter_closed();
    }

    fn enter_closed(&mut self) {
        self.state = State::Closed;
        self.retransmit_at = None;
        self.persist_at = None;
        self.probe_now = false;
        self.expire_at = None;
        self.ack_due = AckDue::No;
        self.tx = VecDeque::new();
    }

    pub fn is_dead(&self) -> bool {
        self.state == State::Closed && !self.pending_rst
    }

    // ---- receiving segments ----

    pub fn on_segment(&mut self, now: Instant, seg: &Tcp) -> Reply {
        match self.state {
            State::Closed => Reply::None,
            State::SynSent => self.on_segment_syn_sent(now, seg),
            _ => self.on_segment_synchronized(now, seg),
        }
    }

    fn on_segment_syn_sent(&mut self, now: Instant, seg: &Tcp) -> Reply {
        let acks_syn = seg.has(ACK) && seg.ack.gt(self.iss) && seg.ack.le(self.snd_max);
        if seg.has(ACK) && !acks_syn {
            return if seg.has(RST) { Reply::None } else { Reply::Reset(seg.ack) };
        }
        if seg.has(RST) {
            if acks_syn {
                self.fail(TcpError::Refused, false);
            }
            return Reply::None;
        }
        if !seg.has(SYN) {
            return Reply::None;
        }
        self.learn_syn(seg);
        self.retries = 0;
        if acks_syn {
            self.sample_rtt(now, seg.ack);
            self.finish_handshake_rto();
            self.snd_una = seg.ack;
            self.snd_nxt = seg.ack;
            self.snd_wl2 = seg.ack;
            self.retransmit_at = None;
            self.state = State::Established;
            self.ack_due = AckDue::Now;
            if !seg.payload.is_empty() || seg.has(FIN) {
                let window = self.rcv_edge.since(self.rcv_nxt);
                let data_seg = Tcp { seq: seg.seq.add(1), flags: seg.flags & !SYN, ..*seg };
                let reply = self.on_payload(now, &data_seg, window);
                self.ack_due = AckDue::Now;
                return reply;
            }
        } else {
            // Both ends connected to each other at once (RFC 9293 §3.5): answer with SYN+ACK.
            self.state = State::SynReceived;
            self.snd_nxt = self.iss;
        }
        Reply::None
    }

    fn on_segment_synchronized(&mut self, now: Instant, seg: &Tcp) -> Reply {
        let window = self.rcv_edge.since(self.rcv_nxt);

        if self.state == State::SynReceived && seg.has(SYN) && seg.seq.add(1) == self.rcv_nxt {
            if !seg.has(ACK) {
                // Our SYN+ACK was lost and the peer is asking again.
                self.snd_nxt = self.iss;
                return Reply::None;
            }
            // Simultaneous open completion (RFC 9293 section 3.5 Figure 8):
            // peer's SYN+ACK acknowledges our SYN directly in SYN-RECEIVED.
            if !(seg.ack.gt(self.snd_una) && seg.ack.le(self.snd_max)) {
                return Reply::Reset(seg.ack);
            }
            self.sample_rtt(now, seg.ack);
            self.finish_handshake_rto();
            self.snd_una = seg.ack;
            self.snd_nxt = seg.ack;
            self.retransmit_at = None;
            self.retries = 0;
            self.snd_wl1 = seg.seq;
            self.snd_wl2 = seg.ack;
            // RFC 7323 section 2.2: the window field on a SYN+ACK is never scaled.
            self.snd_wnd = u32::from(seg.window);
            self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
            if self.snd_wnd > 0 {
                self.persist_at = None;
            }
            self.state = if self.fin_queued { State::FinWait1 } else { State::Established };
            self.ack_due = AckDue::Now;
            if !seg.payload.is_empty() {
                let data_seg = Tcp { seq: seg.seq.add(1), flags: seg.flags & !SYN, ..*seg };
                let reply = self.on_payload(now, &data_seg, window);
                self.ack_due = AckDue::Now;
                return reply;
            }
            return Reply::None;
        }

        if !self.acceptable(seg, window) {
            if self.state == State::TimeWait && seg.has(FIN) {
                self.expire_at = Some(now.after(self.time_wait));
            }
            return if seg.has(RST) { Reply::None } else { self.challenge(now) };
        }
        if seg.has(RST) {
            // RFC 5961 section 3.2: only an exact sequence match may reset us;
            // an in-window near miss triggers a rate-limited challenge ACK.
            if seg.seq != self.rcv_nxt {
                return self.challenge(now);
            }
            let e = if self.state == State::SynReceived { TcpError::Refused } else { TcpError::Reset };
            self.fail(e, false);
            return Reply::None;
        }
        if seg.has(SYN) {
            // RFC 5961 section 4.2: challenge any SYN arriving in a synchronized state.
            return self.challenge(now);
        }
        if !seg.has(ACK) {
            return Reply::None;
        }

        if self.state == State::SynReceived {
            if !(seg.ack.gt(self.snd_una) && seg.ack.le(self.snd_max)) {
                return Reply::Reset(seg.ack);
            }
            self.sample_rtt(now, seg.ack);
            self.finish_handshake_rto();
            self.snd_una = seg.ack;
            self.snd_nxt = seg.ack;
            self.retransmit_at = None;
            self.retries = 0;
            self.snd_wl1 = seg.seq;
            self.snd_wl2 = seg.ack;
            self.set_send_window(seg.window);
            self.state = if self.fin_queued { State::FinWait1 } else { State::Established };
        } else {
            // RFC 5961 section 5.2: neither ahead of what we've sent nor implausibly old.
            let oldest = self.snd_una.sub(self.max_snd_wnd);
            if seg.ack.gt(self.snd_max) || seg.ack.lt(oldest) {
                return self.challenge(now);
            }
            self.on_ack(now, seg);
        }
        if matches!(self.state, State::Closed | State::TimeWait) {
            return Reply::None;
        }
        self.on_payload(now, seg, window)
    }

    fn acceptable(&self, seg: &Tcp, window: u32) -> bool {
        let edge = self.rcv_nxt.add(window);
        let len = seg.seq_len();
        if window == 0 {
            // With a closed window any payload is discarded in `on_payload`,
            // but a probe or pure ACK at `rcv_nxt` still has its ACK processed
            // (RFC 9293 section 3.10.7.4).
            return seg.seq == self.rcv_nxt && !seg.has(SYN);
        }
        if len == 0 {
            // Include `edge` so pure ACKs sent while our peer has filled the
            // advertised window (`snd_nxt == rcv_edge`) are accepted.
            return self.rcv_nxt.le(seg.seq) && seg.seq.le(edge);
        }
        let last = seg.seq.add(len - 1);
        seg.seq.lt(edge) && self.rcv_nxt.le(last)
    }

    /// Ask the peer to confirm where it is, limited strictly per connection so
    /// no shared counter leaks state across connections (CVE-2016-5696).
    fn challenge(&mut self, now: Instant) -> Reply {
        if now.since(self.challenge_window) >= SEC {
            self.challenge_window = now;
            self.challenge_count = 0;
        }
        if self.challenge_count >= self.challenge_limit {
            return Reply::None;
        }
        self.challenge_count += 1;
        Reply::AckNow
    }

    fn set_send_window(&mut self, raw: u16) {
        self.snd_wnd = u32::from(raw) << self.snd_scale;
        self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
        if self.snd_wnd > 0 {
            self.persist_at = None;
            self.persist_backoff = self.rto;
        }
    }

    // Retain only ranges still present in reassembly, even after merges or
    // sequence number wrap. RFC 2018 §4 puts the triggering block first.
    fn update_report(&mut self, trigger: Seq) {
        let mut report = [None; 4];
        let ranges = self.rx.ranges();
        let mut used = 0;
        for point in core::iter::once(trigger)
            .chain(self.reported.iter().flatten().map(|b| b.0))
            .chain(ranges.iter().map(|r| self.rcv_nxt.add(r.0 as u32)))
        {
            let pos = point.since(self.rcv_nxt) as usize;
            if let Some(&(l, r)) = ranges.iter().find(|&&(l, r)| l <= pos && pos < r) {
                let block = Some((self.rcv_nxt.add(l as u32), self.rcv_nxt.add(r as u32)));
                if report.contains(&block) {
                    continue;
                }
                if let Some(slot) = report.get_mut(used) {
                    *slot = block;
                    used += 1;
                }
                if used == 4 {
                    break;
                }
            }
        }
        self.reported = report;
    }

    fn note_sacks(&mut self, seg: &Tcp) -> bool {
        let mut changed = false;
        let advanced = seg.ack.since(self.snd_una);
        if advanced != 0 {
            self.scoreboard.retain_mut(|(l, r)| {
                if *l <= advanced {
                    return false;
                }
                *l -= advanced;
                *r -= advanced;
                true
            });
        }
        // Our FIN takes a sequence number, so a peer holding it reports a range
        // ending one past the data. Accept that end, but track only the data.
        let sent = self.snd_max.since(self.snd_una).saturating_sub(advanced);
        let data = sent.min((self.tx.len() as u32).saturating_sub(advanced));
        for &(a, b) in seg.options.sacks.iter().flatten() {
            let (mut l, mut r) =
                (a.0.wrapping_sub(self.snd_una.add(advanced).0), b.0.wrapping_sub(self.snd_una.add(advanced).0));
            if l == 0 || l >= r || r > sent {
                continue;
            }
            r = r.min(data);
            if l >= r {
                continue;
            }
            let first = self.scoreboard.partition_point(|x| x.1 < l);
            if self.scoreboard.get(first).is_some_and(|&(start, stop)| start <= l && r <= stop) {
                continue;
            }
            let end = self.scoreboard.partition_point(|x| x.0 <= r);
            for (left, right) in self.scoreboard.drain(first..end) {
                l = l.min(left);
                r = r.max(right);
            }
            if self.scoreboard.len() < 32 {
                self.scoreboard.insert(first, (l, r));
                changed = true;
            }
        }
        changed
    }

    fn on_ack(&mut self, now: Instant, seg: &Tcp) {
        // A stale cumulative ACK can still report a new range above SND.UNA.
        let was_recovering = self.recovering;
        let new_sack = self.sack
            && (!self.scoreboard.is_empty() || matches!(seg.options.sacks.first(), Some(Some(_))))
            && self.note_sacks(seg);
        let in_flight = self.snd_max.since(self.snd_una);
        let old_window = self.snd_wnd;
        // Any sane reply proves the peer is alive, even one refusing data.
        self.retries = 0;

        if self.snd_wl1.lt(seg.seq) || (self.snd_wl1 == seg.seq && self.snd_wl2.le(seg.ack)) {
            self.set_send_window(seg.window);
            self.snd_wl1 = seg.seq;
            self.snd_wl2 = seg.ack;
        }

        if seg.ack.gt(self.snd_una) {
            let acked = seg.ack.since(self.snd_una);
            let data = (acked as usize).min(self.tx.len());
            let fin_acked = acked as usize > self.tx.len();
            self.tx.drain(..data);
            self.snd_una = seg.ack;
            self.snd_nxt = self.snd_nxt.max(seg.ack);
            self.sample_rtt(now, seg.ack);
            self.grow_cwnd(acked);
            self.retransmit_at = (self.snd_nxt != self.snd_una).then(|| now.after(self.rto));
            if fin_acked || (self.tx.is_empty() && !self.fin_queued) {
                self.persist_at = None;
                self.probe_now = false;
            }
            if self.released && self.expire_at.is_some() {
                self.expire_at = Some(now.after(ORPHAN_TIMEOUT));
            }
            if fin_acked {
                match self.state {
                    State::FinWait1 => self.state = State::FinWait2,
                    State::Closing => self.enter_time_wait(now),
                    State::LastAck => self.enter_closed(),
                    _ => {}
                }
            }
        } else if !self.sack
            && seg.ack == self.snd_una
            && in_flight > 0
            && seg.payload.is_empty()
            && !seg.has(FIN)
            && self.snd_wnd == old_window
            && self.snd_wnd > 0
        {
            self.on_dup_ack();
        }
        if self.sack {
            if self.recovering {
                self.pipe = self.loss_map().pipe;
            } else if new_sack && !was_recovering && self.recover.le(self.snd_una) {
                self.dup_acks = self.dup_acks.saturating_add(1);
                let flight = self.snd_max.since(self.snd_una);
                let map = Map::scan(&self.scoreboard, flight, 0, self.mss);
                if self.dup_acks >= 3 || map.head_lost {
                    self.recover = self.snd_max;
                    self.ssthresh = (flight.saturating_sub(self.limited_bytes) / 2).max(2 * self.mss);
                    self.cwnd = self.ssthresh;
                    self.ca_bytes = 0;
                    self.recovering = true;
                    self.high_rxt = self.snd_una;
                    self.rescue_rxt = self.snd_una;
                    self.resend_head = true;
                    self.limited_bytes = 0;
                }
            }
        }
    }

    fn loss_map(&self) -> Map {
        let flight = self.snd_max.since(self.snd_una).min(self.tx.len() as u32);
        Map::scan(&self.scoreboard, flight, self.high_rxt.since(self.snd_una), self.mss)
    }

    fn on_payload(&mut self, now: Instant, seg: &Tcp, window: u32) -> Reply {
        if !matches!(self.state, State::Established | State::FinWait1 | State::FinWait2) {
            return Reply::None;
        }
        // Trim to the part that's new and inside the window.
        let skip = self.rcv_nxt.since(seg.seq) as usize;
        let offset = seg.seq.since(self.rcv_nxt);
        let fresh = seg.payload.get(skip..).unwrap_or(&[]);
        let mut room = window.saturating_sub(offset);
        if let Some(fin) = self.peer_fin {
            room = room.min(fin.since(self.rcv_nxt.add(offset)));
        }
        let fits = fresh.get(..fresh.len().min(room as usize)).unwrap_or(&[]);
        let truncated = fits.len() < fresh.len();

        if !fresh.is_empty() && self.released {
            // Nobody will ever read this.
            self.fail(TcpError::Aborted, true);
            return Reply::None;
        }
        if seg.has(FIN) && !truncated && self.peer_fin.is_none() {
            self.peer_fin = Some(seg.seq.add(seg.payload.len() as u32));
        }

        let had_gap = self.rx.has_gap();
        let advanced = self.rx.insert(offset as usize, fits) as u32;
        self.rcv_nxt = self.rcv_nxt.add(advanced);
        if self.sack && (had_gap || self.rx.has_gap()) && !fits.is_empty() {
            self.update_report(seg.seq);
        }
        self.unacked_bytes = self.unacked_bytes.saturating_add(advanced);

        if self.peer_fin == Some(self.rcv_nxt) && !self.peer_done {
            self.peer_done = true;
            self.rcv_nxt = self.rcv_nxt.add(1);
            self.rcv_edge = self.rcv_edge.max(self.rcv_nxt);
            self.ack_due = AckDue::Now;
            match self.state {
                State::Established => self.state = State::CloseWait,
                State::FinWait1 => self.state = State::Closing,
                State::FinWait2 => self.enter_time_wait(now),
                _ => {}
            }
            return Reply::None;
        }
        if seg.seq_len() == 0 {
            return Reply::None;
        }
        if advanced == 0 || truncated {
            return Reply::AckNow;
        }
        if had_gap || self.unacked_bytes >= 2 * self.mss {
            self.ack_due = AckDue::Now;
        } else if self.ack_due == AckDue::No {
            self.ack_due = AckDue::At(now.after(DELAYED_ACK));
        }
        Reply::None
    }

    fn enter_time_wait(&mut self, now: Instant) {
        self.state = State::TimeWait;
        self.retransmit_at = None;
        self.persist_at = None;
        self.probe_now = false;
        self.expire_at = Some(now.after(self.time_wait));
    }

    /// In TIME-WAIT a SYN that is clearly newer may start a new connection.
    pub fn may_be_replaced_by(&self, seg: &Tcp) -> bool {
        self.state == State::TimeWait && seg.has(SYN) && !seg.has(ACK) && seg.seq.gt(self.rcv_nxt)
    }

    /// Classical ICMPv4 Type 3 Code 4 Path MTU Discovery, hardened per RFC 5927
    /// against off-path sequence guesses and forged tiny MTUs.
    pub fn on_path_mtu(&mut self, quoted: Seq, mtu: u16) {
        if self.is_in_flight(quoted) {
            let clamped_mtu = u32::from(mtu).max(MIN_PATH_MTU);
            let new = clamped_mtu.saturating_sub((IPV4_HEADER + TCP_HEADER) as u32).max(MIN_MSS);
            if new < self.mss {
                self.mss = new;
                self.recovering = false;
                self.resend_head = false;
                self.dup_acks = 0;
                self.limited_bytes = 0;
                self.snd_nxt = self.snd_una;
                self.timing = None;
                self.retransmit_at = None;
            }
        }
    }

    /// An ICMP error only ends an attempt to connect. Established connections
    /// ignore it, since it's easy to forge (RFC 5927).
    pub fn on_unreachable(&mut self, quoted: Seq) {
        if self.state == State::SynSent && quoted == self.iss {
            self.fail(TcpError::Refused, false);
        }
    }
    fn is_in_flight(&self, s: Seq) -> bool {
        !matches!(self.state, State::SynSent | State::SynReceived | State::Closed)
            && self.snd_una.le(s)
            && s.lt(self.snd_max)
    }

    // ---- round-trip time and congestion ----

    fn sample_rtt(&mut self, now: Instant, ack: Seq) {
        let Some((end, sent)) = self.timing else {
            // Retransmitted data gives no usable sample, but progress ends the backoff.
            if let Some((srtt, var)) = self.srtt {
                self.rto = (srtt + (4 * var).max(MS)).clamp(RTO_MIN, RTO_MAX);
            }
            return;
        };
        if ack.lt(end) {
            return;
        }
        self.timing = None;
        let r = now.since(sent);
        let (srtt, var) = match self.srtt {
            None => (r, r / 2),
            Some((s, v)) => ((7 * s + r) / 8, (3 * v + s.abs_diff(r)) / 4),
        };
        self.srtt = Some((srtt, var));
        self.rto = (srtt + (4 * var).max(MS)).clamp(RTO_MIN, RTO_MAX);
    }

    fn grow_cwnd(&mut self, acked: u32) {
        self.dup_acks = 0;
        self.limited_bytes = self.limited_bytes.min(self.snd_max.since(self.snd_una));
        if self.scoreboard.is_empty() {
            self.limited_bytes = 0;
        }
        if self.sack && self.recovering {
            // A batch may acknowledge the first hole before poll can emit it.
            self.resend_head = false;
            if self.recover.le(self.snd_una) {
                self.recovering = false;
            }
            return;
        }
        if self.sack && self.recover.le(self.snd_una) {
            self.recover = self.snd_una;
        }
        if self.recovering {
            if self.snd_una.lt(self.recover) {
                // Partial ACK: the next hole is lost too (RFC 6582).
                self.resend_head = true;
                self.cwnd = self.cwnd.saturating_sub(acked).saturating_add(self.mss).max(self.mss);
            } else {
                self.recovering = false;
                let flight = self.snd_max.since(self.snd_una);
                self.cwnd = self.ssthresh.min(flight.max(self.mss) + self.mss);
            }
            return;
        }
        if self.cwnd < self.ssthresh {
            // Count bytes, not ACKs, so splitting ACKs can't inflate the window.
            self.cwnd = self.cwnd.saturating_add(acked.min(2 * self.mss));
        } else {
            self.ca_bytes = self.ca_bytes.saturating_add(acked);
            if self.ca_bytes >= self.cwnd {
                self.ca_bytes -= self.cwnd;
                self.cwnd = self.cwnd.saturating_add(self.mss);
            }
        }
        // Beyond the send buffer a larger window means nothing.
        self.cwnd = self.cwnd.min((self.tx_cap as u32).saturating_mul(2)).max(self.mss);
    }

    fn on_dup_ack(&mut self) {
        self.dup_acks += 1;
        if self.recovering {
            self.cwnd = self.cwnd.saturating_add(self.mss);
        } else if self.dup_acks == 3 && self.recover.le(self.snd_una) {
            // RFC 6582 section 3.2: `recover` holds the exclusive `snd_max` end
            // of the previous recovery window, so `snd_una >= recover` means all
            // segments from the previous recovery episode have been ACKed.
            self.halve_ssthresh();
            self.cwnd = self.ssthresh + 3 * self.mss;
            self.recovering = true;
            self.recover = self.snd_max;
            self.resend_head = true;
        }
    }

    fn halve_ssthresh(&mut self) {
        let flight = self.snd_max.since(self.snd_una);
        self.ssthresh = (flight / 2).max(2 * self.mss);
        self.ca_bytes = 0;
    }

    // ---- timers ----

    pub fn on_timers(&mut self, now: Instant) {
        let due = |t: Option<Instant>| t.is_some_and(|t| t <= now);
        if due(self.expire_at) {
            self.expire_at = None;
            if self.state == State::TimeWait {
                self.enter_closed();
            } else {
                self.fail(TcpError::TimedOut, true);
            }
            return;
        }
        if due(self.retransmit_at) {
            // A peer can discard previously SACKed data (RFC 2018 §5).
            self.scoreboard.clear();
            self.limited_bytes = 0;
            self.retransmit_at = None;
            self.retries += 1;
            self.timing = None;
            self.rto = (self.rto * 2).min(RTO_MAX);
            let handshake = matches!(self.state, State::SynSent | State::SynReceived);
            if self.retries > if handshake { SYN_RETRIES } else { DATA_RETRIES } {
                return self.fail(TcpError::TimedOut, !handshake);
            }
            self.snd_nxt = self.snd_una;
            if !handshake {
                self.halve_ssthresh();
                self.cwnd = self.mss;
                self.recovering = false;
                self.resend_head = false;
                self.recover = self.snd_max;
                self.dup_acks = 0;
            }
        }
        if due(self.persist_at) {
            self.persist_at = None;
            self.retries += 1;
            if self.retries > DATA_RETRIES {
                return self.fail(TcpError::TimedOut, true);
            }
            self.persist_backoff = (self.persist_backoff * 2).min(RTO_MAX);
            self.probe_now = true;
        }
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        let ack = match self.ack_due {
            AckDue::At(t) => Some(t),
            _ => None,
        };
        [self.retransmit_at, self.persist_at, self.expire_at, ack].into_iter().flatten().min()
    }

    // ---- sending segments ----

    /// Write the next packet to `out`. Returns false when there's nothing to send.
    pub fn next_packet(&mut self, now: Instant, out: &mut Vec<u8>) -> bool {
        if self.pending_rst {
            self.pending_rst = false;
            let seq = self.ack_seq();
            self.emit(seq, RST | ACK, 0, 0, out);
            return true;
        }
        let ack_due = match self.ack_due {
            AckDue::No => false,
            AckDue::Now => true,
            AckDue::At(t) => t <= now,
        };
        let state = self.state;
        match state {
            State::Closed => false,
            State::SynSent | State::SynReceived if self.snd_nxt == self.iss => {
                let first = self.snd_max == self.iss;
                self.snd_nxt = self.iss.add(1);
                self.snd_max = self.snd_nxt;
                self.timing = first.then_some((self.snd_nxt, now));
                self.retransmits += u64::from(!first);
                self.retransmit_at = Some(now.after(self.rto));
                let flags = if self.state == State::SynSent { SYN } else { SYN | ACK };
                self.emit(self.iss, flags, 0, 0, out);
                true
            }
            State::Established | State::CloseWait | State::FinWait1 | State::Closing | State::LastAck
                if self.next_data_packet(now, out) =>
            {
                true
            }
            State::SynSent => false,
            _ if ack_due => {
                self.write_ack(out);
                true
            }
            _ => false,
        }
    }

    // RFC 6675 NextSeg. The normal send cursor stays at HighData during
    // recovery. Only an RTO or a PMTU change rewinds it.
    fn recovery_packet(&mut self, now: Instant, mss: u32, queued: u32, out: &mut Vec<u8>) -> bool {
        if self.cwnd.saturating_sub(self.pipe) < self.mss {
            return false;
        }
        let flight = self.snd_max.since(self.snd_una);
        let available = queued.min(self.snd_wnd).saturating_sub(flight);
        let Some(choice) = self.loss_map().next(available, mss, self.rescue_rxt.lt(self.snd_una)) else { return false };
        let (offset, len) = match choice {
            RecoverySend::Fresh(len) => {
                self.snd_max = self.snd_max.add(len);
                self.snd_nxt = self.snd_max;
                (flight, len)
            }
            RecoverySend::Retry(off, len) => {
                self.high_rxt = self.snd_una.add(off + len);
                (off, len)
            }
            RecoverySend::Rescue(off, len) => {
                self.rescue_rxt = self.recover;
                (off, len)
            }
        };
        if offset < flight {
            self.retransmits += 1;
            self.timing = None;
            self.retransmit_at = Some(now.after(self.rto));
        }
        self.pipe += len;
        self.emit(self.snd_una.add(offset), ACK, offset as usize, len as usize, out);
        true
    }

    fn next_data_packet(&mut self, now: Instant, out: &mut Vec<u8>) -> bool {
        let queued = self.tx.len() as u32;
        // Account for SACK options when piggybacking on a data packet.
        let blocks = if self.rx.has_gap() { self.reported.iter().flatten().count() as u32 } else { 0 };
        let mss = self.mss.saturating_sub(if blocks > 0 { 4 + 8 * blocks } else { 0 });
        // Sequence number just past the data, which is where our FIN goes.
        let end = self.snd_una.add(queued);
        let fin_sent = self.snd_max.gt(end);

        if core::mem::take(&mut self.resend_head) {
            let hole = self.scoreboard.first().map_or(queued, |r| r.0);
            let len = mss.min(hole).min(queued).min(self.snd_max.since(self.snd_una));
            let fin = fin_sent && len == queued;
            if len > 0 || fin {
                self.timing = None;
                self.retransmits += 1;
                self.retransmit_at = Some(now.after(self.rto));
                if self.sack && self.recovering {
                    self.high_rxt = self.snd_una.add(len);
                    self.rescue_rxt = self.high_rxt;
                    self.pipe = self.loss_map().pipe;
                }
                self.emit(self.snd_una, ACK | if fin { FIN } else { 0 }, 0, len as usize, out);
                return true;
            }
        }

        if self.sack && self.recovering {
            return self.recovery_packet(now, mss, queued, out);
        }
        let mut sent = self.snd_nxt.since(self.snd_una);
        let mut limit = queued;
        for &(l, r) in &self.scoreboard {
            if sent < l {
                limit = l;
                break;
            }
            if sent < r {
                sent = r;
                self.snd_nxt = self.snd_una.add(r);
            }
        }
        let unsent = queued.saturating_sub(sent);
        let fin_waiting = self.fin_queued && sent <= queued;
        if unsent == 0 && !fin_waiting {
            self.probe_now = false;
            return false;
        }

        let probe = core::mem::take(&mut self.probe_now);
        if probe && self.snd_wnd <= sent {
            // Push one byte past a closed window to provoke a fresh ACK. `snd_nxt`
            // stays put, because the peer will most likely refuse the byte.
            let len = unsent.min(1);
            let fin = fin_waiting && len == unsent;
            let seq = self.snd_nxt;
            self.snd_max = self.snd_max.max(seq.add(len + u32::from(fin)));
            self.timing = None;
            self.persist_at = Some(now.after(self.persist_backoff));
            self.emit(seq, ACK | if fin { FIN } else { 0 }, sent as usize, len as usize, out);
            return true;
        }

        // RFC 5681 section 3.2 (RFC 3042) Limited Transmit: allow up to 2 SMSS
        // of new unsent data on the 1st and 2nd duplicate ACKs within `snd_wnd`.
        let limited = if !self.sack && !self.recovering && (1..=2).contains(&self.dup_acks) {
            self.dup_acks.saturating_mul(self.mss)
        } else {
            0
        };
        let sack_limited = self.sack
            && self.dup_acks > 0
            && !self.scoreboard.is_empty()
            && self.snd_nxt == self.snd_max
            && self.recover.le(self.snd_una);
        let usable = if sack_limited {
            let pipe = Map::scan(&self.scoreboard, sent, 0, self.mss).pipe;
            if self.cwnd.saturating_sub(pipe) < self.mss {
                return false;
            }
            self.snd_wnd.saturating_sub(sent)
        } else {
            self.snd_wnd.min(self.cwnd.saturating_add(limited)).saturating_sub(sent)
        };
        let mut len = unsent.min(mss).min(usable).min(limit.saturating_sub(sent));
        if !probe && limit == queued && len < unsent && len < mss && len < self.max_snd_wnd / 2 {
            len = 0; // wait instead of sending slivers (silly window syndrome)
        }
        let fin = fin_waiting && len == unsent && usable > len;
        if len == 0 && !fin {
            if sent == 0 && self.persist_at.is_none() {
                self.persist_backoff = self.rto;
                self.persist_at = Some(now.after(self.persist_backoff));
            }
            return false;
        }

        if sack_limited {
            self.limited_bytes += len;
        }
        let seq = self.snd_nxt;
        self.retransmits += u64::from(seq.lt(self.snd_max));
        self.snd_nxt = seq.add(len + u32::from(fin));
        if self.snd_nxt.gt(self.snd_max) {
            // Only time segments made up entirely of new data.
            if self.timing.is_none() && seq == self.snd_max {
                self.timing = Some((self.snd_nxt, now));
            }
            self.snd_max = self.snd_nxt;
        }
        self.persist_at = None;
        if self.retransmit_at.is_none() {
            self.retransmit_at = Some(now.after(self.rto));
        }
        let mut flags = ACK;
        if len == unsent && len > 0 {
            flags |= PSH;
        }
        if fin {
            flags |= FIN;
        }
        self.emit(seq, flags, sent as usize, len as usize, out);
        true
    }

    /// Sequence number for a segment without data: the highest sent, unless that
    /// is outside the peer's window, where the peer would ignore the segment.
    fn ack_seq(&self) -> Seq {
        self.snd_max.min(self.snd_una.add(self.snd_wnd)).max(self.snd_nxt)
    }

    pub fn write_ack(&mut self, out: &mut Vec<u8>) {
        let seq = self.ack_seq();
        self.emit(seq, ACK, 0, 0, out);
    }

    fn window_growth(&self) -> u32 {
        self.rcv_nxt.add(self.rx.free() as u32).since(self.rcv_edge)
    }
    fn window_step(&self) -> u32 {
        ((self.rx.free() + self.rx.readable()) as u32 / 2).min(2 * self.mss)
    }

    /// Window field for the next segment. Widens the window only in useful steps.
    fn advertise(&mut self, syn: bool) -> u16 {
        if syn {
            // RFC 7323 section 2.2: SYN and SYN+ACK advertise an unscaled window.
            return self.rx.free().min(0xffff) as u16;
        }
        if !self.peer_done && self.window_growth() >= self.window_step() {
            self.rcv_edge = self.rcv_nxt.add(self.rx.free() as u32);
        }
        let window = self.rcv_edge.since(self.rcv_nxt);
        let shift = if self.scaling { self.rcv_scale } else { 0 };
        (window >> shift).min(0xffff) as u16
    }

    fn emit(&mut self, seq: Seq, flags: u8, offset: usize, len: usize, out: &mut Vec<u8>) {
        let syn = flags & SYN != 0;
        let window = self.advertise(syn);
        let options = if syn {
            // Scaling is offered on our SYN, and echoed only if the peer offered it.
            let offer = flags & ACK == 0 || self.scaling;
            TcpOptions {
                mss: Some(self.our_mss),
                window_scale: offer.then_some(self.rcv_scale),
                sack_permitted: flags & ACK == 0 || self.sack,
                ..Default::default()
            }
        } else {
            TcpOptions { sacks: self.reported, ..Default::default() }
        };
        let (a, b) = self.tx.as_slices();
        let in_a = a.get(offset..).unwrap_or(&[]);
        let first = in_a.get(..len.min(in_a.len())).unwrap_or(&[]);
        let b_from = offset.saturating_sub(a.len());
        let second = b.get(b_from..b_from + (len - first.len())).unwrap_or(&[]);
        Tcp {
            src_port: self.local.port(),
            dst_port: self.remote.port(),
            seq,
            ack: if flags & ACK != 0 { self.rcv_nxt } else { Seq(0) },
            flags,
            window,
            options,
            payload: first,
        }
        .build_with_ttl(*self.local.ip(), *self.remote.ip(), self.ttl, second, out);
        if flags & ACK != 0 {
            self.ack_due = AckDue::No;
            self.unacked_bytes = 0;
        }
    }

    pub fn can_recv(&self) -> bool {
        self.rx.readable() > 0 || self.peer_done || self.error.is_some()
    }
    pub fn can_send(&self) -> bool {
        matches!(self.state, State::Established | State::CloseWait) && !self.fin_queued && self.tx.len() < self.tx_cap
    }
    pub fn unsent_or_unacked(&self) -> usize {
        self.tx.len()
    }
}
