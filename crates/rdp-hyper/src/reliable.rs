//! A small reliable, ordered message channel over the lossy Hyper link, for
//! what must arrive whole: clipboard contents, cursor shapes, file transfers.
//!
//! Messages are cut into chunks that fit a datagram, each with its own
//! sequence number. The receiver acknowledges cumulatively plus a selective
//! bitmap covering the whole in-flight span, and batches its acks. The sender:
//! - keeps at most [`SPAN`] sequence numbers in flight (so every in-flight
//!   chunk can be acknowledged), further limited by a congestion window
//!   (slow start, then +1 per round trip) that halves once per loss episode
//!   — and also when the round trip grows [`QUEUE_LIMIT`] past its minimum,
//!   so a transfer backs off while a router queue builds, before it drops
//!   the stream's packets;
//! - declares a chunk lost once a chunk sent [`REORDER`] transmissions after
//!   it was acknowledged, or after a timeout derived from the measured round
//!   trip — and resends only lost chunks, within the window (never the whole
//!   window at once);
//! - paces everything through a token bucket ([`Sender::set_rate`]), so a big
//!   clipboard image can't flood a link the video stream needs;
//! - does O(span) work per ack at most (the queue is ordered by sequence and
//!   indexed directly).

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

/// Largest chunk payload (a sealed datagram body minus this layer's header and
/// the link's lane byte).
pub const MAX_CHUNK: usize = crate::wire::MAX_BODY - 16;
/// Sequence numbers in flight at most; also the span the ack bitmap covers.
pub const SPAN: u32 = 256;
const BITMAP_BYTES: usize = SPAN as usize / 8;
/// …with a peer whose acks say it takes more (see [`WIDE_SPAN`]).
///
/// 256 chunks of 1.2 KB is 300 KB in flight: over a Wi-Fi LAN's 10-20 ms
/// round trip under load, 120-250 Mbit/s at most, under what the radio
/// carries (a 250 MB copy took RDP 15 s). 4096 is 4.9 MB: gigabits.
/// A receiver that can track this many sends a bitmap longer than
/// [`BITMAP_BYTES`] (at least one byte more); an older one sends exactly
/// that, and an older sender reads only that much — so either side of a
/// mixed pair keeps to [`SPAN`].
pub const WIDE_SPAN: u32 = 4096;
const WIDE_BITMAP_BYTES: usize = WIDE_SPAN as usize / 8;
const MIN_RTO: Duration = Duration::from_millis(40);
const MAX_RTO: Duration = Duration::from_millis(1000);
/// Before any round trip was measured.
const INITIAL_RTO: Duration = Duration::from_millis(200);
/// Congestion window bounds, in chunks.
const CWND_MIN: f64 = 4.0;
const CWND_START: f64 = 32.0;
/// A chunk is lost once one sent this many transmissions after it was
/// acknowledged (tolerates that much reordering).
pub const REORDER: u64 = 3;
/// Round-trip growth over the path's minimum that means a queue is building.
pub const QUEUE_LIMIT: Duration = Duration::from_millis(25);
/// The minimum round trip is re-learned this often (routes change).
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
/// The least timeout of a [`Sender::set_jitter_tolerant`] sender (TCP's is
/// 200-300 ms).
const TOLERANT_MIN_RTO: Duration = Duration::from_millis(200);

const TYPE_DATA: u8 = 1;
const TYPE_ACK: u8 = 2;

struct Chunk {
    seq: u32,
    body: Vec<u8>,
    /// When it was last transmitted (`None` = not yet).
    sent: Option<Instant>,
    /// Transmission number of the last send: orders sends across resends.
    tx: u64,
    retries: u32,
    acked: bool,
    /// Declared lost: no longer counted in flight, resent as soon as the
    /// window allows.
    lost: bool,
}

impl Chunk {
    fn in_flight(&self) -> bool {
        self.sent.is_some() && !self.acked && !self.lost
    }
}

/// The sending half.
pub struct Sender {
    next_seq: u32,
    /// Ordered by `seq`, contiguous (`queue[i].seq == front + i`);
    /// acknowledged chunks are popped from the front.
    queue: VecDeque<Chunk>,
    backlog_bytes: usize,
    next_tx: u64,
    /// Highest transmission number acknowledged so far.
    acked_tx: u64,
    /// Losses of transmissions before this one belong to the episode the
    /// window was already cut for.
    recovery_tx: u64,
    srtt: Option<Duration>,
    /// Mean deviation of the round trip (as TCP's RTTVAR).
    rttvar: Duration,
    /// See [`Self::set_jitter_tolerant`].
    tolerant: bool,
    stats: SenderStats,
    /// Lowest round trip seen, and when.
    min_rtt: Option<(Duration, Instant)>,
    /// Round-trip growth over the minimum that counts as queueing.
    queue_limit: Duration,
    cwnd: f64,
    /// Below this the window grows per acknowledged chunk; above it, by one
    /// chunk per window.
    ssthresh: f64,
    /// The peer's acks can cover [`WIDE_SPAN`].
    wide: bool,
    /// Token bucket: bytes allowed now, refilled at `rate_bps`.
    rate_bps: f64,
    tokens: f64,
    last_refill: Option<Instant>,
    /// Sequence number of the first chunk in `queue` never yet transmitted.
    next_unsent_seq: u32,
    /// Number of currently in-flight (sent, !acked, !lost) chunks.
    in_flight_count: usize,
    /// Number of chunks currently marked `lost` awaiting resend.
    lost_count: usize,
    /// Earliest `sent` timestamp among currently in-flight chunks (skip timeout scan when `now - t < rto`).
    earliest_sent: Option<Instant>,
    /// Lowest `tx` among currently in-flight chunks (skip loss scan when `acked_tx < oldest_tx + REORDER`).
    oldest_in_flight_tx: u64,
}

impl Default for Sender {
    fn default() -> Self {
        Self::new()
    }
}

impl Sender {
    pub fn new() -> Self {
        Self {
            next_seq: 1,
            queue: VecDeque::new(),
            backlog_bytes: 0,
            next_tx: 1,
            acked_tx: 0,
            recovery_tx: 0,
            srtt: None,
            rttvar: Duration::ZERO,
            tolerant: false,
            stats: SenderStats::default(),
            min_rtt: None,
            queue_limit: QUEUE_LIMIT,
            wide: false,
            cwnd: CWND_START,
            ssthresh: WIDE_SPAN as f64,
            rate_bps: f64::INFINITY,
            tokens: 0.0,
            last_refill: None,
            next_unsent_seq: 1,
            in_flight_count: 0,
            lost_count: 0,
            earliest_sent: None,
            oldest_in_flight_tx: u64::MAX,
        }
    }

    /// Pace the channel at `bps` (bits per second); `None` = unpaced.
    pub fn set_rate(&mut self, bps: Option<u64>) {
        self.rate_bps = bps.map_or(f64::INFINITY, |b| b.max(64_000) as f64);
    }

    /// Back off once the round trip grows this much over its minimum
    /// (default [`QUEUE_LIMIT`]; lower for traffic that must yield, like bulk
    /// copies sharing an uplink with game input).
    pub fn set_queue_limit(&mut self, limit: Duration) {
        self.queue_limit = limit;
    }

    /// Read a path whose round trip spikes (Wi-Fi: a radio's power save,
    /// scans, retries — 2 ms one moment, 100+ the next) as TCP does: time
    /// out after the smoothed round trip plus four deviations (at least
    /// [`TOLERANT_MIN_RTO`]), not twice the round trip (at least 40 ms), and
    /// judge queueing by the smoothed round trip, not by one sample. Each
    /// spike otherwise read as a whole window lost, or as a queue: the window
    /// halved again and again and a 100 MB copy over a 900 Mbit/s Wi-Fi LAN
    /// went at 5 Mbit/s.
    pub fn set_jitter_tolerant(&mut self, on: bool) {
        self.tolerant = on;
    }

    /// What the sender has done so far, and how it reads the path now.
    pub fn stats(&self) -> SenderStats {
        SenderStats {
            cwnd: self.cwnd,
            srtt: self.srtt.unwrap_or_default(),
            min_rtt: self.min_rtt.map_or(Duration::ZERO, |(m, _)| m),
            rto: self.rto(),
            rate_bps: self.rate_bps.is_finite().then_some(self.rate_bps as u64),
            wide: self.wide,
            ..self.stats
        }
    }

    /// Queue a message (any size).
    pub fn send(&mut self, msg: &[u8]) {
        if msg.is_empty() {
            let mut body = Vec::with_capacity(6);
            body.push(TYPE_DATA);
            body.extend_from_slice(&self.next_seq.to_le_bytes());
            body.push(1);
            self.backlog_bytes += body.len();
            self.queue.push_back(Chunk {
                seq: self.next_seq,
                body,
                sent: None,
                tx: 0,
                retries: 0,
                acked: false,
                lost: false,
            });
            self.next_seq = self.next_seq.wrapping_add(1);
            return;
        }
        let n = msg.len().div_ceil(MAX_CHUNK);
        let last = n - 1;
        self.queue.reserve(n);
        for (i, c) in msg.chunks(MAX_CHUNK).enumerate() {
            let mut body = Vec::with_capacity(6 + c.len());
            body.push(TYPE_DATA);
            body.extend_from_slice(&self.next_seq.to_le_bytes());
            body.push((i == last) as u8);
            body.extend_from_slice(c);
            self.backlog_bytes += body.len();
            self.queue.push_back(Chunk {
                seq: self.next_seq,
                body,
                sent: None,
                tx: 0,
                retries: 0,
                acked: false,
                lost: false,
            });
            self.next_seq = self.next_seq.wrapping_add(1);
        }
    }

    /// Bytes waiting (unacknowledged or unsent).
    pub fn backlog(&self) -> usize {
        self.backlog_bytes
    }

    fn rto(&self) -> Duration {
        if self.tolerant {
            return self.srtt.map_or(INITIAL_RTO, |r| (r + self.rttvar * 4 + Duration::from_millis(10)).clamp(TOLERANT_MIN_RTO, MAX_RTO));
        }
        self.srtt.map_or(INITIAL_RTO, |r| (r * 2 + Duration::from_millis(10)).clamp(MIN_RTO, MAX_RTO))
    }

    /// How many sequence numbers may be in flight: [`SPAN`], or
    /// [`WIDE_SPAN`] with a peer that acks that many.
    fn span(&self) -> u32 {
        if self.wide {
            WIDE_SPAN
        } else {
            SPAN
        }
    }

    /// Halve the window, once per congestion episode (a loss or delay sample
    /// of a transmission sent before the last cut is part of the episode
    /// already paid for).
    fn on_congestion(&mut self, tx: u64, cause: Cut) {
        if tx >= self.recovery_tx {
            self.ssthresh = (self.cwnd / 2.0).max(CWND_MIN);
            self.cwnd = self.ssthresh;
            self.recovery_tx = self.next_tx;
            match cause {
                Cut::Timeout => self.stats.cuts_timeout += 1,
                Cut::Loss => self.stats.cuts_loss += 1,
                Cut::Delay => self.stats.cuts_delay += 1,
            }
        }
    }

    /// Chunk bodies due to go out now: resends of lost chunks first, then new
    /// ones, within the span, the congestion window and the pacing budget.
    pub fn poll(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.poll_with(now, |b| out.push(b.to_vec()));
        out
    }

    /// Zero-copy [`Self::poll`]: invokes `emit` with each chunk's `&[u8]` body
    /// without cloning.
    pub fn poll_with(&mut self, now: Instant, mut emit: impl FnMut(&[u8])) {
        // Refill the pacing bucket (at most ~20 ms of burst).
        if self.rate_bps.is_finite() {
            let dt = self.last_refill.map_or(0.0, |t| now.duration_since(t).as_secs_f64());
            let cap = (self.rate_bps / 8.0 * 0.02).max(2.0 * crate::wire::MAX_DATAGRAM as f64);
            self.tokens = (self.tokens + dt * self.rate_bps / 8.0).min(cap);
            self.last_refill = Some(now);
        }
        let Some(front_seq) = self.queue.front().map(|c| c.seq) else {
            return;
        };
        let win_len = (self.span() as usize).min(self.queue.len());
        let sent_len = (self.next_unsent_seq.wrapping_sub(front_seq) as usize).min(win_len);

        // Timeouts: skip the scan completely when the earliest in-flight chunk
        // hasn't reached `rto` yet (the 99.9% fast path).
        let rto = self.rto();
        if self.in_flight_count > 0 && self.earliest_sent.is_none_or(|t| now.duration_since(t) >= rto) {
            let mut lost_tx = None::<u64>;
            let mut new_earliest = None::<Instant>;
            let mut new_oldest_tx = u64::MAX;
            for idx in 0..sent_len {
                let c = &mut self.queue[idx];
                if !c.in_flight() {
                    continue;
                }
                if c.sent.is_some_and(|t| now.duration_since(t) >= rto * (1 << c.retries.min(4))) {
                    c.lost = true;
                    self.in_flight_count = self.in_flight_count.saturating_sub(1);
                    self.lost_count += 1;
                    lost_tx = lost_tx.max(Some(c.tx));
                } else {
                    if let Some(t) = c.sent {
                        new_earliest = Some(new_earliest.map_or(t, |e| e.min(t)));
                    }
                    new_oldest_tx = new_oldest_tx.min(c.tx);
                }
            }
            self.earliest_sent = new_earliest;
            self.oldest_in_flight_tx = new_oldest_tx;
            if let Some(tx) = lost_tx {
                self.on_congestion(tx, Cut::Timeout);
            }
        }

        let (cwnd, paced) = (self.cwnd, self.rate_bps.is_finite());
        let mut tokens = self.tokens;
        let mut next_tx = self.next_tx;
        let mut resent = 0u64;

        // 1) Resend lost chunks in sequence order (only scanned when `lost_count > 0`).
        if self.lost_count > 0 {
            for idx in 0..sent_len {
                if self.lost_count == 0 || (self.in_flight_count as f64) >= cwnd {
                    break;
                }
                let c = &mut self.queue[idx];
                if !c.lost || c.acked {
                    continue;
                }
                if paced {
                    if tokens < c.body.len() as f64 {
                        self.tokens = tokens;
                        self.next_tx = next_tx;
                        self.stats.resent += resent;
                        return;
                    }
                    tokens -= c.body.len() as f64;
                }
                c.retries += 1;
                resent += 1;
                c.lost = false;
                self.lost_count -= 1;
                c.sent = Some(now);
                c.tx = next_tx;
                next_tx += 1;
                self.in_flight_count += 1;
                self.earliest_sent = Some(self.earliest_sent.map_or(now, |e| e.min(now)));
                self.oldest_in_flight_tx = self.oldest_in_flight_tx.min(c.tx);
                emit(&c.body);
            }
        }

        // 2) Send new chunks directly from `next_unsent_seq` — O(chunks_sent)!
        let mut idx = sent_len;
        while idx < win_len && (self.in_flight_count as f64) < cwnd {
            let c = &mut self.queue[idx];
            if c.acked || c.sent.is_some() {
                idx += 1;
                continue;
            }
            if paced {
                if tokens < c.body.len() as f64 {
                    break;
                }
                tokens -= c.body.len() as f64;
            }
            c.sent = Some(now);
            c.tx = next_tx;
            next_tx += 1;
            self.in_flight_count += 1;
            self.earliest_sent = Some(self.earliest_sent.map_or(now, |e| e.min(now)));
            self.oldest_in_flight_tx = self.oldest_in_flight_tx.min(c.tx);
            let next_seq = c.seq.wrapping_add(1);
            if next_seq.wrapping_sub(self.next_unsent_seq) as i32 > 0 {
                self.next_unsent_seq = next_seq;
            }
            emit(&c.body);
            idx += 1;
        }
        self.tokens = tokens;
        self.next_tx = next_tx;
        self.stats.resent += resent;
    }

    /// Fold in an ack body.
    pub fn on_ack(&mut self, body: &[u8], now: Instant) {
        let Some((cum, bits)) = parse_ack(body) else { return };
        self.wide |= bits.len() > BITMAP_BYTES;
        if cum.wrapping_sub(self.next_seq) as i32 >= 0 {
            return;
        }
        let mut sample = None::<(Duration, u64)>;
        let mut newly = 0u32;
        let mut acked_tx = self.acked_tx;
        let mut popped_oldest = false;
        let mut take = |c: &Chunk, newly: &mut u32, in_flight: &mut usize, lost_count: &mut usize, oldest_tx: u64| {
            if c.acked || c.sent.is_none() {
                return;
            }
            if c.lost {
                *lost_count = lost_count.saturating_sub(1);
            } else {
                *in_flight = in_flight.saturating_sub(1);
                if c.tx == oldest_tx {
                    popped_oldest = true;
                }
            }
            *newly += 1;
            if let (0, Some(t)) = (c.retries, c.sent) {
                acked_tx = acked_tx.max(c.tx);
                if sample.is_none_or(|(_, tx)| c.tx > tx) {
                    sample = Some((now.duration_since(t), c.tx));
                }
            }
        };
        let oldest_tx = self.oldest_in_flight_tx;
        // Cumulative part: pop from the front.
        while self.queue.front().is_some_and(|c| c.seq.wrapping_sub(cum) as i32 <= 0) {
            let c = self.queue.pop_front().unwrap();
            self.backlog_bytes -= c.body.len();
            take(&c, &mut newly, &mut self.in_flight_count, &mut self.lost_count, oldest_tx);
            let next_after = c.seq.wrapping_add(1);
            if next_after.wrapping_sub(self.next_unsent_seq) as i32 > 0 {
                self.next_unsent_seq = next_after;
            }
        }
        // Selective part: word-at-a-time SACK bitmap scan (`u64::trailing_zeros`).
        if let Some(front) = self.queue.front().map(|c| c.seq) {
            let max_bits = (bits.len() as u32 * 8).min(self.span());
            let mut word_idx = 0usize;
            while word_idx * 64 < max_bits as usize {
                let byte_off = word_idx * 8;
                let mut w = if byte_off + 8 <= bits.len() {
                    u64::from_le_bytes(bits[byte_off..byte_off + 8].try_into().unwrap())
                } else {
                    let mut tmp = [0u8; 8];
                    let rem = bits.len() - byte_off;
                    tmp[..rem].copy_from_slice(&bits[byte_off..]);
                    u64::from_le_bytes(tmp)
                };
                let base_bit = (word_idx * 64) as u32;
                while w != 0 {
                    let tz = w.trailing_zeros();
                    w &= w - 1;
                    let i = base_bit + tz;
                    if i >= max_bits {
                        break;
                    }
                    let seq = cum.wrapping_add(1).wrapping_add(i);
                    let Some(c) = self.queue.get_mut(seq.wrapping_sub(front) as usize) else { continue };
                    if c.seq == seq {
                        take(c, &mut newly, &mut self.in_flight_count, &mut self.lost_count, oldest_tx);
                        c.acked = true;
                        c.lost = false;
                    }
                }
                word_idx += 1;
            }
        }
        self.acked_tx = acked_tx;
        if self.in_flight_count == 0 {
            self.earliest_sent = None;
            self.oldest_in_flight_tx = u64::MAX;
        } else if popped_oldest {
            // Recompute earliest/oldest only when the oldest in-flight chunk was acked,
            // and only over the sent prefix up to the first non-acked in-flight chunk.
            self.earliest_sent = None;
            self.oldest_in_flight_tx = u64::MAX;
            if let Some(front_seq) = self.queue.front().map(|c| c.seq) {
                let win_len = (self.span() as usize).min(self.queue.len());
                let sent_len = (self.next_unsent_seq.wrapping_sub(front_seq) as usize).min(win_len);
                for idx in 0..sent_len {
                    let c = &self.queue[idx];
                    if c.in_flight() {
                        if let Some(t) = c.sent {
                            self.earliest_sent = Some(self.earliest_sent.map_or(t, |e| e.min(t)));
                        }
                        self.oldest_in_flight_tx = self.oldest_in_flight_tx.min(c.tx);
                        if c.retries == 0 {
                            break; // original transmissions are monotonic in tx/sent!
                        }
                    }
                }
            }
        }
        // Loss detection: only scan the sent prefix when `oldest_in_flight_tx + REORDER <= acked_tx`.
        let mut lost_tx = None::<u64>;
        if self.in_flight_count > 0 && self.oldest_in_flight_tx.saturating_add(REORDER) <= acked_tx {
            if let Some(front_seq) = self.queue.front().map(|c| c.seq) {
                let win_len = (self.span() as usize).min(self.queue.len());
                let sent_len = (self.next_unsent_seq.wrapping_sub(front_seq) as usize).min(win_len);
                let mut new_oldest = u64::MAX;
                for idx in 0..sent_len {
                    let c = &mut self.queue[idx];
                    if !c.in_flight() {
                        continue;
                    }
                    if c.tx + REORDER <= acked_tx {
                        c.lost = true;
                        self.in_flight_count = self.in_flight_count.saturating_sub(1);
                        self.lost_count += 1;
                        lost_tx = lost_tx.max(Some(c.tx));
                    } else {
                        new_oldest = new_oldest.min(c.tx);
                        if c.retries == 0 {
                            break;
                        }
                    }
                }
                self.oldest_in_flight_tx = new_oldest;
                if self.in_flight_count == 0 {
                    self.earliest_sent = None;
                }
            }
        }
        // Delay: a round trip well above the path's minimum is a queue
        // building up somewhere — yield before it overflows.
        let mut queued_tx = None;
        if let Some((rtt, tx)) = sample {
            if let Some(r) = self.srtt {
                let dev = if rtt > r { rtt - r } else { r - rtt };
                self.rttvar = (self.rttvar * 3 + dev) / 4;
            } else {
                self.rttvar = rtt / 2;
            }
            self.srtt = Some(match self.srtt {
                Some(r) => (r * 7 + rtt) / 8,
                None => rtt,
            });
            let judged = if self.tolerant { self.srtt.unwrap_or(rtt) } else { rtt };
            match self.min_rtt {
                Some((m, at)) if rtt >= m && now.duration_since(at) < MIN_RTT_WINDOW => {
                    if judged > m + self.queue_limit {
                        queued_tx = Some(tx);
                    }
                }
                _ => self.min_rtt = Some((rtt, now)),
            }
        }
        let cause = if lost_tx >= queued_tx { Cut::Loss } else { Cut::Delay };
        match lost_tx.max(queued_tx) {
            Some(tx) => self.on_congestion(tx, cause),
            None if newly > 0 => {
                let grow = if self.cwnd < self.ssthresh { newly as f64 } else { newly as f64 / self.cwnd };
                self.cwnd = (self.cwnd + grow).min(self.span() as f64);
            }
            None => {}
        }
        // Drop acknowledged chunks that reached the front.
        while self.queue.front().is_some_and(|c| c.acked) {
            let c = self.queue.pop_front().unwrap();
            self.backlog_bytes -= c.body.len();
        }
    }
}

/// An ack's cumulative sequence number and selective bitmap
/// ([`BITMAP_BYTES`], or up to [`WIDE_BITMAP_BYTES`] from a wide peer).
/// Why the window was cut.
#[derive(Clone, Copy)]
enum Cut {
    Timeout,
    Loss,
    Delay,
}

/// A [`Sender`]'s counters and its reading of the path.
#[derive(Clone, Copy, Debug, Default)]
pub struct SenderStats {
    /// Congestion window, chunks.
    pub cwnd: f64,
    pub srtt: Duration,
    pub min_rtt: Duration,
    pub rto: Duration,
    /// Pacing (`None`: unpaced).
    pub rate_bps: Option<u64>,
    /// The peer acks [`WIDE_SPAN`].
    pub wide: bool,
    /// Window cuts so far, by cause.
    pub cuts_timeout: u64,
    pub cuts_loss: u64,
    pub cuts_delay: u64,
    /// Chunks sent again.
    pub resent: u64,
}

fn parse_ack(b: &[u8]) -> Option<(u32, &[u8])> {
    if b.first() != Some(&TYPE_ACK) || b.len() < 5 + BITMAP_BYTES {
        return None;
    }
    let cum = u32::from_le_bytes(b[1..5].try_into().ok()?);
    Some((cum, &b[5..b.len().min(5 + WIDE_BITMAP_BYTES)]))
}

/// Whether a reliable-channel body is an ack (for the sender) or data (for
/// the receiver).
pub fn is_ack(body: &[u8]) -> bool {
    body.first() == Some(&TYPE_ACK)
}

/// The receiving half: delivers whole messages, in order, exactly once.
#[derive(Default)]
pub struct Receiver {
    /// Highest sequence number delivered in order (0 = none yet).
    cum: u32,
    pending: BTreeMap<u32, (bool, Vec<u8>)>,
    partial: Vec<u8>,
    /// The message being assembled outgrew [`MAX_MESSAGE`]: drop it whole.
    oversize: bool,
    /// Chunks received since the last ack, and when the first of them came.
    unacked: u32,
    first_unacked: Option<Instant>,
    /// Something happened that the sender should hear about at once (a hole,
    /// a duplicate, a finished message).
    urgent: bool,
}

/// Messages larger than this are dropped (protects memory).
pub const MAX_MESSAGE: usize = 256 * 1024 * 1024;
/// Ack at least every this many chunks…
const ACK_EVERY: u32 = 4;
/// …or this long after the first unacknowledged one.
pub const ACK_DELAY: Duration = Duration::from_millis(5);

impl Receiver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fold in a data body; returns completed messages.
    pub fn on_data(&mut self, body: &[u8], now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if body.first() != Some(&TYPE_DATA) || body.len() < 6 {
            return out;
        }
        let seq = u32::from_le_bytes(body[1..5].try_into().unwrap());
        let last = body[5] != 0;
        self.unacked += 1;
        self.first_unacked.get_or_insert(now);
        let ahead = seq.wrapping_sub(self.cum);
        if ahead as i32 <= 0 || ahead > WIDE_SPAN {
            self.urgent = true;
            return out;
        }
        // Fast path: in-order chunk (`ahead == 1`) avoids `to_vec()` + BTreeMap churn!
        if ahead == 1 {
            self.cum = seq;
            let data = &body[6..];
            if self.partial.len() + data.len() > MAX_MESSAGE {
                self.oversize = true;
                self.partial = Vec::new();
            }
            if !self.oversize {
                self.partial.extend_from_slice(data);
            }
            if last {
                let msg = std::mem::take(&mut self.partial);
                if !std::mem::take(&mut self.oversize) {
                    out.push(msg);
                }
                self.urgent = true;
            }
            if self.pending.is_empty() {
                return out;
            }
        } else {
            self.urgent = true; // a hole: tell the sender which chunks we have
            self.pending.entry(seq).or_insert_with(|| (last, body[6..].to_vec()));
            return out;
        }
        while let Some((last, data)) = self.pending.remove(&self.cum.wrapping_add(1)) {
            self.cum = self.cum.wrapping_add(1);
            if self.partial.len() + data.len() > MAX_MESSAGE {
                self.oversize = true;
                self.partial = Vec::new();
            }
            if !self.oversize {
                self.partial.extend_from_slice(&data);
            }
            if last {
                let msg = std::mem::take(&mut self.partial);
                if !std::mem::take(&mut self.oversize) {
                    out.push(msg);
                }
                self.urgent = true;
            }
        }
        out
    }

    /// When [`Self::ack`] will have an ack to send (`None`: nothing to
    /// acknowledge). Already passed when one is due now.
    pub fn ack_deadline(&self) -> Option<Instant> {
        let first = self.first_unacked.filter(|_| self.unacked > 0)?;
        Some(if self.urgent || self.unacked >= ACK_EVERY { first } else { first + ACK_DELAY })
    }

    /// An ack to send now, if one is due (batched: every few chunks, after a
    /// short delay, or at once for holes, duplicates and finished messages).
    /// Call after every packet and by [`Self::ack_deadline`].
    pub fn ack(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.unacked == 0 {
            return None;
        }
        let due = self.urgent
            || self.unacked >= ACK_EVERY
            || self.first_unacked.is_some_and(|t| now.duration_since(t) >= ACK_DELAY);
        if !due {
            return None;
        }
        self.unacked = 0;
        self.first_unacked = None;
        self.urgent = false;
        let max_byte = self
            .pending
            .keys()
            .next_back()
            .map(|&s| {
                let i = s.wrapping_sub(self.cum.wrapping_add(1));
                if i < WIDE_SPAN { (i / 8) as usize + 1 } else { BITMAP_BYTES + 1 }
            })
            .unwrap_or(BITMAP_BYTES + 1)
            .max(BITMAP_BYTES + 1);
        let mut b = vec![0u8; 5 + max_byte];
        b[0] = TYPE_ACK;
        b[1..5].copy_from_slice(&self.cum.to_le_bytes());
        let bits = &mut b[5..];
        for &s in self.pending.keys() {
            let i = s.wrapping_sub(self.cum.wrapping_add(1));
            if i < WIDE_SPAN {
                let byte = (i / 8) as usize;
                if byte < bits.len() {
                    bits[byte] |= 1 << (i % 8);
                }
            }
        }
        Some(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny deterministic generator for loss patterns.
    struct Lcg(u64);
    impl Lcg {
        fn chance(&mut self, p: f64) -> bool {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((self.0 >> 33) as f64 / (1u64 << 31) as f64) < p
        }
    }

    /// Shuttle chunks between a sender and receiver through a lossy pipe
    /// (`drop(i, is_ack)` decides per transmission) until everything is
    /// delivered. The receiver acks the way the link does:
    /// after each packet (batched inside) and on a 5 ms tick. Returns the
    /// messages and how many chunk transmissions it took.
    fn transfer(msgs: &[Vec<u8>], mut drop: impl FnMut(usize, bool) -> bool) -> (Vec<Vec<u8>>, usize) {
        let mut s = Sender::new();
        let mut r = Receiver::new();
        for m in msgs {
            s.send(m);
        }
        let mut got = Vec::new();
        let mut now = Instant::now();
        let (mut n, mut sent) = (0, 0);
        for _ in 0..20_000 {
            let mut acks = Vec::new();
            for chunk in s.poll(now) {
                n += 1;
                sent += 1;
                if !drop(n, false) {
                    got.extend(r.on_data(&chunk, now));
                    acks.extend(r.ack(now));
                }
            }
            acks.extend(r.ack(now));
            for a in acks {
                n += 1;
                if !drop(n, true) {
                    s.on_ack(&a, now);
                }
            }
            if got.len() == msgs.len() && s.backlog() == 0 {
                break;
            }
            now += Duration::from_millis(5);
        }
        (got, sent)
    }

    #[test]
    fn messages_arrive_whole_and_in_order() {
        let msgs = vec![b"hello".to_vec(), vec![7u8; MAX_CHUNK * 3 + 5], Vec::new(), b"bye".to_vec()];
        assert_eq!(transfer(&msgs, |_, _| false).0, msgs);
    }

    #[test]
    fn heavy_loss_is_recovered() {
        let msgs: Vec<Vec<u8>> = (0..20).map(|i| vec![i as u8; 3000 + i * 100]).collect();
        // Drop every third transmission, data and acks alike.
        assert_eq!(transfer(&msgs, |n, _| n % 3 == 0).0, msgs);
        // Half of everything, at random.
        let mut rng = Lcg(7);
        assert_eq!(transfer(&msgs, |_, _| rng.chance(0.5)).0, msgs);
    }

    #[test]
    fn random_loss_is_recovered_without_much_waste() {
        let msgs: Vec<Vec<u8>> = (0..50).map(|i| vec![i as u8; 5000 + i * 37]).collect();
        let chunks: usize = msgs.iter().map(|m| m.len().div_ceil(MAX_CHUNK)).sum();
        for (seed, p) in [(1u64, 0.05), (2, 0.2), (3, 0.4)] {
            let mut rng = Lcg(seed);
            let (got, sent) = transfer(&msgs, |_, _| rng.chance(p));
            assert_eq!(got, msgs, "loss {p}");
            // Each chunk needs 1/(1-p) sends on average; allow slack for lost
            // acks and timeouts.
            let bound = (chunks as f64 / (1.0 - p) * 2.0) as usize + 20;
            assert!(sent <= bound, "{sent} transmissions for {chunks} chunks at loss {p}");
        }
    }

    #[test]
    fn an_ack_blackout_does_not_stall_the_transfer() {
        let msgs = vec![vec![9u8; MAX_CHUNK * 100]];
        // Every ack lost for the first 300 transmissions.
        let (got, _) = transfer(&msgs, |n, ack| ack && n < 300);
        assert_eq!(got, msgs);
    }

    #[test]
    fn one_lost_chunk_is_resent_once_not_the_whole_window() {
        let msgs = vec![vec![1u8; MAX_CHUNK * 200]];
        let (got, sent) = transfer(&msgs, |n, _| n == 2);
        assert_eq!(got, msgs);
        assert!(sent <= 202, "{sent} transmissions for 200 chunks with one loss");
    }

    #[test]
    fn a_timeout_resends_within_the_window_not_everything() {
        let mut s = Sender::new();
        s.send(&vec![0u8; MAX_CHUNK * 64]);
        let t0 = Instant::now();
        let first = s.poll(t0).len();
        assert_eq!(first as f64, CWND_START);
        // Nothing acknowledged: after the timeout only half the window goes
        // again.
        let again = s.poll(t0 + INITIAL_RTO).len();
        assert_eq!(again as f64, CWND_START / 2.0, "resent {again}");
    }

    /// An ack as an older receiver sends it (exactly [`BITMAP_BYTES`]).
    fn narrow(mut ack: Vec<u8>) -> Vec<u8> {
        ack.truncate(5 + BITMAP_BYTES);
        ack
    }

    #[test]
    fn a_growing_round_trip_shrinks_the_window() {
        // (With an older receiver: a wide window would finish this transfer
        // before the queue builds.)
        let mut s = Sender::new();
        let mut r = Receiver::new();
        // Enough that the transfer outlasts the test.
        s.send(&vec![0u8; MAX_CHUNK * 20_000]);
        let mut now = Instant::now();
        // Acks come back after `rtt`; a queue builds up halfway through.
        let mut in_air: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
        let mut cwnd_clean = 0.0;
        for step in 0..400 {
            let rtt = Duration::from_millis(if step < 200 { 10 } else { 60 });
            for c in s.poll(now) {
                r.on_data(&c, now);
                if let Some(a) = r.ack(now) {
                    in_air.push_back((now + rtt, narrow(a)));
                }
            }
            if let Some(a) = r.ack(now) {
                in_air.push_back((now + rtt, narrow(a)));
            }
            while in_air.front().is_some_and(|(t, _)| *t <= now) {
                let (_, a) = in_air.pop_front().unwrap();
                s.on_ack(&a, now);
            }
            if step == 199 {
                cwnd_clean = s.cwnd;
            }
            now += Duration::from_millis(1);
        }
        assert!(cwnd_clean >= CWND_START, "clean path: window {cwnd_clean}");
        assert!(s.cwnd < cwnd_clean / 2.0, "queueing: window {} (was {cwnd_clean})", s.cwnd);
    }

    #[test]
    fn ack_deadline_tracks_batching() {
        let mut s = Sender::new();
        let mut r = Receiver::new();
        s.send(&vec![0u8; MAX_CHUNK * 8]);
        let now = Instant::now();
        assert_eq!(r.ack_deadline(), None);
        let chunks = s.poll(now);
        r.on_data(&chunks[0], now);
        assert_eq!(r.ack_deadline(), Some(now + ACK_DELAY));
        r.on_data(&chunks[2], now); // a hole: due at once
        assert_eq!(r.ack_deadline(), Some(now));
        assert!(r.ack(now).is_some());
        assert_eq!(r.ack_deadline(), None);
    }

    /// Seq 1 held back forever: the highest sequence number sent meanwhile,
    /// with acks as a current receiver sends them, or an older one.
    fn furthest_sent_past_a_hole(old_peer: bool) -> u32 {
        let mut s = Sender::new();
        let mut r = Receiver::new();
        s.send(&vec![0u8; MAX_CHUNK * 6000]);
        let mut now = Instant::now();
        let mut max_seq = 0;
        for _ in 0..200 {
            for c in s.poll(now) {
                let seq = u32::from_le_bytes(c[1..5].try_into().unwrap());
                max_seq = max_seq.max(seq);
                if seq != 1 {
                    r.on_data(&c, now);
                }
            }
            if let Some(a) = r.ack(now) {
                s.on_ack(&if old_peer { narrow(a) } else { a }, now);
            }
            now += Duration::from_millis(5);
        }
        max_seq
    }

    #[test]
    fn in_flight_stays_within_the_span_and_window() {
        let wide = furthest_sent_past_a_hole(false);
        assert!(wide > SPAN && wide <= WIDE_SPAN, "a current peer: sent seq {wide} while seq 1 was outstanding");
        let narrow = furthest_sent_past_a_hole(true);
        assert!(narrow <= SPAN, "an older peer: sent seq {narrow} while seq 1 was outstanding");
    }

    /// What a wide window buys: a big copy over a 15 ms round trip (a
    /// loaded Wi-Fi LAN) goes at hundreds of Mbit/s, not the ~160 that 256
    /// chunks in flight allow.
    /// `bulkjitter`: a 2 ms path whose round trip spikes to 60-120 ms now
    /// and then (a Wi-Fi radio) keeps its window when jitter-tolerant.
    #[test]
    fn a_spiky_path_keeps_its_window_when_tolerant() {
        let run = |tolerant: bool| {
            let mut s = Sender::new();
            s.set_jitter_tolerant(tolerant);
            let mut r = Receiver::new();
            const CHUNKS: usize = 20_000;
            s.send(&vec![7u8; CHUNKS * MAX_CHUNK]);
            let t0 = Instant::now();
            let mut now = t0;
            let step = Duration::from_micros(100);
            // Chunks on their way (arrival, body), and acks on their way back.
            let mut wire: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
            let mut back: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
            // 1.2 KB per 10 us: ~960 Mbit/s; 1 ms each way.
            let mut link_free = t0;
            let mut done = false;
            let mut spike_until = t0;
            let mut rng = Lcg(7);
            while !done && now < t0 + Duration::from_secs(60) {
                // Every ~150 ms on average, a 60-120 ms spike (the radio holds
                // its frames).
                if now >= spike_until && rng.chance(step.as_secs_f64() / 0.15) {
                    spike_until = now + Duration::from_millis(60 + (rng.0 >> 40) % 60);
                }
                for c in s.poll(now) {
                    link_free = link_free.max(now) + Duration::from_micros(10);
                    wire.push_back((link_free + Duration::from_millis(1), c));
                }
                while now >= spike_until && wire.front().is_some_and(|(t, _)| *t <= now) {
                    let (_, c) = wire.pop_front().unwrap();
                    done |= !r.on_data(&c, now).is_empty();
                    if let Some(a) = r.ack(now) {
                        back.push_back((now + Duration::from_millis(1), a));
                    }
                }
                if let Some(a) = r.ack(now) {
                    back.push_back((now + Duration::from_millis(1), a));
                }
                while back.front().is_some_and(|(t, _)| *t <= now) {
                    s.on_ack(&back.pop_front().unwrap().1, now);
                }
                now += step;
            }
            let secs = (now - t0).as_secs_f64();
            (CHUNKS as f64 * MAX_CHUNK as f64 * 8.0 / secs / 1e6, s.stats())
        };
        let (off, off_stats) = run(false);
        let (on, on_stats) = run(true);
        eprintln!("spiky Wi-Fi: tolerant {on:.0} Mbit/s {on_stats:?}, not {off:.0} Mbit/s {off_stats:?}");
        // As fast, without resending what only waited out a spike.
        assert!(on > off * 0.9, "tolerant {on:.0} vs {off:.0} Mbit/s");
        assert!(on_stats.resent * 10 < off_stats.resent.max(10), "resent {} vs {}", on_stats.resent, off_stats.resent);
    }

    #[test]
    fn a_wide_window_fills_a_fast_long_path() {
        let rate = |old_peer: bool| {
            let mut s = Sender::new();
            let mut r = Receiver::new();
            const CHUNKS: usize = 40_000;
            s.send(&vec![0u8; MAX_CHUNK * CHUNKS]);
            let rtt = Duration::from_millis(15);
            let start = Instant::now();
            let mut now = start;
            let mut in_air: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
            let mut delivered = 0;
            while delivered < CHUNKS && now - start < Duration::from_secs(30) {
                for c in s.poll(now) {
                    delivered += r.on_data(&c, now).len().min(1) * CHUNKS;
                    if let Some(a) = r.ack(now) {
                        in_air.push_back((now + rtt, if old_peer { narrow(a) } else { a }));
                    }
                }
                if let Some(a) = r.ack(now) {
                    in_air.push_back((now + rtt, if old_peer { narrow(a) } else { a }));
                }
                while in_air.front().is_some_and(|(t, _)| *t <= now) {
                    let (_, a) = in_air.pop_front().unwrap();
                    s.on_ack(&a, now);
                }
                now += Duration::from_millis(1);
            }
            (MAX_CHUNK * CHUNKS) as f64 * 8.0 / (now - start).as_secs_f64() / 1e6
        };
        let (wide, narrow) = (rate(false), rate(true));
        println!("48 MB over a 15 ms round trip: {wide:.0} Mbit/s wide, {narrow:.0} narrow");
        assert!(narrow < 200.0, "256 in flight: {narrow:.0} Mbit/s");
        assert!(wide > 2.0 * narrow, "wide {wide:.0} vs narrow {narrow:.0} Mbit/s");
    }

    #[test]
    fn pacing_limits_the_rate() {
        let mut s = Sender::new();
        s.set_rate(Some(8_000_000)); // 1 MB/s
        s.send(&vec![0u8; MAX_CHUNK * 1000]);
        let mut r = Receiver::new();
        let t0 = Instant::now();
        let mut bytes = 0;
        let mut now = t0;
        for _ in 0..200 {
            // 1 s in 5 ms steps
            for c in s.poll(now) {
                bytes += c.len();
                r.on_data(&c, now);
            }
            if let Some(a) = r.ack(now) {
                s.on_ack(&a, now);
            }
            now += Duration::from_millis(5);
        }
        assert!(bytes < 1_100_000 && bytes > 800_000, "{bytes} bytes in 1 s at 1 MB/s");
    }

    #[test]
    fn duplicates_are_delivered_once() {
        let mut s = Sender::new();
        let mut r = Receiver::new();
        s.send(b"once");
        let now = Instant::now();
        let c = s.poll(now).remove(0);
        assert_eq!(r.on_data(&c, now).len(), 1);
        assert!(r.on_data(&c, now).is_empty());
    }

    #[test]
    fn acks_are_batched() {
        let mut s = Sender::new();
        let mut r = Receiver::new();
        s.send(&vec![0u8; MAX_CHUNK * 3]);
        let now = Instant::now();
        let chunks = s.poll(now);
        r.on_data(&chunks[0], now);
        assert!(r.ack(now).is_none(), "one in-order chunk: wait");
        assert!(r.ack(now + ACK_DELAY).is_some(), "until the delay passes");
    }

    #[test]
    fn an_ack_for_unsent_chunks_is_ignored() {
        let mut s = Sender::new();
        s.send(&vec![0u8; MAX_CHUNK * 3]);
        let mut bogus = vec![TYPE_ACK];
        bogus.extend_from_slice(&1000u32.to_le_bytes());
        bogus.extend_from_slice(&[0u8; BITMAP_BYTES]);
        s.on_ack(&bogus, Instant::now());
        assert!(s.backlog() > 0);
    }
}
