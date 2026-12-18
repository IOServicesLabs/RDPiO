//! Host-side bitrate and FEC control from the client's feedback.
//!
//! Delay-based first, like WebRTC's congestion control: the one-way delay's
//! rise above its recent minimum is queueing in some router or Wi-Fi radio,
//! and backing off *then* keeps latency low before loss even starts. Loss that
//! FEC couldn't absorb (a lost frame) is the strongest signal. Increases are
//! slow and only happen while the encoder is actually using its budget, so a
//! static desktop doesn't "earn" a bitrate the link can't carry.

use crate::control::Feedback;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub min_bps: u32,
    pub start_bps: u32,
    pub max_bps: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self { min_bps: 500_000, start_bps: 20_000_000, max_bps: 80_000_000 }
    }
}

/// Queueing delay (µs) above which we back off gently, and hard.
const QUEUE_SOFT_US: i64 = 10_000;
const QUEUE_HARD_US: i64 = 30_000;
/// After a decrease, hold increases for this long (ms).
const HOLD_MS: u64 = 600;
/// With no decrease for this long, an idle stream drifts back to its resting
/// rate (ms): what a still screen "lost" to Wi-Fi jitter it gets back before
/// the next burst of motion or new text needs it.
const RECOVER_AFTER_MS: u64 = 5_000;
/// Pacing bounds, as fractions of a frame interval.
const PACE_MIN: f32 = 0.03;
const PACE_MAX: f32 = 0.6;
/// Feedback windows of delay minima kept for the baseline (~30 s at 50 ms)…
const BASELINE_WINDOWS: usize = 600;
/// …and no older than this. Long enough that a backlog lasting seconds (a
/// relay that queues rather than drops) can't become the baseline itself.
const BASELINE_MS: u64 = 30_000;
/// The delay is the client's clock minus the host's, and the two drift
/// apart: after a pause this long with no frames (a minimized client, a still
/// desktop) the baseline starts over, or the drift would read as queueing.
const PAUSE_MS: u64 = 2_000;
/// A standing queue: even each window's *fastest* packet this late (µs) for
/// [`STANDING_MS`]. Wi-Fi power save delays some packets up to a beacon
/// interval, never all of them for that long; a relay over TCP (Tailscale's
/// DERP) or a bloated router buffer does, losing nothing, for seconds.
const STANDING_US: i64 = 100_000;
const STANDING_MS: u64 = 500;
/// While it stands, cut this often unless it's draining…
const STANDING_EVERY_MS: u64 = 1_000;
/// …and after this long without draining at all, the path itself got longer
/// (a relay instead of a direct route): that delay is the new baseline.
const STANDING_REBASE_MS: u64 = 15_000;
/// A standing queue that moved no more than this (µs, or a fifth of itself)
/// the whole time is flat: a longer path, not a backlog.
const STANDING_FLAT_US: i64 = 50_000;
/// Bulk transfers (clipboard, files) share the link as a scavenger: they start
/// here, halve at the first sign of queueing and grow only while busy.
const BULK_START: f64 = 8_000_000.0;
const BULK_MIN: f64 = 1_000_000.0;
/// …on the LAN (with [`Switches::lan_floor`]): its Wi-Fi's bumps halved a
/// file copy to 1 Mbit/s too — 26 MB then took minutes, and never arrived.
const BULK_LAN_MIN: f64 = 20_000_000.0;
const BULK_MAX: f64 = 100_000_000.0;
/// A path that lost nothing for this long (ms) counts as clean (see
/// [`RateController::parity_for`]).
const CLEAN_AFTER_MS: u64 = 10_000;
/// On a clean path, frames up to this size go without parity.
pub const PARITY_FREE_BYTES: usize = 4096;
/// On a clean path, bigger non-key frames carry this much parity rather than
/// the 5% floor: over a relay that queues instead of dropping (TCP), parity
/// is pure overhead, and the rare Wi-Fi loss is repaired from a long-term
/// reference. (Every block still gets at least one parity shard.)
const CLEAN_FEC: f32 = 0.02;
/// A repair (a frame coded from a long-term reference after a loss: the one
/// that ends the client's freeze) carries at least this much parity
/// (`repairfec`, see [`Switches::repair_fec`]), clean path or not: it's
/// asked for because something was just lost (often before the feedback
/// saying so: a small one went without), and lost too, the picture stays
/// frozen another request and round trip. A few KB, rare: a packet or two.
/// Simulated, a game on Wi-Fi losing 1% in runs of 8: frozen 72.6 → 55.1 s
/// in 32 min, frames never shown 7429 → 6639, packets +0.7% (see
/// `fecsim`); at a quarter, 60.0 s and 6801.
const REPAIR_FEC: f32 = 0.5;
/// Drain mode: while a standing queue drains, the host encodes this many
/// frames a second, so the backlog drains at nearly the link's whole rate
/// instead of the sliver a cut bitrate leaves (see [`RateController::drain_fps`]).
pub const DRAIN_FPS: u32 = 8;
/// …until the fastest packet is back within this of the baseline (µs; half
/// the standing threshold, so it doesn't flap at its edge).
const DRAIN_END_US: i64 = STANDING_US / 2;
/// …or once it has stayed under the standing threshold this long (ms).
const DRAIN_TAIL_MS: u64 = 2_000;
/// A keyframe counts as on its way for at most this long (ms): the time it
/// takes at the current rate, twice, plus the standing queue and a margin…
const KEY_WAIT_BASE_MS: f64 = 400.0;
const KEY_WAIT_MIN_MS: f64 = 600.0;
/// …never longer (a lost feedback window can leave the count short).
const KEY_WAIT_MAX_MS: f64 = 10_000.0;
/// A repair counts as on its way for the time it takes at the current rate
/// (the link's, where that's measured) plus the queue on the path, never
/// longer than this (ms). (The client itself waits two round trips before
/// it asks again: what it can't know is the link's rate, or the queue.)
const REPAIR_WAIT_MAX_MS: f64 = 3_000.0;
/// A keyframe still on its way after this long (ms) is crossing a slow link,
/// and saturating it: the host sends it at 2.5x the target rate at least.
/// What arrives meanwhile is what the link carries — the rate is cut to
/// that, and few other frames go (see [`RateController::drain_fps`]). It's
/// what a stream's start needs most: nothing tells the host about the path
/// until the first keyframe lands, and at 20 Mbps the frames sent behind a
/// 300 KB keyframe on a 1 Mbps relay were tens of seconds of backlog. A LAN
/// delivers a keyframe well within this.
const KEY_PROBE_MS: u64 = 250;
/// A keyframe the sender has finished, followed by at least two feedback
/// windows this long together (ms) in which nothing at all arrived, is not
/// coming any more: the client resolved it (lost) as far as the host's wait
/// goes. On a still desktop nothing newer completes to report it lost, and
/// every keyframe request was ignored until the wait ran out (seconds for a
/// stream's first). On the LAN, a client's radio in power save holds what
/// arrives for up to its listen interval (three 102.4 ms beacons); longer off
/// it, where a relay may stall a moment.
const KEY_STALL_LAN_MS: u64 = 300;
const KEY_STALL_MS: u64 = 400;
/// A queue within this long (ms) of a keyframe going out is (mostly) that
/// keyframe's, draining: it's cut for once, not every window.
const KEY_QUEUE_MS: u64 = 1_000;
/// The newest frame the client hasn't resolved, followed by feedback windows
/// this long together (two at least) with nothing sent and nothing arriving:
/// part of it was lost, and on a still screen nothing newer comes to show the
/// client — it's repaired (see [`RateController::tail_unresolved`]).
const TAIL_QUIET_MS: u64 = 150;
/// The delivery gap: over this long (ms)…
const GAP_MS: u64 = 500;
/// …delivered under this share of what was sent cuts to what's delivered,
/// and under this one the rate doesn't grow. (Loss alone stays well above:
/// 10% of packets lost is 0.9. A burst starting shows at most the one-way
/// delay's share of the half second missing.)
const GAP_CUT: f64 = 0.5;
const GAP_GROW: f64 = 0.8;
/// Under this target rate (or with a queue standing) the sender paces at
/// 1.2x it (see [`RateController::pace_cap_bps`]).
const SLOW_PACE_BELOW_BPS: f64 = 3_000_000.0;
/// A warm start (see [`RateController::warm_start`]) grows this much a
/// window while the path stays clear, up to the resting rate.
const WARM_RAMP: f64 = 1.06;
/// A warm start only gets the stream going: this long (ms) after its first
/// feedback, its ceiling and slow path lift and the stream tunes as a fresh
/// one would. One bad start (Wi-Fi power save read as a queue) remembered
/// otherwise held a LAN client at 0.5-2 Mbps for every stream that week.
const WARM_RETUNE_MS: u64 = 30_000;
/// Feedback windows a sustained rate needs before it's worth remembering.
const SUSTAINED_MIN_WINDOWS: u32 = 40;
/// On the LAN, a big frame goes out unpaced this often (ms; see
/// [`RateController::probe_due`]): how fast it arrives is what the link
/// carries, not the pacer's rate.
const PROBE_EVERY_MS: u64 = 1_000;
/// (Smaller frames go in packets as small as need be for the client to time
/// one: a slow stream's frames are a packet or a few, and without probes it
/// stayed at the floor — every radio bump its queue, the link never shown.)
const PROBE_MIN_BYTES: usize = 2_000;
/// A train a frame has to be padded out to only this often (ms) while the
/// stream carries under 1/[`PROBE_IDLE_SHARE`] of the link it has shown
/// (`probeidle`, see [`Switches::probe_idle`]): an idle office stream's
/// trains were most of its packets — 48 a second for a caret's 2-3 — and
/// a reading then only says again what the last one did. (Not while the
/// link is in doubt, and a frame half a train or more goes every second.)
/// Simulated, an office stream on a clean LAN: padding 33% → 12% of the
/// data packets, 13.1 → 11.2 packets a frame shown; on the laptop's uplink
/// the rate within 2%, the same p95, nothing more lost.
const PROBE_IDLE_EVERY_MS: u64 = 5_000;
const PROBE_IDLE_SHARE: f64 = 20.0;
/// With those, the link is the most of the last this many readings (over
/// at most [`LINK_KEEP_MS`]) even when older than the window, and trains go
/// every second again until there are as many (a cut's doubt clears them):
/// one train a window, read low (a radio's channel access stretches it),
/// stood alone and cut the next scroll's rate to half the other arm's.
const LINK_KEEP_READINGS: usize = 4;
const LINK_KEEP_MS: u64 = 30_000;
/// With trains (`probetrain`, see [`Switches::probe_train`]) every probe
/// goes out as at least [`crate::video::PROBE_TRAIN_PACKETS`] full packets,
/// the frame's own parity padding it out, and the client times all of them:
/// any frame can carry one. A few small packets timed first to last showed
/// a Wi-Fi radio's channel access and the client's receive nap (1-2 ms in
/// office mode), not the link: an AX210 laptop's 300 Mbit/s uplink read
/// 1-6 Mbit/s in office mode, 100-380 in game mode's big frames.
/// The link carries the most its probes showed over this long (ms): two
/// probes' worth, so a link something else has taken shows within it. With
/// none (frames too small to probe with), the last rate stands: a queue it
/// let build is still cut (see `ours` in [`RateController::update`]).
const LINK_WINDOW_MS: u64 = 2_000;
/// With trains: four probes' worth. A train's reading errs low only (a
/// radio's channel access, a receiver's wake-up stretch it, nothing
/// shortens it below [`crate::video`]'s per-packet floor), so the most of
/// several is the link; a link something else took still shows through
/// the cuts' doubt ([`RateController::doubt_link`]).
const LINK_WINDOW_TRAIN_MS: u64 = 4_000;
/// …and isn't read for this long (ms) after the link showed it carries far
/// less (a gap, a slow keyframe, a standing queue): the queue's drained by
/// then, and the next probe tells. (10 s: the radio's bumps meanwhile held a
/// LAN at the floor long after the congestion was gone.)
const LINK_DOUBT_MS: u64 = 3_000;
/// What the link showed is remembered this long (ms) for
/// [`Switches::link_memory`].
const LINK_BEST_MS: u64 = 60_000;
/// Under this share of what the link has shown, the rate grows as a warm
/// start does ([`WARM_RAMP`]): it's far from anything the link pushes back on.
const LINK_RAMP_BELOW: f64 = 0.1;
const LINK_MAX_BPS: f64 = 5_000_000_000.0;
/// A path that has shown it carries little (a cut for a standing queue, a
/// slow keyframe, a gap) stays slow this long (ms) after the last such cut,
/// and meanwhile the rate grows to at most [`GROW_HEADROOM`] times the most
/// it delivered over half a second in the last [`CARRIED_MS`]. An idle
/// office stream on a 1 Mbps relay otherwise recovered 0.5 → 11 Mbps in
/// 20 s (nothing pushes back while little is sent) and the next scroll's
/// frames, sized for 11, queued for seconds.
const SLOW_PATH_MS: u64 = 60_000;
const CARRIED_MS: u64 = 20_000;
const GROW_HEADROOM: f64 = 2.0;

/// Off the host's own network (`noisypath`, see [`Switches::noisy_path`]): a
/// queue cuts the rate once it has stayed this long (ms, two feedback windows
/// with frames at least), the fastest frame of each late too…
const NOISY_LATE_MS: u64 = 100;
/// …lost frames cut it only past this share of the frames of the last
/// [`NOISY_LOSS_MS`] (or of the packets, by what parity rebuilt)…
const NOISY_LOSS_HEAVY: f64 = 0.10;
const NOISY_LOSS_MS: u64 = 2_000;
/// …and what's delivered is held against what was sent up to this long (ms)
/// before, whichever fits best: the client's report of a frame comes a round
/// trip and a feedback window after it went.
const NOISY_GAP_LAG_MS: u64 = 300;
/// An idle stream there recovers as far as the most the path delivered over
/// half a second in the last this long (ms)…
const NOISY_PROVEN_MS: u64 = 120_000;
/// …kept as the most of each this long (ms).
const NOISY_PROVEN_STEP_MS: u64 = 5_000;
/// A queue under the standing threshold that has stayed this long (ms)
/// through two cuts for it, its fastest frames never more than
/// [`QUEUE_SOFT_US`] apart, is the path grown longer (Tailscale gone from its
/// direct route to a relay nearby): the new baseline. The stream's own would
/// have drained in a fraction of that at three quarters of the rate, let
/// alone half; the baseline alone takes [`BASELINE_MS`] to forget the
/// shorter path, and the rate sat at the floor meanwhile.
const NOISY_REBASE_MS: u64 = 2_000;
/// Under this share of what was sent arriving for this long (ms), whatever
/// the lag ([`NOISY_GAP_LAG_MS`]), is a stall: few frames go until more
/// arrives (see [`RateController::drain_fps`]). The path holding everything
/// a moment, when what's sent meanwhile only arrives late and all at once —
/// or a link that suddenly carries a fraction (Tailscale fallen back to a
/// relay), when every 100 ms of a 6 Mbit/s stream is most of a second of
/// queue on a 0.8 Mbit/s one, and the cuts take half a second to be sure.
const NOISY_STALL_MS: u64 = 150;
const NOISY_STALL_SHARE: f64 = 0.3;
/// …with bytes arriving all the while (a link carrying little, not one
/// holding everything) it lasts until a frame is prompt again, the standing
/// queue's rule has it, or this long (ms)…
const NOISY_STALL_MAX_MS: u64 = 2_000;
/// …and one this long (ms) with bytes arriving all the while, its frames no
/// less late than at its start, is no hold let go (whose frames come ever
/// less late): the link carries that little, and the rate is cut to it. (The
/// half second's delivery gap still has what arrived before in it: 6 Mbit/s
/// onto 0.8 was cut to 1.6 first, and queued on.)
const NOISY_STALL_CUT_MS: u64 = 300;
/// What the rate wasn't cut for there, as the host's perf line names it.
/// Near the most the path carried lately (see [`Switches::brink`]): from this
/// share of it…
const BRINK_NEAR: f64 = 0.9;
/// …to this, past which the path plainly carries more than it did,
const BRINK_PAST: f64 = 1.1;
/// the rate grows this much a 50 ms window (2% elsewhere): a tenth a second.
const BRINK_GROW: f64 = 1.005;
/// What the path carried counts once it's this old (ms): a climbing rate is
/// always near what the last moments carried.
const BRINK_LAG_MS: u64 = 2_000;
/// A gentle cut there holds the rate this long (ms; [`HOLD_MS`] elsewhere).
const BRINK_HOLD_MS: u64 = 3_000;
pub const SPARED_NAMES: [&str; 3] = ["loss", "queue", "gap"];
const SPARED_LOSS: usize = 0;
const SPARED_QUEUE: usize = 1;
const SPARED_GAP: usize = 2;

/// Behaviours the host can switch off for A/B tests (all on by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switches {
    /// Cut for a standing queue (`standingq`).
    pub standing_queue: bool,
    /// Drain mode while it drains (`drain`).
    pub drain: bool,
    /// One keyframe in flight (`onekey`).
    pub one_keyframe: bool,
    /// The clean path's lower parity (`fecfloor`).
    pub fec_floor: bool,
    /// A slow keyframe measures the link, and few frames follow it
    /// (`keyprobe`; see [`KEY_PROBE_MS`]).
    pub key_probe: bool,
    /// Far more sent than delivered cuts to what's delivered (`gapcut`; see
    /// [`GAP_MS`]).
    pub gap_cut: bool,
    /// Pace at 1.2x the target on a slow or queued link (`slowpace`; see
    /// [`RateController::pace_cap_bps`]). Off by default: simulated on a
    /// 1.2 Mbps relay with a keyframe every 4 s, audio's p95 went 151 → 119
    /// ms but video's 216 → 325 ms (frames wait behind the keyframe here
    /// when the target is under what the link carries).
    pub slow_pace: bool,
    /// Growth on a slow path capped at what it carried (`growcap`; see
    /// [`SLOW_PATH_MS`]).
    pub grow_cap: bool,
    /// No gentle cut under [`SLOW_PACE_BELOW_BPS`] (`softslow`): a relay's
    /// own jitter (10-30 ms) tripped the 10 ms rule on nearly every frame
    /// and held a 1.2 Mbps relay at the 0.5 Mbps floor ("soft:5" every 5 s,
    /// no queue on the client). Its real backlogs stand, and the standing
    /// rule cuts those.
    pub soft_slow: bool,
    /// Probes as padded trains timed whole (`probetrain`; see
    /// [`PROBE_MIN_BYTES`]), and the link never read under what it
    /// delivered.
    pub probe_train: bool,
    /// A paused stream holds its rate (`pausehold`; see
    /// [`RateController::set_paused`]).
    pub pause_hold: bool,
    /// A queue still there a window later counts as the stream's only if
    /// that window's fastest frame was late too (`heldburst`; see `ours` in
    /// [`RateController::update`]). Wi-Fi power save holds a dozing
    /// client's frames at the access point until the next beacon (~100 ms)
    /// and lets them go at once: the window they land in averages 30-60 ms
    /// late, the one after it too, but its last frame before the beacon
    /// came promptly. A queue lasting has even its fastest frame late.
    /// Simulated on a 200 Mbit/s LAN dozing one beacon interval in three,
    /// the stream sat at 21 Mbit/s (164 queue cuts over 4 x 50 s), 35 with
    /// it (111); warm started from a bad stream's 0.7, at 11 instead of 35.
    pub held_burst: bool,
    /// A queue over twice what the stream's last 100 ms of bytes would take
    /// on the link, its window's fastest frame prompt (under 10 ms), isn't
    /// the stream's (`ownq`). Its bytes count as able to make a queue from
    /// a tenth of the link up, and a beacon's burst was 30-60 ms whatever
    /// was sent: on a 200 Mbit/s LAN in power save that held the stream at
    /// 17 Mbit/s, 35 with this (and a queue on a link something else took
    /// has its fastest frame late too: still cut).
    pub own_queue: bool,
    /// A window with one frame, under a beacon interval late, doesn't make
    /// a queue last (`loneframe`): a stream under ~25 fps has the radio
    /// dozing between frames, each held 0-100 ms, and one such frame has no
    /// faster one to show it was held. Cut for those, an office stream
    /// went to 10 fps, its radio dozed through every frame, and it stayed
    /// there: after something took the link for 3 s it came back to 24
    /// Mbit/s on a 200 Mbit/s LAN, 29 with this.
    pub lone_frame: bool,
    /// Repairs carry more parity (`repairfec`; see [`REPAIR_FEC`]).
    pub repair_fec: bool,
    /// A frame of several blocks goes a body of each in turn (`interleave`;
    /// see [`crate::video::send_order`]).
    pub interleave: bool,
    /// Padded probe trains seldom while the stream is far under the link
    /// (`probeidle`; see [`PROBE_IDLE_EVERY_MS`]).
    pub probe_idle: bool,
    /// On the LAN, delay bumps alone never cut under [`LAN_FLOOR_BPS`] (or
    /// half what the link has shown, if less) (`lanfloor`): only lost
    /// frames or a standing queue go lower, and only for a while. A Wi-Fi
    /// LAN's bumps are the radios', not the stream's: cut for each, a
    /// 1440p office stream over a ~90 Mbit/s link sat at 1-3 Mbit/s,
    /// smeared, for hours.
    pub lan_floor: bool,
    /// On the LAN, what the link carries is the most its probes showed over
    /// the last [`LINK_BEST_MS`] (`linkmemory`), for judging whose a queue
    /// is and for the floor — not what the stream carried at the last cut
    /// ([`RateController::doubt_link`]), its own rate when the radio
    /// bumped. That fed itself: a 900 Mbit/s Wi-Fi LAN read 4-6, so every
    /// bump was the stream's, the floor sank to half of that, and the
    /// stream sat at 1-3 Mbit/s. (Probes err low only, so the most is safe.)
    pub link_memory: bool,
    /// A client that says which frame it has resolved through is taken at
    /// its word (`exactack`; see [`Feedback::resolved_frame`]). Counted
    /// instead, a lost feedback window or frames before the client's first
    /// left the count short: keyframes that had landed read as on their way
    /// for the whole wait (drain mode at 8 fps for 350 ms, requests ignored).
    pub exact_ack: bool,
    /// The newest frame lost in part with a still screen after it is
    /// repaired (`tailrepair`; see [`TAIL_QUIET_MS`]). Needs `exact_ack`.
    pub tail_repair: bool,
    /// Every keyframe's queue is cut for once, not only the stream's first,
    /// for a client that says which frame it has (`keyqonce`; see
    /// `after_key` in [`RateController::update`]). A mode switch at 62 Mbps
    /// was cut 18 times in 2 s, to the floor.
    pub key_queue_once: bool,
    /// Off the host's own network, a path's own noise isn't read as the
    /// stream filling it (`noisypath`). A laptop over Tailscale's direct
    /// route (67 ms there and back at best, a Wi-Fi hop at each end) sat at
    /// the 0.5 Mbit/s floor, 20 fps, on a path that had carried 10: the
    /// host's log counted 0.4 cuts a second for a lost frame, 0.3 for a
    /// queue and 0.1 for a delivery gap, each followed by [`HOLD_MS`]
    /// without growth — and as many at 0.3 Mbit/s as at 4, so none of them
    /// the stream's doing. (Echoes every 20 ms over that path: over 30 ms
    /// late 0.8 times a second, mostly for a few tens of ms.) With it:
    ///
    /// - a lost frame cuts only with a queue that has stayed, or once more
    ///   than [`NOISY_LOSS_HEAVY`] are lost (a path that drops what it can't
    ///   carry) — and then once a hold, not every window;
    /// - a queue cuts once it has stayed [`NOISY_LATE_MS`] with each
    ///   window's fastest frame late too (a hold let go arrives in a bunch:
    ///   its last frame is prompt), and once a hold unless it has grown by
    ///   half since: the windows right after a cut still see the queue that
    ///   cut it draining, and each cut again (a clean 10 Mbit/s path settled
    ///   at 4.8);
    /// - the delivery gap holds what arrived against what was sent up to
    ///   [`NOISY_GAP_LAG_MS`] earlier: at 80 ms there and back a scroll's
    ///   first frames are sent and not yet reported, which read as a link
    ///   carrying a third of them and cut an office stream to the floor at
    ///   every scroll (a clean 10 Mbit/s path: 0.85 Mbit/s);
    /// - a cut for a queue or for loss goes down to what the link delivers
    ///   if that's less than three quarters, since it's the only one for a
    ///   while;
    /// - a queue that stays put through two cuts is the path grown longer
    ///   (see [`NOISY_REBASE_MS`]);
    /// - while next to nothing of what was sent arrives, few frames go, and
    ///   a link found to carry only a trickle is cut to that (see
    ///   [`NOISY_STALL_MS`]): a rate that uses the path has more on its way
    ///   when the path stops. (A relay's drop from 6 Mbit/s to 0.8: pictures
    ///   back within 250 ms after 3.2 s; 6.9 s before any of these rules.)
    /// - an idle stream recovers as far as the path has carried lately (see
    ///   [`NOISY_PROVEN_MS`]), not to the resting rate: nothing shows what
    ///   such a path carries but the stream's own frames, and a scroll
    ///   starting at twice that queues for its length (a clean 10 Mbit/s
    ///   path, office: pictures 211 ms late at p95, 93 with it).
    ///
    /// A link that really carries less still shows as a queue that stays,
    /// stands (see [`STANDING_US`]) or as a gap at every lag. Simulated on
    /// the laptop's path as measured (10 Mbit/s assumed): a game 0.6 → 6.4
    /// Mbit/s and 20 → 58 fps, pictures 121 → 160 ms late at p95; an office
    /// screen scrolled a second in five 0.5 → 6.9 Mbit/s and 10 → 59 fps,
    /// 107 → 112 ms. The price is where the old rules were right by
    /// accident: on a 1 Mbit/s relay a scroll's first second is 163 ms late
    /// at p95 where the gap's cut at its start made it 130.
    pub noisy_path: bool,
    /// A repair on its way absorbs the client's next requests for one
    /// (`onerepair`), as a keyframe does (`one_keyframe`), from a client
    /// that says which frame it has. A frozen client asks again every 100
    /// ms or two round trips; on a link that queues (a relay gone slow, a
    /// rate far over what it carries) the repair is a second away, each
    /// request was another repair queued behind it, and the third within a
    /// second a keyframe behind those — into a queue already dropping what
    /// it can't hold. Once the client has the repair, or has given up on it
    /// (lost: a newer frame came), the next request is answered at once; on
    /// a path that carries a repair in milliseconds nothing changes.
    pub one_repair: bool,
    /// Off the host's network, the last tenth up to the most the path carried
    /// lately is climbed gently (`brink`): 0.5% a window from [`BRINK_NEAR`]
    /// of it to [`BRINK_PAST`], where everywhere else it's 2%, and a gentle
    /// cut there holds the rate 3 s, not 0.6. A link the stream can fill shows
    /// what it carries only by queueing: the rate climbed back into it at 49%
    /// a second, went over by a tenth before the queue showed, was cut, and
    /// climbed again — every 2 s a quarter second of pictures 50 ms late, in
    /// a game a hitch each time. Climbing the last tenth at a tenth a second,
    /// the queue that shows the link's end is 10-15 ms. Below that share the
    /// rate comes back as fast as ever (a cut for the path's own trouble
    /// costs no more than before), and past it the path carries more than it
    /// did: 2% again. Simulated: `a_full_link_is_climbed_gently`.
    pub brink: bool,
    /// A stall (see [`NOISY_STALL_MS`]) stays one for as long as the path
    /// delivers under a third of what was being sent as it began
    /// (`stallstays`) and no frame after the first through is prompt, and
    /// is looked at for a cut until it's cut for. It was
    /// measured against what's sent now — and frames are held back for it,
    /// so the next window read as a path keeping up: a link gone from 6
    /// Mbit/s to 0.8 (a route moved to a relay) had the stall over in 100
    /// ms, the full rate back on it for 200 more, and the cut left to the
    /// delivery gap's half second. And it was looked at once, 300 ms in,
    /// when the only frame through was the one already on the link as it
    /// slowed: its first packet prompt (what the clients time a frame by).
    /// Simulated, over ten such drops: pictures within 250 ms again after
    /// 4.8 → 2.9 s, their mean lag in the 10 s after 769 → 253 ms
    /// (`a_link_gone_to_a_fraction`); links that fade to a tenth or a fifth
    /// for 0.2-1.5 s are cut no more often for it, and their pictures are
    /// as prompt or prompter.
    pub stall_stays: bool,
    /// WebRTC GCC-style one-way delay trendline estimator (`trendline`):
    /// detects a rising queue slope before delay hits `QUEUE_SOFT_US` /
    /// `QUEUE_HARD_US` and applies a gentle 5% preemptive brake instead of
    /// letting buffers bloat into a 25% hard cut.
    pub trendline: bool,
    /// Gilbert-Elliott / burst-aware adaptive RS-FEC (`burstfec`): tracks
    /// multi-packet burst overshoots (`frames_lost > 0`) with smooth decay so
    /// small/medium frames survive consecutive Wi-Fi/WAN drops without adding
    /// steady-state overhead on clean links.
    pub burst_fec: bool,
}

impl Default for Switches {
    fn default() -> Self {
        Self {
            standing_queue: true,
            drain: true,
            one_keyframe: true,
            fec_floor: true,
            key_probe: true,
            gap_cut: true,
            slow_pace: false,
            grow_cap: true,
            soft_slow: true,
            probe_train: true,
            pause_hold: true,
            held_burst: true,
            own_queue: true,
            lone_frame: true,
            repair_fec: true,
            interleave: true,
            probe_idle: true,
            lan_floor: true,
            link_memory: true,
            exact_ack: true,
            tail_repair: true,
            key_queue_once: true,
            noisy_path: true,
            one_repair: true,
            brink: true,
            stall_stays: true,
            // Enabled in production via `hyper_host::rate_switches()` (`ab("trendline", true)` /
            // `ab("burstfec", true)`), opt-in on `Switches::default()` so historical A/B tests
            // for earlier switches (`drain`, `lan_floor`, `stall_stays`, `repair_ok`) retain
            // their calibrated baselines.
            trendline: false,
            burst_fec: false,
        }
    }
}

pub struct RateController {
    limits: Limits,
    bitrate: f64,
    fec: f32,
    loss: f32,
    /// Fraction of a frame interval to spread each frame's packets over.
    pace: f32,
    /// Monotonic min-deque of `(seq, when_ms, window_delay_min_us)` — exact
    /// O(1) minimum over the last `BASELINE_WINDOWS` / `BASELINE_MS` samples.
    minima: std::collections::VecDeque<(u64, u64, i64)>,
    minima_seq: u64,
    hold_until_ms: u64,
    /// When the last decrease was.
    last_cut_ms: Option<u64>,
    /// (when, the queue) the last cut for a queue was made for.
    queue_cut: Option<(u64, i64)>,
    /// The rate an idle stream returns to (the starting one, or what the mode
    /// asks for).
    resting: f64,
    /// Bytes sent since the last feedback: encoder payload, and what went on
    /// the wire for it (shard headers and parity included).
    sent_payload: u64,
    sent_wire: u64,
    /// Wire bytes per payload byte, smoothed.
    overhead: f64,
    bulk: f64,
    bulk_busy: bool,
    /// Since when no packet was lost (ms; `None` while losing).
    clean_since_ms: Option<u64>,
    clean: bool,
    /// The last window's use of the budget (bits per second, encoder terms).
    last_used: f64,
    /// When the last window with frames was (for [`PAUSE_MS`]).
    last_frames_ms: Option<u64>,
    /// The standing queue: since when, its size then, and the last cut (when,
    /// its size then).
    standing_since_ms: Option<u64>,
    standing_start_us: i64,
    standing_cut: Option<(u64, i64)>,
    /// The lowest and highest it has been since (µs).
    standing_span_us: (i64, i64),
    switches: Switches,
    /// Drain mode is on (see [`DRAIN_FPS`]), and since when the queue has
    /// been under the standing threshold (ms).
    draining: bool,
    drain_tail_since_ms: Option<u64>,
    /// The last window with frames: its fastest packet's lateness, and its
    /// average (µs).
    queue_min_us: i64,
    last_queue_us: i64,
    /// Frames sent, and frames the client has resolved (decoded or given
    /// up on), as its feedback counts them.
    sent_frames: u64,
    resolved: u64,
    /// The resolved count to wait for the newest keyframe, and until when
    /// at most (ms).
    key_wait: Option<(u64, u64)>,
    /// The newest repair sent: the frames the client must have resolved for
    /// it to have landed (or been given up on), and until when it's waited
    /// for (see [`Switches::one_repair`]); and the requests it absorbed since
    /// the last [`Self::take_repairs_collapsed`].
    repair_wait: Option<(u64, u64)>,
    repairs_collapsed: u32,
    /// Once the sender has finished the newest keyframe: the feedback windows
    /// in a row since in which nothing arrived, and their length (ms; see
    /// [`KEY_STALL_MS`]).
    key_stall: Option<(u32, u64)>,
    /// Frames counted resolved ahead of the client's word (a stalled
    /// keyframe): its report of them, when a newer frame completes there, is
    /// taken off instead of counted twice.
    resolved_ahead: u64,
    /// The client says which frame it has resolved through (see
    /// [`Feedback::resolved_frame`]): `resolved` is its word, not a count.
    exact: bool,
    /// Feedback windows in a row with nothing sent and nothing arriving, and
    /// their length (ms), and the frame count a tail repair was last asked at
    /// (see [`Self::tail_unresolved`]).
    tail_quiet: (u32, u64),
    tail_asked: u64,
    /// Tail repairs asked for since the last [`Self::take_tail_repairs`].
    tail_repairs: u32,
    /// The stream's first keyframe until the client resolves it: the count
    /// that means it has, and when it went out (ms); then how long it took,
    /// until [`Self::take_first_key`].
    first_key: Option<(u64, u64)>,
    first_key_done: Option<u64>,
    first_key_seen: bool,
    /// Keyframe requests collapsed into one in flight (for the log).
    collapsed: u32,
    /// Since when nothing was sent and nothing arrived (ms): then every frame
    /// sent is resolved.
    quiet_since_ms: Option<u64>,
    sent_at_last_update: u64,
    /// The rate the stream sustains, smoothed over windows that used their
    /// budget, and how many there were.
    sustained: f64,
    sustained_n: u32,
    /// A warm start's ceiling for an idle stream's recovery: the highest rate
    /// the path has shown it carries (see [`Self::warm_start`]).
    warm_cap: Option<f64>,
    /// When a warm start retunes, and the slow path it set (see
    /// [`WARM_RETUNE_MS`]).
    warm_retune: Option<(u64, u64)>,
    /// The client is on the host's own network (see [`RateController::set_lan`]).
    lan: bool,
    /// Until when the LAN floor yields to a lost frame or a standing queue
    /// (see [`Switches::lan_floor`]).
    floor_yield_until_ms: u64,
    /// The last yield's length (see [`LAN_FLOOR_YIELD_MS`]).
    floor_yield_ms: u64,
    /// What the link has shown it carries (wire bits per second).
    link_bps: Option<f64>,
    /// Its measurements over the last [`LINK_WINDOW_MS`]: (when, bits per second).
    link_seen: std::collections::VecDeque<(u64, f64)>,
    link_doubt_until_ms: u64,
    /// Every probe reading of the last [`LINK_BEST_MS`]: (when, bits per second).
    link_best: std::collections::VecDeque<(u64, f64)>,
    last_probe_ms: Option<u64>,
    /// A probe train's padding sent and not yet seen delivered (bytes): not
    /// the encoder using its budget (see [`RateController::note_probe_padding`]).
    pad_pending: u64,
    /// When the keyframe in flight went out (ms), and the bytes delivered
    /// (and ms) since the first arrived after it (see [`KEY_PROBE_MS`]).
    key_sent_ms: u64,
    /// When the client had the newest keyframe (`None`: not yet).
    key_landed_ms: Option<u64>,
    key_probe: (u64, u64),
    /// Whether that keyframe cut the rate already: once it lands (or is
    /// lost) the client's word takes a window or two, and the count meanwhile
    /// only falls — read again, it cut a LAN from 60 Mbps to 1 in three steps.
    key_probe_cut: bool,
    /// The same while a queue stands: what the link delivers while it's
    /// full is its capacity.
    standing_delivered: (u64, u64),
    /// Per feedback window: when, wire bytes sent since the one before,
    /// bytes delivered, and its length (ms) — for [`GAP_MS`].
    gap: std::collections::VecDeque<(u64, u64, u64, u64)>,
    /// Until when the path counts as slow (ms; see [`SLOW_PATH_MS`]), and
    /// per window: when, and what it delivered over the half second before
    /// (bits per second, encoder terms).
    slow_until_ms: u64,
    carried: std::collections::VecDeque<(u64, f64)>,
    /// Cuts since the last [`Self::take_cuts`], by reason (see [`CUT_NAMES`]).
    cuts: [u32; CUT_NAMES.len()],
    /// The client can't see the stream and nothing is sent (see
    /// [`Self::set_paused`]).
    paused: bool,
    /// For [`Switches::noisy_path`]: feedback windows with frames in a row
    /// whose queue was over the hard and the soft threshold (how many, and
    /// their ms)…
    late_hard: (u32, u64),
    late_soft: (u32, u64),
    /// …per window of the last [`NOISY_LOSS_MS`]: when, frames arrived and
    /// frames lost…
    recent_frames: std::collections::VecDeque<(u64, u32, u32)>,
    /// …per window of the last [`GAP_MS`] and [`NOISY_GAP_LAG_MS`]: when,
    /// and wire bytes sent since the one before…
    sent_log: std::collections::VecDeque<(u64, u64)>,
    /// …and what the rate wasn't cut for since the last
    /// [`Self::take_spared`] ([`SPARED_NAMES`]).
    spared: [u32; SPARED_NAMES.len()],
    /// While a queue stays ([`Self::late_hard`]): since when, the least and
    /// the most its fastest frames were late (µs), and the cuts for it (see
    /// [`NOISY_REBASE_MS`]); and the baselines moved so since the last
    /// [`Self::take_rebased`].
    late_span: Option<(u64, i64, i64, u32)>,
    rebased: u32,
    /// Next to nothing of what was sent is arriving (see
    /// [`NOISY_STALL_MS`]), and how often that began since the last
    /// [`Self::take_stalls`].
    stall: Option<Stall>,
    stalls: u32,
    /// The most the path delivered over half a second, per
    /// [`NOISY_PROVEN_STEP_MS`] of the last [`NOISY_PROVEN_MS`] (when, bits
    /// per second in encoder terms).
    proven: std::collections::VecDeque<(u64, f64)>,
    /// WebRTC GCC-style one-way delay trendline estimator.
    trendline: TrendlineEstimator,
    /// Burst-length-aware adaptive RS-FEC tracker.
    burst_fec: BurstFec,
}

/// Online ordinary-least-squares one-way delay trendline estimator (GCC / RFC 8298).
/// Fits the slope of exponentially smoothed queueing delay over the last 20
/// feedback windows and adapts its over-use threshold automatically.
struct TrendlineEstimator {
    window: std::collections::VecDeque<(f64, f64)>,
    smoothed_ms: f64,
    initialized: bool,
    trend: f64,
    threshold: f64,
    overuse_ms: u64,
    overuse_windows: u32,
    overusing: bool,
    last_update_ms: Option<u64>,
}

impl Default for TrendlineEstimator {
    fn default() -> Self {
        Self {
            window: std::collections::VecDeque::with_capacity(20),
            smoothed_ms: 0.0,
            initialized: false,
            trend: 0.0,
            threshold: 12.5,
            overuse_ms: 0,
            overuse_windows: 0,
            overusing: false,
            last_update_ms: None,
        }
    }
}

impl TrendlineEstimator {
    const WINDOW: usize = 20;
    const MIN_SAMPLES: usize = 6;
    const SMOOTHING: f64 = 0.85;
    const GAIN: f64 = 4.0;
    const K_UP: f64 = 0.0087;
    const K_DOWN: f64 = 0.039;
    const OVERUSE_MIN_MS: u64 = 100;
    const OVERUSE_MIN_QUEUE_US: i64 = 3_000;

    fn reset(&mut self) {
        self.window.clear();
        self.smoothed_ms = 0.0;
        self.initialized = false;
        self.trend = 0.0;
        self.overuse_ms = 0;
        self.overuse_windows = 0;
        self.overusing = false;
        self.last_update_ms = None;
    }

    fn update(&mut self, now_ms: u64, window_ms: u64, queue_min_us: i64) {
        let delay_ms = (queue_min_us.max(0) as f64) * 1e-3;
        if !self.initialized {
            self.smoothed_ms = delay_ms;
            self.initialized = true;
        } else {
            self.smoothed_ms = Self::SMOOTHING * self.smoothed_ms + (1.0 - Self::SMOOTHING) * delay_ms;
        }
        if self.window.len() == Self::WINDOW {
            self.window.pop_front();
        }
        self.window.push_back((now_ms as f64, self.smoothed_ms));

        let n = self.window.len();
        if n >= Self::MIN_SAMPLES {
            let mut sum_x = 0.0;
            let mut sum_y = 0.0;
            for &(x, y) in &self.window {
                sum_x += x;
                sum_y += y;
            }
            let mean_x = sum_x / n as f64;
            let mean_y = sum_y / n as f64;
            let mut num = 0.0;
            let mut den = 0.0;
            for &(x, y) in &self.window {
                let dx = x - mean_x;
                num += dx * (y - mean_y);
                den += dx * dx;
            }
            self.trend = if den > 1e-6 { num / den } else { 0.0 };
        } else {
            self.trend = 0.0;
        }

        // Convert slope (ms/ms) into dimensionless GCC modified trend:
        // scale by 1000 ms/s * samples/20 * GAIN so a +15 ms/s queue growth
        // maps to ~60 and crosses threshold 12.5 cleanly.
        let modified = (n.min(Self::WINDOW) as f64) * (self.trend * 50.0) * Self::GAIN;
        if modified > self.threshold && queue_min_us >= Self::OVERUSE_MIN_QUEUE_US {
            self.overuse_ms = self.overuse_ms.saturating_add(window_ms);
            self.overuse_windows += 1;
            self.overusing = self.overuse_windows >= 2 && self.overuse_ms >= Self::OVERUSE_MIN_MS;
        } else {
            self.overuse_ms = 0;
            self.overuse_windows = 0;
            self.overusing = false;
        }

        // Adaptive threshold update (RFC 8298 / WebRTC GCC).
        if let Some(prev_ms) = self.last_update_ms {
            let dt = now_ms.saturating_sub(prev_ms).min(100) as f64;
            let abs_m = modified.abs();
            if abs_m <= self.threshold + 15.0 {
                let k = if abs_m < self.threshold { Self::K_DOWN } else { Self::K_UP };
                self.threshold = (self.threshold + k * (abs_m - self.threshold) * dt).clamp(6.0, 600.0);
            }
        }
        self.last_update_ms = Some(now_ms);
    }

    fn overusing(&self) -> bool {
        self.overusing
    }

    fn slope(&self) -> f64 {
        self.trend
    }
}

/// Gilbert-Elliott / burst-length-aware adaptive RS-FEC tracker.
/// Sustains parity across bursty Wi-Fi/WAN spells (where naive per-window loss
/// drops right back to 5% after an unrecoverable burst) and protects small
/// P-frames against multi-packet burst drops, while decaying back to 0% extra
/// overhead on clean links.
struct BurstFec {
    /// Extra burst-driven parity floor (0.0..=0.45); decays to 0 on clean windows.
    burst_level: f32,
    /// Estimated consecutive burst drop length in shards (1.0..=6.0).
    burst_shards: f32,
}

impl Default for BurstFec {
    fn default() -> Self {
        Self { burst_level: 0.0, burst_shards: 1.0 }
    }
}

impl BurstFec {
    fn update(&mut self, recovered: u32, frames: u32, frames_lost: u32) {
        if frames_lost > 0 {
            let loss_frac = (frames_lost as f32 / (frames + frames_lost).max(1) as f32).clamp(0.05, 1.0);
            self.burst_level = (self.burst_level * 0.72 + (0.12 + 0.22 * loss_frac)).clamp(0.0, 0.45);
            self.burst_shards = (self.burst_shards.max(1.5) + 0.75 + loss_frac).min(6.0);
        } else if recovered > 0 {
            let rec_per_frame = (recovered as f32 / frames.max(1) as f32).clamp(1.0, 6.0);
            self.burst_shards = self.burst_shards * 0.85 + rec_per_frame * 0.15;
            self.burst_level *= 0.96;
        } else {
            self.burst_level *= 0.92;
            if self.burst_level < 0.01 {
                self.burst_level = 0.0;
            }
            self.burst_shards = (self.burst_shards * 0.95).max(1.0);
        }
    }

    fn parity_for(&self, base_fec: f32, payload_bytes: usize) -> f32 {
        if self.burst_level < 0.05 {
            return base_fec;
        }
        let fec = base_fec.max(self.burst_level);
        // Ensure small/medium frames carry enough parity shards per RS block to
        // survive `burst_shards` consecutive dropped packets spread across blocks.
        let (k, blocks) = crate::video::layout_of(payload_bytes, true);
        let k_blk = k.div_ceil(blocks.max(1)).max(1);
        let need_p = (self.burst_shards / blocks.max(1) as f32).ceil();
        let min_ratio = (need_p / k_blk as f32).min(0.50);
        fec.max(min_ratio).min(0.50)
    }
}

/// A stall (see [`NOISY_STALL_MS`]): since when, what arrived in it over how
/// long, its windows and those with nothing arriving, how late the fastest
/// frame of its first window with one was and of its last (µs), and whether
/// it has been looked at for a cut.
#[derive(Clone, Copy, Debug, Default)]
struct Stall {
    since_ms: u64,
    bytes: u64,
    ms: u64,
    windows: u32,
    empty: u32,
    late_us: Option<(i64, i64)>,
    judged: bool,
    /// What was being sent as it began (bytes a millisecond, the least over
    /// the lags [`RateController::stall_now`] tries).
    sent_per_ms: f64,
}

/// The reasons the rate is cut, as the host's perf line names them.
pub const CUT_NAMES: [&str; 7] = ["probe", "gap", "standing", "drain", "loss", "queue", "soft"];
const CUT_PROBE: usize = 0;
const CUT_GAP: usize = 1;
const CUT_STANDING: usize = 2;
const CUT_DRAIN: usize = 3;
const CUT_LOSS: usize = 4;
const CUT_QUEUE: usize = 5;
const CUT_SOFT: usize = 6;

/// See [`Switches::lan_floor`]: about the least a 1440p screen looks clean at.
const LAN_FLOOR_BPS: f64 = 20_000_000.0;
/// How long a lost frame or a standing queue holds the rate free of the LAN
/// floor: this at first, twice as long each time it happens again within
/// [`LAN_FLOOR_CALM_MS`] of the last yield ending (a LAN link that really
/// is slow), up to the most.
const LAN_FLOOR_YIELD_MS: u64 = 5_000;
const LAN_FLOOR_YIELD_MAX_MS: u64 = 120_000;
const LAN_FLOOR_CALM_MS: u64 = 30_000;

impl RateController {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            bitrate: limits.start_bps as f64,
            fec: 0.1,
            loss: 0.0,
            pace: PACE_MIN,
            minima: Default::default(),
            minima_seq: 0,
            hold_until_ms: 0,
            last_cut_ms: None,
            queue_cut: None,
            resting: limits.start_bps as f64,
            sent_payload: 0,
            sent_wire: 0,
            overhead: 1.15,
            bulk: BULK_START,
            bulk_busy: false,
            clean_since_ms: None,
            clean: false,
            last_used: 0.0,
            last_frames_ms: None,
            standing_since_ms: None,
            standing_start_us: 0,
            standing_cut: None,
            standing_span_us: (0, 0),
            switches: Switches::default(),
            draining: false,
            drain_tail_since_ms: None,
            queue_min_us: 0,
            last_queue_us: 0,
            sent_frames: 0,
            resolved: 0,
            key_wait: None,
            repair_wait: None,
            repairs_collapsed: 0,
            key_stall: None,
            resolved_ahead: 0,
            exact: false,
            tail_quiet: (0, 0),
            tail_asked: 0,
            tail_repairs: 0,
            first_key: None,
            first_key_done: None,
            first_key_seen: false,
            collapsed: 0,
            quiet_since_ms: None,
            sent_at_last_update: 0,
            sustained: 0.0,
            sustained_n: 0,
            warm_cap: None,
            warm_retune: None,
            lan: false,
            floor_yield_until_ms: 0,
            floor_yield_ms: 0,
            link_bps: None,
            link_seen: Default::default(),
            link_doubt_until_ms: 0,
            link_best: Default::default(),
            last_probe_ms: None,
            pad_pending: 0,
            key_sent_ms: 0,
            key_landed_ms: None,
            key_probe: (0, 0),
            key_probe_cut: false,
            standing_delivered: (0, 0),
            gap: Default::default(),
            slow_until_ms: 0,
            carried: Default::default(),
            cuts: Default::default(),
            paused: false,
            late_hard: (0, 0),
            late_soft: (0, 0),
            recent_frames: Default::default(),
            sent_log: Default::default(),
            spared: Default::default(),
            late_span: None,
            rebased: 0,
            stall: None,
            stalls: 0,
            proven: Default::default(),
            trendline: TrendlineEstimator::default(),
            burst_fec: BurstFec::default(),
        }
    }

    /// The cuts since the last call, by reason ([`CUT_NAMES`]).
    pub fn take_cuts(&mut self) -> [u32; CUT_NAMES.len()] {
        std::mem::take(&mut self.cuts)
    }

    /// What the rate wasn't cut for since the last call, by reason
    /// ([`SPARED_NAMES`]; see [`Switches::noisy_path`]).
    pub fn take_spared(&mut self) -> [u32; SPARED_NAMES.len()] {
        std::mem::take(&mut self.spared)
    }

    /// Times since the last call a queue that stayed put became the
    /// baseline (see [`NOISY_REBASE_MS`]).
    pub fn take_rebased(&mut self) -> u32 {
        std::mem::take(&mut self.rebased)
    }

    /// Next to nothing of what was sent is arriving (see [`NOISY_STALL_MS`]):
    /// [`Self::drain_fps`] holds frames back for it, a moment at a time.
    pub fn stalled(&self) -> bool {
        self.stall.is_some()
    }

    /// Stalls begun since the last call.
    pub fn take_stalls(&mut self) -> u32 {
        std::mem::take(&mut self.stalls)
    }

    /// See [`NOISY_STALL_MS`]: if next to nothing of what was sent is
    /// arriving, what was being sent (bytes a millisecond, the least over
    /// the lags tried).
    fn stall_now(&self, now_ms: u64) -> Option<f64> {
        let (mut got, mut ms, mut from) = (0u64, 0u64, now_ms);
        for &(t, _, bytes, window) in self.gap.iter().rev() {
            (got, ms, from) = (got + bytes, ms + window, t.saturating_sub(window));
            if ms >= NOISY_STALL_MS {
                break;
            }
        }
        if ms < NOISY_STALL_MS {
            return None;
        }
        let mut least = f64::INFINITY;
        for lag in (0..=NOISY_GAP_LAG_MS).step_by(50) {
            let sent: u64 = self.sent_log.iter().filter(|&&(t, _)| t + lag > from && t + lag <= now_ms).map(|e| e.1).sum();
            if sent as f64 * 8.0 * 1000.0 / (ms as f64) < self.limits.min_bps as f64 || got as f64 >= NOISY_STALL_SHARE * sent as f64 {
                return None;
            }
            least = least.min(sent as f64 / ms as f64);
        }
        Some(least)
    }

    pub fn switches(&self) -> Switches {
        self.switches
    }

    pub fn set_switches(&mut self, switches: Switches) {
        self.switches = switches;
        if !switches.standing_queue || !switches.drain {
            self.draining = false;
        }
    }

    /// Start at `bps` instead (what this client's path sustained last time,
    /// a little more): the first keyframe at 20 Mbps floods a 1 Mbps relay
    /// for seconds. While nothing pushes back it grows fast
    /// ([`WARM_RAMP`]) toward the resting rate, and an idle stream recovers
    /// only to the highest rate the path has shown it carries.
    pub fn warm_start(&mut self, bps: u32) {
        let bps = (bps as f64).clamp(self.limits.min_bps as f64, self.limits.max_bps as f64);
        if bps < self.bitrate {
            self.bitrate = bps;
            self.warm_cap = Some(bps);
            // (A relay's rate, remembered: slow from the first window on.)
            if bps < SLOW_PACE_BELOW_BPS {
                self.slow_until_ms = u64::MAX;
            }
        }
    }

    /// The rate this stream sustained while it used its budget (bits per
    /// second; `None` until it has for a couple of seconds): what to warm
    /// start the next stream from this client at.
    pub fn sustained_bps(&self) -> Option<u32> {
        (self.sustained_n >= SUSTAINED_MIN_WINDOWS).then_some(self.sustained as u32)
    }

    fn note_sustained(&mut self) {
        self.sustained = if self.sustained_n == 0 { self.bitrate } else { self.sustained * 0.95 + self.bitrate * 0.05 };
        self.sustained_n = self.sustained_n.saturating_add(1);
    }

    /// Drain mode: the frame rate to encode at while a standing queue drains
    /// (`None`: normal). Skipping frames *before* they're encoded keeps every
    /// reference valid; the bitrate cut alone left the backlog draining at a
    /// fifth of the link's rate, seconds of latency for seconds.
    ///
    /// Likewise while a keyframe is on its way slowly (see
    /// [`KEY_PROBE_MS`]): the client shows nothing before it lands, and every
    /// frame sent meanwhile only queues behind it.
    pub fn drain_fps(&self, now_ms: u64) -> Option<u32> {
        let draining = self.draining && self.switches.drain && self.switches.standing_queue;
        let probing = self.switches.key_probe && self.key_in_flight(now_ms) && now_ms.saturating_sub(self.key_sent_ms) >= KEY_PROBE_MS;
        (draining || probing || self.stall.is_some()).then_some(DRAIN_FPS)
    }

    /// The fastest the sender may put a frame's packets out (bits per
    /// second; `None`: its usual 2.5x the target or more, for the lowest
    /// latency on a clean path). On a slow or queued link a burst at 2.5x
    /// only moves the queue from the host into the relay — where it sits in
    /// front of the audio: a 36 KB keyframe at 1 Mbps was ~290 ms of video
    /// ahead of every audio packet. At 1.2x the target, the frame waits here
    /// instead, and audio and input acks slot in between its packets.
    /// The client is on the host's own network: how fast its frames arrive
    /// is trusted as what the link carries, and a queue the stream's own
    /// bytes couldn't have made (a Wi-Fi radio's delay) doesn't cut the rate.
    /// (Not over Tailscale: a relay hands packets over in bunches.)
    pub fn set_lan(&mut self, lan: bool) {
        self.lan = lan;
    }

    /// Whether the client is on the host's own network (see [`Self::set_lan`]).
    pub fn lan(&self) -> bool {
        self.lan
    }

    /// A lost frame or a standing queue: the LAN floor stands aside a while.
    fn floor_yield(&mut self, now_ms: u64) {
        let again = self.floor_yield_ms > 0 && now_ms < self.floor_yield_until_ms + LAN_FLOOR_CALM_MS;
        if now_ms < self.floor_yield_until_ms {
            return; // (already yielding)
        }
        self.floor_yield_ms = if again { (self.floor_yield_ms * 2).min(LAN_FLOOR_YIELD_MAX_MS) } else { LAN_FLOOR_YIELD_MS };
        if again {
            // (Yielding again and again: the link really is down, whatever
            // it showed before.)
            self.link_best.clear();
        }
        self.floor_yield_until_ms = now_ms + self.floor_yield_ms;
    }

    /// What the link carries, for judging queues and the LAN floor: the
    /// estimate, or on the LAN the most its probes showed lately if more
    /// (see [`Switches::link_memory`]).
    fn link_shown(&self) -> Option<f64> {
        let best = self.link_best.iter().map(|&(_, b)| b).reduce(f64::max).filter(|_| self.lan && self.switches.link_memory);
        match (self.link_bps, best) {
            (Some(l), Some(b)) => Some(l.max(b)),
            (l, b) => l.or(b),
        }
    }

    /// The least the bulk lane is cut to: on the LAN, as for the video (see
    /// [`Self::lan_floor`]), [`BULK_LAN_MIN`] or half the link.
    fn bulk_min(&self, now_ms: u64) -> f64 {
        if self.lan_floor(now_ms) > 0.0 {
            let shown = self.link_shown().map_or(f64::INFINITY, |l| l / 2.0);
            BULK_LAN_MIN.min(shown).max(BULK_MIN)
        } else {
            BULK_MIN
        }
    }

    /// The rate delay bumps alone don't cut under (encoder bits per second;
    /// 0: none). See [`Switches::lan_floor`].
    fn lan_floor(&self, now_ms: u64) -> f64 {
        if !(self.lan && self.switches.lan_floor) || now_ms < self.floor_yield_until_ms {
            return 0.0;
        }
        let shown = self.link_shown().map_or(f64::INFINITY, |l| l / self.overhead * 0.5);
        LAN_FLOOR_BPS.min(shown).min(self.limits.max_bps as f64)
    }

    /// Whether a frame of `bytes` should go out unpaced, as a probe of the
    /// link: on the LAN, a big enough one a second unless a queue stands.
    /// (Slow pacing too: on a LAN a probe is a millisecond's burst, and only
    /// it shows the link has room again.)
    pub fn probe_due(&mut self, bytes: usize, now_ms: u64) -> bool {
        // Fast-path short-circuit BEFORE scanning `self.carried` (400 items):
        // 99% of frames return false right here in ~2 ns!
        if !self.lan
            || (bytes < PROBE_MIN_BYTES && !self.switches.probe_train)
            || self.draining
            || self.standing_since_ms.is_some()
        {
            return false;
        }
        let elapsed = self.last_probe_ms.map_or(u64::MAX, |t| now_ms.saturating_sub(t));
        if elapsed < PROBE_EVERY_MS {
            return false;
        }
        if elapsed < PROBE_IDLE_EVERY_MS && self.probe_idle(bytes, now_ms) {
            return false;
        }
        self.last_probe_ms = Some(now_ms);
        true
    }

    /// Whether a frame of `bytes` would be padded out to a train for a
    /// reading not needed now (see [`PROBE_IDLE_EVERY_MS`]).
    fn probe_idle(&self, bytes: usize, now_ms: u64) -> bool {
        if !self.switches.probe_idle
            || !self.switches.probe_train
            || now_ms < self.link_doubt_until_ms
            || self.link_seen.len() < LINK_KEEP_READINGS
        {
            return false;
        }
        let Some(link) = self.link_bps else {
            return false;
        };
        if crate::video::layout_of(bytes, true).0 >= crate::video::PROBE_TRAIN_PACKETS / 2 {
            return false;
        }
        let carried = self
            .carried
            .iter()
            .rev()
            .take_while(|&&(t, _)| now_ms.saturating_sub(t) <= LINK_WINDOW_TRAIN_MS)
            .map(|&(_, b)| b)
            .fold(0.0, f64::max)
            * self.overhead;
        carried * PROBE_IDLE_SHARE < link
    }

    /// Parity a probe train went out with beyond the frame's own (bytes on
    /// the wire; see [`crate::video::probe_padding`]). Kept out of the sent
    /// bytes and taken back out of the delivered ones: a 1 KB frame's 28 KB
    /// train isn't the stream using its budget.
    pub fn note_probe_padding(&mut self, bytes: usize) {
        self.pad_pending += bytes as u64;
    }

    /// The client's window is minimized: the host sends nothing until it's
    /// back. Its feedback still comes, every window empty and calm — which
    /// the idle recovery reads as a still screen on a clean path, and grew
    /// the rate back to resting (53 Mbps) over the minutes it was down. On
    /// restore the keyframe and first frames were sized for that, and the
    /// probe, standing and queue cuts slammed it to the 0.5 Mbps floor in
    /// about 2 s (65 times in one host log). Paused, the rate holds where it
    /// was (`pausehold`): nothing was learned about the path meanwhile.
    /// (Only on the host's word: a still screen also sends nothing for long
    /// stretches, and recovering there is what the next page of text needs.)
    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    /// What the link has shown it carries (bits per second), if measured.
    pub fn link_bps(&self) -> Option<u32> {
        self.link_bps.map(|l| l as u32)
    }

    /// The link carries far less than it seemed — `carried` (encoder terms)
    /// while a queue stood on it: that's its rate, until probes show more
    /// again after a while. (Not forgotten: a stream at the floor sends no
    /// frame big enough to time, and the radio's bumps would read as its
    /// queue again.)
    fn doubt_link(&mut self, carried: f64, now_ms: u64) {
        self.proven.clear();
        self.link_bps = self.lan.then_some(carried * self.overhead);
        self.link_doubt_until_ms = now_ms + LINK_DOUBT_MS;
        self.link_seen.clear();
    }

    pub fn pace_cap_bps(&self) -> Option<u32> {
        let constrained = self.draining || self.standing_since_ms.is_some() || self.bitrate < SLOW_PACE_BELOW_BPS;
        (self.switches.slow_pace && constrained).then_some((self.bitrate * 1.2) as u32)
    }

    /// Over the last [`GAP_MS`]: bytes delivered per byte sent, and the rate
    /// delivered (encoder terms). `None` until there's that much to go by,
    /// or while the stream sends next to nothing.
    fn delivery_gap(&self) -> Option<(f64, f64)> {
        let (sent, got, ms) = self.gap.iter().fold((0u64, 0u64, 0u64), |(s, g, m), e| (s + e.1, g + e.2, m + e.3));
        let sent_bps = sent as f64 * 8.0 * 1000.0 / ms.max(1) as f64;
        if ms < GAP_MS * 4 / 5 || got == 0 || sent_bps < self.limits.min_bps as f64 {
            return None;
        }
        Some((got as f64 / sent as f64, got as f64 * 8.0 * 1000.0 / ms as f64 / self.overhead))
    }

    /// [`Self::delivery_gap`] with what was sent taken up to
    /// [`NOISY_GAP_LAG_MS`] earlier, whichever lag shows the least missing
    /// (`None` too when at one of them next to nothing was sent: nothing to
    /// hold the delivery against). See [`Switches::noisy_path`].
    fn delivery_gap_lagged(&self, now_ms: u64) -> Option<(f64, f64)> {
        let (first, got, ms) = self.gap.iter().fold((u64::MAX, 0u64, 0u64), |(f, g, m), e| (f.min(e.0), g + e.2, m + e.3));
        if ms < GAP_MS * 4 / 5 || got == 0 {
            return None;
        }
        // (The gap's windows began one before its first report.)
        let from = first.saturating_sub(self.gap.front().map_or(0, |e| e.3));
        let mut best: Option<f64> = None;
        for lag in (0..=NOISY_GAP_LAG_MS).step_by(50) {
            let sent: u64 = self.sent_log.iter().filter(|&&(t, _)| t + lag > from && t + lag <= now_ms).map(|e| e.1).sum();
            if (sent as f64) * 8.0 * 1000.0 / (ms as f64) < self.limits.min_bps as f64 {
                return None;
            }
            let ratio = got as f64 / sent as f64;
            best = Some(best.map_or(ratio, |b| b.max(ratio)));
        }
        best.map(|ratio| (ratio, got as f64 * 8.0 * 1000.0 / ms as f64 / self.overhead))
    }

    /// Whether the newest keyframe has yet to reach the client (or be given
    /// up on there), as far as its feedback says.
    fn key_in_flight(&self, now_ms: u64) -> bool {
        self.key_wait.is_some_and(|(need, until)| self.resolved < need && now_ms < until)
    }

    /// Keyframe `frame_id` (the stream's frames count from 0), `bytes` long,
    /// went out.
    pub fn note_keyframe(&mut self, frame_id: u32, bytes: usize, now_ms: u64) {
        let transmit_ms = bytes as f64 * 8.0 * 1000.0 / self.bitrate.max(1.0);
        let queue_ms = self.queue_min_us.max(0) as f64 / 1000.0;
        // The stream's first: nothing is known about the path yet (and no
        // count can be off yet), so it's waited for as long as it takes.
        let wait = if self.resolved == 0 {
            KEY_WAIT_MAX_MS
        } else {
            (KEY_WAIT_BASE_MS + 2.0 * transmit_ms + queue_ms).clamp(KEY_WAIT_MIN_MS, KEY_WAIT_MAX_MS)
        };
        self.key_wait = Some((frame_id as u64 + 1, now_ms + wait as u64));
        if !self.first_key_seen {
            self.first_key_seen = true;
            self.first_key = Some((frame_id as u64 + 1, now_ms));
        }
        self.key_stall = None;
        (self.key_sent_ms, self.key_probe, self.key_landed_ms, self.key_probe_cut) = (now_ms, (0, 0), None, false);
    }

    /// The client asks for a keyframe (or a repair only a keyframe can give)
    /// while the last one hasn't reached it yet: true if the request is
    /// collapsed into that one. Its requests repeat every ~100 ms until a
    /// keyframe decodes, and on a relay a 300 KB keyframe takes seconds: each
    /// answered was another 300 KB queued behind the first (the host's log:
    /// three in 400 ms). Once the client has the keyframe — or gave up on
    /// it (lost) — a new request is answered at once.
    pub fn collapse_keyframe_request(&mut self, now_ms: u64) -> bool {
        let waiting = self.switches.one_keyframe && self.key_in_flight(now_ms);
        if waiting {
            self.collapsed += 1;
        }
        waiting
    }

    /// Keyframe requests collapsed since the last call.
    pub fn take_collapsed(&mut self) -> u32 {
        std::mem::take(&mut self.collapsed)
    }

    /// The most the path carried over half a second lately (bits per second,
    /// the encoder's), from 20 s ago to [`BRINK_LAG_MS`] ago: see
    /// [`Switches::brink`].
    pub fn brink(&self, now_ms: u64) -> Option<f64> {
        self.carried.iter().filter(|&&(t, _)| now_ms.saturating_sub(t) >= BRINK_LAG_MS).map(|&(_, b)| b).reduce(f64::max)
    }

    /// Repair `frame_id` (a frame coded from a long-term reference after a
    /// loss), `bytes` long, went out.
    pub fn note_repair(&mut self, frame_id: u32, bytes: usize, now_ms: u64) {
        let rate = self.link_shown().map_or(self.bitrate, |l| (l / self.overhead).max(self.bitrate));
        let transmit_ms = bytes as f64 * 8.0 * 1000.0 / rate.max(1.0);
        let queue_ms = self.queue_min_us.max(0) as f64 / 1000.0;
        let wait = (transmit_ms + queue_ms).min(REPAIR_WAIT_MAX_MS);
        self.repair_wait = Some((frame_id as u64 + 1, now_ms + wait as u64));
    }

    /// The client asks for a repair while the last one hasn't reached it
    /// yet: true if the request is collapsed into that one (see
    /// [`Switches::one_repair`]).
    pub fn collapse_repair_request(&mut self, now_ms: u64) -> bool {
        let exact = self.exact && self.switches.exact_ack;
        let waiting = self.switches.one_repair && exact && self.repair_wait.is_some_and(|(need, until)| self.resolved < need && now_ms < until);
        if waiting {
            self.repairs_collapsed += 1;
        }
        waiting
    }

    /// Repair requests collapsed since the last call.
    pub fn take_repairs_collapsed(&mut self) -> u32 {
        std::mem::take(&mut self.repairs_collapsed)
    }

    /// For the log when a keyframe request is answered: the newest keyframe's
    /// id and ms since it went out (`None`: none yet), and the frames the
    /// client has resolved (its word, or the count), and whether that's its
    /// word.
    pub fn key_state(&self, now_ms: u64) -> (Option<(u32, u64)>, u64, bool) {
        let key = self.key_wait.map(|(need, _)| ((need - 1) as u32, now_ms.saturating_sub(self.key_sent_ms)));
        (key, self.resolved, self.exact)
    }

    /// The stream's first keyframe has been resolved by the client: how long
    /// after it went out (ms), once.
    pub fn take_first_key(&mut self) -> Option<u64> {
        self.first_key_done.take()
    }

    /// The newest frame sent hasn't reached the client whole, and since it
    /// went nothing was sent and nothing arrived for [`TAIL_QUIET_MS`] (two
    /// windows at least): part of it was lost, and on a still screen no
    /// newer frame comes to show the client (it declares a frame lost only
    /// when a newer one completes). True once per newest frame: the host
    /// repairs it then (from a long-term reference the client has, else a
    /// keyframe), and the repair is a newer frame that tells the client.
    /// Only for a client that says which frame it has (see
    /// [`Feedback::resolved_frame`]), and not while a keyframe is on its way
    /// (see [`KEY_STALL_MS`]) or the stream is paused.
    pub fn tail_unresolved(&mut self, now_ms: u64) -> bool {
        let due = self.exact
            && self.switches.exact_ack
            && self.switches.tail_repair
            && !self.paused
            && self.resolved < self.sent_frames
            && self.tail_asked < self.sent_frames
            && !self.key_in_flight(now_ms)
            && self.tail_quiet.0 >= 2
            && self.tail_quiet.1 >= TAIL_QUIET_MS;
        if due {
            self.tail_asked = self.sent_frames;
            self.tail_repairs += 1;
        }
        due
    }

    /// Tail repairs asked for since the last call (for the log).
    pub fn take_tail_repairs(&mut self) -> u32 {
        std::mem::take(&mut self.tail_repairs)
    }

    /// The parity ratio for one frame. On a path that has lost nothing for a
    /// while, a small non-key frame (office trickling, a caret, a small
    /// change) goes without: its single parity shard would be a copy of it —
    /// twice the packets, twice the radio time at both ends — and the rare
    /// loss is repaired from a long-term reference instead. Big non-key
    /// frames carry less there ([`CLEAN_FEC`]); keyframes always carry the
    /// full ratio. The first loss brings it back for all.
    pub fn parity_for(&self, bytes: usize, keyframe: bool) -> f32 {
        self.parity_for_frame(bytes, keyframe, false)
    }

    /// [`Self::parity_for`], and for a repair at least [`REPAIR_FEC`].
    pub fn parity_for_frame(&self, bytes: usize, keyframe: bool, repair: bool) -> f32 {
        let fec = self.parity_of(bytes, keyframe);
        if repair && self.switches.repair_fec {
            fec.max(REPAIR_FEC)
        } else {
            fec
        }
    }

    fn parity_of(&self, bytes: usize, keyframe: bool) -> f32 {
        if self.clean && !keyframe && bytes <= PARITY_FREE_BYTES {
            0.0
        } else if self.clean && !keyframe && self.switches.fec_floor {
            self.fec.min(CLEAN_FEC)
        } else if self.switches.burst_fec && !self.clean {
            self.burst_fec.parity_for(self.fec, bytes)
        } else {
            self.fec
        }
    }

    /// Current one-way delay trendline slope (ms/ms, positive = growing queue).
    pub fn trendline_slope(&self) -> f64 {
        self.trendline.slope()
    }

    /// Whether the GCC trendline estimator currently detects a growing queue.
    pub fn trendline_overusing(&self) -> bool {
        self.trendline.overusing()
    }

    /// Current Gilbert-Elliott burst-FEC parity floor (`0.0` on clean paths).
    pub fn burst_level(&self) -> f32 {
        self.burst_fec.burst_level
    }

    /// Account one sent frame: its encoded size and the packet bodies it
    /// took (so delivered bytes can be turned back into encoder terms).
    pub fn note_sent(&mut self, payload: usize, wire: usize) {
        self.sent_payload += payload as u64;
        self.sent_wire += wire as u64;
        self.sent_frames += 1;
    }

    /// The rate bulk transfers may use now (bits per second).
    pub fn bulk_bps(&self) -> u64 {
        self.bulk as u64
    }

    /// Whether bulk data is waiting to go (only then does its rate grow).
    pub fn set_bulk_busy(&mut self, busy: bool) {
        self.bulk_busy = busy;
    }

    pub fn bitrate_bps(&self) -> u32 {
        self.bitrate as u32
    }

    /// The rate an idle stream drifts back to (office mode wants more).
    pub fn set_resting(&mut self, bps: u32) {
        self.resting = (bps as f64).clamp(self.limits.min_bps as f64, self.limits.max_bps as f64);
    }

    /// Parity ratio for the next frames.
    pub fn fec(&self) -> f32 {
        self.fec
    }

    /// Fraction of a frame interval to spread a frame's packets over. Tight
    /// (lowest latency) while the path is clean; it widens only when loss
    /// shows a radio or router queue can't take the bursts.
    pub fn pace(&self) -> f32 {
        self.pace
    }

    /// Fold one feedback window (`window_ms` long) in.
    pub fn update(&mut self, fb: &Feedback, window_ms: u64, now_ms: u64) {
        // (A train's padding arrives within milliseconds of going out.)
        let pad = std::mem::take(&mut self.pad_pending).min(fb.bytes);
        let fb = &Feedback { bytes: fb.bytes - pad, ..*fb };
        if self.sent_payload > 0 {
            let ratio = (self.sent_wire as f64 / self.sent_payload as f64).clamp(1.0, 3.0);
            self.overhead = self.overhead * 0.8 + ratio * 0.2;
        }
        // Sent and delivered over the last half second (see [`GAP_MS`]).
        self.gap.push_back((now_ms, self.sent_wire, fb.bytes, window_ms));
        while self.gap.front().is_some_and(|&(t, ..)| now_ms.saturating_sub(t) > GAP_MS) {
            self.gap.pop_front();
        }
        self.sent_log.push_back((now_ms, self.sent_wire));
        while self.sent_log.front().is_some_and(|&(t, _)| now_ms.saturating_sub(t) > 2 * GAP_MS + NOISY_GAP_LAG_MS) {
            self.sent_log.pop_front();
        }
        self.recent_frames.push_back((now_ms, fb.frames, fb.frames_lost));
        while self.recent_frames.front().is_some_and(|&(t, ..)| now_ms.saturating_sub(t) > NOISY_LOSS_MS) {
            self.recent_frames.pop_front();
        }
        let (bytes, ms) = self.gap.iter().fold((0, 0), |(b, m), &(_, _, d, w)| (b + d, m + w));
        if ms >= GAP_MS / 2 {
            let rate = bytes as f64 * 8.0 * 1000.0 / ms as f64 / self.overhead;
            self.carried.push_back((now_ms, rate));
            match self.proven.back_mut() {
                Some((t, most)) if now_ms.saturating_sub(*t) < NOISY_PROVEN_STEP_MS => *most = most.max(rate),
                _ => self.proven.push_back((now_ms, rate)),
            }
        }
        while self.proven.front().is_some_and(|&(t, _)| now_ms.saturating_sub(t) > NOISY_PROVEN_MS) {
            self.proven.pop_front();
        }
        while self.carried.front().is_some_and(|&(t, _)| now_ms.saturating_sub(t) > CARRIED_MS) {
            self.carried.pop_front();
        }
        (self.sent_payload, self.sent_wire) = (0, 0);
        if self.slow_until_ms == u64::MAX {
            self.slow_until_ms = now_ms + SLOW_PATH_MS;
        }
        if self.warm_cap.is_some() {
            let (at, warm_slow) = *self.warm_retune.get_or_insert((now_ms + WARM_RETUNE_MS, self.slow_until_ms));
            if now_ms >= at {
                self.warm_cap = None;
                // (A slow path from a cut since stays.)
                if self.slow_until_ms == warm_slow {
                    self.slow_until_ms = self.slow_until_ms.min(now_ms);
                }
            }
        }
        // Frames the client resolved: its word, from a client that says.
        // (Never past what was sent: a report from frames of some other
        // stream would read every keyframe as landed. A report a moment ahead
        // of the sender finishing a frame is caught up by the next one.)
        if let Some(id) = fb.resolved_frame.filter(|_| self.switches.exact_ack) {
            self.exact = true;
            self.resolved = self.resolved.max((id as u64 + 1).min(self.sent_frames));
            self.resolved_ahead = 0;
            self.quiet_since_ms = None;
        }
        // Counted, from an older client (or before the first frame resolves
        // there, when nothing is reported either way). A lost feedback window
        // leaves the count short for good, so a quiet second (nothing sent,
        // nothing arriving) squares it: everything sent has been resolved by
        // then.
        let exact = self.exact && self.switches.exact_ack;
        if !exact {
            let reported = (fb.frames + fb.frames_lost) as u64;
            let counted_ahead = reported.min(self.resolved_ahead);
            self.resolved_ahead -= counted_ahead;
            self.resolved += reported - counted_ahead;
        }
        if exact {
            // (The client's word stands: nothing to square.)
        } else if fb.frames == 0 && fb.frames_lost == 0 && self.sent_frames == self.sent_at_last_update {
            let since = *self.quiet_since_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) >= 1_000 {
                self.resolved = self.resolved.max(self.sent_frames);
                // Squared: credit left from a stall would take real reports
                // off and leave the count short again (a stall's credit also
                // covers a lost window's shortfall, never reported). At worst
                // a stalled keyframe's lost report, still to come, is counted
                // twice, and the next keyframe may read as landed a frame
                // early.
                self.resolved_ahead = 0;
            }
        } else {
            self.quiet_since_ms = None;
        }
        // A keyframe sent in full and then nothing arriving: the rest of it
        // isn't coming (see [`KEY_STALL_MS`]). Any byte arriving starts the
        // count over, so one crawling over a slow relay is still waited for.
        if let Some((need, _)) = self.key_wait.filter(|_| self.key_in_flight(now_ms)) {
            if let Some((windows, ms)) = &mut self.key_stall {
                // (A probe train's padding is not the stream's: taken off above.)
                if fb.bytes > 0 {
                    (*windows, *ms) = (0, 0);
                } else {
                    (*windows, *ms) = (*windows + 1, *ms + window_ms);
                }
                let stall_ms = if self.lan { KEY_STALL_LAN_MS } else { KEY_STALL_MS };
                if *windows >= 2 && *ms >= stall_ms && self.resolved < need {
                    self.resolved_ahead += need - self.resolved;
                    self.resolved = need;
                }
            } else if self.sent_frames >= need {
                // (From the next window on: this one may have been sent into.)
                self.key_stall = Some((0, 0));
            }
        }
        // (For a tail repair: windows with nothing sent and nothing arriving.)
        if fb.bytes > 0 || self.sent_frames != self.sent_at_last_update {
            self.tail_quiet = (0, 0);
        } else {
            self.tail_quiet = (self.tail_quiet.0 + 1, self.tail_quiet.1 + window_ms);
        }
        if let Some((_, at)) = self.first_key.filter(|&(need, _)| self.resolved >= need) {
            self.first_key = None;
            self.first_key_done = Some(now_ms.saturating_sub(at));
        }
        self.sent_at_last_update = self.sent_frames;
        // Loss: rebuilt data shards are packets the network dropped.
        let total = fb.shards + fb.recovered;
        let mut raw = 0.0;
        if total > 0 {
            raw = fb.recovered as f32 / total as f32;
            self.loss = self.loss * 0.85 + raw * 0.15;
        }
        if raw > 0.01 || fb.frames_lost > 0 {
            self.pace = (self.pace * 1.5).min(PACE_MAX);
        } else if self.loss < 0.002 {
            self.pace = (self.pace * 0.97).max(PACE_MIN);
        }
        self.fec = (0.05 + self.loss * 3.0).clamp(0.05, 0.5);
        if fb.frames_lost > 0 {
            self.fec = self.fec.max(0.25);
        }
        self.burst_fec.update(fb.recovered, fb.frames, fb.frames_lost);
        if raw > 0.0 || fb.frames_lost > 0 {
            self.clean_since_ms = None;
        } else if self.clean_since_ms.is_none() {
            self.clean_since_ms = Some(now_ms);
        }
        self.clean = self.clean_since_ms.is_some_and(|t| now_ms.saturating_sub(t) >= CLEAN_AFTER_MS);
        if self.lan && fb.link_kbps > 0 && now_ms >= self.link_doubt_until_ms {
            self.link_seen.push_back((now_ms, (fb.link_kbps as f64 * 1000.0).min(LINK_MAX_BPS)));
        }
        if self.lan && fb.link_kbps > 0 {
            self.link_best.push_back((now_ms, (fb.link_kbps as f64 * 1000.0).min(LINK_MAX_BPS)));
        }
        while self.link_best.front().is_some_and(|&(t, _)| now_ms.saturating_sub(t) > LINK_BEST_MS) {
            self.link_best.pop_front();
        }
        let window = if self.switches.probe_train { LINK_WINDOW_TRAIN_MS } else { LINK_WINDOW_MS };
        let keep = if self.switches.probe_idle && self.switches.probe_train { LINK_KEEP_READINGS } else { 0 };
        while self.link_seen.front().is_some_and(|&(t, _)| {
            let age = now_ms.saturating_sub(t);
            age > window && (self.link_seen.len() > keep || age > LINK_KEEP_MS)
        }) {
            self.link_seen.pop_front();
        }
        if let Some(most) = self.link_seen.iter().map(|&(_, b)| b).reduce(f64::max) {
            self.link_bps = Some(most);
        }
        // Never under what it demonstrably delivered lately (wire terms).
        if self.switches.probe_train && now_ms >= self.link_doubt_until_ms {
            let recent = self
                .carried
                .iter()
                .rev()
                .take_while(|&&(t, _)| now_ms.saturating_sub(t) <= window)
                .map(|&(_, b)| b);
            if let (Some(l), Some(most)) = (&mut self.link_bps, recent.reduce(f64::max)) {
                *l = l.max(most * self.overhead);
            }
        }

        let mut queue_min_us = 0;
        let queue_us = if fb.frames > 0 {
            if self.last_frames_ms.is_some_and(|t| now_ms.saturating_sub(t) > PAUSE_MS) {
                self.minima.clear();
                self.trendline.reset();
            }
            self.last_frames_ms = Some(now_ms);
            self.minima_seq += 1;
            let seq = self.minima_seq;
            while self.minima.front().is_some_and(|&(s, t, _)| {
                seq.saturating_sub(s) >= BASELINE_WINDOWS as u64 || now_ms.saturating_sub(t) > BASELINE_MS
            }) {
                self.minima.pop_front();
            }
            while self.minima.back().is_some_and(|&(_, _, d)| d >= fb.delay_min_us) {
                self.minima.pop_back();
            }
            self.minima.push_back((seq, now_ms, fb.delay_min_us));
            let base = self.minima.front().unwrap().2;
            queue_min_us = fb.delay_min_us - base;
            self.trendline.update(now_ms, window_ms, queue_min_us);
            fb.delay_avg_us - base
        } else {
            0
        };

        // Could the stream's own bytes have made this queue? Not on a fast
        // link: 4 Mbit/s for 100 ms is 1 ms of a 400 Mbit/s one. Both ends on
        // Wi-Fi, a LAN's round trip was 18 ms at p95 and 53 at p99 whatever
        // was sent — and every such bump cut the rate, down to the floor.
        // (A radio's bump is one frame's; a queue still there a window later
        // is the stream's, whatever the link showed: something else took it.)
        let recent: u64 = self.gap.iter().rev().take(2).map(|e| e.1).sum();
        // (And not one over twice what those bytes would take on the link,
        // its fastest frame prompt: that's a radio's hold let go, whatever
        // the stream sends — see [`Switches::own_queue`].)
        let own_us = |l: f64| recent as f64 * 8.0 / l * 1e6;
        let too_big = |l: f64| self.switches.own_queue && queue_us as f64 > 2.0 * own_us(l) && queue_min_us < QUEUE_SOFT_US;
        // (A queue lasting is the stream's only if the window's fastest frame
        // was late too, see [`Switches::held_burst`], and it had more than
        // one frame or one later than a beacon interval, see
        // [`Switches::lone_frame`].)
        let burst = self.switches.held_burst && queue_min_us < (queue_us / 2).max(QUEUE_SOFT_US);
        let lone = self.switches.lone_frame && fb.frames < 2 && queue_us <= STANDING_US;
        let lasting = fb.frames > 0 && queue_us > QUEUE_HARD_US && self.last_queue_us > QUEUE_HARD_US && !burst && !lone;
        let ours = self.link_shown().is_none_or(|l| own_us(l) >= QUEUE_SOFT_US as f64 && !too_big(l)) || lasting;
        // Off the host's network (see [`Switches::noisy_path`]): a queue is
        // the stream's once it stays, a lost frame once there's a queue with
        // it or many are lost.
        let noisy = self.switches.noisy_path && !self.lan;
        if fb.frames > 0 {
            // (A hold let go comes in a bunch: its last frame prompt.)
            let bunched = queue_min_us < (queue_us / 2).max(QUEUE_SOFT_US);
            let step = |late: &mut (u32, u64), over: bool| *late = if over { (late.0 + 1, late.1 + window_ms) } else { (0, 0) };
            step(&mut self.late_hard, queue_us > QUEUE_HARD_US && !bunched);
            step(&mut self.late_soft, queue_us > QUEUE_SOFT_US && !bunched);
            if self.late_hard.0 == 0 {
                self.late_span = None;
            } else {
                let (since, lo, hi, cuts) = self.late_span.get_or_insert((now_ms, queue_min_us, queue_min_us, 0));
                (*lo, *hi) = ((*lo).min(queue_min_us), (*hi).max(queue_min_us));
                let put = *hi <= STANDING_US && *hi - *lo <= QUEUE_SOFT_US;
                if noisy && put && *cuts >= 2 && now_ms.saturating_sub(*since) >= NOISY_REBASE_MS {
                    self.minima.clear();
                    self.trendline.reset();
                    self.minima_seq += 1;
                    self.minima.push_back((self.minima_seq, now_ms, fb.delay_min_us));
                    (self.late_hard, self.late_soft, self.late_span) = ((0, 0), (0, 0), None);
                    self.rebased += 1;
                }
            }
        }
        let stays = |late: (u32, u64)| late.0 >= 2 && late.1 >= NOISY_LATE_MS;
        let (arrived, lost) = self.recent_frames.iter().fold((0u32, 0u32), |(a, l), e| (a + e.1, l + e.2));

        // Bulk yields first: it halves at the first sign of queueing or a
        // lost frame, and grows only while something is waiting to go.
        if fb.frames_lost > 0 || queue_us > QUEUE_SOFT_US / 2 {
            self.bulk = (self.bulk * 0.5).max(self.bulk_min(now_ms));
        } else if self.bulk_busy {
            self.bulk = (self.bulk * 1.15).min(BULK_MAX);
        }

        // In encoder terms (parity isn't the encoder using its budget).
        let used = fb.bytes as f64 * 8.0 * 1000.0 / window_ms.max(1) as f64 / self.overhead;
        // Using a real share of the budget, now or in the window before (a
        // big frame's tail still draining shows up as the next one's queue):
        // only then can a queue be ours.
        let busy = used.max(self.last_used) >= self.bitrate * 0.5;
        let last_used = std::mem::replace(&mut self.last_used, used);
        // Queueing while the stream barely sends is the radio's jitter (Wi-Fi
        // power save holds packets up to a beacon interval), not our
        // congestion: cutting for it, however long, ratcheted an office
        // stream down to 1 Mbps with nothing lost, and starved the next page
        // of text. A lost frame counts whatever we sent.
        // A standing queue is ours however little we send: the link carries
        // less than that. Cut below what gets through, until it drains.
        let delivered = fb.bytes as f64 * 8.0 * 1000.0 / window_ms.max(1) as f64 / self.overhead;
        let rate_of = |(bytes, ms): (u64, u64), overhead: f64| bytes as f64 * 8.0 * 1000.0 / ms.max(1) as f64 / overhead;
        // A keyframe slow to arrive: what the link delivers meanwhile (from the
        // first bytes on) is what it carries.
        if self.switches.key_probe && self.key_in_flight(now_ms) {
            if fb.bytes > 0 || self.key_probe.1 > 0 {
                self.key_probe.0 += fb.bytes;
                self.key_probe.1 += window_ms;
            }
            // (Not on a LAN its probes show carries well over the stream: a
            // keyframe slow over that was held up by the radio, or lost.)
            let roomy = self.lan && self.link_bps.is_some_and(|l| l / self.overhead > 2.0 * self.bitrate);
            if now_ms.saturating_sub(self.key_sent_ms) >= KEY_PROBE_MS && self.key_probe.1 >= 100 && !self.key_probe_cut && !roomy {
                let link = rate_of(self.key_probe, self.overhead) * 0.85;
                if link < self.bitrate {
                    self.key_probe_cut = true;
                    self.bitrate = link.max(self.limits.min_bps as f64);
                    self.hold_until_ms = now_ms + HOLD_MS;
                    self.last_cut_ms = Some(now_ms);
                    self.slow_until_ms = now_ms + SLOW_PATH_MS;
                    self.cuts[CUT_PROBE] += 1;
                    self.doubt_link(link, now_ms);
                }
            }
        }
        // Far more sent than delivered, for half a second: the link carries
        // less than we send, whatever the delay says yet (on a relay, the
        // delay of the frames that tell is seconds away).
        let gap = self.delivery_gap();
        let gap = if noisy {
            let lagged = self.delivery_gap_lagged(now_ms);
            if gap.is_some_and(|g| g.0 < GAP_CUT) && !lagged.is_some_and(|g| g.0 < GAP_CUT) {
                self.spared[SPARED_GAP] += 1;
            }
            lagged
        } else {
            gap
        };
        // (Not while a keyframe is on its way: the probe above reads the link
        // from it, and the half second it's sent in is all gap. A stream's
        // first keyframe crossing two Wi-Fi hops cut a LAN to the floor.)
        let probing = self.switches.key_probe && self.key_in_flight(now_ms);
        // A stall (see [`NOISY_STALL_MS`]).
        if let Some(mut stall) = self.stall.take().filter(|_| noisy) {
            stall.bytes += fb.bytes;
            stall.ms += window_ms;
            stall.windows += 1;
            stall.empty += (fb.bytes == 0) as u32;
            let prompt = fb.frames > 0 && queue_min_us <= QUEUE_HARD_US;
            // (The first frame through says nothing: it was on the link as
            // it slowed, and a frame is timed by its first packet.)
            let tells = prompt && stall.late_us.is_some();
            if fb.frames > 0 {
                stall.late_us = Some((stall.late_us.map_or(queue_min_us, |l| l.0), queue_min_us));
            }
            let trickling = stall.empty * 4 <= stall.windows;
            // Still one (see [`Switches::stall_stays`]): against what was
            // being sent as it began — frames are held back since, and what
            // goes out now says nothing of the link — until a frame that
            // tells is prompt.
            let still = if self.switches.stall_stays {
                let (got, ms) = self.gap.iter().rev().take(NOISY_STALL_MS.div_ceil(50) as usize).fold((0u64, 0u64), |(b, m), e| (b + e.2, m + e.3));
                !tells && (got as f64) < NOISY_STALL_SHARE * stall.sent_per_ms * ms as f64
            } else {
                self.stall_now(now_ms).is_some()
            };
            if (trickling && !prompt || still) && !self.draining && now_ms.saturating_sub(stall.since_ms) < NOISY_STALL_MAX_MS {
                let link = rate_of((stall.bytes, stall.ms), self.overhead);
                if !stall.judged && stall.ms >= NOISY_STALL_CUT_MS {
                    let slow = trickling && stall.late_us.is_some_and(|(first, last)| last > STANDING_US && last >= first);
                    // (Looked at once — or, with `stallstays`, until it's
                    // cut for: the frame on the link as it slowed has its
                    // first packet prompt and its last a third of a second
                    // late, and the first that tells comes after it.)
                    stall.judged = slow || !self.switches.stall_stays;
                    if slow && link * 0.85 < self.bitrate {
                        self.bitrate = (link * 0.85).max(self.limits.min_bps as f64);
                        self.hold_until_ms = now_ms + HOLD_MS;
                        self.last_cut_ms = Some(now_ms);
                        self.slow_until_ms = now_ms + SLOW_PATH_MS;
                        self.cuts[CUT_GAP] += 1;
                        self.doubt_link(link, now_ms);
                        self.bulk = self.bulk_min(now_ms);
                        self.gap.clear();
                    }
                }
                self.stall = Some(stall);
            }
        } else if let Some(sent_per_ms) = self.stall_now(now_ms).filter(|_| noisy && !probing && self.switches.gap_cut) {
            // (What it was seen in is its start.)
            let mut stall = Stall { since_ms: now_ms, sent_per_ms, ..Stall::default() };
            for &(_, _, bytes, window) in self.gap.iter().rev() {
                (stall.bytes, stall.ms, stall.windows) = (stall.bytes + bytes, stall.ms + window, stall.windows + 1);
                stall.empty += (bytes == 0) as u32;
                if stall.ms >= NOISY_STALL_MS {
                    break;
                }
            }
            self.stall = Some(stall);
            self.stalls += 1;
        }
        // (Nor on a LAN its probes show carries far more than was sent: what
        // the radio held up comes in a burst — the link never filled. Read
        // as the link, an office stream's idle half second cut it to 0.3
        // Mbps, and each bump after that was its queue.)
        let held = |(ratio, got): (f64, f64)| self.lan && self.link_bps.is_some_and(|l| l / self.overhead > 2.0 * got / ratio.max(0.01));
        // (Nor while nothing at all arrives, off the host's network: a path
        // holding everything says nothing of what it carries.)
        let hold = self.stall.is_some_and(|s| s.empty * 4 > s.windows);
        if let Some((_, link)) = gap.filter(|&g| self.switches.gap_cut && g.0 < GAP_CUT && !probing && !held(g) && !hold) {
            let floor = self.lan_floor(now_ms);
            if link * 0.85 < self.bitrate && self.bitrate > floor {
                self.bitrate = (link * 0.85).max(self.limits.min_bps as f64).max(floor);
                self.hold_until_ms = now_ms + HOLD_MS;
                self.last_cut_ms = Some(now_ms);
                self.slow_until_ms = now_ms + SLOW_PATH_MS;
                self.cuts[CUT_GAP] += 1;
                self.doubt_link(link, now_ms);
                self.bulk = self.bulk_min(now_ms);
                // (Once: the next check needs a fresh half second.)
                self.gap.clear();
            }
        }
        if self.standing_since_ms.is_some() || self.draining {
            self.standing_delivered.0 += fb.bytes;
            self.standing_delivered.1 += window_ms;
        }
        let mut standing_cut = false;
        // What the link delivered while the queue stood, since the last cut.
        let mut link_bps = None;
        if fb.frames > 0 {
            (self.queue_min_us, self.last_queue_us) = (queue_min_us, queue_us);
        }
        if self.switches.standing_queue && fb.frames > 0 && queue_min_us > STANDING_US {
            let since = *self.standing_since_ms.get_or_insert_with(|| {
                self.standing_start_us = queue_min_us;
                self.standing_span_us = (queue_min_us, queue_min_us);
                now_ms
            });
            self.drain_tail_since_ms = None;
            let shrinking = self.standing_cut.is_some_and(|(_, q)| queue_min_us < q * 9 / 10);
            let due = self.standing_cut.is_none_or(|(t, _)| now_ms.saturating_sub(t) >= STANDING_EVERY_MS);
            self.standing_span_us = (self.standing_span_us.0.min(queue_min_us), self.standing_span_us.1.max(queue_min_us));
            let (lo, hi) = self.standing_span_us;
            let flat = hi - lo <= (self.standing_start_us / 5).max(STANDING_FLAT_US);
            if now_ms.saturating_sub(since) >= STANDING_REBASE_MS && queue_min_us >= self.standing_start_us * 9 / 10 && flat {
                // Never drained, never grew: the path is longer now, not
                // queued. (A queue still growing after 15 s is a backlog
                // the cuts haven't caught up with, not a path.)
                self.minima.clear();
                self.minima_seq += 1;
                self.minima.push_back((self.minima_seq, now_ms, fb.delay_min_us));
                (self.standing_since_ms, self.standing_cut) = (None, None);
                (self.draining, self.standing_delivered) = (false, (0, 0));
            } else if now_ms.saturating_sub(since) >= STANDING_MS {
                // It stands: drain it (fewer frames until it's gone).
                self.draining = self.switches.drain;
                if due {
                    self.standing_cut = Some((now_ms, queue_min_us));
                    standing_cut = !shrinking;
                    // (Over the last second: a window at a few frames a
                    // second may hold none of the queue's bytes.)
                    let acc = std::mem::take(&mut self.standing_delivered);
                    link_bps = Some(if acc.1 >= 200 { rate_of(acc, self.overhead) } else { delivered });
                }
            }
        } else if fb.frames > 0 {
            (self.standing_since_ms, self.standing_cut) = (None, None);
            // Under the standing threshold: drained once it's near the
            // baseline — or after a while there anyway (a path a little
            // longer than before, not a queue).
            let near = *self.drain_tail_since_ms.get_or_insert(now_ms);
            if queue_min_us < DRAIN_END_US || !self.switches.standing_queue || now_ms.saturating_sub(near) >= DRAIN_TAIL_MS {
                self.draining = false;
            }
            if !self.draining {
                self.standing_delivered = (0, 0);
            }
        }
        if !standing_cut && self.draining {
            // Draining: no cut needed to drain it, but the rate to come back
            // to is what the link carried meanwhile (it was full: that's its
            // capacity) — or the queue builds again as soon as drain mode ends.
            if let Some(link) = link_bps {
                if link * 0.85 < self.bitrate {
                    self.cuts[CUT_DRAIN] += 1;
                    self.floor_yield(now_ms);
                }
                self.bitrate = self.bitrate.min(link * 0.85).max(self.limits.min_bps as f64);
            }
        }
        if standing_cut {
            let link = link_bps.unwrap_or(delivered);
            self.bitrate = (self.bitrate * 0.75).min(link * 0.85);
            self.hold_until_ms = now_ms + HOLD_MS;
            self.last_cut_ms = Some(now_ms);
            self.slow_until_ms = now_ms + SLOW_PATH_MS;
            self.cuts[CUT_STANDING] += 1;
            self.floor_yield(now_ms);
            self.doubt_link(link, now_ms);
            // (A queue standing for a second is someone else's traffic on
            // the link, or the link slowed: what it showed is past.)
            self.link_best.clear();
            self.bulk = self.bulk_min(now_ms);
            self.bitrate = self.bitrate.clamp(self.limits.min_bps as f64, self.limits.max_bps as f64);
            self.note_sustained();
            return;
        }
        // A keyframe's queue gets one cut: the windows after it still see that
        // queue draining (a stream's first keyframe over two Wi-Fi hops: seven
        // 0.75 cuts in a row, 30 Mbps to 4 on a LAN). Again once it's had the
        // hold to drain, or has grown half again since. (A queue from the link
        // carrying less is cut every window: holding off there let a relay's
        // drop to 0.8 Mbps queue 6x longer.)
        if self.key_landed_ms.is_none() && self.key_wait.is_some_and(|(need, _)| self.resolved >= need) {
            self.key_landed_ms = Some(now_ms);
        }
        // (Landed within the probe's time: a link that carries it. One
        // crawling over a slow link is the probe's, and its queue is the
        // link's. The stream's first — or any, from a client that says which
        // frame it has: counted, when a later keyframe landed was a guess. A
        // mode switch's at 62 Mbps was cut 18 times in 2 s, to the floor.)
        let every_key = self.switches.key_queue_once && self.exact && self.switches.exact_ack;
        let after_key = self.key_wait.is_some_and(|(need, _)| need == 1 || every_key)
            && self.key_landed_ms.is_some_and(|t| t.saturating_sub(self.key_sent_ms) < KEY_PROBE_MS)
            && now_ms.saturating_sub(self.key_sent_ms) < KEY_QUEUE_MS;
        let recut = !(after_key || noisy)
            || self.queue_cut.is_none_or(|(t, q)| now_ms.saturating_sub(t) >= HOLD_MS || queue_us > q * 3 / 2);
        // (See [`Switches::noisy_path`]. Three lost at least, five of a stream
        // sending little: one of an idle office stream's ten frames a second
        // is a tenth, and the cut is one it can't earn back.)
        let heavy = lost >= if busy { 3 } else { 5 } && lost as f64 > NOISY_LOSS_HEAVY * (arrived + lost) as f64
            || self.loss as f64 > NOISY_LOSS_HEAVY;
        let loss_cuts = !noisy || stays(self.late_hard) || heavy && self.last_cut_ms.is_none_or(|t| now_ms.saturating_sub(t) >= HOLD_MS);
        let soft_slow = self.switches.soft_slow && self.bitrate < SLOW_PACE_BELOW_BPS;
        let decrease = if fb.frames_lost > 0 && loss_cuts {
            Some((0.75, CUT_LOSS))
        } else if queue_us > QUEUE_HARD_US && busy && ours && recut && (!noisy || stays(self.late_hard)) {
            Some((0.75, CUT_QUEUE))
        } else if queue_us > QUEUE_SOFT_US && busy && ours && recut && !soft_slow && (!noisy || stays(self.late_soft)) {
            Some((0.93, CUT_SOFT))
        } else if self.switches.trendline && self.trendline.overusing() && busy && ours && recut && !soft_slow && !after_key {
            // Preemptive 5% trendline brake before delay reaches QUEUE_SOFT_US/QUEUE_HARD_US.
            Some((0.95, CUT_SOFT))
        } else {
            None
        };
        if decrease.is_none() && noisy {
            if fb.frames_lost > 0 {
                self.spared[SPARED_LOSS] += 1;
            } else if queue_us > QUEUE_HARD_US && busy || queue_us > QUEUE_SOFT_US && busy && !soft_slow {
                self.spared[SPARED_QUEUE] += 1;
            }
        }
        // Near the most the path carried lately (see [`Switches::brink`]).
        let near = self.switches.brink
            && !self.lan
            && self.brink(now_ms).is_some_and(|b| self.bitrate >= b * BRINK_NEAR && self.bitrate < b * BRINK_PAST);
        if let Some((f, why)) = decrease {
            self.cuts[why] += 1;
            if why != CUT_LOSS {
                self.queue_cut = Some((now_ms, queue_us));
            }
            if let Some(span) = self.late_span.as_mut().filter(|_| why != CUT_SOFT) {
                span.3 += 1;
            }
            self.bitrate *= f;
            // (One cut a hold has to do there: to what the link delivers, if
            // that's less — the more of this window and the last. A rate
            // twice the link's is then cut once, not a quarter at a time
            // while its queue grows. Only a stream using its budget shows
            // what the link delivers.)
            if noisy && why != CUT_SOFT && busy {
                self.bitrate = self.bitrate.min(delivered.max(last_used) * 0.85);
            }
            // A lost frame alone (random Wi-Fi loss) shouldn't cut below what
            // demonstrably gets through — in encoder terms: delivered bytes
            // include shard headers and parity. A growing queue gets no
            // floor: it has to drain.
            if queue_us <= QUEUE_SOFT_US {
                self.bitrate = self.bitrate.max(delivered * 0.85).min(self.bitrate / f);
            }
            if why == CUT_LOSS {
                // Lost to a queue (not the radio's random loss): the link
                // carries less than it showed; forget that.
                if queue_us > QUEUE_SOFT_US {
                    self.link_best.clear();
                }
                self.floor_yield(now_ms);
            } else {
                // A delay bump on the LAN: not under the floor.
                self.bitrate = self.bitrate.max(self.lan_floor(now_ms).min(self.bitrate / f));
            }
            self.hold_until_ms = now_ms + if near && why == CUT_SOFT { BRINK_HOLD_MS } else { HOLD_MS };
            self.last_cut_ms = Some(now_ms);
        } else if now_ms >= self.hold_until_ms {
            // A warm start grows fast until something first pushes back.
            let warm = self.warm_cap.is_some() && self.last_cut_ms.is_none() && self.bitrate < self.resting
                || self.link_bps.is_some_and(|l| self.bitrate < l / self.overhead * LINK_RAMP_BELOW);
            // (A warm start's idle stream recovers only as far as the path
            // has shown it carries — on the LAN, half what its probes show:
            // an office screen idles far below its budget, and held to that,
            // the next scroll smeared at 4 Mbps over a 200 Mbps link.)
            let shown = self.link_bps.map_or(0.0, |l| l / self.overhead / 2.0);
            let resting = self.warm_cap.map_or(self.resting, |c| c.max(shown).min(self.resting));
            // Never into a queue. A window with no frame done but bytes
            // arriving has a frame crawling over a slow link: no delay to
            // read, so the last one counts. (A link carrying less than we
            // send shows as an idle stream too — little delivered — and
            // recovering in those windows grew 9 → 13 Mbps into a 0.8 Mbps
            // relay before the standing-queue rule could act.)
            let calm = if fb.frames > 0 {
                queue_us <= QUEUE_SOFT_US || !ours
            } else {
                fb.bytes == 0 || self.last_queue_us <= QUEUE_SOFT_US || !ours
            } && !(self.switches.gap_cut && gap.is_some_and(|(ratio, _)| ratio < GAP_GROW));
            // On a slow path, never past what it has shown it carries (with
            // headroom), however clean an idle stream looks.
            let ceiling = if self.switches.grow_cap && now_ms < self.slow_until_ms {
                // (This window too: a path keeping up as the rate ramps
                // shows it before the half second does.)
                let carried = self.carried.iter().map(|&(_, b)| b).fold(used, f64::max);
                // (Or half what the link has shown since, on the LAN.)
                let link = self.link_bps.map_or(0.0, |l| l / self.overhead / 2.0);
                (carried * GROW_HEADROOM).max(link).max(self.limits.min_bps as f64).max(self.bitrate)
            } else {
                f64::INFINITY
            };
            // Growth per unit of time, not per window: the factors are a 50 ms
            // window's, and the client reports every 100 ms when calm and every
            // 250 ms with no video (per window, that grew 2-5x slower there).
            let grow_by = |per: f64| per.powf((window_ms as f64 / 50.0).clamp(0.5, 5.0));
            let grow = grow_by(if warm { WARM_RAMP } else { 1.02 });
            if busy && calm {
                // (The last tenth up to what the path carried lately, gently:
                // see [`Switches::brink`]. Only a stream using its budget
                // climbs into a link; an idle one recovers as far as the
                // path has carried and no further. Coming back to it faster
                // than 2% a window after a cut was tried: 4-7% more rate on
                // a noisy path for 2-4 ms more on the slowest tenth of
                // pictures and a tenth more cuts — not for a game.)
                let grow = if near && !warm { grow_by(BRINK_GROW) } else { grow };
                self.bitrate = (self.bitrate * grow).min(ceiling);
                if let Some(c) = &mut self.warm_cap {
                    *c = c.max(self.bitrate);
                }
            } else if !busy
                && calm
                && !(self.paused && self.switches.pause_hold)
                && self.bitrate < resting
                && self.last_cut_ms.is_none_or(|t| now_ms.saturating_sub(t) >= RECOVER_AFTER_MS)
            {
                // Idle and clean for a while: back toward the resting rate
                // (fast while far below what the link has shown). Off the
                // host's network, as far as the path has carried lately and
                // no further (see [`Switches::noisy_path`]): nothing shows
                // what such a path carries but the stream's own frames, and
                // a scroll that starts at twice that queues for its length.
                let proven = self.carried.iter().chain(&self.proven).map(|&(_, b)| b).fold(used, f64::max);
                let ceiling = if noisy { ceiling.min(proven.max(self.bitrate)) } else { ceiling };
                self.bitrate = (self.bitrate * grow).min(resting).min(ceiling);
            }
        }
        // Under the LAN floor with nothing lost or standing lately: back to it.
        self.bitrate = self.bitrate.max(self.lan_floor(now_ms));
        self.bitrate = self.bitrate.clamp(self.limits.min_bps as f64, self.limits.max_bps as f64);
        if busy && fb.frames > 0 {
            self.note_sustained();
        }
    }
}

/// Bits per pixel per frame under which the frame rate steps down, and over
/// which (at the next rate up) it steps back. At 1 Mbps a 2250x1590 stream
/// at 60 fps has 0.005: every frame a smear, and 60 frames' packets a second
/// for it. Fewer frames get the same bits each a sharper picture.
const BPP_LOW: f64 = 0.015;
const BPP_HIGH: f64 = 0.025;
/// The rates stepped through: the full one divided by these…
const FPS_DIVISORS: [u32; 5] = [1, 2, 3, 4, 6];
/// …never below this…
const FPS_FLOOR: u32 = 20;
/// …or this in office mode (see [`FrameRate::follow_office`]).
const OFFICE_FPS_FLOOR: u32 = 10;
/// How long a step's condition has to hold (ms): down soon (the frames are
/// smeared now), up only once the rate has held.
const FPS_DOWN_AFTER_MS: u64 = 1_000;
const FPS_UP_AFTER_MS: u64 = 3_000;

/// The frame rate follows the bitrate (see [`BPP_LOW`]): 60 → 30 → 20 as it
/// falls, back up as it rises.
#[derive(Debug, Default)]
pub struct FrameRate {
    /// Index into [`FPS_DIVISORS`].
    step: usize,
    /// Since when a step down / up has been due.
    low_since_ms: Option<u64>,
    high_since_ms: Option<u64>,
}

impl FrameRate {
    /// The rate to encode at now, for `bps` over `pixels` a frame and up to
    /// `full` frames a second.
    pub fn follow(&mut self, bps: u32, pixels: u64, full: u32, now_ms: u64) -> u32 {
        self.follow_floor(bps, pixels, full, now_ms, FPS_FLOOR)
    }

    /// The same for office mode: down to 10 fps. Text on a 1 Mbps relay at
    /// 20 fps was quick but soft next to the Windows App's slower, crisper
    /// pictures; at 10 each frame gets twice the bits, and input still sends
    /// the next picture at once (the host's credit).
    pub fn follow_office(&mut self, bps: u32, pixels: u64, full: u32, now_ms: u64) -> u32 {
        self.follow_floor(bps, pixels, full, now_ms, OFFICE_FPS_FLOOR)
    }

    fn follow_floor(&mut self, bps: u32, pixels: u64, full: u32, now_ms: u64, floor: u32) -> u32 {
        let full = full.max(1);
        let rate = |step: usize| full / FPS_DIVISORS[step];
        let usable = |step: usize| step == 0 || (step < FPS_DIVISORS.len() && rate(step) >= floor);
        // (The full rate changed under us: the nearest step still allowed.)
        while !usable(self.step) {
            self.step -= 1;
        }
        let bpp = |fps: u32| bps as f64 / (pixels.max(1) as f64 * fps.max(1) as f64);
        if usable(self.step + 1) && bpp(rate(self.step)) < BPP_LOW {
            self.high_since_ms = None;
            if now_ms.saturating_sub(*self.low_since_ms.get_or_insert(now_ms)) >= FPS_DOWN_AFTER_MS {
                self.step += 1;
                self.low_since_ms = None;
            }
        } else if self.step > 0 && bpp(rate(self.step - 1)) >= BPP_HIGH {
            self.low_since_ms = None;
            if now_ms.saturating_sub(*self.high_since_ms.get_or_insert(now_ms)) >= FPS_UP_AFTER_MS {
                self.step -= 1;
                self.high_since_ms = None;
            }
        } else {
            (self.low_since_ms, self.high_since_ms) = (None, None);
        }
        rate(self.step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rules of the host's own network, which every path had before
    /// [`Switches::noisy_path`]: a queue or a lost frame cuts at once.
    const PLAIN: Switches = Switches {
        standing_queue: true,
        drain: true,
        one_keyframe: true,
        fec_floor: true,
        key_probe: true,
        gap_cut: true,
        slow_pace: false,
        grow_cap: true,
        soft_slow: true,
        probe_train: true,
        pause_hold: true,
        held_burst: true,
        own_queue: true,
        lone_frame: true,
        repair_fec: true,
        interleave: true,
        probe_idle: true,
        lan_floor: true,
        link_memory: true,
        exact_ack: true,
        tail_repair: true,
        key_queue_once: true,
        noisy_path: false,
        one_repair: true,
        brink: false,
        stall_stays: false,
        trendline: false,
        burst_fec: false,
    };

    fn plain(limits: Limits) -> RateController {
        let mut r = RateController::new(limits);
        r.set_switches(PLAIN);
        r
    }

    /// A window whose every frame was late (`delay_min` too).
    fn late(bytes_per_window: u64, delay_min: i64, delay_avg: i64) -> Feedback {
        Feedback { delay_min_us: delay_min, ..fb(bytes_per_window, delay_avg, 0, 0) }
    }

    fn fb(bytes_per_window: u64, delay_avg: i64, frames_lost: u32, recovered: u32) -> Feedback {
        Feedback {
            ltr_frame: None,
            shards: 100,
            recovered,
            frames: 6,
            frames_lost,
            bytes: bytes_per_window,
            delay_min_us: 5_000,
            delay_avg_us: delay_avg,
            window_us: 50_000,
            link_kbps: 0,
            resolved_frame: None,
        }
    }

    #[test]
    fn small_frames_skip_parity_only_on_a_clean_path() {
        let mut r = RateController::new(Limits::default());
        r.update(&fb(10_000, 5_000, 0, 0), 50, 0);
        assert!(r.parity_for(1000, false) > 0.0, "not clean yet");
        r.update(&fb(10_000, 5_000, 0, 0), 50, CLEAN_AFTER_MS);
        assert_eq!(r.parity_for(1000, false), 0.0);
        assert!(r.parity_for(1000, true) > 0.0, "keyframes keep parity");
        assert!(r.parity_for(PARITY_FREE_BYTES + 1, false) > 0.0, "big frames keep parity");
        r.update(&fb(10_000, 5_000, 0, 1), 50, CLEAN_AFTER_MS + 50);
        assert!(r.parity_for(1000, false) > 0.0, "a loss brings parity back");
    }

    #[test]
    fn grows_while_the_budget_is_used_and_the_path_is_clear() {
        let mut r = RateController::new(Limits::default());
        let start = r.bitrate_bps();
        for t in 0..50 {
            let used = r.bitrate_bps() as u64 / 8 / 20; // all of a 50 ms budget
            r.update(&fb(used, 5_500, 0, 0), 50, t * 50);
        }
        assert!(r.bitrate_bps() > start);
    }

    #[test]
    fn an_idle_desktop_does_not_earn_bitrate() {
        let mut r = RateController::new(Limits::default());
        let start = r.bitrate_bps();
        for t in 0..50 {
            r.update(&fb(1_000, 5_500, 0, 0), 50, t * 50);
        }
        assert_eq!(r.bitrate_bps(), start);
    }

    #[test]
    fn queueing_delay_backs_off_before_loss() {
        let mut r = plain(Limits::default());
        let full = r.bitrate_bps() as u64 / 8 / 20;
        r.update(&fb(full, 5_000, 0, 0), 50, 0);
        let before = r.bitrate_bps();
        r.update(&fb(full, 5_000 + 40_000, 0, 0), 50, 50);
        assert!((r.bitrate_bps() as f64) <= before as f64 * 0.76);
        // Off the host's network: once it has stayed a second window.
        let mut r = RateController::new(Limits::default());
        r.update(&fb(full, 5_000, 0, 0), 50, 0);
        r.update(&late(full, 5_000 + 35_000, 5_000 + 40_000), 50, 50);
        assert_eq!(r.bitrate_bps(), before);
        r.update(&late(full, 5_000 + 35_000, 5_000 + 40_000), 50, 100);
        assert!((r.bitrate_bps() as f64) <= before as f64 * 0.76);
    }

    /// The tablet's log: an office stream sending a sliver of its budget, the
    /// tablet's Wi-Fi dozing (delay bumps of 30-100 ms), nothing lost. It used
    /// to sit at 1 Mbps; it keeps its rate.
    /// Off the host's network a lost frame alone is the path's (see
    /// [`Switches::noisy_path`]): no cut for it — for many, or for one with a
    /// queue that has stayed.
    #[test]
    fn off_the_lan_a_lost_frame_alone_does_not_cut() {
        let mut r = RateController::new(Limits::default());
        let full = |r: &RateController| r.bitrate_bps() as u64 / 8 / 20;
        for t in 0..40 {
            r.update(&fb(full(&r), 5_000, 0, 0), 50, t * 50);
        }
        let before = r.bitrate_bps();
        r.update(&fb(full(&r), 5_000, 1, 0), 50, 2_000);
        assert!(r.bitrate_bps() >= before);
        assert_eq!((r.take_cuts()[CUT_LOSS], r.take_spared()[SPARED_LOSS]), (0, 1));
        // With a queue that has stayed: the link's.
        r.update(&late(full(&r), 45_000, 50_000), 50, 2_050);
        r.update(&Feedback { frames_lost: 1, ..late(full(&r), 45_000, 50_000) }, 50, 2_100);
        assert_eq!(r.take_cuts()[CUT_LOSS], 1);
        assert!(r.bitrate_bps() < before);
        // Many: a link dropping what it can't carry.
        let mut r = RateController::new(Limits::default());
        r.update(&fb(full(&r), 5_000, 0, 0), 50, 0);
        r.update(&fb(full(&r), 5_000, 2, 0), 50, 50);
        assert_eq!(r.take_cuts()[CUT_LOSS], 0);
        r.update(&fb(full(&r), 5_000, 2, 0), 50, 100);
        assert_eq!(r.take_cuts()[CUT_LOSS], 1);
    }

    /// A scroll starting off the host's network: what's sent leads what has
    /// arrived by the feedback's lag (150 ms here), which isn't a link
    /// carrying a third of it.
    #[test]
    fn a_scroll_starting_is_not_a_delivery_gap() {
        let run = |switches: Switches| {
            let mut r = RateController::new(Limits { start_bps: 4_000_000, ..Limits::default() });
            r.set_switches(switches);
            let mut t = 0;
            for _ in 0..40 {
                r.note_sent(1_000, 1_100);
                r.update(&fb(1_100, 5_000, 0, 0), 50, t);
                t += 50;
            }
            for i in 0..12 {
                r.note_sent(25_000, 27_000);
                r.update(&fb(if i < 3 { 1_100 } else { 27_000 }, 5_000, 0, 0), 50, t);
                t += 50;
                assert!(!r.stalled(), "window {i}");
            }
            (r.take_cuts()[CUT_GAP], r.take_spared()[SPARED_GAP] > 0)
        };
        assert_eq!(run(Switches::default()), (0, true));
        assert!(run(PLAIN).0 > 0);
    }

    /// Tailscale gone from its direct route to a relay nearby: every frame
    /// 60 ms later from one window on. Two cuts for it and two seconds, and
    /// that's the baseline — not the 30 s the baseline alone takes to forget
    /// the shorter path, the rate at the floor meanwhile.
    #[test]
    fn a_longer_path_off_the_lan_is_the_baseline_in_seconds() {
        let run = |switches: Switches| {
            let mut r = RateController::new(Limits { start_bps: 4_000_000, ..Limits::default() });
            r.set_switches(switches);
            let mut t = 0;
            let mut step = |r: &mut RateController, more: i64| {
                r.update(&late(r.bitrate_bps() as u64 / 8 / 20, 5_000 + more, 7_000 + more), 50, t);
                t += 50;
            };
            for _ in 0..40 {
                step(&mut r, 0);
            }
            let before = r.bitrate_bps();
            for _ in 0..NOISY_REBASE_MS / 50 + 4 {
                step(&mut r, 60_000);
            }
            let (rebased, low) = (r.take_rebased(), r.bitrate_bps());
            r.take_cuts();
            for _ in 0..100 {
                step(&mut r, 60_000);
            }
            (before, rebased, low, r.bitrate_bps(), r.take_cuts().iter().sum::<u32>())
        };
        let (before, rebased, low, after, cuts) = run(Switches::default());
        assert_eq!(rebased, 1);
        assert!(low < before && after > before, "{before}, {low}, {after}");
        assert_eq!(cuts, 0);
        // (As every path was: cut all the while.)
        let (before, rebased, _, after, cuts) = run(PLAIN);
        assert_eq!(rebased, 0);
        assert!(after < before / 2 && cuts > 0, "{before}, {after}, {cuts}");
    }

    /// Off the host's network, next to nothing of what was sent arriving
    /// holds frames back (see [`NOISY_STALL_MS`]): a hold lets go and it's
    /// over, nothing cut; a link carrying a fraction is cut to that.
    #[test]
    fn a_stall_holds_frames_back() {
        let nothing = Feedback { frames: 0, shards: 0, ..fb(0, 5_000, 0, 0) };
        let start = || {
            let mut r = RateController::new(Limits { start_bps: 6_000_000, ..Limits::default() });
            for t in 0..40 {
                r.note_sent(37_500, 40_000);
                r.update(&fb(40_000, 5_000, 0, 0), 50, t * 50);
            }
            r.take_cuts();
            (r, 2_000)
        };
        // The path holds everything for 250 ms…
        let (mut r, mut t) = start();
        let rate = r.bitrate_bps();
        for i in 0..5 {
            r.note_sent(37_500, 40_000);
            r.update(&nothing, 50, t);
            t += 50;
            assert_eq!(r.stalled(), i >= 2, "window {i}");
            assert_eq!(r.drain_fps(t), (i >= 2).then_some(DRAIN_FPS));
        }
        // …then lets it all go: its last frame prompt.
        r.note_sent(37_500, 40_000);
        r.update(&Feedback { frames: 18, delay_min_us: 9_000, ..fb(240_000, 130_000, 0, 0) }, 50, t);
        assert!(!r.stalled());
        assert_eq!((r.take_cuts(), r.take_stalls()), ([0; 7], 1));
        assert!(r.bitrate_bps() >= rate);
        // The link carries 0.8 Mbit/s from one window on: a trickle, a frame
        // every 200 ms and each later than the last.
        let (mut r, mut t) = start();
        for i in 0..6u64 {
            // (Few frames go once it has stalled.)
            if !r.stalled() || i % 3 == 0 {
                r.note_sent(37_500, 40_000);
            }
            let late_us = 5_000 + 150_000 + i as i64 * 60_000;
            let frames = (i % 4 == 3) as u32;
            r.update(&Feedback { frames, delay_min_us: late_us, ..fb(5_000, late_us, 0, 0) }, 50, t);
            t += 50;
            assert_eq!(r.stalled(), i >= 2, "window {i}");
        }
        assert_eq!(r.take_cuts()[CUT_GAP], 1);
        assert!((500_000..800_000).contains(&r.bitrate_bps()), "{}", r.bitrate_bps());
        // It lasts while that's so; a prompt frame ends it.
        r.update(&Feedback { frames: 0, ..fb(5_000, 5_000, 0, 0) }, 50, t);
        assert!(r.stalled());
        r.update(&Feedback { frames: 1, delay_min_us: 9_000, ..fb(5_000, 9_000, 0, 0) }, 50, t + 50);
        assert!(!r.stalled());
        // Switched off: no such rule.
        let (mut r, t) = start();
        r.set_switches(PLAIN);
        for i in 0..5 {
            r.note_sent(37_500, 40_000);
            r.update(&nothing, 50, t + i * 50);
        }
        assert!(!r.stalled());
    }

    /// A repair on its way absorbs the requests for another (`onerepair`):
    /// until the client says it has that frame (or gave up on it), or the
    /// wait runs out.
    #[test]
    fn one_repair_in_flight() {
        let said = |frame: u32| Feedback { resolved_frame: Some(frame), ..fb(10_000, 5_000, 0, 0) };
        let mut r = RateController::new(Limits { start_bps: 2_000_000, ..Limits::default() });
        for _ in 0..12 {
            r.note_sent(1_000, 1_100);
        }
        r.update(&said(9), 50, 0);
        assert!(!r.collapse_repair_request(10), "none sent yet");
        // Frame 10 lost; 11 is the repair, 100 KB at 2 Mbit/s: 400 ms to
        // cross.
        r.note_repair(11, 100_000, 20);
        assert!(r.collapse_repair_request(120));
        r.update(&said(9), 50, 150);
        assert!(r.collapse_repair_request(280));
        // The client has it: the next loss's request is answered.
        r.update(&said(11), 50, 300);
        assert!(!r.collapse_repair_request(310));
        assert_eq!(r.take_repairs_collapsed(), 2);
        // One never heard of again: waited for its time (a little under
        // 400 ms: the rate has grown since).
        r.note_sent(1_000, 1_100);
        r.note_repair(12, 100_000, 400);
        assert!(r.collapse_repair_request(700));
        assert!(!r.collapse_repair_request(810));
        // A small one on a path with no queue is there before the client
        // asks again (100 ms at least): nothing to absorb.
        r.note_repair(13, 4_000, 1_000);
        assert!(!r.collapse_repair_request(1_100));
        // Switched off, or from a client that doesn't say: every request.
        let mut r = RateController::new(Limits::default());
        r.set_switches(Switches { one_repair: false, ..Switches::default() });
        r.update(&said(9), 50, 0);
        r.note_repair(11, 1_000_000, 20);
        assert!(!r.collapse_repair_request(100));
        let mut r = RateController::new(Limits::default());
        r.update(&fb(10_000, 5_000, 0, 0), 50, 0);
        r.note_repair(11, 1_000_000, 20);
        assert!(!r.collapse_repair_request(100));
    }

    #[test]
    fn long_delay_bumps_on_an_idle_stream_are_not_congestion() {
        let mut r = RateController::new(Limits { start_bps: 60_000_000, ..Limits::default() });
        for t in 0..600 {
            let bump = if t % 3 == 0 { 5_000 + 30_000 + (t % 7) * 10_000 } else { 5_500 };
            r.update(&fb(2_000, bump as i64, 0, 0), 50, t * 50);
        }
        assert_eq!(r.bitrate_bps(), 60_000_000);
    }

    /// A big frame (a page of new text) fills a window; the next window, with
    /// little sent, sees the queue it left draining. That queue is ours.
    #[test]
    fn the_queue_a_burst_leaves_behind_backs_off() {
        let mut r = plain(Limits::default());
        let before = r.bitrate_bps();
        r.update(&fb(before as u64 / 8 / 20 * 3, 5_000, 0, 0), 50, 0);
        r.update(&fb(2_000, 5_000 + 60_000, 0, 0), 50, 50);
        assert!(r.bitrate_bps() < before);
    }

    #[test]
    fn loss_raises_fec_and_a_lost_frame_cuts_rate() {
        let mut r = plain(Limits::default());
        for t in 0..20 {
            r.update(&fb(10_000, 5_000, 0, 8), 50, t * 50);
        }
        assert!(r.fec() > 0.15, "fec {}", r.fec());
        let before = r.bitrate_bps();
        r.update(&fb(10_000, 5_000, 1, 8), 50, 2_000);
        assert!(r.bitrate_bps() < before);
    }

    #[test]
    fn pacing_widens_under_loss_and_tightens_when_clean() {
        let mut r = RateController::new(Limits::default());
        let tight = r.pace();
        for t in 0..10 {
            r.update(&fb(10_000, 5_000, 0, 8), 50, t * 50);
        }
        assert!(r.pace() > tight * 2.0, "pace {}", r.pace());
        for t in 10..400 {
            r.update(&fb(10_000, 5_000, 0, 0), 50, t * 50);
        }
        assert!((r.pace() - tight).abs() < 1e-3, "pace {}", r.pace());
    }

    #[test]
    fn a_lost_frame_cuts_in_encoder_terms_despite_heavy_fec() {
        let mut r = plain(Limits::default());
        let before = r.bitrate_bps() as f64;
        // Everything sent gets through, but half of it is parity and headers
        // (an idle budget, so the bitrate holds still meanwhile).
        let payload = (before / 8.0 / 20.0 / 4.0) as usize;
        for t in 0..30 {
            r.note_sent(payload, payload * 2);
            r.update(&fb(payload as u64 * 2, 5_000, 0, 0), 50, t * 50);
        }
        assert_eq!(r.bitrate_bps() as f64, before);
        // Now a full budget, and a frame is lost.
        let payload = (before / 8.0 / 20.0) as usize;
        r.note_sent(payload, payload * 2);
        r.update(&fb(payload as u64 * 2, 5_000, 1, 0), 50, 1_500);
        assert!((r.bitrate_bps() as f64) < before * 0.9, "{} vs {before}", r.bitrate_bps());
    }

    #[test]
    fn a_growing_queue_is_not_floored_by_delivered_bytes() {
        for noisy_path in [false, true] {
            let mut r = RateController::new(Limits::default());
            r.set_switches(Switches { noisy_path, ..Switches::default() });
            r.update(&fb(10_000, 5_000, 0, 0), 50, 0);
            let before = r.bitrate_bps() as f64;
            let delivered = (before / 8.0 / 20.0) as u64; // the whole budget arrives…
            r.update(&late(delivered, 5_000 + 35_000, 5_000 + 40_000), 50, 50); // …but queued
            r.update(&late(delivered, 5_000 + 35_000, 5_000 + 40_000), 50, 100);
            assert!((r.bitrate_bps() as f64) <= before * 0.76, "noisy_path={noisy_path}");
        }
    }

    #[test]
    fn bulk_yields_to_queueing_and_grows_only_while_busy() {
        let mut r = RateController::new(Limits::default());
        let start = r.bulk_bps();
        for t in 0..20 {
            r.update(&fb(10_000, 5_000, 0, 0), 50, t * 50);
        }
        assert_eq!(r.bulk_bps(), start, "idle bulk doesn't grow");
        r.set_bulk_busy(true);
        for t in 20..40 {
            r.update(&fb(10_000, 5_000, 0, 0), 50, t * 50);
        }
        let grown = r.bulk_bps();
        assert!(grown > start * 4, "{grown}");
        r.update(&fb(10_000, 5_000 + 8_000, 0, 0), 50, 2_000);
        assert!(r.bulk_bps() <= grown / 2 + 1, "queueing halves bulk");
    }

    #[test]
    fn clock_drift_over_a_pause_is_not_queueing() {
        let mut r = RateController::new(Limits::default());
        for t in 0..40 {
            r.update(&fb(10_000, 5_000, 0, 0), 50, t * 50);
        }
        let before = r.bitrate_bps();
        // Thirty minutes without frames; meanwhile the clocks drift 15 ms
        // (every delay reads 15 ms higher, the path itself unchanged).
        let resume = 30 * 60 * 1000;
        let drifted = Feedback { delay_min_us: 20_000, ..fb(10_000, 20_500, 0, 0) };
        for t in 0..20 {
            r.update(&drifted, 50, resume + t * 50);
        }
        assert!(r.bitrate_bps() >= before, "{} after the pause (was {before})", r.bitrate_bps());
    }

    /// The live log's pattern: a mostly still screen (a sliver of the budget
    /// used) with Wi-Fi delay bumps now and then. It used to ratchet 17 → 7
    /// Mbps; jitter on an idle stream is not congestion.
    #[test]
    fn jitter_on_an_idle_stream_does_not_ratchet_it_down() {
        let mut r = RateController::new(Limits::default());
        let start = r.bitrate_bps();
        for t in 0..600 {
            let bump = if t % 40 == 0 { 5_000 + 15_000 } else { 5_500 };
            r.update(&fb(3_000, bump, 0, 0), 50, t * 50);
        }
        assert_eq!(r.bitrate_bps(), start);
    }

    /// Cut by a burst of real trouble, then idle and clean: back to the
    /// resting rate within seconds, not stuck low for the next motion.
    #[test]
    fn an_idle_stream_recovers_its_resting_rate() {
        let mut r = plain(Limits::default());
        let start = r.bitrate_bps();
        for t in 0..4 {
            r.update(&fb(3_000, 5_000, 1, 0), 50, t * 50);
        }
        let cut = r.bitrate_bps();
        assert!(cut < start / 2, "{cut}");
        // Not straight away (real trouble may still be there)…
        for t in 4..60 {
            r.update(&fb(3_000, 5_500, 0, 0), 50, t * 50);
        }
        assert_eq!(r.bitrate_bps(), cut);
        // …but after a clean spell.
        for t in 60..400 {
            r.update(&fb(3_000, 5_500, 0, 0), 50, t * 50);
        }
        assert_eq!(r.bitrate_bps(), start);
        // Office mode rests higher.
        r.set_resting(30_000_000);
        for t in 400..800 {
            r.update(&fb(3_000, 5_500, 0, 0), 50, t * 50);
        }
        assert_eq!(r.bitrate_bps(), 30_000_000);
    }

    /// Minimized after a cut: nothing sent, feedback windows empty. The rate
    /// holds there (`pausehold`), where before it drifted back to resting;
    /// a still screen sending nothing, not paused, still recovers.
    #[test]
    fn a_paused_stream_holds_its_rate() {
        let quiet = Feedback { shards: 0, frames: 0, bytes: 0, delay_min_us: 0, delay_avg_us: 0, ..fb(0, 0, 0, 0) };
        let run = |paused: bool, switches: Switches| {
            let mut r = RateController::new(Limits::default());
            r.set_switches(switches);
            r.set_resting(53_000_000);
            for t in 0..4 {
                r.update(&fb(3_000, 5_000, 1, 0), 50, t * 50);
            }
            let cut = r.bitrate_bps();
            r.set_paused(paused);
            // A minute down.
            for t in 4..1_200 {
                r.update(&quiet, 50, t * 50);
            }
            (cut, r.bitrate_bps())
        };
        let (cut, held) = run(true, PLAIN);
        assert!(cut < 10_000_000, "{cut}");
        assert_eq!(held, cut, "paused: held");
        let (_, drifted) = run(true, Switches { pause_hold: false, ..PLAIN });
        assert_eq!(drifted, 53_000_000, "switched off: back to resting, as before");
        let (_, still) = run(false, PLAIN);
        assert_eq!(still, 53_000_000, "a still screen, not paused: recovers");
    }

    /// The Razer hosting over Wi-Fi to Wi-Fi on a LAN: the stream's first
    /// keyframe lands at once, and the queue it leaves drains over a few
    /// windows. That's one cut, not one a window (seven: 30 Mbps to 4, then
    /// the floor).
    #[test]
    fn the_first_keyframes_queue_is_cut_for_once() {
        let mut r = plain(Limits::default());
        let start = r.bitrate_bps() as f64;
        r.note_keyframe(0, 400_000, 0);
        for t in 1..=8u64 {
            let full = r.bitrate_bps() as u64 / 8 / 20;
            r.update(&fb(full, 5_000 + 40_000, 0, 0), 50, t * 50);
        }
        assert_eq!(r.take_cuts()[CUT_QUEUE], 1);
        assert!(r.bitrate_bps() as f64 >= start * 0.75 - 1.0);
    }

    /// While the stream really uses its budget, a modest queue still backs
    /// it off (that queue is ours).
    #[test]
    fn a_queue_under_load_still_backs_off() {
        let mut r = plain(Limits::default());
        let before = r.bitrate_bps();
        let full = before as u64 / 8 / 20;
        r.update(&fb(full, 5_000, 0, 0), 50, 0);
        r.update(&fb(full, 5_000 + 15_000, 0, 0), 50, 50);
        assert!(r.bitrate_bps() < before);
        // Off the host's network: once it has stayed a second window.
        let mut r = RateController::new(Limits::default());
        r.update(&fb(full, 5_000, 0, 0), 50, 0);
        let before = r.bitrate_bps();
        r.update(&late(full, 5_000 + 12_000, 5_000 + 15_000), 50, 50);
        assert_eq!(r.bitrate_bps(), before);
        r.update(&late(full, 5_000 + 12_000, 5_000 + 15_000), 50, 100);
        assert!(r.bitrate_bps() < before);
    }

    /// The tablet over Tailscale's relay (DERP, TCP): nothing lost, a
    /// sliver of the budget sent, and frames arriving seconds late. The
    /// baseline used to swallow the backlog within 5 s and the idle-stream
    /// rule ignored it; the bitrate climbed back to 20 Mbps.
    #[test]
    fn a_standing_queue_on_a_quiet_stream_backs_off_until_it_drains() {
        let mut r = plain(Limits::default());
        let start = r.bitrate_bps() as f64;
        for t in 0..20 {
            r.update(&fb(3_000, 5_500, 0, 0), 50, t * 50);
        }
        // A backlog builds and stands (every packet late), 1 Mbps arriving.
        let mut t = 20;
        for i in 0..200i64 {
            let q = 5_000 + (300_000 + i * 20_000).min(3_000_000);
            let f = Feedback { delay_min_us: q, ..fb(6_250, q + 2_000, 0, 0) };
            r.update(&f, 50, t * 50);
            t += 1;
        }
        let cut = r.bitrate_bps() as f64;
        assert!(cut < 1_000_000.0, "{cut} (was {start})");
        // It drains: no more cuts, and once clear, back up.
        for i in 0..60i64 {
            let q = 5_000 + (3_000_000 - i * 60_000).max(0);
            let f = Feedback { delay_min_us: q, ..fb(6_250, q + 2_000, 0, 0) };
            r.update(&f, 50, t * 50);
            t += 1;
        }
        assert!(r.bitrate_bps() as f64 >= cut);
        // Idle for 20 s: no further than twice what the path carried (a
        // scroll at 20 Mbps would queue for seconds again)…
        for _ in 0..400 {
            r.update(&fb(3_000, 5_500, 0, 0), 50, t * 50);
            t += 1;
        }
        assert!((r.bitrate_bps() as f64) < 2_500_000.0, "{}", r.bitrate_bps());
        // …and once the path has been quiet for a minute, back up.
        for _ in 0..1_200 {
            r.update(&fb(3_000, 5_500, 0, 0), 50, t * 50);
            t += 1;
        }
        assert_eq!(r.bitrate_bps() as f64, start);
        // Switched off: back up within the 20 s.
        let mut r = RateController::new(Limits::default());
        r.set_switches(Switches { grow_cap: false, ..PLAIN });
        let mut t = 0;
        for i in 0..680i64 {
            let q = if (20..220).contains(&i) { 5_000 + (300_000 + (i - 20) * 20_000).min(3_000_000) } else { 5_000 };
            let f = Feedback { delay_min_us: q, ..fb(if i < 20 || i >= 280 { 3_000 } else { 6_250 }, q + 2_000, 0, 0) };
            r.update(&f, 50, t * 50);
            t += 1;
        }
        assert_eq!(r.bitrate_bps() as f64, start);
    }

    /// The route got longer (a relay took over from a direct path): every
    /// packet 160 ms later than before, for good. Not a queue: after a while
    /// it's the baseline and the rate comes back.
    #[test]
    fn a_longer_path_becomes_the_baseline() {
        let mut r = plain(Limits::default());
        let start = r.bitrate_bps();
        for t in 0..20 {
            r.update(&fb(3_000, 5_500, 0, 0), 50, t * 50);
        }
        let far = Feedback { delay_min_us: 5_000 + 160_000, ..fb(3_000, 5_500 + 160_000, 0, 0) };
        for t in 20..2_000 {
            r.update(&far, 50, t * 50);
        }
        assert_eq!(r.bitrate_bps(), start);
    }

    /// Wi-Fi power save holding a whole window now and then (the fastest
    /// packet late too), never half a second running: not a standing queue.
    #[test]
    fn a_dozing_radio_is_not_a_standing_queue() {
        let mut r = RateController::new(Limits::default());
        let start = r.bitrate_bps();
        for t in 0..600 {
            let q = if t % 5 == 0 { 5_000 + 250_000 } else { 5_000 };
            r.update(&Feedback { delay_min_us: q, ..fb(3_000, q + 500, 0, 0) }, 50, t * 50);
        }
        assert_eq!(r.bitrate_bps(), start);
    }

    #[test]
    fn stays_within_limits() {
        let limits = Limits { min_bps: 2_000_000, start_bps: 3_000_000, max_bps: 4_000_000 };
        let mut r = RateController::new(limits);
        for t in 0..200 {
            r.update(&fb(10_000, 5_000, 1, 0), 50, t * 50);
        }
        assert_eq!(r.bitrate_bps(), 2_000_000);
    }

    /// A standing queue turns drain mode on; once the queue is gone it's off.
    /// Switched off, never.
    #[test]
    fn a_standing_queue_drains_at_a_few_frames_a_second() {
        for drain in [true, false] {
            let mut r = RateController::new(Limits::default());
            r.set_switches(Switches { drain, ..Switches::default() });
            for t in 0..20 {
                r.update(&fb(3_000, 5_500, 0, 0), 50, t * 50);
            }
            assert_eq!(r.drain_fps(0), None);
            let mut t = 20;
            for _ in 0..20 {
                let q = 5_000 + 400_000;
                r.update(&Feedback { delay_min_us: q, ..fb(6_250, q + 2_000, 0, 0) }, 50, t * 50);
                t += 1;
            }
            assert_eq!(r.drain_fps(0), drain.then_some(DRAIN_FPS));
            // Draining: still on while it's above the end mark…
            let q = 5_000 + 80_000;
            r.update(&Feedback { delay_min_us: q, ..fb(6_250, q + 2_000, 0, 0) }, 50, t * 50);
            t += 1;
            assert_eq!(r.drain_fps(0), drain.then_some(DRAIN_FPS));
            // …off once it's gone.
            r.update(&fb(6_250, 5_500, 0, 0), 50, t * 50);
            assert_eq!(r.drain_fps(0), None);
        }
    }

    /// A path 70 ms longer than before (under the standing threshold, over
    /// drain mode's end mark) doesn't keep the stream at a few frames.
    #[test]
    fn drain_mode_ends_on_a_slightly_longer_path() {
        let mut r = RateController::new(Limits::default());
        for t in 0..20 {
            r.update(&fb(3_000, 5_500, 0, 0), 50, t * 50);
        }
        let mut t = 20;
        for _ in 0..20 {
            let q = 5_000 + 400_000;
            r.update(&Feedback { delay_min_us: q, ..fb(6_250, q + 2_000, 0, 0) }, 50, t * 50);
            t += 1;
        }
        assert!(r.drain_fps(0).is_some());
        for _ in 0..(DRAIN_TAIL_MS / 50 + 1) {
            let q = 5_000 + 70_000;
            r.update(&Feedback { delay_min_us: q, ..fb(6_250, q + 2_000, 0, 0) }, 50, t * 50);
            t += 1;
        }
        assert_eq!(r.drain_fps(0), None);
    }

    /// Requests while a keyframe is on its way are collapsed into it; once
    /// the client's counts show it arrived (or was lost), or it's overdue,
    /// a request is answered.
    #[test]
    fn one_keyframe_in_flight() {
        let mut r = RateController::new(Limits { start_bps: 1_000_000, ..Limits::default() });
        // Frames 0..10 went out, 10 is a 300 KB keyframe (2.4 s at 1 Mbps).
        for _ in 0..11 {
            r.note_sent(1_000, 1_100);
        }
        r.note_keyframe(10, 300_000, 0);
        assert!(r.collapse_keyframe_request(100));
        assert!(r.collapse_keyframe_request(2_000));
        // The client has resolved frames 0..9: still waiting for the keyframe.
        r.update(&Feedback { frames: 10, ..fb(10_000, 5_000, 0, 0) }, 50, 2_100);
        assert!(r.collapse_keyframe_request(2_200));
        // It arrived.
        r.update(&Feedback { frames: 1, ..fb(10_000, 5_000, 0, 0) }, 50, 2_500);
        assert!(!r.collapse_keyframe_request(2_600));
        assert_eq!(r.take_collapsed(), 3);
        // A keyframe the client lost resolves too.
        r.note_sent(1_000, 1_100);
        r.note_keyframe(11, 300_000, 3_000);
        assert!(r.collapse_keyframe_request(3_100));
        r.update(&Feedback { frames: 0, frames_lost: 1, ..fb(10_000, 5_000, 0, 0) }, 50, 3_200);
        assert!(!r.collapse_keyframe_request(3_300));
        // Overdue (feedback lost): answered after its deadline.
        r.note_sent(1_000, 1_100);
        r.note_keyframe(12, 300_000, 4_000);
        assert!(r.collapse_keyframe_request(4_100));
        assert!(!r.collapse_keyframe_request(4_000 + KEY_WAIT_MAX_MS as u64));
        // On a fast path it's on its way for a moment only (once the path
        // is known: the stream's first keyframe is waited for).
        let mut fast = RateController::new(Limits::default());
        fast.note_sent(1_000, 1_100);
        fast.update(&Feedback { frames: 1, ..fb(1_100, 5_000, 0, 0) }, 50, 0);
        fast.note_sent(300_000, 330_000);
        fast.note_keyframe(1, 300_000, 0);
        assert!(fast.collapse_keyframe_request(100));
        assert!(!fast.collapse_keyframe_request(700));
        // Switched off: every request answered.
        fast.set_switches(Switches { one_keyframe: false, ..Switches::default() });
        fast.note_keyframe(0, 300_000, 1_000);
        assert!(!fast.collapse_keyframe_request(1_100));
    }

    /// A lost feedback window leaves the client's count short; a quiet
    /// second squares it, so a later keyframe isn't waited on for nothing.
    #[test]
    fn a_quiet_second_squares_the_frame_count() {
        let mut r = RateController::new(Limits::default());
        for _ in 0..5 {
            r.note_sent(1_000, 1_100);
        }
        r.note_keyframe(4, 1_000, 0);
        // Its feedback never came; then nothing is sent or arrives.
        for t in 1..=25 {
            r.update(&Feedback { frames: 0, ..fb(0, 5_000, 0, 0) }, 50, t * 50);
        }
        assert!(!r.collapse_keyframe_request(1_300));
    }

    /// Counted, a stall's credit covers a lost window's shortfall too, which
    /// the client never reports. A quiet second drops what is left of it, so
    /// real reports after it count and a keyframe that lands reads as landed.
    #[test]
    fn a_quiet_second_drops_a_stalls_leftover_credit() {
        let quiet = |r: &mut RateController, at: u64| {
            r.update(&Feedback { shards: 0, frames: 0, bytes: 0, ..fb(0, 5_000, 0, 0) }, 100, at)
        };
        let mut r = RateController::new(Limits::default());
        for _ in 0..10 {
            r.note_sent(1_000, 1_100);
        }
        // Frames 0-6 reported; the window with 7-9 never came.
        r.update(&Feedback { frames: 7, ..fb(7_000, 5_000, 0, 0) }, 100, 100);
        // Keyframe 10, and nothing more of it arrives: given up on.
        r.note_keyframe(10, 300_000, 150);
        r.note_sent(300_000, 330_000);
        let mut t = 200;
        for _ in 0..5 {
            quiet(&mut r, t);
            t += 100;
        }
        assert!(!r.collapse_keyframe_request(t), "given up on");
        // Keyframe 11 lands, reporting 10 lost.
        r.note_keyframe(11, 300_000, t);
        r.note_sent(300_000, 330_000);
        t += 100;
        r.update(&Feedback { frames: 1, frames_lost: 1, ..fb(300_000, 5_000, 0, 0) }, 100, t);
        // A still screen for a second and more.
        for _ in 0..15 {
            t += 100;
            quiet(&mut r, t);
        }
        // Frames 12 and 13, then keyframe 14, all reported as they land.
        r.note_sent(1_000, 1_100);
        r.note_sent(1_000, 1_100);
        t += 100;
        r.update(&Feedback { frames: 2, ..fb(2_200, 5_000, 0, 0) }, 100, t);
        r.note_keyframe(14, 100_000, t + 10);
        r.note_sent(100_000, 110_000);
        t += 100;
        r.update(&Feedback { frames: 1, ..fb(110_000, 5_000, 0, 0) }, 100, t);
        assert_eq!(r.key_state(t + 1).1, 15);
        assert!(!r.collapse_keyframe_request(t + 1), "keyframe 14 landed");
        assert_eq!(r.drain_fps(t + 1), None);
    }

    /// A stream's first keyframe, sent in full, and then nothing arrives (a
    /// still desktop: nothing newer completes to report it lost). The next
    /// request is answered within a few windows, not after the 10 s wait.
    #[test]
    fn a_keyframe_nothing_more_of_arrives_is_given_up_on() {
        let quiet = |r: &mut RateController, window_ms: u64, at: u64| {
            r.update(&Feedback { shards: 0, frames: 0, bytes: 0, ..fb(0, 5_000, 0, 0) }, window_ms, at)
        };
        for lan in [true, false] {
            let mut r = RateController::new(Limits::default());
            r.set_lan(lan);
            r.note_keyframe(0, 300_000, 0);
            assert!(r.collapse_keyframe_request(10), "not sent yet");
            r.note_sent(300_000, 330_000);
            // Feedback every 100 ms: the window the sender finished in, then
            // three with nothing (a LAN) or four (elsewhere).
            let mut t = 100;
            quiet(&mut r, 100, t);
            assert!(r.collapse_keyframe_request(t + 1));
            let windows = if lan { 3 } else { 4 };
            for _ in 0..windows {
                t += 100;
                assert!(r.collapse_keyframe_request(t - 1), "lan={lan}: still waiting at {t}");
                quiet(&mut r, 100, t);
            }
            assert!(!r.collapse_keyframe_request(t + 1), "lan={lan}: answered at {t}");
            assert_eq!(r.drain_fps(t + 1), None);
            // The next keyframe (1) completes there, and with it the client
            // reports 0 lost: that one isn't counted twice.
            r.note_sent(300_000, 330_000);
            r.note_keyframe(1, 300_000, t + 10);
            r.update(&Feedback { frames: 1, frames_lost: 1, ..fb(300_000, 5_000, 0, 0) }, 100, t + 100);
            assert!(!r.collapse_keyframe_request(t + 101));
            // So frame 2 and keyframe 3 go, and 2 alone arrives: 3 is still
            // on its way (counted twice, the request was answered).
            r.note_sent(10_000, 11_000);
            r.note_sent(300_000, 330_000);
            r.note_keyframe(3, 300_000, t + 120);
            r.update(&Feedback { frames: 1, ..fb(10_000, 5_000, 0, 0) }, 100, t + 200);
            assert!(r.collapse_keyframe_request(t + 201), "lan={lan}: keyframe 3 is on its way");
        }
        // Still arriving (a relay crawling, a window with nothing now and
        // then): waited for. (Under a second: then the quiet-second rule
        // squares the count whatever arrives.)
        let mut r = RateController::new(Limits::default());
        r.note_keyframe(0, 300_000, 0);
        r.note_sent(300_000, 330_000);
        for t in 1..=9u64 {
            let bytes = if t % 2 == 0 { 2_000 } else { 0 };
            r.update(&Feedback { frames: 0, ..fb(bytes, 5_000, 0, 0) }, 100, t * 100);
        }
        assert!(r.collapse_keyframe_request(901));
    }

    /// A client that says which frame it has: a keyframe it has is known at
    /// once, though the window that reported frames 10-19 was lost. Counted,
    /// the same keyframe reads as on its way until its wait runs out (drain
    /// mode at 8 fps meanwhile, requests ignored).
    #[test]
    fn the_clients_word_ends_the_keyframe_wait() {
        for exact in [false, true] {
            let id = |v: u32| exact.then_some(v);
            let mut r = RateController::new(Limits::default());
            for _ in 0..20 {
                r.note_sent(1_000, 1_100);
            }
            // Frames 0-9 reported; the window with 10-19 never came.
            r.update(&Feedback { frames: 10, resolved_frame: id(9), ..fb(10_000, 5_000, 0, 0) }, 50, 50);
            r.note_keyframe(20, 100_000, 100);
            r.note_sent(100_000, 110_000);
            assert!(r.collapse_keyframe_request(150), "exact={exact}: on its way");
            // It arrives.
            r.update(&Feedback { frames: 1, resolved_frame: id(20), ..fb(110_000, 5_000, 0, 0) }, 50, 200);
            assert_eq!(!r.collapse_keyframe_request(400), exact, "exact={exact}: answered");
            assert_eq!(r.drain_fps(400).is_none(), exact, "exact={exact}: no drain mode");
            // The stream's first keyframe, resolved 100 ms after it went (once).
            assert_eq!(r.take_first_key(), exact.then_some(100));
            assert_eq!(r.take_first_key(), None);
        }
        // Switched off: counted, whatever the client says.
        let mut r = RateController::new(Limits::default());
        r.set_switches(Switches { exact_ack: false, ..Switches::default() });
        for _ in 0..21 {
            r.note_sent(1_000, 1_100);
        }
        r.update(&Feedback { frames: 10, resolved_frame: Some(9), ..fb(10_000, 5_000, 0, 0) }, 50, 50);
        r.note_keyframe(20, 100_000, 100);
        r.update(&Feedback { frames: 1, resolved_frame: Some(20), ..fb(110_000, 5_000, 0, 0) }, 50, 200);
        assert!(r.collapse_keyframe_request(400));
        // A report ahead of what was sent (frames of some other stream) is
        // not taken past it.
        let mut r = RateController::new(Limits::default());
        r.note_sent(1_000, 1_100);
        r.update(&Feedback { frames: 1, resolved_frame: Some(5_000), ..fb(1_100, 5_000, 0, 0) }, 50, 50);
        r.note_keyframe(1, 100_000, 100);
        assert!(r.collapse_keyframe_request(150));
    }

    /// The newest frame lost in part, and then a still screen: repaired once
    /// after two quiet windows; again if the repair is lost too; never for a
    /// client that doesn't say which frame it has, or while paused.
    #[test]
    fn a_lost_last_frame_on_a_still_screen_is_repaired() {
        let run = |exact: bool, paused: bool| {
            let id = |v: u32| exact.then_some(v);
            let quiet = |r: &mut RateController, have: u32, at: u64| {
                r.update(&Feedback { shards: 0, frames: 0, bytes: 0, resolved_frame: id(have), ..fb(0, 5_000, 0, 0) }, 100, at)
            };
            let mut r = RateController::new(Limits::default());
            r.set_lan(true);
            r.set_paused(paused);
            for _ in 0..10 {
                r.note_sent(1_000, 1_100);
            }
            r.update(&Feedback { frames: 10, resolved_frame: id(9), ..fb(10_000, 5_000, 0, 0) }, 100, 100);
            assert!(!r.tail_unresolved(101), "all there");
            // Frame 10 goes, and only part of it arrives.
            r.note_sent(1_000, 1_100);
            r.update(&Feedback { frames: 0, resolved_frame: id(9), ..fb(500, 5_000, 0, 0) }, 100, 200);
            let mut asked = Vec::new();
            for t in [300, 400, 500, 600] {
                quiet(&mut r, 9, t);
                if r.tail_unresolved(t + 1) {
                    asked.push(t);
                }
            }
            // The repair (frame 11) is lost too.
            r.note_sent(1_000, 1_100);
            r.update(&Feedback { frames: 0, resolved_frame: id(9), ..fb(0, 5_000, 0, 0) }, 100, 700);
            for t in [800, 900, 1_000] {
                quiet(&mut r, 9, t);
                if r.tail_unresolved(t + 1) {
                    asked.push(t);
                }
            }
            // The next one (12) arrives: the client has everything.
            r.note_sent(1_000, 1_100);
            r.update(&Feedback { frames: 1, frames_lost: 2, resolved_frame: id(12), ..fb(1_100, 5_000, 0, 0) }, 100, 1_100);
            for t in [1_200, 1_300, 1_400] {
                quiet(&mut r, 12, t);
                if r.tail_unresolved(t + 1) {
                    asked.push(t);
                }
            }
            (asked, r.take_tail_repairs())
        };
        assert_eq!(run(true, false), (vec![400, 900], 2));
        assert_eq!(run(false, false), (vec![], 0));
        assert_eq!(run(true, true), (vec![], 0));
    }

    /// Every keyframe's queue is cut for once (a mode switch's or a resize's,
    /// not only the stream's first), from a client that says which frame it
    /// has. Counted, when a later keyframe landed is a guess: every window.
    #[test]
    fn a_later_keyframes_queue_is_cut_for_once() {
        let run = |switches: Switches, exact: bool, lan: bool| {
            let id = |v: u32| exact.then_some(v);
            let link_kbps = if lan { 500_000 } else { 0 };
            let mut r = RateController::new(Limits { start_bps: 60_000_000, ..Limits::default() });
            r.set_switches(switches);
            r.set_lan(lan);
            for _ in 0..500 {
                r.note_sent(1_000, 1_100);
            }
            r.update(&Feedback { frames: 500, link_kbps, resolved_frame: id(499), ..fb(10_000, 5_000, 0, 0) }, 50, 50);
            r.take_cuts();
            // A mode switch's keyframe, in within 100 ms…
            r.note_keyframe(500, 200_000, 100);
            r.note_sent(200_000, 220_000);
            r.update(&Feedback { frames: 1, link_kbps, resolved_frame: id(500), ..fb(220_000, 5_000, 0, 0) }, 50, 200);
            // …and most of a second of its queue draining, the stream busy.
            let queue = if lan { 20_000 } else { 40_000 };
            for t in 1..=16u64 {
                r.note_sent(340_000, 375_000);
                let window = Feedback { frames: 1, link_kbps, resolved_frame: id(500 + t as u32), ..fb(375_000, 5_000 + queue, 0, 0) };
                r.update(&window, 50, 200 + t * 50);
            }
            let cuts = r.take_cuts();
            cuts[CUT_QUEUE] + cuts[CUT_SOFT]
        };
        let on = PLAIN;
        let off = Switches { key_queue_once: false, ..on };
        for lan in [false, true] {
            assert!(run(on, true, lan) <= 2, "lan={lan}: {}", run(on, true, lan));
            assert!(run(on, false, lan) > 4, "lan={lan}, counted: {}", run(on, false, lan));
            assert!(run(off, true, lan) > 4, "lan={lan}, switched off: {}", run(off, true, lan));
        }
    }

    /// Growth is per second, however often the client reports: the same 5 s
    /// of busy, clean feedback at 50 ms and at 100 ms windows end at about the
    /// same rate (per window, the 100 ms one grew half as fast).
    #[test]
    fn growth_does_not_depend_on_the_feedback_interval() {
        let run = |window_ms: u64| {
            let mut r = RateController::new(Limits { start_bps: 2_000_000, ..Limits::default() });
            let mut t = 0;
            while t < 5_000 {
                t += window_ms;
                let used = r.bitrate_bps() as u64 / 8 * window_ms / 1000;
                r.update(&Feedback { window_us: window_ms as u32 * 1000, ..fb(used, 5_000, 0, 0) }, window_ms, t);
            }
            r.bitrate_bps() as f64
        };
        let (at_50, at_100, at_250) = (run(50), run(100), run(250));
        assert!(at_50 > 4_000_000.0, "it grew: {at_50}");
        assert!((at_100 / at_50 - 1.0).abs() < 0.02, "50 ms: {at_50}, 100 ms: {at_100}");
        assert!((at_250 / at_50 - 1.0).abs() < 0.05, "50 ms: {at_50}, 250 ms: {at_250}");
    }

    #[test]
    fn a_clean_path_lowers_parity_for_big_non_key_frames() {
        let mut r = RateController::new(Limits::default());
        for t in 0..=(CLEAN_AFTER_MS / 50) {
            r.update(&fb(10_000, 5_000, 0, 0), 50, t * 50);
        }
        assert_eq!(r.parity_for(30_000, false), CLEAN_FEC);
        assert!(r.parity_for(30_000, true) >= 0.05, "keyframes keep theirs");
        r.set_switches(Switches { fec_floor: false, ..Switches::default() });
        assert!(r.parity_for(30_000, false) >= 0.05);
        r.set_switches(Switches::default());
        r.update(&fb(10_000, 5_000, 0, 1), 50, CLEAN_AFTER_MS + 100);
        assert!(r.parity_for(30_000, false) >= 0.05, "a loss brings it back");
    }

    /// What the parity costs a frame at 5% and at the clean floor, in
    /// packets (every block gets at least one parity shard).
    #[test]
    fn clean_path_parity_overhead() {
        use crate::video::{MAX_BLOCK_DATA, MAX_SHARD};
        let packets = |bytes: usize, fec: f32| {
            let shards = bytes.div_ceil(MAX_SHARD);
            let blocks = shards.div_ceil(MAX_BLOCK_DATA);
            let parity: usize = (0..blocks)
                .map(|b| {
                    let k = (shards - b * MAX_BLOCK_DATA).min(MAX_BLOCK_DATA);
                    ((k as f32 * fec).ceil() as usize).max(1)
                })
                .sum();
            (shards, parity)
        };
        for bytes in [8_000usize, 20_000, 40_000, 80_000, 150_000] {
            let (k, p5) = packets(bytes, 0.05);
            let (_, p2) = packets(bytes, CLEAN_FEC);
            println!("{:>6} B: {k:>3} data, parity {p5} at 5% ({:.1}%) vs {p2} at 2% ({:.1}%)", bytes, p5 as f64 * 100.0 / k as f64, p2 as f64 * 100.0 / k as f64);
            assert!(p2 <= p5);
        }
    }

    /// Warm started: lower, fast up while the path is clear, and an idle
    /// stream recovers only as far as the path has carried.
    #[test]
    fn a_warm_start_ramps_fast_and_rests_where_the_path_carried() {
        let mut r = RateController::new(Limits::default());
        r.warm_start(1_200_000);
        assert_eq!(r.bitrate_bps(), 1_200_000);
        // Idle: no recovery to 20 Mbps.
        for t in 0..400 {
            r.update(&fb(1_000, 5_500, 0, 0), 50, t * 50);
        }
        assert_eq!(r.bitrate_bps(), 1_200_000);
        // Busy on a clear path: past 10 Mbps within 2 s (1.02 a window
        // would take ~5 s).
        let mut t = 400;
        while r.bitrate_bps() < 10_000_000 {
            let used = r.bitrate_bps() as u64 / 8 / 20;
            r.update(&fb(used, 5_500, 0, 0), 50, t * 50);
            t += 1;
            assert!(t < 400 + 40, "{} after {} windows", r.bitrate_bps(), t - 400);
        }
        // Switched off (no warm start): the default start.
        assert_eq!(RateController::new(Limits::default()).bitrate_bps(), Limits::default().start_bps);
    }

    /// A slow memory doesn't hold the whole stream: 30 s in, an idle stream
    /// on a clear path recovers to the resting rate as a fresh one would.
    #[test]
    fn a_warm_start_retunes_after_30_s() {
        let mut r = plain(Limits::default());
        r.warm_start(600_000);
        let mut t = 0;
        while t * 50 < WARM_RETUNE_MS - 500 {
            r.update(&fb(1_000, 5_500, 0, 0), 50, t * 50);
            t += 1;
        }
        assert_eq!(r.bitrate_bps(), 600_000);
        while t * 50 < WARM_RETUNE_MS + 15_000 {
            r.update(&fb(1_000, 5_500, 0, 0), 50, t * 50);
            t += 1;
        }
        assert_eq!(r.bitrate_bps(), Limits::default().start_bps, "{}", r.bitrate_bps());
    }

    #[test]
    fn the_sustained_rate_is_what_busy_windows_held() {
        let mut r = RateController::new(Limits { start_bps: 2_000_000, ..Limits::default() });
        assert_eq!(r.sustained_bps(), None);
        let mut t = 0;
        // A 1.5 Mbps link: the stream uses its budget, queues past it.
        for _ in 0..600 {
            let used = r.bitrate_bps().min(1_500_000) as u64 / 8 / 20;
            // (Its first frames before any queue: the baseline.)
            let q = if r.bitrate_bps() > 1_500_000 && t > 2 { 40_000 } else { 0 };
            r.update(&late(used, 5_000 + q * 3 / 4, 5_000 + q), 50, t * 50);
            t += 1;
        }
        let s = r.sustained_bps().unwrap();
        assert!((1_000_000..=1_700_000).contains(&s), "{s}");
    }

    #[test]
    fn the_frame_rate_follows_the_bitrate() {
        let px = 2250 * 1590;
        // The rates chosen, a call every 100 ms, `bps(ms)` from `from_ms`
        // for `ms`; the rate at the end, and the times it changed.
        let drive = |f: &mut FrameRate, full: u32, from_ms: u64, ms: u64, bps: &dyn Fn(u64) -> u32| {
            let (mut last, mut changes) = (None, Vec::new());
            for t in (from_ms..from_ms + ms).step_by(100) {
                let fps = f.follow(bps(t), px, full, t);
                if last.is_some_and(|l| l != fps) {
                    changes.push((t - from_ms, fps));
                }
                last = Some(fps);
            }
            (last.unwrap(), changes)
        };
        let mut f = FrameRate::default();
        // 1 Mbps: 60 → 30 after a second, → 20 after another, no lower.
        let (fps, changes) = drive(&mut f, 60, 0, 10_000, &|_| 1_000_000);
        assert_eq!((fps, changes), (20, vec![(1_000, 30), (2_100, 20)]));
        // Between the marks: it stays (no flapping).
        assert_eq!(drive(&mut f, 60, 10_000, 10_000, &|t| if t % 2_000 < 1_000 { 1_700_000 } else { 2_600_000 }), (20, vec![]));
        // Up only once the rate has held.
        assert_eq!(drive(&mut f, 60, 20_000, 10_000, &|_| 20_000_000), (60, vec![(3_000, 30), (6_100, 60)]));
        // A short dip doesn't step down.
        assert_eq!(drive(&mut f, 60, 30_000, 5_000, &|t| if t % 1_000 < 800 { 1_000_000 } else { 20_000_000 }), (60, vec![]));
        // 120 fps steps 120 → 60 → 40 → 30 → 20; a 30 fps stream stays.
        let mut g = FrameRate::default();
        assert_eq!(drive(&mut g, 120, 0, 10_000, &|_| 500_000).0, 20);
        assert_eq!(drive(&mut FrameRate::default(), 30, 0, 10_000, &|_| 500_000).0, 30);
        // Office mode goes on to 15 and 10 (at 0.5 Mbps), back up as it rises.
        let mut o = FrameRate::default();
        let office = |o: &mut FrameRate, from_ms: u64, bps: u32| {
            (from_ms..from_ms + 15_000).step_by(100).map(|t| o.follow_office(bps, px, 60, t)).last().unwrap()
        };
        assert_eq!(office(&mut o, 0, 500_000), 10);
        assert_eq!(office(&mut o, 15_000, 20_000_000), 60);
        assert_eq!(office(&mut FrameRate::default(), 0, 1_000_000), 15);
        // A LAN's rates never step down.
        assert_eq!(drive(&mut FrameRate::default(), 60, 0, 10_000, &|_| 15_000_000), (60, vec![]));
    }

    // ---- The tablet's relay, simulated ------------------------------------

    /// The host's behaviour: switches, the frame rate following the bitrate,
    /// and a remembered rate to warm start from.
    #[derive(Clone, Copy)]
    struct Setup {
        switches: Switches,
        fps_follow: bool,
        warm_bps: Option<u32>,
        /// A keyframe this often (a decoder reset, a loss no reference can
        /// repair).
        key_every_ms: Option<u64>,
        /// An office screen: little changes except while this says (a
        /// scroll); `None`, every frame uses its budget.
        active: Option<fn(u64) -> bool>,
        /// Both ends on a LAN's Wi-Fi instead of the relay: 2 ms each way,
        /// and the radios' delay bumps, whatever is sent. `lan` is what the
        /// host was told ([`RateController::set_lan`]).
        wifi: bool,
        lan: bool,
        /// (Without them: a wired LAN.)
        bumps: bool,
        /// The host's radio as it times a probe: the first packet goes
        /// alone, the rest in aggregates after a channel access each (see
        /// [`wifi_train_us`]); without, a probe's spread is its bytes at
        /// the link's rate.
        airtime: bool,
        /// The client naps 1-2 ms after each receive (office mode) — through
        /// a probe, unless it times trains ([`Switches::probe_train`]).
        nap: bool,
        /// The radio drops what would wait longer than this (µs) in its
        /// queue (a lost frame); `None`: it queues and never drops.
        buffer_us: Option<u64>,
        /// The client's radio in power save (a laptop on battery), dozing
        /// through one wake interval in this many: see [`doze_hold`]…
        doze: Option<u64>,
        /// …waking every this many beacons (its listen interval).
        listen: u64,
        /// Picks the radio's bumps and dozes (0: as ever).
        seed: u64,
        /// The frame rate follows the bitrate as office mode's does (down to
        /// 10 fps; see [`FrameRate::follow_office`]).
        office: bool,
        /// The path loses and holds up frames whatever is sent (see [`Noise`]).
        noise: Option<Noise>,
    }

    /// A path across the internet with Wi-Fi at an end, as measured from the
    /// host to a laptop over Tailscale's direct route (echoes every 20 ms for
    /// a minute: round trips of 67 ms at best, 81 at p90, 161 at p99; over
    /// 30 ms late 0.8 times a second, one time in ten for 260 ms or more),
    /// and as the host's log counted that client's lost frames (0.2-0.8 a
    /// second, the same at 0.3 Mbit/s as at 4). None of it is the stream's.
    #[derive(Clone, Copy)]
    struct Noise {
        /// Fades a second: every frame sent within one (µs long) is lost,
        /// parity and all.
        fades_per_s: f64,
        fade_us: u64,
        /// Holds a second: the path lets nothing through for 30-170 ms, then
        /// all of it at once.
        holds_per_s: f64,
        /// Stretches a minute of 30-100 ms more delay for 200-600 ms.
        plateaus_per_min: f64,
    }

    impl Noise {
        const WAN_WIFI: Noise = Noise { fades_per_s: 0.5, fade_us: 40_000, holds_per_s: 0.7, plateaus_per_min: 5.0 };

        /// Its events over `secs`, in order: fades and holds (from, to), and
        /// plateaus (from, to, the delay more).
        #[allow(clippy::type_complexity)]
        fn schedule(&self, secs: u64, seed: u64) -> (Vec<(u64, u64)>, Vec<(u64, u64)>, Vec<(u64, u64, u64)>) {
            let end = secs * 1_000_000;
            let times = |per_s: f64, salt: u64| {
                let mut out = Vec::new();
                if per_s <= 0.0 {
                    return out;
                }
                let (mut at, mut i) = (0.0f64, 0u64);
                loop {
                    // (Exponential gaps.)
                    let u = (draw(i, salt + seed * 131) % 1_000_000) as f64 / 1e6;
                    at += -(1.0 - u).ln() / per_s * 1e6;
                    i += 1;
                    if at >= end as f64 {
                        return out;
                    }
                    out.push((at as u64, i));
                }
            };
            let fades = times(self.fades_per_s, 11).into_iter().map(|(a, _)| (a, a + self.fade_us)).collect();
            let holds = times(self.holds_per_s, 13).into_iter().map(|(a, i)| (a, a + 30_000 + draw(i, 17 + seed) % 140_000)).collect();
            let plateaus = times(self.plateaus_per_min / 60.0, 19)
                .into_iter()
                .map(|(a, i)| (a, a + 200_000 + draw(i, 23 + seed) % 400_000, 30_000 + draw(i, 29 + seed) % 70_000))
                .collect();
            (fades, holds, plateaus)
        }
    }

    impl Setup {
        /// Before these items: only the standing-queue rule.
        fn before() -> Self {
            Self {
                switches: Switches {
                    standing_queue: true,
                    drain: false,
                    one_keyframe: false,
                    fec_floor: false,
                    key_probe: false,
                    gap_cut: false,
                    slow_pace: false,
                    grow_cap: false,
                    soft_slow: false,
                    probe_train: false,
                    pause_hold: false,
                    held_burst: false,
                    own_queue: false,
                    lone_frame: false,
                    repair_fec: false,
                    interleave: false,
                    probe_idle: false,
                    lan_floor: false,
                    link_memory: false,
                    exact_ack: false,
                    tail_repair: false,
                    key_queue_once: false,
                    noisy_path: false,
                    one_repair: false,
                    brink: false,
                    stall_stays: false,
                    trendline: false,
                    burst_fec: false,
                },
                fps_follow: false,
                warm_bps: None,
                key_every_ms: None,
                active: None,
                wifi: false,
                lan: false,
                bumps: true,
                airtime: false,
                nap: false,
                buffer_us: None,
                doze: None,
                listen: 1,
                seed: 0,
                office: false,
                noise: None,
            }
        }

        fn after() -> Self {
            Self {
                switches: Switches::default(),
                fps_follow: true,
                warm_bps: None,
                key_every_ms: None,
                active: None,
                wifi: false,
                lan: false,
                bumps: true,
                airtime: false,
                nap: false,
                buffer_us: None,
                doze: None,
                listen: 1,
                seed: 0,
                office: false,
                noise: None,
            }
        }
    }

    #[derive(Default)]
    struct Run {
        keyframes: u32,
        first_picture_ms: Option<u64>,
        /// Every picture shown: (when, ms; capture to arrival, ms; bytes).
        shown: Vec<(u64, f64, usize)>,
        /// Every audio packet: (when sent, ms; its one-way delay, ms).
        audio: Vec<(u64, f64)>,
        /// The target each second (bits per second).
        targets: Vec<u32>,
        /// Each second: when (ms), the target and the link the controller
        /// saw (bits per second).
        per_s: Vec<(u64, u32, u32)>,
        /// Frames the radio dropped, and when (ms).
        lost: u32,
        lost_at: Vec<u64>,
        /// The controller's cuts, by reason ([`CUT_NAMES`]), and when (ms).
        cuts: [u32; CUT_NAMES.len()],
        cut_at: Vec<u64>,
        /// Probe trains' padding sent (bytes).
        pad: u64,
    }

    impl Run {
        fn window(&self, from_ms: u64, to_ms: u64) -> Vec<&(u64, f64, usize)> {
            self.shown.iter().filter(|s| s.0 >= from_ms && s.0 < to_ms).collect()
        }

        /// Mean and 95th percentile latency (ms), frames a second, and
        /// bytes a frame between two times.
        fn stats(&self, from_ms: u64, to_ms: u64) -> (f64, f64, f64, f64) {
            let w = self.window(from_ms, to_ms);
            if w.is_empty() {
                return (f64::NAN, f64::NAN, 0.0, 0.0);
            }
            let mut lat: Vec<f64> = w.iter().map(|s| s.1).collect();
            lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let mean = lat.iter().sum::<f64>() / lat.len() as f64;
            let p95 = lat[(lat.len() * 95 / 100).min(lat.len() - 1)];
            let fps = w.len() as f64 * 1000.0 / (to_ms - from_ms) as f64;
            let bytes = w.iter().map(|s| s.2 as f64).sum::<f64>() / w.len() as f64;
            (mean, p95, fps, bytes)
        }

        /// The first time from `from_ms` after which every picture arrived
        /// within `ms`.
        fn settled(&self, from_ms: u64, ms: f64) -> Option<u64> {
            let last_bad = self.shown.iter().filter(|s| s.0 >= from_ms && s.1 > ms).map(|s| s.0).max();
            Some(last_bad.unwrap_or(from_ms))
        }

        fn print(&self, name: &str, phases: &[(u64, u64)]) {
            print!("{name:<28} keyframes {:>3}  first picture {:>5} ms", self.keyframes, self.first_picture_ms.map_or(-1, |t| t as i64));
            for &(a, b) in phases {
                let (mean, p95, fps, bytes) = self.stats(a, b);
                print!(
                    "  | {}-{} s: video {mean:>5.0} / p95 {p95:>5.0} ms, {fps:>4.1} fps, {:>5.1} KB/frame, audio p95 {:>5.0} ms",
                    a / 1000,
                    b / 1000,
                    bytes / 1000.0,
                    self.audio_p95(a, b)
                );
            }
            println!();
        }

        fn audio_p95(&self, from_ms: u64, to_ms: u64) -> f64 {
            let mut d: Vec<f64> = self.audio.iter().filter(|a| a.0 >= from_ms && a.0 < to_ms).map(|a| a.1).collect();
            d.sort_by(|a, b| a.partial_cmp(b).unwrap());
            d.get(d.len() * 95 / 100).copied().unwrap_or(f64::NAN)
        }
    }

    /// The tablet's stream: 2250x1590 at 60 fps.
    const SIM_PIXELS: u64 = 2250 * 1590;
    const SIM_FPS: u32 = 60;
    /// One way, either direction (an RTT of 80 ms through Chicago).
    const SIM_ONE_WAY_US: u64 = 40_000;
    const SIM_LAN_ONE_WAY_US: u64 = 2_000;

    /// A Wi-Fi radio's extra delay for a frame sent at `t` (µs), not caused
    /// by the stream: one frame in ten 10-50 ms, one in fifty 50-90 (the
    /// Razer and the desktop's LAN: RTT p50 6 ms, p95 18, p99 53).
    fn wifi_bump(t: u64) -> u64 {
        let h = t.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        match h % 100 {
            0..=1 => 50_000 + h % 40_000,
            2..=11 => 10_000 + h % 40_000,
            _ => 0,
        }
    }

    /// A pseudo-random draw for `t` and `salt`.
    fn draw(t: u64, salt: u64) -> u64 {
        (t ^ salt.wrapping_mul(0xD6E8_FEB8_6659_FD93)).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32
    }

    /// How long a probe of `packets` packets of `size` bytes takes from its
    /// first packet's arrival to its last, sent at `t` from a laptop's radio
    /// carrying `capacity` (bits per second of goodput). An idle radio
    /// sends what it's handed a packet a channel access (a shallow queue
    /// isn't aggregated); once [`WIFI_HEAD`] packets in, the backlog goes in
    /// aggregates of up to 64. An access takes 0.1-0.4 ms two times in
    /// three, 0.4-2 ms most of the rest, 2-10 ms one time in fifteen
    /// (neighbours, Bluetooth on the same chip, power save). Fitted to the
    /// host's log: 8-packet probes of 2-4 KB read 1-6 Mbit/s, 40-120 KB
    /// game frames 93-384 on a ~300 Mbit/s uplink.
    fn wifi_train_us(t: u64, packets: usize, size: usize, capacity: f64) -> u64 {
        // (Airtime at the PHY rate: goodput is ~60% of it.)
        let air = |n: usize| 60.0 + (n * size) as f64 * 8e6 / (capacity / 0.6);
        let mut spread = 0.0;
        let (mut left, mut i) = (packets.saturating_sub(1), 1u64);
        while left > 0 {
            let h = draw(t, i);
            let access = match h % 20 {
                0..=13 => 60 + h % 190,
                14..=18 => 250 + h % 1_250,
                _ => 1_500 + h % 6_500,
            };
            let n = if (i as usize) < WIFI_HEAD { 1 } else { left.min(64) };
            spread += access as f64 + air(n);
            (left, i) = (left - n, i + 1);
        }
        spread as u64
    }

    /// See [`wifi_train_us`].
    const WIFI_HEAD: usize = 4;

    /// A beacon interval (µs): 100 TU.
    const BEACON_US: u64 = 102_400;
    /// A radio in power save dozes after this long with nothing received (µs).
    const DOZE_IDLE_US: u64 = 40_000;

    /// When a frame reaching the access point at `first` (µs) reaches a
    /// client whose radio is in power save, last woken by a frame at
    /// `last_rx`: a dozing radio's traffic waits at the access point for the
    /// next beacon, and comes in a burst. It dozes once nothing came for
    /// [`DOZE_IDLE_US`] (a stream under ~25 fps, every frame), and through one
    /// beacon interval in `every` anyway (a laptop on battery: Windows' power
    /// saving on the Razer, whatever is sent). So a frame waits 0-100 ms now
    /// and then, the fastest of a window's frames comes promptly (the last
    /// one before the beacon), and the link carries all of it at once.
    fn doze_hold(first: u64, last_rx: u64, every: u64, listen: u64, seed: u64) -> u64 {
        let wake = BEACON_US * listen;
        let k = first / wake;
        let dozing = draw(k, 7 + seed) % every == 0 || first >= last_rx + DOZE_IDLE_US;
        if dozing { (k + 1) * wake } else { first }
    }

    /// A keyframe's size at a bitrate: the log's 240-380 KB at 20 Mbps, down
    /// to a floor (even the coarsest keyframe of a whole screen is tens of KB).
    fn sim_keyframe_bytes(bps: u32) -> usize {
        ((bps as f64 * 0.12 / 8.0) as usize).clamp(40_000, 300_000)
    }

    /// A relay that queues and never drops (Tailscale's DERP over TCP)
    /// carrying `capacity(ms)` bits per second; the host's loop (capture at
    /// 60 Hz, the controller's rate, drain mode, the frame rate) on one end,
    /// the client (a keyframe request every 100 ms until one decodes,
    /// feedback every 50 ms) on the other.
    fn simulate(setup: Setup, secs: u64, capacity: impl Fn(u64) -> f64) -> Run {
        use std::collections::VecDeque;
        let mut r = RateController::new(Limits::default());
        r.set_switches(setup.switches);
        r.set_lan(setup.lan);
        let one_way = if setup.wifi { SIM_LAN_ONE_WAY_US } else { SIM_ONE_WAY_US };
        // (A radio delivers in order: a bumped frame holds up the next.)
        let mut last_arrival = 0u64;
        if let Some(w) = setup.warm_bps {
            r.warm_start(w);
        }
        let mut fr = FrameRate::default();
        let mut run = Run::default();
        // The relay: busy until, and what's on it (arrival, capture, bytes, keyframe).
        let mut free_at = 0u64;
        // The host's pacer: each frame's time leaving it.
        let mut pacing: VecDeque<(u64, u64, usize)> = VecDeque::new();
        let mut wire: VecDeque<(u64, u64, usize, bool, u64, Option<u32>)> = VecDeque::new();
        // Frames the radio dropped: when the client gives up on each.
        let mut lost: VecDeque<u64> = VecDeque::new();
        // Each frame's first and last byte's arrival, and its size.
        let mut arriving: VecDeque<(u64, u64, usize)> = VecDeque::new();
        let mut requests: VecDeque<u64> = VecDeque::new();
        let mut feedback: VecDeque<(u64, Feedback)> = VecDeque::new();
        let (mut want_key, mut frame_id, mut last_encoded) = (true, 0u32, None::<u64>);
        let mut next_capture = 0u64;
        let (mut awaiting, mut last_request) = (true, None::<u64>);
        let (mut win, mut delay_sum, mut window_start) = (Feedback::default(), 0i64, 0u64);
        let mut floor = crate::video::DelayFloor::default();
        let (fades, holds, plateaus) = setup.noise.map(|n| n.schedule(secs, setup.seed)).unwrap_or_default();
        let (mut fade_i, mut hold_i, mut plateau_i) = (0, 0, 0);
        for t in (0..secs * 1_000_000).step_by(1_000) {
            let now_ms = t / 1000;
            if t % 1_000_000 == 0 {
                run.per_s.push((now_ms, r.bitrate_bps(), r.link_bps().unwrap_or(0)));
            }
            while requests.front().is_some_and(|&a| a <= t) {
                requests.pop_front();
                if !r.collapse_keyframe_request(now_ms) {
                    want_key = true;
                }
            }
            while feedback.front().is_some_and(|(a, _)| *a <= t) {
                let (_, f) = feedback.pop_front().unwrap();
                let before: u32 = r.cuts.iter().sum();
                r.update(&f, 50, now_ms);
                if r.cuts.iter().sum::<u32>() > before {
                    run.cut_at.push(now_ms);
                }
            }
            if setup.key_every_ms.is_some_and(|e| now_ms > 0 && now_ms % e == 0 && t % 1000 == 0) {
                want_key = true;
            }
            if t >= next_capture {
                next_capture += 1_000_000 / SIM_FPS as u64;
                let bps = r.bitrate_bps();
                if t % 1_000_000 == 0 {
                    run.targets.push(bps);
                }
                if std::env::var_os("SIM_TRACE").is_some() && t % 1_000_000 < 16_667 {
                    println!("  {:>3} s: {:>6} kbps, drain {:?}, queue {} ms, link {:?}", t / 1_000_000, bps / 1000, r.drain_fps(now_ms), r.queue_min_us / 1000, r.link_bps().map(|l| l / 1000));
                    let c = r.cuts;
                    if c.iter().any(|&n| n > 0) {
                        println!("        cuts so far: {:?}", CUT_NAMES.iter().zip(c).filter(|p| p.1 > 0).collect::<Vec<_>>());
                    }
                }
                let fps = match (setup.fps_follow, setup.office) {
                    (false, _) => SIM_FPS,
                    (true, false) => fr.follow(bps, SIM_PIXELS, SIM_FPS, now_ms),
                    (true, true) => fr.follow_office(bps, SIM_PIXELS, SIM_FPS, now_ms),
                };
                let mut interval = 1_000_000 / fps as u64;
                if let Some(d) = r.drain_fps(now_ms) {
                    interval = interval.max(1_000_000 / d as u64);
                }
                // (The host's credit tolerates a little capture jitter.)
                if want_key || last_encoded.is_none_or(|l| t + 2_000 >= l + interval) {
                    // The encoder's budget a frame: its rate over the frames
                    // it gets (the host scales its bitrate by the skipped ones).
                    let (bytes, key) = if want_key {
                        (sim_keyframe_bytes(bps), true)
                    } else {
                        let budget = (bps as u64 / 8 / fps as u64) as usize;
                        // (A cursor blink, a clock: a KB or so.)
                        (if setup.active.is_some_and(|a| !a(now_ms)) { budget.min(1_200) } else { budget }, false)
                    };
                    (want_key, last_encoded) = (false, Some(t));
                    if key {
                        r.note_keyframe(frame_id, bytes, now_ms);
                        run.keyframes += 1;
                    }
                    let on_wire = (bytes as f32 * (1.0 + r.parity_for(bytes, key))) as usize + 26 * bytes.div_ceil(1150);
                    r.note_sent(bytes, on_wire);
                    // The host's pacer (2.5x the target, or the cap), then the relay.
                    // (A frame still being paced goes at once when the next
                    // one comes, as in the host's sender — except under the
                    // cap, where the next one waits its turn.)
                    let probe = r.probe_due(bytes, now_ms);
                    let train = probe && r.switches.probe_train;
                    let pad = if train { crate::video::probe_padding(bytes, r.parity_for(bytes, key)) } else { 0 };
                    r.note_probe_padding(pad);
                    run.pad += pad as u64;
                    let on_wire = on_wire + pad;
                    let cap = r.pace_cap_bps().filter(|_| !probe);
                    let pace = if probe { f64::INFINITY } else { cap.map_or(bps as f64 * 2.5, |c| c as f64) };
                    let mut host_start = t;
                    if let Some(p) = pacing.back_mut() {
                        if cap.is_some() {
                            host_start = host_start.max(p.1);
                        } else {
                            p.1 = p.1.min(t);
                        }
                    }
                    let pacer_free = host_start + (on_wire as f64 * 8e6 / pace) as u64;
                    pacing.push_back((host_start, pacer_free, on_wire));
                    // The path's own trouble: a hold keeps everything back
                    // until it ends, a fade takes the frame.
                    while holds.get(hold_i).is_some_and(|h| h.1 <= host_start) {
                        hold_i += 1;
                    }
                    if let Some(h) = holds.get(hold_i).filter(|h| h.0 <= host_start) {
                        free_at = free_at.max(h.1);
                    }
                    while fades.get(fade_i).is_some_and(|f| f.1 <= host_start) {
                        fade_i += 1;
                    }
                    let faded = fades.get(fade_i).is_some_and(|f| f.0 <= host_start);
                    while plateaus.get(plateau_i).is_some_and(|p| p.1 <= host_start) {
                        plateau_i += 1;
                    }
                    let plateau = plateaus.get(plateau_i).filter(|p| p.0 <= host_start).map_or(0, |p| p.2);
                    let start = free_at.max(host_start);
                    // (The radio's queue full: the frame's gone.)
                    let dropped = faded || setup.buffer_us.is_some_and(|b| start.saturating_sub(host_start) > b);
                    if dropped {
                        run.lost += 1;
                        run.lost_at.push(now_ms);
                        lost.push_back(t + one_way);
                    } else {
                    free_at = (start + (on_wire as f64 * 8e6 / capacity(now_ms)) as u64).max(pacer_free);
                    let bump = plateau + if setup.wifi && setup.bumps { wifi_bump(t.wrapping_add(setup.seed * 7_919)) } else { 0 };
                    // (A dozing radio's frames wait from when they reach the
                    // access point; at the beacon all that's waiting comes.)
                    let ap = start + one_way + bump;
                    let held = setup.doze.map_or(0, |every| doze_hold(ap, last_arrival, every, setup.listen, setup.seed) - ap);
                    let first = (ap + held).max(last_arrival);
                    let arrive = (free_at + one_way + bump + held).max(first);
                    last_arrival = arrive;
                    // How the client times it (kbit/s): an older host's probe
                    // in 8 packets at least, a train in full ones; their bytes
                    // after the first over the first's arrival to the last's.
                    let timed = probe.then(|| {
                        let (packets, spread) = if !setup.airtime {
                            (on_wire.div_ceil(1172).max(8), arrive - first)
                        } else {
                            let packets = if train { on_wire.div_ceil(1172).max(crate::video::PROBE_TRAIN_PACKETS) } else { on_wire.div_ceil(1172).max(8) };
                            (packets, wifi_train_us(t, packets, on_wire / packets, capacity(now_ms)))
                        };
                        let nap = if setup.nap && !train { 1_100 + draw(t, 99) % 1_100 } else { 0 };
                        let bytes = if setup.airtime { on_wire * (packets - 1) / packets } else { on_wire };
                        (bytes as u64 * 8 * 1000 / spread.max(nap).max(150).max(packets as u64 * 8)) as u32
                    });
                    wire.push_back((arrive, t, on_wire, key, first, timed));
                    arriving.push_back((first, arrive, on_wire));
                    }
                    frame_id += 1;
                }
            }
            while lost.front().is_some_and(|&a| a <= t) {
                lost.pop_front();
                win.frames_lost += 1;
            }
            while wire.front().is_some_and(|w| w.0 <= t) {
                let (arrive, capture, bytes, key, first, probe) = wire.pop_front().unwrap();
                // (Feedback times a frame's first packet, as the clients do.)
                let delay = (first - capture) as i64;
                if win.frames == 0 || delay < win.delay_min_us {
                    win.delay_min_us = delay;
                }
                delay_sum += delay;
                win.frames += 1;
                win.shards += bytes.div_ceil(1176) as u32;
                // (Timed as the clients do: first packet to last — a probe goes in
                // enough packets for that, however small.)
                if let Some(kbps) = probe.filter(|_| floor.prompt(delay, first)) {
                    win.link_kbps = win.link_kbps.max(kbps);
                }
                if key {
                    awaiting = false;
                    run.first_picture_ms.get_or_insert(now_ms);
                }
                if !awaiting {
                    run.shown.push((now_ms, (arrive - capture) as f64 / 1000.0, bytes));
                }
            }
            // An audio packet every 20 ms (it skips the video pacer): it waits
            // out the video already in the relay.
            if t % 20_000 == 0 {
                while pacing.front().is_some_and(|p| p.1 <= t) {
                    pacing.pop_front();
                }
                let in_host: f64 =
                    pacing.iter().map(|&(a, b, n)| n as f64 * b.saturating_sub(t.max(a)) as f64 / (b - a).max(1) as f64).sum();
                let queued_us = free_at.saturating_sub(t) as f64 - in_host * 8e6 / capacity(now_ms);
                run.audio.push((now_ms, (one_way as f64 + queued_us.max(0.0)) / 1000.0));
            }
            if awaiting && last_request.is_none_or(|l| t >= l + 100_000) {
                last_request = Some(t);
                requests.push_back(t + one_way);
            }
            if t >= window_start + 50_000 {
                // The bytes that arrived in the window (packets arrive all
                // along a frame's time on the link, not at its end).
                let mut bytes = 0.0;
                for &(a, b, n) in &arriving {
                    let overlap = b.min(t).saturating_sub(a.max(window_start));
                    bytes += n as f64 * overlap as f64 / (b - a).max(1) as f64;
                }
                while arriving.front().is_some_and(|f| f.1 <= t) {
                    arriving.pop_front();
                }
                win.bytes = bytes as u64;
                if win.frames > 0 {
                    win.delay_avg_us = delay_sum / win.frames as i64;
                }
                win.window_us = 50_000;
                feedback.push_back((t + one_way, win));
                (win, delay_sum, window_start) = (Feedback::default(), 0, t);
            }
        }
        run.cuts = r.cuts;
        run
    }

    /// Two laptops on one LAN's Wi-Fi (600 Mbit/s, the radios' delay bumps
    /// whatever is sent), the picture moving all the time. The delay bumps
    /// used to cut it toward the floor; measured, the link shows they aren't
    /// the stream's own.
    #[test]
    fn lan_wifi_jitter_is_not_congestion() {
        let link = |_| 600_000_000.0;
        let phases = [(0, 10_000), (10_000, 30_000)];
        let wifi = Setup { wifi: true, ..Setup::after() };
        // (As any path the host has no link reading for was taken, before
        // `noisypath`.)
        let unmeasured = simulate(Setup { switches: PLAIN, ..wifi }, 30, link);
        let measured = simulate(Setup { lan: true, ..wifi }, 30, link);
        let median = |r: &Run| {
            let mut t = r.targets[10..].to_vec();
            t.sort();
            t[t.len() / 2]
        };
        unmeasured.print("wifi lan, link unmeasured", &phases);
        measured.print("wifi lan, link measured", &phases);
        println!("median target 10-30 s: {} kbps unmeasured, {} measured", median(&unmeasured) / 1000, median(&measured) / 1000);
        assert!(median(&measured) >= Limits::default().start_bps, "{}", median(&measured));
        assert!(median(&measured) > median(&unmeasured) * 2);
        // (And no queue of its own for it: pictures as prompt as before.)
        assert!(measured.stats(10_000, 30_000).1 <= unmeasured.stats(10_000, 30_000).1 + 5.0);
    }

    /// An office screen on the LAN's Wi-Fi, warm-started from a bad stream's
    /// 700 kbps (the host's log): small frames, so nothing used to probe
    /// with, and every radio bump read as the stream's queue held it there.
    #[test]
    fn a_slow_lan_stream_still_finds_the_link() {
        let link = |_| 600_000_000.0;
        let scroll: fn(u64) -> bool = |ms| ms % 5_000 < 1_000;
        let office = Setup { wifi: true, lan: true, warm_bps: Some(700_000), active: Some(scroll), ..Setup::after() };
        let r = simulate(office, 30, link);
        r.print("office on lan wifi, warm at 700 kbps", &[(0, 10_000), (10_000, 30_000)]);
        let mut t = r.targets[10..].to_vec();
        t.sort();
        println!("median target 10-30 s: {} kbps", t[t.len() / 2] / 1000);
        assert!(t[t.len() / 2] >= 10_000_000, "{}", t[t.len() / 2]);
    }

    /// The same LAN, then something else takes the Wi-Fi (20 Mbit/s left for
    /// 10 s): the measured link mustn't keep the stream from backing off.
    #[test]
    fn lan_congestion_still_backs_off() {
        let link = |ms: u64| if (10_000..20_000).contains(&ms) { 20_000_000.0 } else { 600_000_000.0 };
        let phases = [(10_000, 20_000), (20_000, 30_000)];
        let wifi = Setup { wifi: true, switches: PLAIN, ..Setup::after() };
        let unmeasured = simulate(wifi, 30, link);
        // (The controller where it gets going: a wired LAN, no bumps.)
        let wired = simulate(Setup { bumps: false, ..wifi }, 30, link);
        let measured = simulate(Setup { lan: true, ..wifi }, 30, link);
        unmeasured.print("congested lan, unmeasured", &phases);
        wired.print("congested wired, unmeasured", &phases);
        measured.print("congested lan, measured", &phases);
        let settle = |r: &Run| r.settled(10_000, 150.0).unwrap().saturating_sub(10_000);
        println!("pictures late by >150 ms until {} ms (wired), {} (measured)", settle(&wired), settle(&measured));
        assert!(settle(&measured) <= settle(&wired) + 500, "{} vs {}", settle(&measured), settle(&wired));
        assert!(measured.stats(10_000, 20_000).1 <= wired.stats(10_000, 20_000).1 * 1.25);
    }

    /// The first connection over the relay (1 Mbps, nothing remembered),
    /// then the next one warm started.
    #[test]
    fn relay_cold_and_warm_start() {
        let link = |_| 1_000_000.0;
        let phases = [(0, 10_000), (10_000, 30_000)];
        let before = simulate(Setup::before(), 30, link);
        let after = simulate(Setup::after(), 30, link);
        let no_probe = simulate(Setup { switches: Switches { key_probe: false, ..Switches::default() }, ..Setup::after() }, 30, link);
        let only_onekey = simulate(Setup { switches: Switches { one_keyframe: true, ..Setup::before().switches }, ..Setup::before() }, 30, link);
        let warm = simulate(Setup { warm_bps: Some(1_200_000), ..Setup::after() }, 30, link);
        before.print("before", &phases);
        only_onekey.print("before + onekey", &phases);
        no_probe.print("after, cold, keyprobe off", &phases);
        after.print("after, cold", &phases);
        warm.print("after, warm (1.0 remembered)", &phases);
        assert!(after.keyframes < before.keyframes, "{} vs {}", after.keyframes, before.keyframes);
        assert!(after.stats(10_000, 30_000).1 < before.stats(10_000, 30_000).1);
        assert!(warm.first_picture_ms.unwrap() < after.first_picture_ms.unwrap());
        assert!(warm.stats(0, 10_000).1 < after.stats(0, 10_000).1);
    }

    /// A steady 1.2 Mbps relay, a keyframe every 4 s: what each keyframe's
    /// burst costs the audio queued behind it.
    #[test]
    fn relay_keyframes_and_audio() {
        let link = |_| 1_200_000.0;
        let phases = [(10_000, 40_000)];
        let base = Setup { warm_bps: Some(1_200_000), key_every_ms: Some(4_000), ..Setup::after() };
        let fast = simulate(base, 40, link);
        let slow = simulate(Setup { switches: Switches { slow_pace: true, ..Switches::default() }, ..base }, 40, link);
        fast.print("keyframes, slowpace off", &phases);
        slow.print("keyframes, slowpace on", &phases);
        assert!(slow.audio_p95(10_000, 40_000) < fast.audio_p95(10_000, 40_000));
    }

    /// Streaming at 6 Mbps, then the relay drops to 0.8 for 30 s and comes
    /// back. Drain mode's part: the same with only it switched off.
    #[test]
    fn relay_capacity_drop() {
        let link = |ms: u64| if (20_000..50_000).contains(&ms) { 800_000.0 } else { 6_000_000.0 };
        let phases = [(20_000, 30_000), (30_000, 50_000), (50_000, 60_000)];
        let before = simulate(Setup::before(), 60, link);
        let without = |s: Switches| simulate(Setup { switches: s, ..Setup::after() }, 60, link);
        let no_drain = without(Switches { drain: false, ..Switches::default() });
        let no_gap = without(Switches { gap_cut: false, ..Switches::default() });
        let slow = without(Switches { slow_pace: true, ..Switches::default() });
        let after = simulate(Setup::after(), 60, link);
        let plain = without(PLAIN);
        before.print("before", &phases);
        plain.print("after, noisypath off", &phases);
        no_drain.print("after, drain off", &phases);
        no_gap.print("after, gapcut off", &phases);
        slow.print("after, slowpace on", &phases);
        after.print("after", &phases);
        let settle = |r: &Run| r.settled(20_000, 250.0).unwrap().saturating_sub(20_000);
        println!(
            "pictures late by >250 ms until {} ms after the drop (before), {} (drain off), {} (after)",
            settle(&before),
            settle(&no_drain),
            settle(&after)
        );
        assert!(settle(&after) < settle(&no_drain));
        // (A rate that uses the 6 Mbit/s has more on its way when they go:
        // the stall's rule keeps that to what a round trip takes to show —
        // see `a_link_gone_to_a_fraction`.)
        assert!(settle(&after) <= 4_000, "{}", settle(&after));
        assert!(after.stats(20_000, 30_000).1 < no_drain.stats(20_000, 30_000).1);
        assert!(after.stats(20_000, 30_000).1 < no_gap.stats(20_000, 30_000).1);
        assert!(after.stats(20_000, 30_000).1 < before.stats(20_000, 30_000).1);
    }

    /// A relay's jitter (20 ms over the baseline, busy, nothing standing)
    /// doesn't ratchet a slow stream down; switched off, it does.
    #[test]
    fn relay_jitter_does_not_ratchet_a_slow_stream() {
        let run = |switches: Switches| {
            let mut r = RateController::new(Limits::default());
            r.set_switches(switches);
            r.warm_start(1_000_000);
            for t in 0..20 {
                r.update(&fb(3_000, 5_500, 0, 0), 50, t * 50);
            }
            for t in 20..220 {
                let d = if t % 2 == 0 { 25_500 } else { 5_500 };
                let f = Feedback { delay_min_us: 5_000, ..fb(6_000, d, 0, 0) };
                r.update(&f, 50, t * 50);
            }
            r.bitrate_bps()
        };
        let (on, off) = (run(PLAIN), run(Switches { soft_slow: false, ..PLAIN }));
        assert!(on >= 1_000_000, "{on}");
        assert!(off < 800_000, "{off}");
        // (Off the host's network a queue has to stay to count, at any rate.)
        let noisy = run(Switches { soft_slow: false, ..Switches::default() });
        assert!(noisy >= 1_000_000, "{noisy}");
    }

    /// An office screen on the 1 Mbps relay: idle but for a 3 s scroll at
    /// 25 and at 50 s, cold and warm started.
    #[test]
    fn relay_idle_then_scroll() {
        let link = |_| 1_000_000.0;
        let scroll: fn(u64) -> bool = |ms| (25_000..28_000).contains(&ms) || (50_000..53_000).contains(&ms);
        let phases = [(25_000, 30_000), (50_000, 55_000)];
        // (The rules every path had: `noisypath` holds an idle stream to
        // what the path has carried too, with or without it.)
        let office = Setup { active: Some(scroll), switches: PLAIN, ..Setup::after() };
        let off = Switches { grow_cap: false, ..PLAIN };
        let mut worse = 0.0;
        for (name, warm) in [("cold", None), ("warm", Some(1_000_000))] {
            let on = simulate(Setup { warm_bps: warm, ..office }, 60, link);
            let no = simulate(Setup { warm_bps: warm, switches: off, ..office }, 60, link);
            let noisy = simulate(Setup { warm_bps: warm, switches: Switches::default(), ..office }, 60, link);
            no.print(&format!("{name}, growcap off"), &phases);
            on.print(&format!("{name}, growcap on"), &phases);
            noisy.print(&format!("{name}, noisypath"), &phases);
            for &(a, b) in &phases {
                let (p_on, p_no) = (on.stats(a, b).1, no.stats(a, b).1);
                assert!(p_on <= p_no * 1.05, "{name} {a}: {p_on} vs {p_no}");
                // (A scroll's first frames lead what has arrived: the half
                // second's gap cut every scroll at its start, which on this
                // link is right. A queue that has stayed takes longer.)
                assert!(noisy.stats(a, b).1 <= p_on + 60.0, "{name} {a}: {} vs {p_on}", noisy.stats(a, b).1);
                worse += p_no - p_on;
            }
        }
        assert!(worse > 0.0);
    }
    /// What a run's cuts were, a second.
    fn cuts_per_s(r: &Run, secs: u64) -> String {
        CUT_NAMES.iter().zip(r.cuts).filter(|c| c.1 > 0).map(|(n, c)| format!("{n} {:.2}", c as f64 / secs as f64)).collect::<Vec<_>>().join(", ")
    }

    /// A laptop on its Wi-Fi reached over Tailscale's direct route (the path
    /// as measured, see [`Noise`]; 10 Mbit/s assumed), a game and an office
    /// screen scrolled a second in five: the path's own losses and delays
    /// held both at the floor. With `noisypath` they use the path — pictures
    /// a little later for it, the queue a stream that uses its link has. And
    /// on a clean path an office stream is no longer cut at every scroll.
    #[test]
    fn a_noisy_path_is_not_a_slow_one() {
        let link = |_| 10_000_000.0;
        let phases = [(0, 20_000), (20_000, 60_000)];
        let scroll: fn(u64) -> bool = |ms| ms % 5_000 < 1_000;
        let game = Setup { noise: Some(Noise::WAN_WIFI), ..Setup::after() };
        let office = Setup { active: Some(scroll), office: true, ..game };
        for (name, setup) in [
            ("game", game),
            ("office", office),
            ("office, warm at 700 kbps", Setup { warm_bps: Some(700_000), ..office }),
            ("office, clean path", Setup { noise: None, ..office }),
        ] {
            let off = simulate(Setup { switches: PLAIN, ..setup }, 60, link);
            let on = simulate(setup, 60, link);
            off.print(&format!("{name}, noisypath off"), &phases);
            on.print(&format!("{name}, noisypath on"), &phases);
            let (rate_on, rate_off) = (on.medians(20_000, 60_000).0, off.medians(20_000, 60_000).0);
            println!("    median target 20-60 s: {} → {} kbps", rate_off / 1000, rate_on / 1000);
            println!("    cuts a second: {} → {}", cuts_per_s(&off, 60), cuts_per_s(&on, 60));
            assert!(rate_off < 1_500_000, "{name}: {rate_off}");
            assert!(rate_on >= 4_000_000, "{name}: {rate_on}");
            let (s_on, s_off) = (on.stats(20_000, 60_000), off.stats(20_000, 60_000));
            // (A cut that lands where the frame rate halves shows half the
            // frames for the seconds until the rate is back: an office
            // stream's 50-59 from one run of the path's trouble to the next,
            // 56 over twelve of them with `brink` or without.)
            assert!(s_on.2 >= 50.0 && s_on.2 >= s_off.2, "{name}: {} fps, {} before", s_on.2, s_off.2);
            assert!(s_on.1 <= s_off.1 + 60.0, "{name}: p95 {} ms, {} before", s_on.1, s_off.1);
        }
    }

    /// A link the stream can fill (a clean one, a game): climbing back into
    /// it at 2% a window put a quarter second of pictures 50 ms late every
    /// 2 s. With `brink` the last tenth is climbed gently, and the queue that
    /// shows the link's end is a fraction of that. On a path with its own
    /// trouble (see [`Noise`]) the rate isn't lower for it.
    #[test]
    fn a_full_link_is_climbed_gently() {
        let pct = |v: &mut Vec<f64>, p: usize| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[(v.len() * p / 100).min(v.len() - 1)]
        };
        // The median target, and pictures' p50 / p90 / p95 latency (ms),
        // 20-120 s in, over four runs of the path's trouble.
        let measure = |switches: Switches, noise: Option<Noise>, link: f64| {
            let (mut rate, mut lat) = (0.0, Vec::new());
            for seed in 0..4 {
                let run = simulate(Setup { switches, noise, seed, ..Setup::after() }, 120, move |_| link);
                rate += run.medians(20_000, 120_000).0 as f64 / 4.0;
                lat.extend(run.window(20_000, 120_000).iter().map(|s| s.1));
            }
            (rate, pct(&mut lat, 50), pct(&mut lat, 90), pct(&mut lat, 95))
        };
        let (on, off) = (Switches::default(), Switches { brink: false, ..Switches::default() });
        for link in [2e6, 5e6, 10e6, 50e6] {
            for (name, noise) in [("clean", None), ("noisy", Some(Noise::WAN_WIFI))] {
                let (a, b) = (measure(off, noise, link), measure(on, noise, link));
                println!(
                    "{name} {:>2} Mbit/s: target {:>5.0} → {:>5.0} kbps, pictures p50 {:.0} → {:.0}, p90 {:.0} → {:.0}, p95 {:.0} → {:.0} ms",
                    link / 1e6,
                    a.0 / 1000.0,
                    b.0 / 1000.0,
                    a.1,
                    b.1,
                    a.2,
                    b.2,
                    a.3,
                    b.3
                );
                if noise.is_none() {
                    assert!(b.2 <= a.2 - 15.0, "{link}: p90 {} ms, {} without", b.2, a.2);
                    // (A fuller link takes each frame longer to cross: at
                    // 2 Mbit/s and 20 fps, 5 ms more for a rate 13% higher.)
                    assert!(b.1 <= a.1 + 6.0, "{link}: p50 {} ms, {} without", b.1, a.1);
                    assert!(b.0 >= a.0 * 0.9, "{link}: {} bps, {} without", b.0, a.0);
                } else {
                    assert!(b.0 >= a.0 * 0.97, "{link}: {} bps, {} without", b.0, a.0);
                    assert!(b.3 <= a.3 + 8.0, "{link}: p95 {} ms, {} without", b.3, a.3);
                }
            }
        }
    }

    /// A link gone to a fraction (Tailscale's direct route to its relay: 6
    /// Mbit/s to 0.8), at ten moments of the rate's climb: with `stallstays`
    /// the stall lasts until the cut that's due, where it was over in 100 ms
    /// and the full rate went on for 200 more. And a link that only fades a
    /// moment (to a tenth or a fifth, 0.2-1.5 s) is no worse off for it.
    #[test]
    fn a_link_gone_to_a_fraction() {
        let (on, off) = (Switches::default(), Switches { stall_stays: false, ..Switches::default() });
        // Until pictures are within 250 ms again (ms), and their mean lag in
        // the 10 s after (ms), over the ten.
        let drops = |switches: Switches| {
            let (mut settle, mut lag) = (0.0, 0.0);
            for k in 0..10u64 {
                let at = 20_000 + k * 300;
                let link = move |ms: u64| if (at..at + 30_000).contains(&ms) { 800_000.0 } else { 6_000_000.0 };
                let run = simulate(Setup { switches, ..Setup::after() }, 60, link);
                settle += run.settled(at, 250.0).unwrap().saturating_sub(at) as f64 / 10.0;
                lag += run.stats(at, at + 10_000).0 / 10.0;
            }
            (settle, lag)
        };
        let (a, b) = (drops(off), drops(on));
        println!("6 → 0.8 Mbit/s: pictures within 250 ms again after {:.0} → {:.0} ms, mean lag in the 10 s after {:.0} → {:.0} ms", a.0, b.0, a.1, b.1);
        assert!(b.0 <= a.0 - 1_000.0, "{} ms, {} without", b.0, a.0);
        assert!(b.1 <= a.1 * 0.6, "{} ms, {} without", b.1, a.1);
        // A fade: the mean lag of the 5 s after it began (ms), the cuts in
        // them, and the median target of the 5 s after its first second.
        let fades = |switches: Switches, full: f64, share: f64, len: u64| {
            let (mut lag, mut cuts, mut rate) = (0.0, 0.0, 0.0);
            for k in 0..6u64 {
                let at = 20_000 + k * 170;
                let link = move |ms: u64| if (at..at + len).contains(&ms) { full * share } else { full };
                let run = simulate(Setup { switches, ..Setup::after() }, 40, link);
                lag += run.stats(at, at + 5_000).0 / 6.0;
                cuts += run.cut_at.iter().filter(|t| **t >= at && **t < at + 5_000).count() as f64 / 6.0;
                rate += run.medians(at + 1_000, at + 6_000).0 as f64 / 6.0;
            }
            (lag, cuts, rate)
        };
        for full in [6e6, 20e6] {
            for share in [0.1, 0.2] {
                for len in [200, 400, 800, 1_500] {
                    let (a, b) = (fades(off, full, share, len), fades(on, full, share, len));
                    println!(
                        "{:>2} Mbit/s at {:.0}% for {len:>4} ms: lag {:>4.0} → {:>4.0} ms, cuts {:.1} → {:.1}, target after {:.1} → {:.1} Mbit/s",
                        full / 1e6,
                        share * 100.0,
                        a.0,
                        b.0,
                        a.1,
                        b.1,
                        a.2 / 1e6,
                        b.2 / 1e6
                    );
                    assert!(b.0 <= a.0 + 5.0, "{full} {share} {len}: lag {} ms, {} without", b.0, a.0);
                    assert!(b.1 <= a.1 + 0.6, "{full} {share} {len}: {} cuts, {} without", b.1, a.1);
                    assert!(b.2 >= a.2 * 0.8, "{full} {share} {len}: {} bps, {} without", b.2, a.2);
                }
            }
        }
    }

    // ---- A laptop's Wi-Fi uplink, probes timed through it -------------------

    /// The AX210 laptop host's uplink to a wired desktop: 200-400 Mbit/s of
    /// goodput, moving every few seconds.
    fn ax210(ms: u64) -> f64 {
        [300e6, 220e6, 380e6, 260e6, 340e6, 200e6, 400e6][(ms / 4_000) as usize % 7]
    }

    impl Run {
        /// The median target and link (bits per second) from `from_ms` to `to_ms`.
        fn medians(&self, from_ms: u64, to_ms: u64) -> (u32, u32) {
            let w: Vec<_> = self.per_s.iter().filter(|s| s.0 >= from_ms && s.0 < to_ms).collect();
            let mid = |f: fn(&(u64, u32, u32)) -> u32| {
                let mut v: Vec<u32> = w.iter().map(|s| f(s)).collect();
                v.sort();
                v.get(v.len() / 2).copied().unwrap_or(0)
            };
            (mid(|s| s.1), mid(|s| s.2))
        }
    }

    fn old_probes(s: Setup) -> Setup {
        Setup { switches: Switches { probe_train: false, ..s.switches }, ..s }
    }

    /// Runs `setup` with an older host's probes and with trains, and prints both.
    fn both(name: &str, setup: Setup, secs: u64, link: impl Fn(u64) -> f64 + Copy, phases: &[(u64, u64)]) -> (Run, Run) {
        let (old, new) = (simulate(old_probes(setup), secs, link), simulate(setup, secs, link));
        old.print(&format!("{name}, small probes"), phases);
        new.print(&format!("{name}, trains"), phases);
        for &(a, b) in phases {
            let ((ot, ol), (nt, nl)) = (old.medians(a, b), new.medians(a, b));
            println!(
                "  {}-{} s median: target {} -> {} kbps, link {} -> {} Mbit/s",
                a / 1000,
                b / 1000,
                ot / 1000,
                nt / 1000,
                ol / 1_000_000,
                nl / 1_000_000
            );
        }
        println!("  frames lost: {} -> {}", old.lost, new.lost);
        (old, new)
    }

    /// The host's log: an office screen on the laptop's Wi-Fi, warm started
    /// from the last stream's 1.2 Mbit/s, the client napping between
    /// receives. Its probes — 8 small packets — timed the radio's channel
    /// access and the nap: a few Mbit/s, and with that every radio bump was
    /// the stream's own queue, down and down (0.4 Mbit/s at 14 fps there).
    /// Trains time the link, and the stream gets the room it has.
    #[test]
    fn wifi_office_trains_find_the_link() {
        let scroll: fn(u64) -> bool = |ms| ms % 6_000 < 1_500;
        let office = Setup {
            wifi: true,
            lan: true,
            airtime: true,
            nap: true,
            buffer_us: Some(40_000),
            warm_bps: Some(1_200_000),
            active: Some(scroll),
            switches: Switches { lan_floor: false, link_memory: false, ..Switches::default() },
            ..Setup::after()
        };
        let phases = [(0, 10_000), (10_000, 60_000), (60_000, 120_000)];
        let (old, new) = both("office wifi", office, 120, ax210, &phases);
        let ((ot, ol), (nt, nl)) = (old.medians(60_000, 120_000), new.medians(60_000, 120_000));
        assert!((150_000_000..=450_000_000).contains(&nl), "trains read {nl}");
        assert!(nl > ol * 3, "small probes read {ol}");
        assert!(nt >= 10_000_000 && nt > ot * 3, "{ot} -> {nt}");
        assert_eq!(new.lost, 0);
        assert!(new.stats(10_000, 120_000).1 <= old.stats(10_000, 120_000).1 + 5.0);
    }

    /// Game mode on the same uplink, cold: every frame uses its budget. It
    /// settles where the radio's own bumps hold it (a tenth of the link, see
    /// `ours` in [`RateController::update`]), never over the link, and
    /// loses nothing.
    #[test]
    fn wifi_game_converges_without_loss() {
        let game = Setup {
            wifi: true,
            lan: true,
            airtime: true,
            buffer_us: Some(40_000),
            switches: Switches { lan_floor: false, link_memory: false, ..Switches::default() },
            ..Setup::after()
        };
        let (old, new) = both("game wifi", game, 60, ax210, &[(0, 10_000), (10_000, 60_000)]);
        let ((ot, _), (nt, nl)) = (old.medians(10_000, 60_000), new.medians(10_000, 60_000));
        assert!(nt >= 15_000_000 && nt > ot * 2, "{ot} -> {nt}");
        assert!((150_000_000..=450_000_000).contains(&nl), "{nl}");
        assert_eq!(new.lost, 0);
        assert!(new.stats(10_000, 60_000).1 < 60.0, "p95 {}", new.stats(10_000, 60_000).1);
    }

    /// Then a neighbour takes the uplink (20 Mbit/s left for 15 s) and the
    /// radio drops what waits over 40 ms. A train reads high only between
    /// the cuts (their doubt holds it off): the stream backs off as fast as
    /// with small probes, loses no more, and comes back after.
    #[test]
    fn wifi_congestion_with_trains_still_backs_off() {
        let link = |ms: u64| if (20_000..35_000).contains(&ms) { 20e6 } else { ax210(ms) };
        let game = Setup { wifi: true, lan: true, airtime: true, buffer_us: Some(40_000), ..Setup::after() };
        let (old, new) = both("congested wifi", game, 60, link, &[(10_000, 20_000), (20_000, 35_000), (40_000, 60_000)]);
        let settle = |r: &Run| r.settled(20_000, 150.0).unwrap().saturating_sub(20_000);
        println!("  late by >150 ms until +{} ms -> +{} ms", settle(&old), settle(&new));
        assert!(settle(&new) <= settle(&old) + 500, "{} vs {}", settle(&new), settle(&old));
        // (What's on its way when the link drops is lost before any feedback
        // can tell: more of it for a stream that had more of the link.)
        let after = |r: &Run| r.lost_at.iter().filter(|&&t| t >= 20_100).count();
        assert!(after(&new) <= after(&old) + 2, "{} vs {}", new.lost, old.lost);
        assert!(new.medians(22_000, 35_000).0 <= 20_000_000, "{:?}", new.medians(22_000, 35_000));
        assert!(new.stats(20_000, 35_000).1 <= old.stats(20_000, 35_000).1 * 1.25 + 5.0);
        assert!(new.medians(40_000, 60_000).0 >= 15_000_000, "recovers: {:?}", new.medians(40_000, 60_000));
    }

    /// Padded trains every 5 s while an office stream idles far under the
    /// link (`probeidle`): its padding was most of what it sent. The link
    /// is still found, the rate and latency the same; and when something
    /// takes the link while the screen is still, the next scroll backs off
    /// as well. 32 runs each, the uplink's moves shifted (one run's cuts
    /// fall where its radio's bumps do: a probe 7 ms later moved one phase's
    /// mean rate 15% over 64 runs).
    #[test]
    fn wifi_idle_probes_seldom() {
        let scroll: fn(u64) -> bool = |ms| ms % 12_000 < 1_000;
        let office = Setup {
            wifi: true,
            lan: true,
            airtime: true,
            nap: true,
            buffer_us: Some(40_000),
            warm_bps: Some(1_200_000),
            active: Some(scroll),
            switches: Switches { link_memory: false, ..Switches::default() },
            ..Setup::after()
        };
        let off = Setup { switches: Switches { probe_idle: false, ..office.switches }, ..office };
        const RUNS: u64 = 32;
        for taken in [false, true] {
            let name = if taken { "uplink taken (20 Mbit/s) 60-90 s" } else { "office on the laptop's uplink" };
            // Per arm: padding and video bytes, frames lost, the mean target
            // 10-120 s (kbps), the median link (Mbit/s), video p95 (ms) and
            // p95 60-90 s.
            let mut sum = [(0u64, 0u64, 0u32, 0f64, 0f64, 0f64, 0f64); 2];
            for shift in 0..RUNS {
                for (arm, setup) in [off, office].into_iter().enumerate() {
                    let link = move |ms: u64| if taken && (60_000..90_000).contains(&ms) { 20e6 } else { ax210(ms + shift * 877) };
                    let r = simulate(setup, 120, link);
                    let s = &mut sum[arm];
                    let targets: Vec<f64> = r.per_s.iter().filter(|x| x.0 >= 10_000).map(|x| x.1 as f64).collect();
                    s.0 += r.pad;
                    s.1 += r.shown.iter().map(|f| f.2 as u64).sum::<u64>() - r.pad;
                    s.2 += r.lost;
                    s.3 += targets.iter().sum::<f64>() / targets.len() as f64 / 1e3 / RUNS as f64;
                    s.4 += r.medians(10_000, 120_000).1 as f64 / 1e6 / RUNS as f64;
                    s.5 += r.stats(10_000, 120_000).1 / RUNS as f64;
                    s.6 += r.stats(60_000, 90_000).1 / RUNS as f64;
                }
            }
            println!("{name} ({RUNS} runs):");
            for (arm, s) in ["every 1 s", "probeidle"].iter().zip(&sum) {
                println!(
                    "  {arm:<10} padding {:>6} KB ({:>2.0}% of the video), lost {}, target {:>5.0} kbps, link {:>3.0} Mbit/s, video p95 {:>3.0} ms (60-90 s {:>3.0})",
                    s.0 / 1000,
                    s.0 as f64 * 100.0 / s.1 as f64,
                    s.2,
                    s.3,
                    s.4,
                    s.5,
                    s.6
                );
            }
            let [a, b] = sum;
            assert!((b.0 as f64) < a.0 as f64 * 0.6, "{name}: padding {} -> {}", a.0, b.0);
            assert!(b.2 <= a.2, "{name}: lost {} -> {}", a.2, b.2);
            assert!(b.3 >= a.3 * 0.95, "{name}: target {:.0} -> {:.0}", a.3, b.3);
            assert!(b.4 >= a.4 * 0.9, "{name}: link {:.0} -> {:.0}", a.4, b.4);
            assert!(b.5 <= a.5 * 1.05 + 1.0 && b.6 <= a.6 * 1.05 + 1.0, "{name}: p95 {:.0} -> {:.0}, {:.0} -> {:.0} ms", a.5, b.5, a.6, b.6);
        }
    }

    /// What the client reads off a probe on the laptop's uplink (300 Mbit/s
    /// goodput), by its shape: an older host's 8 small packets with the
    /// office nap, a game frame, and trains.
    #[test]
    fn wifi_probe_readings_by_shape() {
        let read = |packets: usize, size: usize, nap: bool| {
            let mut v: Vec<u64> = (0..2_000u64)
                .map(|i| {
                    let t = i * 1_000_003;
                    let spread = wifi_train_us(t, packets, size, 300e6).max(if nap { 1_100 + draw(t, 99) % 1_100 } else { 0 });
                    ((packets - 1) * size) as u64 * 8 / spread.max(150)
                })
                .collect();
            v.sort();
            (v[200], v[1_000], v[1_800])
        };
        let small = read(8, 300, true);
        let game = read(100, 1_172, false);
        let train = read(crate::video::PROBE_TRAIN_PACKETS, 1_172, false);
        println!("Mbit/s p10/p50/p90: 8 x 300 B, napping {small:?}; 117 KB frame {game:?}; train {train:?}");
        assert!(small.1 < 15, "{small:?}");
        assert!((100..400).contains(&game.1), "{game:?}");
        assert!(train.1 > 10 * small.1 && train.2 < 400, "{train:?}");
    }

    // ---- Power save on a fast Wi-Fi LAN --------------------------------------

    impl Run {
        /// The 95th percentile over time of how old the newest picture the
        /// client has is (ms, from its capture): lag, frame rate and delay as
        /// the user sees them together. (Counted per frame, a run of frames
        /// behind one the radio held weighs six times as much at 60 fps as at
        /// 10.)
        fn age_p95(&self, from_ms: u64, to_ms: u64) -> f64 {
            let mut newest = f64::NEG_INFINITY;
            let mut shown = self.shown.iter().peekable();
            let mut ages = Vec::new();
            for t in 0..to_ms {
                while let Some(s) = shown.next_if(|s| s.0 <= t) {
                    newest = newest.max(s.0 as f64 - s.1);
                }
                if t >= from_ms {
                    ages.push(t as f64 - newest);
                }
            }
            ages.sort_by(|a, b| a.partial_cmp(b).unwrap());
            ages.get(ages.len() * 95 / 100).copied().unwrap_or(f64::NAN)
        }
    }

    /// A scenario for the power-save switches: a setup on a link, measured
    /// over `span` (ms), run with `seeds` different radios (bumps and dozes).
    #[derive(Clone, Copy)]
    struct Case {
        name: &'static str,
        setup: Setup,
        link: fn(u64) -> f64,
        secs: u64,
        span: (u64, u64),
        seeds: u64,
        /// A truly slow or queued path: it must be cut as fast as ever.
        slow: bool,
        /// The link drops at once at the first time (ms), and is down until the
        /// second: the frames lost meanwhile (those on their way when it
        /// dropped, more of them for a stream that had the link's room, and
        /// the probes') are counted apart.
        drop_ms: Option<(u64, u64)>,
    }

    /// One arm on one case, over its seeds: the target's median and mean,
    /// the link the controller saw, what was delivered (Mbit/s) at how many
    /// frames a second, video's p95, the picture's age at p95 (see
    /// [`Run::age_p95`]) and audio's p95 (ms) — averaged; frames lost, those
    /// of them in the 300 ms after a drop, and the cuts by reason — summed.
    #[derive(Default, Clone, Copy)]
    struct Tally {
        med: f64,
        mean: f64,
        link: f64,
        delivered: f64,
        fps: f64,
        p95: f64,
        age: f64,
        audio: f64,
        lost: u32,
        at_drop: u32,
        react: f64,
        settle: f64,
        cuts: [u32; CUT_NAMES.len()],
    }

    impl Tally {
        fn of(c: &Case, switches: Switches) -> Self {
            let mut t = Tally::default();
            let (a, b) = c.span;
            for seed in 0..c.seeds {
                let r = simulate(Setup { switches, seed, ..c.setup }, c.secs, c.link);
                let w: Vec<f64> = r.per_s.iter().filter(|s| s.0 >= a && s.0 < b).map(|s| s.1 as f64 / 1e6).collect();
                let (_, p95, fps, _) = r.stats(a, b);
                let (med, link) = r.medians(a, b);
                t.med += med as f64 / 1e6;
                t.mean += w.iter().sum::<f64>() / w.len().max(1) as f64;
                t.link += link as f64 / 1e6;
                t.delivered += r.window(a, b).iter().map(|s| s.2 as f64).sum::<f64>() * 8.0 / (b - a) as f64 / 1e3;
                t.fps += fps;
                t.p95 += p95;
                t.age += r.age_p95(a, b);
                t.audio += r.audio_p95(a, b);
                t.lost += r.lost;
                t.at_drop += c.drop_ms.map_or(0, |(d, e)| r.lost_at.iter().filter(|&&l| (d..e).contains(&l)).count() as u32);
                t.settle += c.drop_ms.map_or(0, |(d, _)| r.settled(d, 400.0).unwrap() - d) as f64;
                t.react += c.drop_ms.map_or(0, |(d, _)| r.cut_at.iter().find(|&&t| t >= d).map_or(c.secs * 1000, |&t| t) - d) as f64;
                for (sum, n) in t.cuts.iter_mut().zip(r.cuts) {
                    *sum += n;
                }
            }
            let n = c.seeds as f64;
            for v in [&mut t.med, &mut t.mean, &mut t.link, &mut t.delivered, &mut t.fps, &mut t.p95, &mut t.age, &mut t.audio, &mut t.settle, &mut t.react] {
                *v /= n;
            }
            t
        }

        fn print(&self, case: &str, arm: &str) {
            let cuts: Vec<String> = CUT_NAMES.iter().zip(self.cuts).filter(|c| c.1 > 0).map(|(n, c)| format!("{n}:{c}")).collect();
            println!(
                "  {case:<30} {arm:<3} | target {:>5.1} / {:>5.1} | link {:>4.0} | delivered {:>5.1} at {:>4.1} fps | p95 {:>4.0} age {:>4.0} audio {:>4.0} | lost {:>3} | drop: {:>3} lost meanwhile, cut after {:>3.0}, late until {:>4.0} ms | {}",
                self.med,
                self.mean,
                self.link,
                self.delivered,
                self.fps,
                self.p95,
                self.age,
                self.audio,
                self.lost,
                self.at_drop,
                self.react,
                self.settle,
                cuts.join(" ")
            );
        }
    }

    /// The cases each power-save switch is tried on.
    fn doze_cases() -> Vec<Case> {
        let scroll: fn(u64) -> bool = |ms| ms % 6_000 < 1_500;
        let lan = Setup { wifi: true, lan: true, airtime: true, buffer_us: Some(40_000), ..Setup::after() };
        // (The radio's own bumps are its dozes here.)
        let dozing = Setup { doze: Some(3), bumps: false, ..lan };
        let office = Setup { active: Some(scroll), office: true, ..dozing };
        let case = |name, setup, link, secs, span| Case { name, setup, link, secs, span, seeds: 4, slow: false, drop_ms: None };
        let blip: fn(u64) -> f64 = |ms| if (10_000..13_000).contains(&ms) { 2e6 } else { 200e6 };
        let to_3m: fn(u64) -> f64 = |ms| if ms < 20_000 { 200e6 } else { 3e6 };
        let to_20m: fn(u64) -> f64 = |ms| if (20_000..35_000).contains(&ms) { 20e6 } else { ax210(ms) };
        vec![
            case("game, 200M dozing", dozing, |_| 200e6, 60, (10_000, 60_000)),
            case("game, ax210 dozing", dozing, ax210, 60, (10_000, 60_000)),
            // The host's log: a bad stream's rate remembered, office mode.
            case("office, 200M dozing, warm 0.7M", Setup { warm_bps: Some(700_000), ..office }, |_| 200e6, 60, (10_000, 60_000)),
            case("game, 200M dozing, warm 0.7M", Setup { warm_bps: Some(700_000), ..dozing }, |_| 200e6, 60, (10_000, 60_000)),
            case("office, listen 3, warm 0.7M", Setup { warm_bps: Some(700_000), listen: 3, ..office }, |_| 200e6, 60, (10_000, 60_000)),
            // Something takes the link for 3 s, and what's left after.
            Case { drop_ms: Some((10_000, 13_000)), ..case("office, 200M dozing, 2M 3 s", office, blip, 90, (15_000, 90_000)) },
            Case { drop_ms: Some((10_000, 13_000)), ..case("game, 200M dozing, 2M 3 s", dozing, blip, 90, (15_000, 90_000)) },
            // Truly slow: 3 Mbit/s queueing up to 2 s, on the dozing LAN
            // and over the relay; and the dozing LAN dropping to that.
            Case { slow: true, ..case("game, 3M dozing, deep", Setup { buffer_us: Some(2_000_000), ..dozing }, |_| 3e6, 60, (10_000, 60_000)) },
            Case { slow: true, seeds: 1, ..case("game, 3M relay, deep", Setup::after(), |_| 3e6, 60, (10_000, 60_000)) },
            Case { slow: true, drop_ms: Some((20_000, 21_000)), ..case("game, 200M dozing to 3M, deep", Setup { buffer_us: Some(2_000_000), ..dozing }, to_3m, 50, (25_000, 50_000)) },
            // The cases before power save (see `wifi_game_converges_without_loss`).
            Case { seeds: 1, ..case("game, ax210 (bumps)", lan, ax210, 60, (10_000, 60_000)) },
            Case { slow: true, drop_ms: Some((20_000, 21_000)), ..case("game, ax210 to 20M (bumps)", lan, to_20m, 60, (22_000, 35_000)) },
        ]
    }

    /// Runs every case with a switch (`on`) and without, prints both, and
    /// returns them.
    fn doze_ab(switch: &str, off: fn(&mut Switches)) -> Vec<(Case, Tally, Tally)> {
        // (Each without the LAN floor, which hides what the others do: see
        // `the_lan_floor_holds_a_dozing_lan_clean` for it.)
        let with = Switches { lan_floor: false, link_memory: false, ..Switches::default() };
        doze_ab_from(switch, with, off)
    }

    fn doze_ab_from(switch: &str, with: Switches, off: fn(&mut Switches)) -> Vec<(Case, Tally, Tally)> {
        println!("{switch}: target median / mean, link, delivered (Mbit/s); video p95, picture age p95, audio p95 (ms)");
        let mut without = with;
        off(&mut without);
        doze_cases()
            .into_iter()
            .map(|c| {
                let (on, no) = (Tally::of(&c, with), Tally::of(&c, without));
                no.print(c.name, "off");
                on.print(c.name, "on");
                (c, on, no)
            })
            .collect()
    }

    /// Nothing worse with the switch: pictures no later and audio no more
    /// delayed (5 ms for noise), no more frames lost (but while a dropped
    /// link is down, see [`Case::drop_ms`]), a drop cut as fast (250 ms for
    /// noise) and drained nearly as fast, and a slow path held no higher.
    /// (A stream that had more of the link before it dropped has more in a
    /// deep queue to drain at 3 Mbit/s after: 200M dozing to 3M was late
    /// for 2.9 s after the drop with `ownq` or `heldburst`, 2.5 without
    /// either, though cut sooner — so 500 ms for that.)
    fn doze_no_worse(results: &[(Case, Tally, Tally)]) {
        for (c, on, no) in results {
            let n = c.name;
            assert!(on.p95 <= no.p95 + 5.0, "{n}: p95 {} vs {}", on.p95, no.p95);
            assert!(on.age <= no.age + 5.0, "{n}: age {} vs {}", on.age, no.age);
            assert!(on.audio <= no.audio + 5.0, "{n}: audio {} vs {}", on.audio, no.audio);
            assert!(on.lost - on.at_drop <= no.lost - no.at_drop, "{n}: lost {} ({}) vs {} ({})", on.lost, on.at_drop, no.lost, no.at_drop);
            if c.drop_ms.is_some() {
                assert!(on.react <= no.react + 250.0, "{n}: cut after {} vs {}", on.react, no.react);
                assert!(on.settle <= no.settle + 500.0, "{n}: late until {} vs {}", on.settle, no.settle);
            }
            if c.slow {
                assert!(on.mean <= no.mean * 1.1 + 0.1, "{n}: mean {} vs {}", on.mean, no.mean);
            } else {
                assert!(on.med >= no.med * 0.95 && on.mean >= no.mean * 0.95, "{n}: {} / {} vs {} / {}", on.med, on.mean, no.med, no.mean);
            }
        }
    }

    /// A case's (switch on, off).
    fn doze_case<'a>(results: &'a [(Case, Tally, Tally)], name: &str) -> (&'a Tally, &'a Tally) {
        let (_, on, no) = results.iter().find(|r| r.0.name == name).unwrap();
        (on, no)
    }

    /// `heldburst`: a dozing radio's beacon burst lasting two windows isn't
    /// the stream's queue.
    #[test]
    fn a_dozing_radios_burst_is_not_a_lasting_queue() {
        let r = doze_ab("heldburst", |s| s.held_burst = false);
        doze_no_worse(&r);
        for name in ["game, 200M dozing", "game, ax210 dozing", "office, 200M dozing, warm 0.7M", "game, 200M dozing, warm 0.7M"] {
            let (on, no) = doze_case(&r, name);
            assert!(on.med > no.med * 1.5, "{name}: {} vs {}", on.med, no.med);
            assert!(on.cuts[CUT_QUEUE] < no.cuts[CUT_QUEUE], "{name}: {:?} vs {:?}", on.cuts, no.cuts);
        }
    }

    /// `ownq`: a queue the stream's bytes couldn't have made isn't its own.
    #[test]
    fn a_queue_bigger_than_the_streams_bytes_is_not_its_own() {
        let r = doze_ab("ownq", |s| s.own_queue = false);
        doze_no_worse(&r);
        for name in ["game, 200M dozing", "game, ax210 dozing", "office, 200M dozing, warm 0.7M", "game, 200M dozing, warm 0.7M"] {
            let (on, no) = doze_case(&r, name);
            assert!(on.med > no.med * 1.3, "{name}: {} vs {}", on.med, no.med);
            assert!(on.cuts[CUT_QUEUE] < no.cuts[CUT_QUEUE], "{name}: {:?} vs {:?}", on.cuts, no.cuts);
        }
    }

    /// `loneframe`: under ~20 fps a lone frame the radio held doesn't make a
    /// lasting queue.
    #[test]
    fn a_lone_held_frame_is_not_a_lasting_queue() {
        let r = doze_ab("loneframe", |s| s.lone_frame = false);
        doze_no_worse(&r);
        let (on, no) = doze_case(&r, "office, 200M dozing, 2M 3 s");
        assert!(on.med > no.med * 1.15 && on.age < no.age, "{} / {} vs {} / {}", on.med, on.age, no.med, no.age);
        assert!(on.cuts[CUT_QUEUE] < no.cuts[CUT_QUEUE], "{:?} vs {:?}", on.cuts, no.cuts);
    }

    /// `linkmemory`: on a dozing LAN, what the link showed is remembered
    /// over the cuts that reset the estimate to the stream's own rate.
    #[test]
    fn link_memory_keeps_a_dozing_lan_off_its_own_rate() {
        let r = doze_ab_from("linkmemory", Switches::default(), |s| s.link_memory = false);
        for (c, on, no) in &r {
            if !c.slow && c.drop_ms.is_none() {
                assert!(on.med >= no.med * 0.95, "{}: {} vs {}", c.name, on.med, no.med);
            }
            assert!(on.lost - on.at_drop <= no.lost - no.at_drop + 2, "{}: lost {} vs {}", c.name, on.lost, no.lost);
        }
    }

    /// `lanfloor`: on a dozing LAN, delay bumps alone don't cut the stream
    /// under 20 Mbit/s; a LAN link that really drops still gets cut.
    #[test]
    fn the_lan_floor_holds_a_dozing_lan_clean() {
        let r = doze_ab_from("lanfloor", Switches::default(), |s| s.lan_floor = false);
        for (c, on, no) in &r {
            if !c.slow && c.drop_ms.is_none() {
                assert!(on.med >= no.med * 0.95, "{}: {} vs {}", c.name, on.med, no.med);
            }
            assert!(on.lost - on.at_drop <= no.lost - no.at_drop + 2, "{}: lost {} vs {}", c.name, on.lost, no.lost);
        }
        // (The simulated LAN mostly recovers without it; where it doesn't —
        // a LAN that dropped to 20 Mbit/s, bumps cutting it to 6 — it holds
        // half what the link showed. Cost: on a LAN really down to 3 Mbit/s
        // it streams at 2.4, not 0.5, ~35 ms later.)
        let (on, no) = doze_case(&r, "office, 200M dozing, warm 0.7M");
        assert!(on.med >= 15.0 && on.med > no.med * 1.1, "{} vs {}", on.med, no.med);
        let (on, no) = doze_case(&r, "game, ax210 to 20M (bumps)");
        assert!(on.med > no.med * 1.5, "{} vs {}", on.med, no.med);
    }

    #[test]
    fn trendline_brakes_before_hard_queue_threshold() {
        let lim = Limits { min_bps: 1_000_000, start_bps: 20_000_000, max_bps: 40_000_000 };
        let mut with_tl = RateController::new(lim);
        let mut sw_on = Switches::default();
        sw_on.trendline = true;
        with_tl.set_switches(sw_on);
        let mut without_tl = RateController::new(lim);
        let mut sw_off = Switches::default();
        sw_off.trendline = false;
        without_tl.set_switches(sw_off);

        // Simulate a bottleneck slowly filling: delay climbs linearly from 0 ms -> 9 ms
        // over 600 ms (staying strictly below QUEUE_SOFT_US = 10 ms!).
        for i in 0..12u64 {
            let now_ms = (i + 1) * 50;
            let delay = (i * 800) as i64; // 0 .. 8.8 ms (< 10 ms!)
            let fb = Feedback {
                shards: 20,
                recovered: 0,
                frames: 3,
                frames_lost: 0,
                bytes: 120_000, // ~19.2 Mbps (busy)
                delay_min_us: delay,
                delay_avg_us: delay + 200,
                window_us: 50_000,
                ..Default::default()
            };
            with_tl.note_sent(110_000, 120_000);
            without_tl.note_sent(110_000, 120_000);
            with_tl.update(&fb, 50, now_ms);
            without_tl.update(&fb, 50, now_ms);
        }
        assert!(with_tl.trendline_overusing(), "trendline should detect rising queue slope < 10 ms");
        assert!(with_tl.bitrate_bps() < without_tl.bitrate_bps(),
            "trendline should brake preemptively ({} vs {})", with_tl.bitrate_bps(), without_tl.bitrate_bps());
    }

    #[test]
    fn burst_fec_protects_small_frames_and_decays_cleanly() {
        let mut rc = RateController::new(Limits::default());
        let mut sw = Switches::default();
        sw.burst_fec = true;
        rc.set_switches(sw);
        // Inject a burst-loss window where 2 frames were lost despite parity.
        rc.note_sent(40_000, 44_000);
        rc.update(
            &Feedback { shards: 30, recovered: 2, frames: 3, frames_lost: 2, bytes: 35_000, delay_min_us: 2_000, delay_avg_us: 2_200, window_us: 50_000, ..Default::default() },
            50,
            100,
        );
        // Next clean window: without burst_fec, fec dropped straight back toward 0.06;
        // with burst_fec, small 6 KB frames still receive sustained multi-shard burst protection.
        rc.note_sent(40_000, 44_000);
        rc.update(
            &Feedback { shards: 30, recovered: 0, frames: 3, frames_lost: 0, bytes: 44_000, delay_min_us: 2_000, delay_avg_us: 2_200, window_us: 50_000, ..Default::default() },
            50,
            150,
        );
        assert!(rc.burst_level() > 0.15, "burst_level should sustain right after burst loss: {}", rc.burst_level());
        let small_p = rc.parity_for(6_000, false);
        assert!(small_p >= 0.25, "small 6 KB P-frame should carry >=25% burst protection right after burst loss, got {small_p}");

        // After 12 seconds of clean windows, burst_level decays to 0 and clean floor restores.
        for i in 1..=240u64 {
            rc.note_sent(40_000, 44_000);
            rc.update(
                &Feedback { shards: 30, recovered: 0, frames: 3, frames_lost: 0, bytes: 44_000, delay_min_us: 2_000, delay_avg_us: 2_200, window_us: 50_000, ..Default::default() },
                50,
                150 + i * 50,
            );
        }
        assert_eq!(rc.burst_level(), 0.0, "burst_level must decay cleanly to 0 on calm path");
        assert!(rc.parity_for(6_000, false) <= CLEAN_FEC + 0.001);
    }
}
