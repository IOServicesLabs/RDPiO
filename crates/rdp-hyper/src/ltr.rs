//! Long-term reference frames, to repair a loss without a keyframe: the
//! host's plan for each picture (pure logic, from `rdp-client`'s host, so
//! `fecsim` runs the same rules). Measured on NVENC (H.264 and HEVC, through
//! Media Foundation): after frames were lost, a frame coded from a kept one
//! decodes exactly on the GPU decoder clients use, at the size of a normal
//! frame — where a keyframe is several times bigger, so on a lossy link it's
//! the frame most likely lost again, and it spikes the bitrate.
//!
//! Every quarter second a frame is kept, in two slots. The client reports
//! the newest kept frame it decoded; a slot counts only once the client has
//! said so (one being refilled counts for nothing until then: the client may
//! still hold the old picture there). A loss is answered with a frame coded
//! from the newest confirmed one only; with none, or a third repair within a
//! second, a keyframe — a repair the client has since shown worked
//! (`repairok`, see [`Ltr::new`]) not counting. The newest confirmed one is
//! never the slot refilled (`ltrkeep`): a client that has lost a frame
//! decodes nothing more, so confirms nothing more, and by turns its only
//! reference was gone half a second later.

use std::time::{Duration, Instant};

/// Slots kept (`rdp_gpu::hyper::LTR_SLOTS`).
pub const SLOTS: usize = 2;

pub struct Ltr {
    /// The encoder (`rdp_gpu::hyper::HwEncoder::id`) these slots are in.
    pub encoder: u64,
    /// Per slot: the frame kept there, and whether the client has it.
    slots: [Option<(u32, bool)>; SLOTS],
    /// Per slot: when the picture there was told to be kept.
    marked_at: [Option<Instant>; SLOTS],
    next_slot: usize,
    last_mark: Option<Instant>,
    /// Pictures (encoder inputs) told to be kept, with their slot.
    marking: Vec<(u64, usize)>,
    /// The picture coded as a repair.
    repairing: Option<u64>,
    repairs: Vec<Instant>,
    /// The newest repair sent (its frame), and whether one the client has
    /// since shown worked clears the count (`repairok`).
    repaired: Option<u32>,
    repair_ok: bool,
    /// The newest frame the client has confirmed stays (`ltrkeep`).
    keep_acked: bool,
    /// Why the last loss was answered with a keyframe (for the host's log).
    pub key_why: &'static str,
}

pub enum LtrPlan {
    /// Keep the picture in slot `mark`; code it from the references in mask
    /// `from` only (a repair).
    Encode { mark: Option<u32>, from: Option<u32> },
    Keyframe,
}

impl Ltr {
    const EVERY: Duration = Duration::from_millis(250);
    const REPAIRS_PER_SEC: usize = 3;
    /// With `ltrkeep`, a kept frame the client hasn't confirmed isn't
    /// replaced for this long: its word takes a round trip and a feedback
    /// window, and replaced every quarter second none would ever be
    /// confirmed on a path slower than that.
    const ACK_GRACE: Duration = Duration::from_millis(500);
    pub const WHY_NO_REFERENCE: &'static str = "no reference the client has";
    pub const WHY_REPAIRS: &'static str = "a third repair within a second";

    /// `repair_ok`: a kept frame newer than a repair, decoded, shows the
    /// repair worked, and it no longer counts toward the keyframe a third
    /// one in a second brings. The rule is for repairs that don't take; on
    /// Wi-Fi losing a frame or two a second, each repaired, it sent a 300 KB
    /// keyframe every second or so — itself the frame likeliest lost
    /// (simulated, a game on 1% loss in runs of 8: 386 keyframes in 32
    /// minutes, 67 with it; see `fecsim`).
    ///
    /// `keep_acked` (`ltrkeep`): the slot holding the newest frame the
    /// client has confirmed is never the one refilled. By turns, a slot was
    /// refilled half a second after it was filled whatever the client had
    /// said: a client frozen by a loss confirms nothing newer, so once its
    /// first repair or two didn't arrive (lost too, or slow: at 0.5 Mbit/s a
    /// repair takes longer to cross than the client waits to ask again) the
    /// host had no reference left it knew the client held, and the answer
    /// was a keyframe — the biggest frame there is, on a link that had just
    /// lost a small one. A laptop over Tailscale: 77 in half an hour.
    pub fn new(encoder: u64, repair_ok: bool, keep_acked: bool) -> Self {
        Self {
            encoder,
            slots: [None; SLOTS],
            marked_at: [None; SLOTS],
            next_slot: 0,
            last_mark: None,
            marking: Vec::new(),
            repairing: None,
            repairs: Vec::new(),
            repaired: None,
            repair_ok,
            keep_acked,
            key_why: "",
        }
    }

    /// The newest frame the client has confirmed, and its slot.
    fn newest_acked(&self) -> Option<(u32, usize)> {
        (0..self.slots.len())
            .filter_map(|s| match self.slots[s] {
                Some((id, true)) => Some((id, s)),
                _ => None,
            })
            .max_by(|a, b| if newer(a.0, b.0) { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Less })
    }

    /// Before picture `input` goes in: what the encoder should do with it.
    /// `recover`: the client lost frames. `key`: a keyframe comes anyway
    /// (or the encoder keeps no references).
    pub fn plan(&mut self, input: u64, recover: bool, key: bool, now: Instant) -> LtrPlan {
        if key {
            return if recover { LtrPlan::Keyframe } else { LtrPlan::Encode { mark: None, from: None } };
        }
        if recover {
            self.repairs.retain(|t| now.duration_since(*t) < Duration::from_secs(1));
            return match self.newest_acked() {
                Some((_, slot)) if self.repairs.len() < Self::REPAIRS_PER_SEC => {
                    self.repairs.push(now);
                    self.repairing = Some(input);
                    LtrPlan::Encode { mark: None, from: Some(1 << slot) }
                }
                newest => {
                    self.key_why = if newest.is_some() { Self::WHY_REPAIRS } else { Self::WHY_NO_REFERENCE };
                    self.repairs.clear();
                    LtrPlan::Keyframe
                }
            };
        }
        if self.last_mark.is_some_and(|t| now.duration_since(t) < Self::EVERY) {
            return LtrPlan::Encode { mark: None, from: None };
        }
        // (By turns — or with `ltrkeep`, the slot the newest confirmed
        // frame isn't in, once what's there has had time to be confirmed.)
        let slot = match self.newest_acked().filter(|_| self.keep_acked) {
            Some((_, kept)) => (kept + 1) % self.slots.len(),
            None => self.next_slot,
        };
        let unconfirmed = matches!(self.slots[slot], Some((_, false)));
        if self.keep_acked && unconfirmed && self.marked_at[slot].is_some_and(|t| now.duration_since(t) < Self::ACK_GRACE) {
            return LtrPlan::Encode { mark: None, from: None };
        }
        self.next_slot = (slot + 1) % self.slots.len();
        self.slots[slot] = None;
        self.marked_at[slot] = Some(now);
        self.marking.push((input, slot));
        self.last_mark = Some(now);
        LtrPlan::Encode { mark: Some(slot as u32), from: None }
    }

    /// Picture `input` went out as frame `frame_id`: whether it's kept, and
    /// whether it's a repair.
    pub fn sent(&mut self, input: u64, frame_id: u32, keyframe: bool) -> (bool, bool) {
        if keyframe {
            // A keyframe clears every reference, the client's too.
            self.slots = [None; SLOTS];
            self.marked_at = [None; SLOTS];
            self.repairs.clear();
            self.repaired = None;
        }
        let kept = self.marking.iter().position(|&(i, _)| i == input).map(|p| self.marking.remove(p).1);
        self.marking.retain(|&(i, _)| i > input);
        let kept = kept.filter(|_| !keyframe).map(|slot| self.slots[slot] = Some((frame_id, false))).is_some();
        let repair = self.repairing == Some(input);
        if repair || self.repairing.is_some_and(|i| i < input) {
            self.repairing = None;
        }
        if repair && !keyframe {
            self.repaired = Some(frame_id);
        }
        (kept, repair && !keyframe)
    }

    /// The client decoded kept frame `frame_id`.
    pub fn acked(&mut self, frame_id: u32) {
        for (id, acked) in self.slots.iter_mut().flatten() {
            if *id == frame_id {
                *acked = true;
            }
        }
        // (Kept after the repair and decoded: the picture's whole again.)
        if self.repair_ok && self.repaired.is_some_and(|r| newer(frame_id, r)) {
            self.repairs.clear();
            self.repaired = None;
        }
    }
}

/// Frame `a` came after `b` (ids wrap).
fn newer(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < u32::MAX / 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loss_is_repaired_from_a_reference_the_client_has() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut l = Ltr::new(1, true, true);
        let plain = |p: LtrPlan| matches!(p, LtrPlan::Encode { mark: None, from: None });
        // The first picture after a keyframe: no reference yet, a keyframe.
        assert!(matches!(l.plan(0, true, false, at(0)), LtrPlan::Keyframe));
        assert_eq!(l.sent(0, 100, true), (false, false));
        // Picture 1 kept in slot 0 (frame 101); the next ones not, for a while.
        assert!(matches!(l.plan(1, false, false, at(10)), LtrPlan::Encode { mark: Some(0), from: None }));
        assert_eq!(l.sent(1, 101, false), (true, false));
        assert!(plain(l.plan(2, false, false, at(20))));
        l.sent(2, 102, false);
        // Lost before the client said it has 101: a keyframe.
        assert!(matches!(l.plan(3, true, false, at(30)), LtrPlan::Keyframe));
        l.sent(3, 103, false);
        // The client confirms 101: a loss is repaired from slot 0.
        l.acked(101);
        assert!(matches!(l.plan(4, true, false, at(40)), LtrPlan::Encode { mark: None, from: Some(1) }));
        assert_eq!(l.sent(4, 104, false), (false, true));
        // A quarter second on, slot 1 is filled; unconfirmed, slot 0 still
        // repairs.
        assert!(matches!(l.plan(5, false, false, at(300)), LtrPlan::Encode { mark: Some(1), from: None }));
        assert_eq!(l.sent(5, 105, false), (true, false));
        assert!(matches!(l.plan(6, true, false, at(310)), LtrPlan::Encode { from: Some(1), .. }));
        l.sent(6, 106, false);
        // Confirmed: the newer slot 1 (and 105 is older than repair 106:
        // that one hasn't shown it worked).
        l.acked(105);
        assert!(matches!(l.plan(7, true, false, at(320)), LtrPlan::Encode { from: Some(2), .. }));
        l.sent(7, 107, false);
        // A third repair within the second, none shown to work: a keyframe.
        assert!(matches!(l.plan(8, true, false, at(330)), LtrPlan::Keyframe));
        l.sent(8, 108, true);
        // The keyframe cleared everything.
        assert!(matches!(l.plan(9, true, false, at(2000)), LtrPlan::Keyframe));
        // By turns (`ltrkeep` off), refilling slot 0 drops what it held until
        // confirmed again.
        let mut l = Ltr::new(1, true, false);
        l.plan(1, false, false, at(0));
        l.sent(1, 11, false);
        l.acked(11);
        l.plan(2, false, false, at(300));
        l.sent(2, 12, false);
        l.plan(3, false, false, at(600)); // slot 0 again
        l.sent(3, 13, false);
        assert!(matches!(l.plan(4, true, false, at(610)), LtrPlan::Keyframe), "11 was replaced; 12, 13 unconfirmed");
    }

    /// A client frozen by a loss confirms nothing newer. Its newest confirmed
    /// frame stays for as long as that lasts (`ltrkeep`); by turns it was
    /// gone two marks later, and the repair was a keyframe.
    #[test]
    fn a_frozen_client_keeps_its_reference() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        for keep in [true, false] {
            let mut l = Ltr::new(1, true, keep);
            l.plan(1, false, false, at(0));
            l.sent(1, 11, false);
            l.acked(11);
            // A frame is lost at 100 ms; the pictures after it go on being
            // kept, none confirmed.
            let (mut input, mut marks) = (2u64, Vec::new());
            for ms in (100..2_000).step_by(50) {
                if let LtrPlan::Encode { mark: Some(slot), .. } = l.plan(input, false, false, at(ms)) {
                    marks.push((ms, slot));
                }
                l.sent(input, 10 + input as u32, false);
                input += 1;
            }
            // Its first repairs didn't arrive; two seconds on it still asks.
            let plan = l.plan(input, true, false, at(2_000));
            if keep {
                assert!(matches!(plan, LtrPlan::Encode { mark: None, from: Some(1) }), "from 11, in slot 0");
                // (The other slot, each time what's there has had its time.)
                assert_eq!(marks, [(250, 1), (750, 1), (1250, 1), (1750, 1)]);
            } else {
                assert!(matches!(plan, LtrPlan::Keyframe));
                assert_eq!(marks[..3], [(250, 1), (500, 0), (750, 1)]);
            }
        }
    }

    /// On a path where a kept frame's confirmation takes longer than the
    /// quarter second between two, each still gets its time (`ltrkeep`): the
    /// reference a repair is coded from stays a recent one.
    #[test]
    fn a_slow_confirmation_is_waited_for() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut l = Ltr::new(1, true, true);
        // Every kept frame confirmed 300 ms after it went.
        let (mut input, mut marks, mut due) = (0u64, Vec::new(), Vec::<(u64, u32)>::new());
        for ms in (0..3_000).step_by(50) {
            due.retain(|&(when, id)| {
                if when <= ms {
                    l.acked(id);
                }
                when > ms
            });
            let marked = matches!(l.plan(input, false, false, at(ms)), LtrPlan::Encode { mark: Some(_), .. });
            let (kept, _) = l.sent(input, 100 + input as u32, false);
            assert_eq!(kept, marked);
            if kept {
                marks.push(ms);
                due.push((ms + 300, 100 + input as u32));
            }
            input += 1;
        }
        // (One every 300 ms then, each confirmed before the next replaces
        // the one before it.)
        assert!(marks.len() >= 9, "{marks:?}");
        let newest = l.newest_acked().unwrap().0;
        assert!(newest >= 100 + input as u32 - 14, "the newest confirmed is {newest} of {}", 100 + input);
    }

    /// Four losses within a second, each repair taken: the fourth is
    /// repaired too (`repairok`); switched off, it's a keyframe, as before.
    #[test]
    fn repairs_that_worked_dont_bring_a_keyframe() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        for ok in [true, false] {
            let mut l = Ltr::new(1, ok, true);
            let (mut input, mut id, mut ms) = (0u64, 0u32, 0u64);
            let mut step = |l: &mut Ltr, recover: bool| {
                let plan = l.plan(input, recover, false, at(ms));
                let key = matches!(plan, LtrPlan::Keyframe);
                let (kept, _) = l.sent(input, id, key);
                if kept {
                    l.acked(id);
                }
                (input, id, ms) = (input + 1, id + 1, ms + 50);
                plan
            };
            step(&mut l, false);
            let mut keyframes = 0;
            // A loss every 250 ms, each repaired, a kept frame decoded after.
            for _ in 0..4 {
                keyframes += matches!(step(&mut l, true), LtrPlan::Keyframe) as u32;
                for _ in 0..4 {
                    step(&mut l, false);
                }
            }
            assert_eq!(keyframes, if ok { 0 } else { 1 }, "repairok {ok}");
        }
    }
}
