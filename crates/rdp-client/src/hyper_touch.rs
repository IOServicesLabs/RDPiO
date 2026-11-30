//! A client's fingers as Windows touch (`InjectTouchInput`): taps, flicks,
//! press-and-hold, pinch and the edge swipes work as on a touch screen, not
//! as a mouse that jumps to each finger.
//!
//! What Windows wants of injected touch — each of which a second finger runs
//! into at once:
//!
//! - a frame carries every contact that is down: the fingers of one moment
//!   go in one frame ([`apply_frame`]), the others riding along as they are;
//! - a contact that rests is told again now and then ([`keep_alive`]);
//! - a contact lifts where its last frame put it, or the frame is refused
//!   and every contact cancelled;
//! - frames come at least 0.1 ms apart (`ERROR_NOT_READY` otherwise, and the
//!   same frame is to be sent again).
//!
//! The contacts kept here are the ones Windows took: a frame it refuses
//! changes nothing, and after a refusal that sending again doesn't cure,
//! every contact is let go — the next finger to land starts clean, instead
//! of every later frame being refused for a contact Windows no longer has.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rdp_hyper::input::TouchPhase;
use windows::Win32::Foundation::{ERROR_NOT_READY, POINT};
use windows::Win32::UI::HiDpi::{SetThreadDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
use windows::Win32::UI::Input::Pointer::{
    InitializeTouchInjection, InjectTouchInput, POINTER_FLAGS, POINTER_FLAG_CANCELED, POINTER_FLAG_DOWN, POINTER_FLAG_INCONTACT,
    POINTER_FLAG_INRANGE, POINTER_FLAG_UP, POINTER_FLAG_UPDATE, POINTER_INFO, POINTER_TOUCH_INFO, TOUCH_FEEDBACK_DEFAULT,
};
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, PT_TOUCH, SM_CXSCREEN, SM_CYSCREEN, TOUCH_FLAG_NONE, TOUCH_MASK_NONE};

/// Most fingers at once (Windows' own touch screens report 10).
const MAX_CONTACTS: usize = 10;
/// A resting finger is told again this often (or Windows cancels it).
const HOLD_REFRESH: Duration = Duration::from_millis(100);
/// Touch injection that couldn't start (the secure desktop was up, say) is
/// tried again after this.
const INIT_RETRY: Duration = Duration::from_secs(5);
/// Frames go at least this far apart: Windows refuses one that comes less
/// than 0.1 ms after the one before.
const FRAME_GAP: Duration = Duration::from_micros(150);
/// A frame refused as too soon is sent again this many times.
const TOO_SOON_RETRIES: u32 = 3;
/// Refused frames are reported at most this often (a finger moves a hundred
/// times a second).
const REPORT_EVERY: Duration = Duration::from_secs(5);

/// Frames Windows refused (after sending again), since the process started.
static REFUSED: AtomicU32 = AtomicU32::new(0);
/// Times Windows said a frame came too soon (and it was sent again).
static TOO_SOON: AtomicU32 = AtomicU32::new(0);

/// What a finger did: its id on the stream, the phase, where (screen pixels).
type Event = (u8, TouchPhase, (i32, i32));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Contact {
    slot: u32,
    at: (i32, i32),
}

/// The contacts Windows holds for us, by the finger's id on the stream.
type Contacts = BTreeMap<u8, Contact>;

/// What a frame says of a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Says {
    Down,
    /// Down still: moved, or resting where it was.
    Update,
    Up,
    /// Lifted without a tap.
    Canceled,
}

/// One `InjectTouchInput` call: every contact, in slot order.
type Frame = Vec<(u32, (i32, i32), Says)>;

/// The frame for `events` (the fingers of one moment, one event each) on top
/// of `contacts`, and the contacts once Windows has taken it. `None` when the
/// events change nothing: a finger Windows doesn't have moving or lifting, one
/// finger too many landing, a finger landing that is down already (the caller
/// lifts that one first: see [`lost_lifts`]).
fn plan(contacts: &Contacts, events: &[Event]) -> Option<(Frame, Contacts)> {
    let mut next = contacts.clone();
    // What this frame says of a slot (a contact not in here rests).
    let mut said: BTreeMap<u32, ((i32, i32), Says)> = BTreeMap::new();
    for &(id, phase, at) in events {
        match phase {
            TouchPhase::Down => {
                if next.contains_key(&id) {
                    continue;
                }
                // (Not a slot whose finger lifts in this very frame: a
                // contact is in a frame once.)
                let Some(slot) = (0..MAX_CONTACTS as u32).find(|s| !said.contains_key(s) && next.values().all(|c| c.slot != *s)) else {
                    continue;
                };
                next.insert(id, Contact { slot, at });
                said.insert(slot, (at, Says::Down));
            }
            TouchPhase::Move => {
                let Some(c) = next.get_mut(&id) else { continue };
                c.at = at;
                // (A finger that landed in this frame lands where it is now.)
                said.entry(c.slot).and_modify(|s| s.0 = at).or_insert((at, Says::Update));
            }
            TouchPhase::Up | TouchPhase::Cancel => {
                let Some(c) = next.remove(&id) else { continue };
                let Some(taken) = contacts.get(&id) else {
                    // (Landed and lifted in one frame: Windows never had it.)
                    said.remove(&c.slot);
                    continue;
                };
                // Where Windows last saw it, not where the event says: a lift
                // anywhere else is refused, and every contact cancelled with it.
                said.insert(c.slot, (taken.at, if phase == TouchPhase::Up { Says::Up } else { Says::Canceled }));
            }
        }
    }
    if said.is_empty() {
        return None;
    }
    let mut frame: Frame = contacts.values().filter(|c| !said.contains_key(&c.slot)).map(|c| (c.slot, c.at, Says::Update)).collect();
    frame.extend(said.into_iter().map(|(slot, (at, says))| (slot, at, says)));
    frame.sort_unstable_by_key(|c| c.0);
    Some((frame, next))
}

/// Lifts for the fingers in `events` that land while `contacts` has them down:
/// their lift was lost on the way. They go in a frame of their own, first.
fn lost_lifts(contacts: &Contacts, events: &[Event]) -> Vec<Event> {
    events
        .iter()
        .filter(|(id, phase, _)| *phase == TouchPhase::Down && contacts.contains_key(id))
        .map(|&(id, _, at)| (id, TouchPhase::Cancel, at))
        .collect()
}

/// Every contact resting where it is: what keeps them alive.
fn resting_frame(contacts: &Contacts) -> Frame {
    let mut frame: Frame = contacts.values().map(|c| (c.slot, c.at, Says::Update)).collect();
    frame.sort_unstable_by_key(|c| c.0);
    frame
}

/// `frame` through `inject`; `contacts` become `next` only if it was taken.
/// Refused: every contact is let go (cancelled through `inject`, whatever it
/// answers — Windows may have dropped them already) and forgotten, and the
/// error comes back.
fn commit(
    contacts: &mut Contacts,
    frame: &Frame,
    next: Contacts,
    inject: &mut dyn FnMut(&Frame) -> windows::core::Result<()>,
) -> windows::core::Result<()> {
    match inject(frame) {
        Ok(()) => {
            *contacts = next;
            Ok(())
        }
        Err(e) => {
            if !contacts.is_empty() {
                let mut cancel: Frame = contacts.values().map(|c| (c.slot, c.at, Says::Canceled)).collect();
                cancel.sort_unstable_by_key(|c| c.0);
                let _ = inject(&cancel);
                contacts.clear();
            }
            Err(e)
        }
    }
}

/// `events` as one frame through `inject` (see [`plan`] and [`commit`]). The
/// frame comes back with the error when it was refused.
fn step(
    contacts: &mut Contacts,
    events: &[Event],
    inject: &mut dyn FnMut(&Frame) -> windows::core::Result<()>,
) -> Result<(), (windows::core::Error, Frame)> {
    let Some((frame, next)) = plan(contacts, events) else { return Ok(()) };
    commit(contacts, &frame, next, inject).map_err(|e| (e, frame))
}

/// A frame Windows refused, for the log.
struct Refusal {
    error: windows::core::Error,
    frame: Frame,
    /// Contacts let go with it.
    let_go: usize,
    /// Refusals not reported since the last one that was.
    unreported: u32,
}

struct Touch {
    ready: bool,
    failed_at: Option<Instant>,
    /// The contacts Windows holds, as of the last frame it took.
    contacts: Contacts,
    /// When the last frame went (taken or not).
    last: Option<Instant>,
    /// The stream whose fingers these are (a reconnect's new stream may start
    /// before the old one's thread finishes; its cleanup mustn't lift them).
    owner: u64,
    /// When a refusal was last reported, and how many weren't since.
    reported: Option<Instant>,
    unreported: u32,
}

static TOUCH: Mutex<Touch> = Mutex::new(Touch {
    ready: false,
    failed_at: None,
    contacts: BTreeMap::new(),
    last: None,
    owner: 0,
    reported: None,
    unreported: 0,
});

/// Run `f` in physical pixels: injection and the screen's size both, whatever
/// this process's DPI awareness (a scaled desktop would move every touch).
fn physical<T>(f: impl FnOnce() -> T) -> T {
    unsafe {
        let old = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let out = f();
        if !old.is_invalid() {
            SetThreadDpiAwarenessContext(old);
        }
        out
    }
}

/// Stream position (0..=65535 across the primary monitor, the one streamed)
/// → screen pixels. (Call inside [`physical`].)
fn to_pixels(x: u16, y: u16) -> (i32, i32) {
    let (w, h) = unsafe { (GetSystemMetrics(SM_CXSCREEN).max(1), GetSystemMetrics(SM_CYSCREEN).max(1)) };
    ((x as i64 * (w - 1) as i64 / 65535) as i32, (y as i64 * (h - 1) as i64 / 65535) as i32)
}

fn flags(says: Says) -> POINTER_FLAGS {
    match says {
        Says::Down => POINTER_FLAG_DOWN | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT,
        Says::Update => POINTER_FLAG_UPDATE | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT,
        Says::Up => POINTER_FLAG_UP,
        Says::Canceled => POINTER_FLAG_UP | POINTER_FLAG_CANCELED,
    }
}

/// `frame` to Windows: no sooner than [`FRAME_GAP`] after the frame before,
/// and again when Windows still says too soon.
fn os_inject(last: &mut Option<Instant>, frame: &Frame) -> windows::core::Result<()> {
    let infos: Vec<POINTER_TOUCH_INFO> = frame
        .iter()
        .map(|&(slot, (x, y), says)| POINTER_TOUCH_INFO {
            pointerInfo: POINTER_INFO { pointerType: PT_TOUCH, pointerId: slot, ptPixelLocation: POINT { x, y }, pointerFlags: flags(says), ..Default::default() },
            touchFlags: TOUCH_FLAG_NONE,
            touchMask: TOUCH_MASK_NONE,
            ..Default::default()
        })
        .collect();
    let mut tries = 0;
    loop {
        // (A sixth of a millisecond at most, and only when two frames follow
        // each other at once; a sleep would take ten times as long.)
        while last.is_some_and(|l| l.elapsed() < FRAME_GAP) {
            std::hint::spin_loop();
        }
        let result = physical(|| unsafe { InjectTouchInput(&infos) });
        *last = Some(Instant::now());
        match result {
            Err(e) if e.code() == ERROR_NOT_READY.to_hresult() && tries < TOO_SOON_RETRIES => {
                TOO_SOON.fetch_add(1, Ordering::Relaxed);
                tries += 1;
            }
            other => return other,
        }
    }
}

impl Touch {
    fn ready(&mut self) -> bool {
        if self.ready {
            return true;
        }
        if self.failed_at.is_some_and(|t| t.elapsed() < INIT_RETRY) {
            return false;
        }
        match unsafe { InitializeTouchInjection(MAX_CONTACTS as u32, TOUCH_FEEDBACK_DEFAULT) } {
            Ok(()) => self.ready = true,
            Err(e) => {
                tracing::warn!(error = %e, "touch injection unavailable for now; touches are dropped");
                self.failed_at = Some(Instant::now());
            }
        }
        self.ready
    }

    /// A refused frame, counted; `Some` when it is due a line in the log.
    fn refused(&mut self, error: windows::core::Error, frame: Frame, let_go: usize) -> Option<Refusal> {
        REFUSED.fetch_add(1, Ordering::Relaxed);
        if self.reported.is_some_and(|t| t.elapsed() < REPORT_EVERY) {
            self.unreported += 1;
            return None;
        }
        self.reported = Some(Instant::now());
        Some(Refusal { error, frame, let_go, unreported: std::mem::take(&mut self.unreported) })
    }

    /// `events` (screen pixels) as one frame.
    fn frame(&mut self, events: &[Event]) -> Option<Refusal> {
        let held = self.contacts.len();
        let last = &mut self.last;
        match step(&mut self.contacts, events, &mut |f| os_inject(last, f)) {
            Ok(()) => None,
            Err((error, frame)) => self.refused(error, frame, held),
        }
    }

    /// The fingers of one moment, one event each (stream positions).
    fn apply(&mut self, events: &[(u8, TouchPhase, u16, u16)]) -> Option<Refusal> {
        if !self.ready() {
            return None;
        }
        let events: Vec<Event> = physical(|| events.iter().map(|&(id, phase, x, y)| (id, phase, to_pixels(x, y))).collect());
        let lost = lost_lifts(&self.contacts, &events);
        let first = if lost.is_empty() { None } else { self.frame(&lost) };
        let second = self.frame(&events);
        first.or(second)
    }

    /// The resting contacts, told again.
    fn hold(&mut self) -> Option<Refusal> {
        let frame = resting_frame(&self.contacts);
        let (held, next) = (self.contacts.len(), self.contacts.clone());
        let last = &mut self.last;
        match commit(&mut self.contacts, &frame, next, &mut |f| os_inject(last, f)) {
            Ok(()) => None,
            Err(error) => self.refused(error, frame, held),
        }
    }

    /// Every contact lifted without a tap, in one frame.
    fn cancel_all(&mut self) -> Option<Refusal> {
        let all: Vec<Event> = self.contacts.iter().map(|(&id, c)| (id, TouchPhase::Cancel, c.at)).collect();
        self.frame(&all)
    }
}

/// (Outside the lock: nothing waits on the log with the fingers held up.)
fn report(refusal: Option<Refusal>) {
    let Some(r) = refusal else { return };
    let frame = r.frame.iter().map(|(slot, (x, y), says)| format!("{slot}:{says:?}@{x},{y}")).collect::<Vec<_>>().join(" ");
    #[cfg(test)]
    {
        *tests::LAST_REFUSAL.lock().unwrap() = Some(format!("{} [{frame}]", r.error));
    }
    tracing::warn!(
        error = %r.error,
        frame = %frame,
        let_go = r.let_go,
        unreported = r.unreported,
        "Windows refused a touch frame; the fingers on the screen are let go until they land again"
    );
}

/// The fingers of one moment from the client of stream `owner`, one event
/// each (any id unique to the stream; position 0..=65535 across the stream):
/// one frame to Windows.
pub fn apply_frame(owner: u64, events: &[(u8, TouchPhase, u16, u16)]) {
    let refusal = {
        let mut t = TOUCH.lock().unwrap();
        let mut old = None;
        if t.owner != owner {
            // A new stream: whatever an old one left down goes first.
            old = t.cancel_all();
            t.owner = owner;
        }
        let new = t.apply(events);
        old.or(new)
    };
    report(refusal);
}

/// Call often (the input thread's loop): fingers resting on the client's
/// screen are told to Windows again before it gives up on them.
pub fn keep_alive() {
    let refusal = {
        let mut t = TOUCH.lock().unwrap();
        if t.contacts.is_empty() || t.last.is_some_and(|l| l.elapsed() < HOLD_REFRESH) {
            return;
        }
        t.hold()
    };
    report(refusal);
}

/// Fingers rest on the client's screen (`keep_alive` is due every
/// `HOLD_REFRESH`).
pub fn resting() -> bool {
    !TOUCH.lock().unwrap().contacts.is_empty()
}

/// Lift stream `owner`'s fingers (its client left mid-touch), without a tap.
pub fn release_all(owner: u64) {
    let refusal = {
        let mut t = TOUCH.lock().unwrap();
        if t.owner != owner {
            return;
        }
        t.cancel_all()
    };
    report(refusal);
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::ERROR_INVALID_PARAMETER;
    use TouchPhase::{Cancel, Down, Move, Up};

    /// The last refused frame reported (for [`two_fingers_reach_a_window`]).
    pub(super) static LAST_REFUSAL: Mutex<Option<String>> = Mutex::new(None);

    /// Runs `events` as a frame Windows takes; the frames sent.
    fn take(contacts: &mut Contacts, events: &[Event]) -> Vec<Frame> {
        let mut sent = Vec::new();
        step(contacts, events, &mut |f| {
            sent.push(f.clone());
            Ok(())
        })
        .unwrap();
        sent
    }

    /// Two fingers down (stream ids 7 and 3: slots 0 and 1).
    fn two_down() -> Contacts {
        let mut c = Contacts::new();
        take(&mut c, &[(7, Down, (10, 10))]);
        take(&mut c, &[(3, Down, (50, 50))]);
        c
    }

    #[test]
    fn a_second_finger_lands_in_a_frame_with_the_first() {
        let mut c = Contacts::new();
        assert_eq!(take(&mut c, &[(7, Down, (10, 10))]), [vec![(0, (10, 10), Says::Down)]]);
        // The one already down rides along, as it is.
        assert_eq!(take(&mut c, &[(3, Down, (50, 50))]), [vec![(0, (10, 10), Says::Update), (1, (50, 50), Says::Down)]]);
        // Two landing in the same moment: one frame.
        let mut c = Contacts::new();
        assert_eq!(take(&mut c, &[(7, Down, (10, 10)), (3, Down, (50, 50))]), [vec![(0, (10, 10), Says::Down), (1, (50, 50), Says::Down)]]);
    }

    #[test]
    fn fingers_moving_together_move_in_one_frame() {
        let mut c = two_down();
        assert_eq!(take(&mut c, &[(7, Move, (12, 10)), (3, Move, (48, 50))]), [vec![(0, (12, 10), Says::Update), (1, (48, 50), Says::Update)]]);
        // One moving: the other rests where it was.
        assert_eq!(take(&mut c, &[(3, Move, (40, 50))]), [vec![(0, (12, 10), Says::Update), (1, (40, 50), Says::Update)]]);
    }

    #[test]
    fn a_finger_lifts_where_windows_last_saw_it() {
        let mut c = two_down();
        take(&mut c, &[(7, Move, (12, 10))]);
        // (The lift's own position is somewhere else: not used.)
        assert_eq!(take(&mut c, &[(7, Up, (99, 99))]), [vec![(0, (12, 10), Says::Up), (1, (50, 50), Says::Update)]]);
        assert_eq!(c.keys().copied().collect::<Vec<_>>(), [3]);
        assert_eq!(take(&mut c, &[(3, Cancel, (0, 0))]), [vec![(1, (50, 50), Says::Canceled)]]);
        assert!(c.is_empty());
        // The slots are free again.
        assert_eq!(take(&mut c, &[(9, Down, (5, 5))]), [vec![(0, (5, 5), Says::Down)]]);
    }

    #[test]
    fn a_finger_landing_as_another_lifts_takes_another_slot() {
        let mut c = two_down();
        assert_eq!(
            take(&mut c, &[(7, Up, (10, 10)), (9, Down, (5, 5))]),
            [vec![(0, (10, 10), Says::Up), (1, (50, 50), Says::Update), (2, (5, 5), Says::Down)]]
        );
        assert_eq!(c.get(&9).map(|c| c.slot), Some(2));
    }

    #[test]
    fn what_windows_never_had_changes_nothing() {
        let mut c = two_down();
        // An unknown finger moving and lifting; a finger landing and lifting
        // within one frame.
        assert!(take(&mut c, &[(8, Move, (1, 1))]).is_empty());
        assert!(take(&mut c, &[(8, Up, (1, 1))]).is_empty());
        assert!(take(&mut c, &[(8, Down, (1, 1)), (8, Up, (1, 1))]).is_empty());
        assert_eq!(c, two_down());
    }

    #[test]
    fn an_eleventh_finger_is_left_out() {
        let mut c = Contacts::new();
        for id in 0..10u8 {
            take(&mut c, &[(id, Down, (id as i32, 0))]);
        }
        let ten = c.clone();
        assert!(take(&mut c, &[(10, Down, (10, 0))]).is_empty());
        assert!(take(&mut c, &[(10, Move, (11, 0))]).is_empty());
        assert!(take(&mut c, &[(10, Up, (11, 0))]).is_empty());
        assert_eq!(c, ten);
        // The ten still move, all in the frame.
        let sent = take(&mut c, &[(4, Move, (4, 9))]);
        assert_eq!(sent[0].len(), 10);
        assert_eq!(sent[0][4], (4, (4, 9), Says::Update));
    }

    #[test]
    fn a_finger_landing_twice_is_lifted_first() {
        let c = two_down();
        assert_eq!(lost_lifts(&c, &[(3, Down, (60, 60)), (9, Down, (5, 5)), (7, Move, (1, 1))]), [(3, Cancel, (60, 60))]);
        // (And without that lift, its landing again changes nothing.)
        assert_eq!(plan(&c, &[(3, Down, (60, 60))]), None);
    }

    #[test]
    fn a_refused_frame_lets_every_finger_go() {
        let refused = || windows::core::Error::from_hresult(ERROR_INVALID_PARAMETER.to_hresult());
        let mut c = two_down();
        let mut sent = Vec::new();
        let (error, frame) = step(&mut c, &[(7, Up, (99, 99))], &mut |f| {
            sent.push(f.clone());
            Err(refused())
        })
        .unwrap_err();
        assert_eq!(error.code(), ERROR_INVALID_PARAMETER.to_hresult());
        assert_eq!(frame, sent[0]);
        // Both cancelled where they were (best effort), and forgotten.
        assert_eq!(sent[1], vec![(0, (10, 10), Says::Canceled), (1, (50, 50), Says::Canceled)]);
        assert_eq!(sent.len(), 2);
        assert!(c.is_empty());
        // The finger still on the client's screen does nothing more...
        assert!(take(&mut c, &[(3, Move, (51, 50))]).is_empty());
        assert!(take(&mut c, &[(3, Up, (51, 50))]).is_empty());
        // ...and the next to land starts clean.
        assert_eq!(take(&mut c, &[(3, Down, (20, 20))]), [vec![(0, (20, 20), Says::Down)]]);

        // A landing Windows refuses is not kept (nothing to let go).
        let mut c = Contacts::new();
        let mut calls = 0;
        assert!(step(&mut c, &[(1, Down, (1, 1))], &mut |_| {
            calls += 1;
            Err(refused())
        })
        .is_err());
        assert_eq!(calls, 1);
        assert!(c.is_empty());
    }

    #[test]
    fn resting_fingers_are_told_again_as_they_are() {
        let c = two_down();
        assert_eq!(resting_frame(&c), vec![(0, (10, 10), Says::Update), (1, (50, 50), Says::Update)]);
    }

    /// Real touch on this PC, into the stream's own kind of window: two
    /// fingers reach it as two contacts — landing in the same frame and
    /// spreading apart, then landing, moving and lifting one right after the
    /// other with no time between the calls (what Windows refuses as too soon
    /// unless the calls are spaced). Not while someone uses this PC: for a
    /// second or two the touches are real.
    /// `cargo test -p rdp-client --bin rdpio two_fingers_reach_a_window -- --ignored --nocapture`
    #[test]
    #[ignore = "injects touch on this PC's screen"]
    fn two_fingers_reach_a_window() {
        use crate::window::{RawInput, Window};
        use windows::Win32::Foundation::HWND;
        use windows::Win32::Graphics::Gdi::ClientToScreen;
        use windows::Win32::UI::WindowsAndMessaging::{SetWindowPos, HWND_TOPMOST, SWP_SHOWWINDOW};

        const OWNER: u64 = u64::MAX;
        let window = Window::new("rdpio touch test", 800, 500).unwrap();
        let hwnd = HWND(window.hwnd_raw() as _);
        unsafe {
            let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), 200, 200, 800, 500, SWP_SHOWWINDOW);
        }
        // What the window heard of its fingers while `ms` passed.
        let listen = |ms: u64| {
            let mut heard = Vec::new();
            let until = Instant::now() + Duration::from_millis(ms);
            while Instant::now() < until {
                let _ = window.pump();
                heard.extend(window.drain_input().into_iter().filter_map(|r| match r {
                    RawInput::Touch { id, x, phase, .. } => Some((id, x, phase)),
                    _ => None,
                }));
                std::thread::sleep(Duration::from_millis(1));
            }
            heard
        };
        listen(300);
        // A place in the window, as a stream position (`to_pixels` back).
        let at = |x: i32, y: i32| {
            let mut p = POINT { x, y };
            physical(|| unsafe {
                let _ = ClientToScreen(hwnd, &mut p);
                let (w, h) = (GetSystemMetrics(SM_CXSCREEN).max(2) as i64 - 1, GetSystemMetrics(SM_CYSCREEN).max(2) as i64 - 1);
                // (Rounded up: `to_pixels` rounds down.)
                (((p.x as i64 * 65535 + w - 1) / w) as u16, ((p.y as i64 * 65535 + h - 1) / h) as u16)
            })
        };
        let finger = |id: u8, phase: TouchPhase, x: i32| {
            let (x, y) = at(x, 250);
            (id, phase, x, y)
        };
        // Two fingers were down at once, one went left and one right, both lifted.
        let check = |heard: &[(u32, i32, u8)], what: &str| {
            let (mut down, mut most) = (std::collections::BTreeSet::new(), 0);
            let mut travel: BTreeMap<u32, (i32, i32)> = BTreeMap::new();
            for &(id, x, phase) in heard {
                match phase {
                    0 => {
                        down.insert(id);
                    }
                    1 => {
                        down.remove(&id);
                    }
                    _ => {}
                }
                most = most.max(down.len());
                travel.entry(id).and_modify(|t| t.1 = x).or_insert((x, x));
            }
            println!("{what}: {} touch events, fingers {travel:?}", heard.len());
            assert_eq!(most, 2, "{what}: two fingers were never down at once");
            assert!(down.is_empty(), "{what}: a finger never lifted");
            assert!(travel.values().any(|&(from, to)| to - from <= -60), "{what}: no finger went left");
            assert!(travel.values().any(|&(from, to)| to - from >= 60), "{what}: no finger went right");
        };
        let before = REFUSED.load(Ordering::Relaxed);
        // Windows took every frame so far (said first: it explains the rest).
        let taken = |what: &str| {
            assert!(TOUCH.lock().unwrap().ready, "{what}: touch injection couldn't start (is this desktop locked?)");
            let last = LAST_REFUSAL.lock().unwrap().clone();
            assert_eq!(REFUSED.load(Ordering::Relaxed), before, "{what}: Windows refused a frame (is this desktop locked?): {last:?}");
        };

        // In one frame each, as the host gathers them.
        apply_frame(OWNER, &[finger(0, Down, 300), finger(1, Down, 500)]);
        taken("landing together");
        let mut heard = listen(30);
        for i in 1..=20 {
            apply_frame(OWNER, &[finger(0, Move, 300 - i * 5), finger(1, Move, 500 + i * 5)]);
            heard.extend(listen(8));
        }
        apply_frame(OWNER, &[finger(0, Up, 200), finger(1, Up, 600)]);
        heard.extend(listen(150));
        taken("together");
        let together = heard;

        // One call a finger, back to back.
        apply_frame(OWNER, &[finger(0, Down, 300)]);
        apply_frame(OWNER, &[finger(1, Down, 500)]);
        let mut heard = listen(30);
        for i in 1..=20 {
            apply_frame(OWNER, &[finger(0, Move, 300 - i * 5)]);
            apply_frame(OWNER, &[finger(1, Move, 500 + i * 5)]);
            heard.extend(listen(8));
        }
        apply_frame(OWNER, &[finger(0, Up, 200)]);
        apply_frame(OWNER, &[finger(1, Up, 600)]);
        heard.extend(listen(150));
        release_all(OWNER);
        taken("back to back");
        println!("Windows took every frame; it said \"too soon\" {} times (sent again)", TOO_SOON.load(Ordering::Relaxed));
        // (A locked desktop takes the frames and gives the window nothing.)
        check(&together, "together");
        check(&heard, "back to back");
    }
}
