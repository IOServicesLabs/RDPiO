//! Hyper Accelerator host agent (`rdpio --hyper-host`).
//!
//! Runs in the user's own session, elevated (`--hyper-install` registers a
//! logon task for that). It sleeps until the session is being used over RDP,
//! then offers Hyper to the rdpio client over the private `RDPIO.HYPER`
//! channel. Once the client has proved the UDP path works, the agent moves the
//! session off RDP and onto the physical console (`tscon … /dest:console`) —
//! that is what escapes RDP's 60 Hz virtual display — raises the monitor to
//! the refresh rate the client asked for, and streams it: Desktop Duplication
//! → GPU colour conversion → hardware H.264 → FEC + AES-GCM over UDP. Client
//! input is injected with `SendInput`. When the client leaves (or goes quiet)
//! the monitor's mode is restored and the PC is locked. Ctrl+Alt+F12 pressed
//! at the host takes the PC back instead: the stream ends and the console
//! stays with whoever is sitting there, unlocked.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rdp_gpu::hyper::{list_monitors, DesktopCapture, HwEncoder};
use rdp_hyper::control::{self, Control, Handshake, CHANNEL_NAME, PROTOCOL};
use rdp_hyper::input::{InputEvent, InputReceiver};
use rdp_hyper::ltr::{Ltr, LtrPlan};
use rdp_hyper::pause::{self, PauseRelease, Released};
use rdp_hyper::rate::{Limits, RateController};
use rdp_hyper::video::{packetize_shards, parity_shards, FrameBuffers, OutFrame, Shards};
use rdp_hyper::wire::{random_key, Direction, Kind, Session};
use windows::core::PCSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSVirtualChannelClose, WTSVirtualChannelOpenEx, WTSVirtualChannelRead,
    WTSVirtualChannelWrite, WTS_CHANNEL_OPTION_DYNAMIC, WTS_CURRENT_SESSION,
};
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};

/// Host agent settings.
#[derive(Debug, Clone)]
pub struct HostOptions {
    pub port: u16,
    /// Cap on the refresh rate the agent will switch the monitor to.
    pub max_fps: Option<u32>,
    /// Bitrate ceiling.
    pub max_mbps: u32,
    /// Encode at this size instead of the desktop's (scaled on the GPU).
    pub stream_size: Option<(u32, u32)>,
    /// The client's screen: stream the desktop scaled down to fit it (never
    /// up). Per client; `stream_size` wins.
    pub fit_to: Option<(u32, u32)>,
    /// Start in office mode (the client switches with `Control::Mode`).
    pub office: bool,
    /// Office mode with the encoder's fast preset.
    pub fast_text: bool,
    /// Leave all host monitors on even when the client has fewer.
    pub keep_monitors: bool,
}

/// How a stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamEnd {
    /// The client said goodbye (window closed).
    Bye,
    /// The client went quiet (network drop) — it may come back.
    Lost,
    /// The console moved to another session (a sign-out, a user switch): the
    /// agent there takes over, and the client reconnects to it.
    Moved,
    /// The service is stopping (an update, a restart): put back and locked
    /// like a goodbye, but the client is told to reconnect, not that it's over.
    Stopping,
    /// The power source changed (Host GPU: Auto): the client is told to sign
    /// in again at once, and its new sign-in puts the stream on the other GPU
    /// with the codec and rate that GPU takes (see host_battery). Nothing is
    /// put back or locked meanwhile.
    GpuMove,
    /// Someone at the host pressed Ctrl+Alt+F12: the stream ends at once and
    /// the console stays with whoever is sitting there, unlocked.
    Takeover,
    /// The stream's virtual monitor went away with its driver: the client is
    /// told to sign in again, and its new sign-in gets a new monitor (the
    /// driver restarted meanwhile, or the host's own). Nothing is put back or
    /// locked meanwhile.
    DisplayLost,
    /// The capture or the encoder failed after the stream had run: the client
    /// is told to sign in again onto a fresh pipeline, like
    /// [`StreamEnd::DisplayLost`]. A stream that keeps breaking ends as an
    /// error instead (see [`Breaks`]).
    Broke,
}

/// How many times a stream may break (or lose its display) and have its
/// client sign in again, within [`BREAKS_WITHIN`]; the next ends the session
/// (goodbye, the console locked), as any failed stream did before.
const BREAKS_ALLOWED: usize = 2;
const BREAKS_WITHIN: Duration = Duration::from_secs(120);

/// When the direct agent's streams last broke (see [`StreamEnd::Broke`]).
#[derive(Default)]
struct Breaks(Vec<Instant>);

impl Breaks {
    /// Note a break at `now`; whether the client may still come back.
    fn note(&mut self, now: Instant) -> bool {
        self.0.retain(|&t| now.saturating_duration_since(t) < BREAKS_WITHIN);
        self.0.push(now);
        self.0.len() <= BREAKS_ALLOWED
    }
}

/// The agent's breaks so far (one stream at a time: locked only to note one).
static BREAKS: Mutex<Breaks> = Mutex::new(Breaks(Vec::new()));

/// A stream that broke as `end`: the client comes back, unless streams have
/// broken too often lately; then `error` ends it as a failure.
fn come_back(end: StreamEnd, error: Box<dyn std::error::Error>) -> Result<StreamEnd, Box<dyn std::error::Error>> {
    let again = BREAKS.lock().unwrap().note(Instant::now());
    if again {
        Ok(end)
    } else {
        tracing::warn!(?end, times = BREAKS_ALLOWED + 1, secs = BREAKS_WITHIN.as_secs(), "the stream broke too often; ending the session");
        Err(error)
    }
}

/// Set by the takeover hook the moment the physical combo is pressed; the
/// stream loop reads it and ends as [`StreamEnd::Takeover`].
static TAKEOVER_PRESSED: AtomicBool = AtomicBool::new(false);
/// The takeover watch thread's pump sees this and exits (the hook with it).
static TAKEOVER_WATCH_STOP: AtomicBool = AtomicBool::new(false);
static TAKEOVER_THREAD_ID: AtomicU32 = AtomicU32::new(0);

/// While a stream runs, a low-level keyboard hook watches the host's own
/// keyboard: **Ctrl+Alt+F12 pressed physically takes the PC back** — the
/// stream ends (the client sees `Control::HostTakeover`), the monitor mode is
/// restored, and the console is left unlocked with whoever is sitting at it.
/// Input injected for the streamer doesn't count (`LLKHF_INJECTED`), so only
/// a hand at the host can take over, and the combo is swallowed before the
/// session — or the streamer — sees it.
struct TakeoverWatch {
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TakeoverWatch {
    fn start() -> Self {
        TAKEOVER_PRESSED.store(false, Ordering::SeqCst);
        TAKEOVER_WATCH_STOP.store(false, Ordering::SeqCst);
        TAKEOVER_THREAD_ID.store(0, Ordering::SeqCst);
        Self { thread: Some(std::thread::spawn(takeover_watch_thread)) }
    }

    /// The combo was pressed.
    fn requested(&self) -> bool {
        TAKEOVER_PRESSED.load(Ordering::SeqCst)
    }
}

impl Drop for TakeoverWatch {
    fn drop(&mut self) {
        use windows::Win32::Foundation::{LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{PostThreadMessageW, WM_QUIT};
        TAKEOVER_WATCH_STOP.store(true, Ordering::SeqCst);
        // Wake the blocking GetMessageW loop immediately via WM_QUIT.
        for _ in 0..50 {
            let tid = TAKEOVER_THREAD_ID.load(Ordering::SeqCst);
            if tid != 0 {
                let posted = unsafe { PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0)) };
                if posted.is_ok() {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        TAKEOVER_THREAD_ID.store(0, Ordering::SeqCst);
    }
}

/// The hook's callbacks fire on the thread that installed it: this one blocks
/// in `GetMessageW` (0 wakeups/s, 0 ms keyboard-hook latency) until `Drop`
/// posts `WM_QUIT`, then unhooks cleanly.
fn takeover_watch_thread() {
    use windows::Win32::Foundation::HINSTANCE;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::WindowsAndMessaging::*;
    unsafe {
        // Force creation of this thread's message queue before publishing its tid
        // so PostThreadMessageW(WM_QUIT) from Drop never races queue creation.
        let mut msg = MSG::default();
        let _ = PeekMessageW(&mut msg, None, WM_USER, WM_USER, PM_NOREMOVE);
        let hmod = GetModuleHandleW(None).unwrap_or_default();
        let hook = match SetWindowsHookExW(WH_KEYBOARD_LL, Some(takeover_hook), Some(HINSTANCE(hmod.0)), 0) {
            Ok(h) => Some(h),
            Err(e) => {
                tracing::warn!(error = %e, "takeover watch failed to install; Ctrl+Alt+F12 won't end the stream");
                None
            }
        };
        TAKEOVER_THREAD_ID.store(GetCurrentThreadId(), Ordering::SeqCst);
        if !TAKEOVER_WATCH_STOP.load(Ordering::SeqCst) {
            while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
                if TAKEOVER_WATCH_STOP.load(Ordering::SeqCst) {
                    break;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        if let Some(h) = hook {
            let _ = UnhookWindowsHookEx(h);
        }
    }
}

unsafe extern "system" fn takeover_hook(
    code: i32,
    wparam: windows::Win32::Foundation::WPARAM,
    lparam: windows::Win32::Foundation::LPARAM,
) -> windows::Win32::Foundation::LRESULT {
    use windows::Win32::Foundation::LRESULT;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_CONTROL, VK_MENU};
    use windows::Win32::UI::WindowsAndMessaging::*;
    if code == HC_ACTION as i32 && matches!(wparam.0 as u32, WM_KEYDOWN | WM_SYSKEYDOWN) {
        let kb = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
        const VK_F12: u32 = 0x7B;
        let injected = kb.flags.0 & LLKHF_INJECTED.0 != 0;
        let ctrl = (GetAsyncKeyState(VK_CONTROL.0 as i32) as u16 & 0x8000) != 0;
        let alt = (GetAsyncKeyState(VK_MENU.0 as i32) as u16 & 0x8000) != 0;
        if !injected && ctrl && alt && kb.vkCode == VK_F12 {
            TAKEOVER_PRESSED.store(true, Ordering::SeqCst);
            tracing::info!("Ctrl+Alt+F12 at the host: taking the PC back from the stream");
            return LRESULT(1); // the session never sees the combo
        }
    }
    CallNextHookEx(None, code, wparam, lparam)
}

/// While a stream runs, what the host changed is written here, so a crashed
/// agent's successor can put it back (and lock the console) on start.
fn marker_path() -> std::path::PathBuf {
    crate::hyper_direct::data_dir().join("hyper-streaming.json")
}

fn mark_streaming() {
    // Each role's default (console, multimedia, communications), in
    // `wasapi::ROLES` order, and the session that's unlocked meanwhile — with
    // its sign-in time: after a restart the same session number can be a
    // fresh sign-in, which mustn't be locked for an old stream.
    let session = current_session_id();
    let doc = serde_json::json!({
        "output": crate::wasapi::default_ids(crate::wasapi::Flow::Render),
        "mic": crate::wasapi::default_ids(crate::wasapi::Flow::Capture),
        "session": session,
        "logon": session_info(session).map_or(0, |i| i.logon_time),
    });
    let _ = std::fs::write(marker_path(), doc.to_string());
    // If this process dies mid-stream, the console it unlocked is locked on
    // the way down (the next agent restores the rest from the marker).
    crate::crash::set_last_words(Some(lock_session));
}

/// The console is restored and locked (or handed back): nothing left for a
/// successor to recover. Callers of [`stream`] call this once they're done —
/// not `stream` itself, so a crash while the displays are put back and the
/// console locked is still recovered.
pub(crate) fn clear_streaming() {
    crate::crash::set_last_words(None);
    let _ = std::fs::remove_file(marker_path());
}

/// A previous agent died mid-stream: restore the audio devices and display
/// layout it changed, and lock the console it left unlocked.
pub(crate) fn recover_after_crash() {
    let Ok(text) = std::fs::read_to_string(marker_path()) else { return };
    tracing::warn!("previous Hyper stream didn't end cleanly; restoring the host and locking it");
    // (Clocks it held stay held until a restart otherwise.)
    GpuClockFloor::release();
    if let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) {
        for key in ["output", "mic"] {
            match doc.get(key) {
                // A marker from an older build: one id for every role.
                Some(serde_json::Value::String(id)) => {
                    let _ = crate::wasapi::set_default_endpoint(id);
                }
                Some(v) => {
                    if let Ok(ids) = serde_json::from_value::<Vec<Option<String>>>(v.clone()) {
                        let _ = crate::wasapi::restore_default_ids(&ids);
                    }
                }
                None => {}
            }
        }
    }
    unsafe {
        use windows::Win32::Devices::Display::*;
        let _ = SetDisplayConfig(None, None, SDC_APPLY | SDC_USE_DATABASE_CURRENT);
        let _ = windows::Win32::Graphics::Gdi::ChangeDisplaySettingsExW(
            windows::core::PCWSTR::null(),
            None,
            None,
            windows::Win32::Graphics::Gdi::CDS_TYPE(0),
            None,
        );
    }
    // Lock the session the stream left unlocked: ours after a crash and
    // restart, or — if the console has since moved on (a sign-out, another
    // user) — that one, never the newcomer's.
    let doc = serde_json::from_str::<serde_json::Value>(&text).ok();
    let streamed = doc.as_ref().and_then(|d| d.get("session")?.as_u64()).map(|s| s as u32);
    let logon = doc.as_ref().and_then(|d| d.get("logon")?.as_i64());
    // Still the sign-in that was streamed (not a fresh one after a restart).
    let same_logon = |s: u32| logon.is_some_and(|l| l != 0 && session_info(s).is_some_and(|i| i.logon_time == l));
    match streamed {
        Some(s) if !same_logon(s) => tracing::info!("the interrupted stream's sign-in is gone (a restart?); nothing to lock"),
        Some(s) if s != current_session_id() => unsafe {
            use windows::Win32::System::RemoteDesktop::{WTSDisconnectSession, WTS_CURRENT_SERVER_HANDLE};
            let _ = WTSDisconnectSession(Some(WTS_CURRENT_SERVER_HANDLE), s, false);
        },
        _ => lock_session(),
    }
    clear_streaming();
}

/// Lock the console. LockWorkStation can report success without locking
/// anything (as SYSTEM it depends on the desktop it's called from), so the
/// session's state is checked; a console that didn't lock is disconnected
/// instead — the sign-in screen shows either way, and the user's programs
/// keep running.
pub(crate) fn lock_session() {
    use windows::Win32::System::RemoteDesktop::{WTSDisconnectSession, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION};
    let session = current_session_id();
    if console_moved() {
        tracing::info!("this session isn't on the console now; nothing to lock");
        return;
    }
    let info = session_info(session);
    if info.as_ref().is_some_and(|i| i.locked == Some(true)) {
        tracing::info!("console already locked");
        return;
    }
    // The sign-in screen itself (nobody signed in): nothing to lock.
    if info.as_ref().is_some_and(|i| i.logon_time == 0) {
        return;
    }
    // As the signed-in user: SYSTEM's own LockWorkStation reports success
    // without locking. (The RDP-handoff agent is that user: it can't get the
    // token, and locks directly.)
    let requested = match crate::hyper_direct::lock_as_user(session) {
        Ok(()) => true,
        Err(_) => unsafe { windows::Win32::System::Shutdown::LockWorkStation().is_ok() },
    };
    if requested {
        let until = Instant::now() + Duration::from_secs(4);
        while Instant::now() < until {
            if session_info(session).and_then(|i| i.locked) == Some(true) {
                tracing::info!("console locked");
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    tracing::warn!(requested, "the console didn't lock; disconnecting the session instead (the sign-in screen shows)");
    unsafe {
        let _ = WTSDisconnectSession(Some(WTS_CURRENT_SERVER_HANDLE), WTS_CURRENT_SESSION, false);
    }
}

/// The physical console is another session's now (a sign-out, a user switch,
/// this one disconnected).
pub(crate) fn console_moved() -> bool {
    unsafe { windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId() != current_session_id() }
}

/// A session's lock state (`None`: Windows won't say) and sign-in time (0:
/// nobody signed in).
struct SessionInfo {
    locked: Option<bool>,
    logon_time: i64,
}

fn session_info(session: u32) -> Option<SessionInfo> {
    use windows::Win32::System::RemoteDesktop::*;
    unsafe {
        let mut buf = windows::core::PWSTR::null();
        let mut len = 0u32;
        WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session, WTSSessionInfoEx, &mut buf, &mut len).ok()?;
        if buf.is_null() {
            return None;
        }
        let info = buf.0 as *const WTSINFOEXW;
        let level1 = (len as usize >= std::mem::size_of::<WTSINFOEXW>() && (*info).Level == 1).then(|| {
            let l = &(*info).Data.WTSInfoExLevel1;
            (l.SessionFlags as u32, l.LogonTime)
        });
        WTSFreeMemory(buf.0 as *mut core::ffi::c_void);
        let (flags, logon_time) = level1?;
        let locked = match flags {
            WTS_SESSIONSTATE_LOCK => Some(true),
            WTS_SESSIONSTATE_UNLOCK => Some(false),
            _ => None,
        };
        Some(SessionInfo { locked, logon_time })
    }
}

/// What to stream `device_name`'s desktop at: `--hyper-size`; else scaled
/// down to fit the client's screen (`fit_to`) — worked out each time the
/// pipeline opens, so a desktop that changes mode keeps its shape; else its
/// own size (`None`).
fn stream_size(opts: &HostOptions, device_name: &str) -> Option<(u32, u32)> {
    opts.stream_size.or_else(|| {
        let screen = opts.fit_to?;
        let m = list_monitors().ok()?.into_iter().find(|m| m.device_name == device_name)?;
        fit_within((m.width, m.height), screen)
    })
}

/// The size to offer a client: the host's `--hyper-size`; for a client that
/// asked for its screen's size, the desktop scaled down to fit it; else the
/// desktop's own size (`None`).
pub(crate) fn client_stream_size(opts: &HostOptions, desktop: (u32, u32), want: &rdp_hyper::auth::Want) -> Option<(u32, u32)> {
    opts.stream_size.or_else(|| if want.fit { fit_within(desktop, (want.width, want.height)) } else { None })
}

/// `opts` with the stream fitted into the client's window as well as its
/// screen (`Control::View`), where the window is smaller.
fn viewed(opts: &HostOptions, view: Option<(u32, u32)>) -> HostOptions {
    let fit_to = match (opts.fit_to, view) {
        (Some((sw, sh)), Some((vw, vh))) => Some((sw.min(vw), sh.min(vh))),
        (fit, None) => fit,
        (None, view) => view,
    };
    HostOptions { fit_to, ..opts.clone() }
}

/// A new stream size for the client's window at most this often: in-place
/// stream resize + encoder reopen takes ~7 ms, so hotkey scale cycling
/// (`Ctrl+Shift+R`) feels instantaneous while window drags still coalesce.
const VIEW_REBUILD_EVERY: Duration = Duration::from_millis(150);

/// `desktop` scaled down to fit within `screen`, its aspect kept, in even
/// sizes (4:2:0 video needs them). `None` when it fits already, or for a
/// screen too small to be real.
pub(crate) fn fit_within(desktop: (u32, u32), screen: (u32, u32)) -> Option<(u32, u32)> {
    let ((dw, dh), (sw, sh)) = (desktop, screen);
    if dw == 0 || dh == 0 || sw < 320 || sh < 200 || (dw <= sw && dh <= sh) {
        return None;
    }
    let scale = (sw as f64 / dw as f64).min(sh as f64 / dh as f64);
    let even = |v: u32| ((v as f64 * scale).round() as u32 & !1).max(2);
    Some((even(dw), even(dh)))
}

/// No packet from the client for this long ends the stream.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(6);

pub fn run(opts: HostOptions) -> Result<(), Box<dyn std::error::Error>> {
    let elevated = is_elevated();
    tracing::info!(
        port = opts.port,
        elevated,
        "Hyper host agent running; waiting for an rdpio --hyper client over RDP"
    );
    recover_after_crash();
    if !elevated {
        tracing::warn!("not elevated: clients will be told to stay on plain RDP (run `rdpio --hyper-install` once, as administrator)");
    }
    loop {
        if !is_remote_session() {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let Some(channel) = Channel::open() else {
            // This RDP client didn't accept the channel (mstsc, or rdpio
            // without --hyper). Check again later in case it reconnects.
            std::thread::sleep(Duration::from_secs(5));
            continue;
        };
        tracing::info!("rdpio client opened the Hyper channel");
        if let Err(e) = serve_client(channel, &opts, elevated) {
            tracing::warn!(error = %e, "Hyper session ended with an error");
        }
        // Don't re-offer to the same RDP connection in a loop.
        let until = Instant::now() + Duration::from_secs(10);
        while is_remote_session() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

fn serve_client(channel: Channel, opts: &HostOptions, elevated: bool) -> Result<(), Box<dyn std::error::Error>> {
    let Some(Handshake::ClientHello { protocol, codecs, width, height, refresh_hz, monitors }) =
        channel.read(Duration::from_secs(10)).and_then(|b| Handshake::parse(&b))
    else {
        return Err("no ClientHello".into());
    };
    tracing::info!(protocol, ?codecs, width, height, refresh_hz, "Hyper client hello");
    let decline = |reason: String| {
        tracing::warn!(%reason, "declining Hyper");
        channel.write(&Handshake::HostDecline { reason }.to_bytes());
    };
    if protocol != PROTOCOL {
        decline(format!("protocol {protocol} not supported (host speaks {PROTOCOL})"));
        return Ok(());
    }
    let monitor = list_monitors()?.into_iter().next().ok_or("no monitor attached")?;
    // The stream at the client's size: the desktop scaled down to fit it.
    let opts = &HostOptions { fit_to: Some((width, height)), ..opts.clone() };
    let (stream_w, stream_h) = stream_size(opts, &monitor.device_name).unwrap_or((monitor.width, monitor.height));
    let Some(codec) = rdp_gpu::hyper::choose_codec(&codecs, (stream_w, stream_h)) else {
        decline(format!("no common codec (client decodes {codecs:?})"));
        return Ok(());
    };
    if !elevated {
        decline("the host agent isn't elevated; run `rdpio --hyper-install` on the host as administrator".into());
        return Ok(());
    }
    let socket = match UdpSocket::bind(("0.0.0.0", opts.port)) {
        Ok(s) => {
            crate::hyper_client::set_socket_buffers(&s);
            s
        }
        Err(e) => {
            decline(format!("UDP port {} unavailable: {e}", opts.port));
            return Ok(());
        }
    };
    let target_fps = opts.max_fps.map_or(refresh_hz, |cap| refresh_hz.min(cap)).max(30);
    let key = random_key();
    channel.write(
        &Handshake::HostOffer {
            protocol: PROTOCOL,
            port: opts.port,
            key: control::encode_key(&key),
            width: stream_w,
            height: stream_h,
            fps: target_fps,
            codec: codec.name().into(),
            // A touch screen's fingers become Windows touch here.
            touch: true,
        }
        .to_bytes(),
    );

    // The client proves the UDP path with an authenticated ping.
    let mut recv = Session::new(&key, Direction::HostToClient);
    let send = Arc::new(Session::new(&key, Direction::HostToClient));
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut peer = None;
    while peer.is_none() && Instant::now() < deadline {
        let mut buf = [0u8; 2048];
        let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
        if let Ok((Kind::Control, body)) = recv.open_in_place(&mut buf[..n]) {
            if let Some(Control::Ping { id, client_us }) = Control::parse(body) {
                let pong = Control::Pong { id, client_us, host_us: qpc_us() };
                let _ = socket.send_to(&send.seal(Kind::Control, &pong.to_bytes()), from);
                peer = Some(from);
            }
        }
    }
    let Some(peer) = peer else {
        tracing::warn!("client never reached UDP port {}; staying on RDP (firewall?)", opts.port);
        return Ok(());
    };
    tracing::info!(%peer, "UDP path to the client confirmed");
    // Keep answering pings until the client says go.
    socket.set_read_timeout(Some(Duration::from_millis(20)))?;
    let ready_deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while !ready && Instant::now() < ready_deadline {
        if let Some(msg) = channel.read(Duration::from_millis(20)) {
            ready = matches!(Handshake::parse(&msg), Some(Handshake::ClientReady));
        }
        let mut buf = [0u8; 2048];
        if let Ok((n, from)) = socket.recv_from(&mut buf) {
            if let Ok((Kind::Control, body)) = recv.open_in_place(&mut buf[..n]) {
                if let Some(Control::Ping { id, client_us }) = Control::parse(body) {
                    let pong = Control::Pong { id, client_us, host_us: qpc_us() };
                    let _ = socket.send_to(&send.seal(Kind::Control, &pong.to_bytes()), from);
                }
            }
        }
    }
    if !ready {
        return Err("client never sent ClientReady".into());
    }

    // Leave RDP: the session moves to the physical console, unlocked.
    let session_id = current_session_id();
    tracing::info!(session_id, "moving the session to the console (tscon)");
    let out = std::process::Command::new(crate::hyper_direct::system_tool("tscon.exe"))
        .args([session_id.to_string().as_str(), "/dest:console"])
        .output();
    match out {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
            decline(format!("tscon failed: {msg}"));
            return Ok(());
        }
        Err(e) => {
            decline(format!("tscon failed: {e}"));
            return Ok(());
        }
    }
    drop(channel);
    let until = Instant::now() + Duration::from_secs(10);
    while is_remote_session() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }

    // One monitor is streamed: the others go dark meanwhile, whatever the
    // client has (nothing should open where nobody can see it).
    let _ = monitors;
    let consolidated = (!opts.keep_monitors).then(|| Consolidation::apply(1)).flatten();
    let display = DisplayMode::raise(&monitor.device_name, target_fps, opts.stream_size.is_none().then_some((width, height)));
    let result = stream(socket, peer, recv, send, opts, &monitor.device_name, display.as_ref().map_or(target_fps, |d| d.fps), codec, true, false);
    // The monitors are put back before the lock (a locked desktop can't
    // change the display layout).
    drop(display); // restores the monitor's own mode
    drop(consolidated);
    lock_session();
    clear_streaming();
    result.map(|_| ())
}

struct Shared {
    stop: AtomicBool,
    keyframe: AtomicBool,
    rate: Mutex<RateController>,
    send: Arc<Session>,
    peer: Mutex<SocketAddr>,
    last_rx_us: AtomicU64,
    input_ack: AtomicU32,
    status: Mutex<(u16, u16, u16)>,
    /// Sender-thread stats since the last report: µs spent sending frames,
    /// and how many.
    pace_us: AtomicU64,
    paced: AtomicU32,
    /// The client's window is minimized: encode nothing.
    paused: AtomicBool,
    /// No input has come for [`IDLE_AFTER`]: the capture and receive threads
    /// wait longer between looks (`idlewait`; see [`IDLE_LOOK`]).
    idle: AtomicBool,
    /// The client wants office mode (crisp text) rather than game mode.
    office: AtomicBool,
    /// …with the encoder's fast preset.
    fast_text: AtomicBool,
    /// The client lost frames and asks for a repair (see [`Ltr`]).
    recover: AtomicBool,
    /// The newest long-term reference frame the client decoded (`u32::MAX`:
    /// none said yet).
    ltr_acked: AtomicU32,
    /// When the client's input last came (`qpc_us`; 0: none yet).
    last_input_us: AtomicU64,
    /// The refresh rate of the client's screen now (0: not said — an older
    /// client): the stream runs at most at that (see `Control::Refresh`).
    client_hz: AtomicU32,
    /// The client's camera as a virtual camera here (see `hyper_camera`):
    /// allowed in this stream (not the selftest), set up once, and running.
    camera_allowed: bool,
    camera_started: AtomicBool,
    camera: Mutex<Option<crate::hyper_camera::HostCamera>>,
    /// The size of the client's window (`Control::View`; `None`: not said),
    /// and that it changed since the stream last followed it.
    view: Mutex<Option<(u32, u32)>>,
    view_changed: AtomicBool,
    /// Last pointer position from the client (`(1<<32) | (y<<16) | x` in 0..=65535
    /// normalized stream coordinates; `0` = not yet received), used for NVENC
    /// cursor-foveated ROI QP steering.
    cursor_norm: AtomicU64,
    /// Ends the capture loop's paused wait at once (see [`Shared::wake`]).
    woken: Mutex<bool>,
    wake: std::sync::Condvar,
}

/// A captured frame: converted already (Desktop Duplication), or only seen —
/// the driver's newest, converted when the stream takes it (see
/// `DesktopCapture::peek`), so frames the stream's rate skips cost nothing.
/// Each with when the stream first saw it (`seen_us`, `qpc_us`).
///
/// The rdpio Display driver stamps a frame with the vsync it's composed for,
/// often still ahead when the frame is handed over: taken as the capture
/// time, the host's capture-to-sent read 0 in most virtual-monitor windows,
/// and the client's delay signal (arrival minus capture plus encode) varied
/// by up to a refresh interval with how early the desktop was composed. So
/// the time a frame leaves with is its present time or when it was seen,
/// whichever came first ([`stamp_us`](Self::stamp_us)); the raw present
/// time still spaces frames for the frame-rate credit (exact vsync steps).
/// Desktop Duplication's present time is always past, so nothing changes
/// there.
enum Captured {
    Now(rdp_gpu::hyper::CapturedFrame, u64),
    Later { present_us: u64, seen_us: u64 },
}

impl Captured {
    fn present_us(&self) -> u64 {
        match self {
            Self::Now(f, _) => f.present_us,
            Self::Later { present_us, .. } => *present_us,
        }
    }

    /// The frame's capture time as it leaves the host (see above).
    fn stamp_us(&self) -> u64 {
        match self {
            Self::Now(f, seen_us) => f.present_us.min(*seen_us),
            Self::Later { present_us, seen_us } => (*present_us).min(*seen_us),
        }
    }

    /// The picture, converted now if it wasn't, and its capture time (`None`:
    /// the driver's frame went missing meanwhile). A newer frame than the one
    /// seen (it came since) counts as seen now.
    fn into_frame(self, cap: &mut rdp_gpu::hyper::DesktopCapture) -> Option<(rdp_gpu::hyper::CapturedFrame, u64)> {
        match self {
            Self::Now(f, seen_us) => {
                let stamp_us = f.present_us.min(seen_us);
                Some((f, stamp_us))
            }
            Self::Later { present_us, seen_us } => {
                let f = cap.take().unwrap_or_else(|e| {
                    tracing::debug!(error = %e, "a driver frame couldn't be converted");
                    None
                })?;
                let seen_us = if f.present_us == present_us { seen_us } else { qpc_us() };
                let stamp_us = f.present_us.min(seen_us);
                Some((f, stamp_us))
            }
        }
    }
}

/// Office mode, nobody at the controls this long, and the screen changing
/// only in small ways (a clock, a caret, a spinner): frames go at most
/// [`TRICKLE_INTERVAL_US`] apart — the newest picture always gets there, and
/// the next input (or a big change) brings the full rate back at once. Each
/// frame spared is a wake-up, a decode and a present spared on the client:
/// on a laptop, its battery.
const TRICKLE_AFTER_INPUT_US: u64 = 300_000;
/// ~12 fps.
const TRICKLE_INTERVAL_US: u64 = 83_333;
/// Nobody at the controls for this long: [`TRICKLE_DEEP_INTERVAL_US`]. (The
/// office log: 5-14 fps of a still desktop, each frame a whole-screen decode
/// and present on the client.)
const TRICKLE_DEEP_AFTER_US: u64 = 2_000_000;
/// 5 fps: still ahead of a caret's half-second blink.
const TRICKLE_DEEP_INTERVAL_US: u64 = 200_000;
/// …on battery, 3 fps (`battrickle`): a caret's half-second blink still
/// shows each time, the clock's minute too; the next input brings the full
/// rate back at once as ever.
const TRICKLE_DEEP_BATTERY_US: u64 = 333_333;
/// An encoded frame this small changed little (at any resolution: a big
/// change costs tens of kilobytes).
const SMALL_FRAME: usize = 4096;
/// Small frames in a row before trickling.
const TRICKLE_STREAK: u32 = 3;
/// Office sharpening (re-encoding a still picture, ever finer) scales with
/// the change: a frame per this many bytes of it, up to a second's frames. A
/// caret blink then costs two frames, not a second of them.
const SHARPEN_BYTES_PER_FRAME: usize = 1024;

/// On the LAN, a still picture's sharpening frames get this many times the
/// stream's rate (`settleboost`), up to [`SETTLE_BOOST_MAX_BPS`] and half
/// what the link has shown: text scrolled at a few Mbit/s took ~20 refresh
/// frames — seconds at a low frame rate — to read again; a few big ones
/// carry the same detail. (Only while still: each is the same picture, so
/// its bytes are the detail the motion lacked, and none queue ahead of new
/// motion.)
const SETTLE_BOOST: u64 = 4;
const SETTLE_BOOST_MAX_BPS: u64 = 40_000_000;

/// A sharpening run's length and cost, for the log (`settled`).
#[derive(Default)]
struct Settle {
    since: Option<Instant>,
    frames: u32,
    bytes: usize,
}

fn sharpen_frames(change_bytes: usize, fps: u32) -> u32 {
    ((change_bytes / SHARPEN_BYTES_PER_FRAME) as u32).clamp(2, fps.max(2))
}

/// Game mode sharpens a still picture too (`gamesharpen`), under this many
/// bits per pixel a frame (2560x1440 at 60 fps: under ~11 Mbps; 1080p60,
/// ~6). There a frame coded during motion is blocky, and stays so for as long
/// as the screen is still — the Windows client's default mode, often at 1-5
/// Mbps. Over it the picture is near done already: refining it would cost
/// encoder time, and a game's still moments are short — the next real frame
/// could wait behind a refresh being encoded.
const GAME_SHARPEN_BPP: f64 = 0.05;

/// Whether a still picture is re-encoded sharper: always in office mode; in
/// game mode (`game` = switch `gamesharpen`) only when short of bits (see
/// [`GAME_SHARPEN_BPP`]), at `bps` over `pixels` and `fps` frames a second.
fn sharpens(office: bool, game: bool, bps: u32, pixels: u64, fps: u32) -> bool {
    office || (game && (bps as f64) < GAME_SHARPEN_BPP * pixels as f64 * fps.max(1) as f64)
}

/// Whether to trickle (see [`TRICKLE_AFTER_INPUT_US`]).
#[derive(Default)]
struct Trickle {
    /// Small new pictures in a row.
    small_streak: u32,
    on: bool,
}

impl Trickle {
    /// The frame interval to keep now, and whether trickling just ended (the
    /// next picture then goes at once).
    fn pace(&mut self, office: bool, since_input_us: u64, interval_us: u64) -> (u64, bool) {
        let on = office && since_input_us > TRICKLE_AFTER_INPUT_US && self.small_streak >= TRICKLE_STREAK;
        let ended = self.on && !on;
        self.on = on;
        let trickle = if since_input_us > TRICKLE_DEEP_AFTER_US { TRICKLE_DEEP_INTERVAL_US } else { TRICKLE_INTERVAL_US };
        (if on { interval_us.max(trickle) } else { interval_us }, ended)
    }

    /// A frame went out: a new picture's size says how much changed.
    fn encoded(&mut self, bytes: usize, refresh: bool, keyframe: bool) {
        if !refresh && !keyframe {
            self.small_streak = if bytes < SMALL_FRAME { self.small_streak.saturating_add(1) } else { 0 };
        }
    }
}

impl Shared {
    /// The receive thread heard something that ends a pause — the window
    /// back, a keyframe or repair asked for, goodbye: the capture loop's
    /// paused wait ([`wait_wake`](Self::wait_wake)) ends now, not at its
    /// next look.
    fn wake(&self) {
        *self.woken.lock().unwrap() = true;
        self.wake.notify_all();
    }

    /// Until [`wake`](Self::wake) (or one that came since the last wait), or
    /// `timeout`.
    fn wait_wake(&self, timeout: Duration) {
        let woken = self.woken.lock().unwrap();
        let (mut woken, _) = self.wake.wait_timeout_while(woken, timeout, |w| !*w).unwrap();
        *woken = false;
    }

    fn send(&self, socket: &UdpSocket, kind: Kind, body: &[u8]) {
        let peer = *self.peer.lock().unwrap();
        // Lock-free atomic nonce allocation + sealing: zero cross-thread contention.
        let packet = self.send.seal(kind, body);
        let _ = socket.send_to(&packet, peer);
    }

    fn send_status(&self, socket: &UdpSocket) {
        let (width, height, fps) = *self.status.lock().unwrap();
        let (bitrate_kbps, fec_permille) = {
            let r = self.rate.lock().unwrap();
            (r.bitrate_bps() / 1000, (r.fec() * 1000.0) as u16)
        };
        let status = Control::Status {
            input_ack: self.input_ack.load(Ordering::Relaxed),
            width,
            height,
            fps,
            bitrate_kbps,
            fec_permille,
        };
        self.send(socket, Kind::Control, &status.to_bytes());
    }
}

type NvmlClock = unsafe extern "C" fn(*mut core::ffi::c_void, u32, *mut u32) -> i32;
type NvmlLock = unsafe extern "C" fn(*mut core::ffi::c_void, u32, u32) -> i32;
type NvmlReset = unsafe extern "C" fn(*mut core::ffi::c_void) -> i32;

/// NVML, which the NVIDIA driver installs (`None` elsewhere): the first GPU.
struct Nvml {
    clock: NvmlClock,
    max_clock: Option<NvmlClock>,
    lock: Option<NvmlLock>,
    reset: Option<NvmlReset>,
    device: usize,
}

fn nvml() -> Option<&'static Nvml> {
    type Init = unsafe extern "C" fn() -> i32;
    type ByIndex = unsafe extern "C" fn(u32, *mut *mut core::ffi::c_void) -> i32;
    static NVML: std::sync::OnceLock<Option<Nvml>> = std::sync::OnceLock::new();
    NVML.get_or_init(|| unsafe {
        use windows::core::{HSTRING, PCSTR};
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        // By full path from System32 (never a planted copy beside us).
        let lib = LoadLibraryW(&HSTRING::from(crate::hyper_direct::system_tool("nvml.dll").as_os_str())).ok()?;
        let init: Init = std::mem::transmute(GetProcAddress(lib, PCSTR(b"nvmlInit_v2\0".as_ptr()))?);
        let by_index: ByIndex = std::mem::transmute(GetProcAddress(lib, PCSTR(b"nvmlDeviceGetHandleByIndex_v2\0".as_ptr()))?);
        let clock: NvmlClock = std::mem::transmute(GetProcAddress(lib, PCSTR(b"nvmlDeviceGetClockInfo\0".as_ptr()))?);
        let max_clock = GetProcAddress(lib, PCSTR(b"nvmlDeviceGetMaxClockInfo\0".as_ptr())).map(|f| std::mem::transmute::<_, NvmlClock>(f));
        let lock = GetProcAddress(lib, PCSTR(b"nvmlDeviceSetGpuLockedClocks\0".as_ptr())).map(|f| std::mem::transmute::<_, NvmlLock>(f));
        let reset = GetProcAddress(lib, PCSTR(b"nvmlDeviceResetGpuLockedClocks\0".as_ptr())).map(|f| std::mem::transmute::<_, NvmlReset>(f));
        if init() != 0 {
            return None;
        }
        let mut device = std::ptr::null_mut();
        (by_index(0, &mut device) == 0).then_some(Nvml { clock, max_clock, lock, reset, device: device as usize })
    })
    .as_ref()
}

/// The NVIDIA GPU's graphics and video (encoder) clocks now, MHz (`None`
/// without NVML). For the log: an encoder on idle clocks takes several times
/// longer per frame.
fn gpu_clocks() -> Option<(u32, u32)> {
    let nvml = nvml()?;
    let read = |kind: u32| {
        let mut mhz = 0u32;
        (unsafe { (nvml.clock)(nvml.device as *mut _, kind, &mut mhz) } == 0).then_some(mhz)
    };
    // (NVML_CLOCK_GRAPHICS = 0, NVML_CLOCK_VIDEO = 3.)
    Some((read(0)?, read(3)?))
}

/// The NVIDIA GPU's graphics clock kept at or above a floor while a stream
/// runs (and isn't paused). On a quiet desktop the GPU otherwise drops to its
/// idle clocks (210-435 MHz on this host's RTX 4080 SUPER), where a frame's
/// encode took 4-17 ms in live office streams against ~2.5 ms on clocks
/// that are up — latency on every frame. Takes an administrator (the
/// service's SYSTEM agent; others are told no, once); the clocks are let go
/// on drop, and after a crash by the next agent (`recover_after_crash`), as
/// a lock otherwise lasts until a restart. `RDPIO_GPU_CLOCK_FLOOR=MHz` sets
/// the floor (0: none). Not on battery (switch `clockbatt`): a laptop's GPU
/// held at 1500 MHz drew ~6 W more (RTX 2070 Max-Q, 31-32 W of a 42 W
/// laptop), for an encode that took 3-4 ms anyway and a frame rate the rate
/// controller set, not the encoder.
///
/// On mains the floor is higher (switch `clockhigh`): min(2400 MHz, three
/// quarters of the GPU's top clock). Twelve days of this host's perf lines
/// put a 2560x1600 frame's encode at 6.8-7.0 ms (p50) on the 1500 MHz floor
/// and 3.3-3.6 ms at 2400 MHz and over, at every frame rate. Battery keeps
/// 1500 (when `clockbatt` is off at all). Held only while the stream is in
/// use, as before: never paused, and not on an idle desktop (`floorbusy`)
/// unless input came within [`IDLE_AFTER`] — input takes the floor back at
/// once, before the picture it brings is encoded.
pub(crate) struct GpuClockFloor {
    /// Held at the higher floor.
    high: bool,
}

/// The selftest holds the clocks too (run as administrator), to measure what
/// a real stream gets.
static SELFTEST_CLOCKS: AtomicBool = AtomicBool::new(false);

impl GpuClockFloor {
    const DEFAULT_MHZ: u32 = 1500;
    const HIGH_MHZ: u32 = 2400;

    /// The floor for a GPU whose top clock is `max_mhz`: `env`
    /// (`RDPIO_GPU_CLOCK_FLOOR`) if set, else the higher floor (`high`) or
    /// the usual one; never over the top clock.
    fn floor_mhz(env: Option<u32>, high: bool, max_mhz: u32) -> u32 {
        let floor = env.unwrap_or(if high { Self::HIGH_MHZ.min(max_mhz * 3 / 4).max(Self::DEFAULT_MHZ) } else { Self::DEFAULT_MHZ });
        floor.min(max_mhz)
    }

    fn hold(high: bool) -> Option<Self> {
        static REFUSED: AtomicBool = AtomicBool::new(false);
        let env = std::env::var("RDPIO_GPU_CLOCK_FLOOR").ok().and_then(|v| v.parse().ok());
        if env == Some(0) || REFUSED.load(Ordering::Relaxed) {
            return None;
        }
        let nvml = nvml()?;
        let (lock, max_clock) = (nvml.lock?, nvml.max_clock?);
        let device = nvml.device as *mut core::ffi::c_void;
        let mut max = 0u32;
        // (NVML_CLOCK_GRAPHICS = 0.)
        if unsafe { max_clock(device, 0, &mut max) } != 0 || max == 0 {
            return None;
        }
        let floor = Self::floor_mhz(env, high, max);
        match unsafe { lock(device, floor, max) } {
            0 => {
                // (Held and let go with each idle spell: told once a level.)
                static TOLD: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
                if !TOLD[high as usize].swap(true, Ordering::Relaxed) {
                    tracing::info!(floor_mhz = floor, max_mhz = max, "GPU clocks held up while streaming");
                }
                Some(Self { high })
            }
            code => {
                REFUSED.store(true, Ordering::Relaxed);
                tracing::info!(code, "GPU clocks can't be held up (needs the service's agent); encoding on whatever clocks the GPU picks");
                None
            }
        }
    }

    /// Let the GPU pick its clocks again.
    pub(crate) fn release() {
        if let Some(nvml) = nvml() {
            if let Some(reset) = nvml.reset {
                unsafe {
                    reset(nvml.device as *mut _);
                }
            }
        }
    }
}

impl Drop for GpuClockFloor {
    fn drop(&mut self) {
        Self::release();
        tracing::debug!("GPU clocks let go");
    }
}

/// Hold the GPU clock floor in `clocks` when `want` (at the higher floor when
/// `high`), else let it go. A floor held at the other level is let go first
/// (dropped after a new hold, its reset would undo it).
fn follow_clock_floor(clocks: &mut Option<GpuClockFloor>, want: bool, high: bool) {
    if !want {
        *clocks = None;
        return;
    }
    if clocks.as_ref().is_some_and(|c| c.high != high) {
        *clocks = None;
    }
    if clocks.is_none() {
        *clocks = GpuClockFloor::hold(high);
    }
}

/// A paused stream looks at the screen (and tells the client its status)
/// this often; the window coming back wakes it at once (see `Shared::wake`).
const PAUSED_LOOK: Duration = Duration::from_millis(500);

/// Input this recent means someone is at the stream: a client saying its
/// window is hidden then is wrong (a covered/hidden check misreading the
/// desktop), and pausing froze the picture under the user's hands for
/// minutes.
const INPUT_SHOWS_FOR: Duration = Duration::from_secs(5);

/// How the bulk lane (copied files, clipboard images) is paced.
///
/// It followed the video's rate controller (`Rate::bulk_bps`), which halves
/// it at every rise in delay and holds it at its floor while the client's
/// link estimate reads low: over a LAN's Wi-Fi a 250 MB copy took 25 minutes
/// (~1.4 Mbit/s). On a LAN path it now goes unpaced (`bulkfast`): the
/// reliable sender's own congestion window — slow start, halving on loss
/// and on queueing — finds what the path carries, as TCP's does. And the
/// queueing it yields to is a LAN Wi-Fi's ordinary jitter no more
/// (`bulkq`: 25 ms over the path's least round trip, was 10). A Wi-Fi
/// radio's round trip spikes from 2 ms to 100+ now and then: that's read as
/// TCP reads it (`bulkjitter`), not as a lost window or a queue each time.
/// `bulknodelay` (off) leaves the window to losses alone, as TCP's.
#[derive(Clone, Copy)]
struct BulkLane {
    fast: bool,
    queue_25: bool,
    jitter: bool,
    no_delay: bool,
}

impl BulkLane {
    fn read() -> Self {
        use crate::host_ab::ab;
        Self { fast: ab("bulkfast", true), queue_25: ab("bulkq", true), jitter: ab("bulkjitter", true), no_delay: ab("bulknodelay", false) }
    }

    fn apply(&self, link: &crate::hyper_link::ReliableLink, bulk_bps: u64, lan: bool) {
        let fast = self.fast && lan;
        link.set_bulk_rate(if fast { None } else { Some(bulk_bps) });
        link.set_bulk_queue_limit(if fast && self.no_delay {
            Duration::from_secs(10)
        } else if fast && self.queue_25 {
            Duration::from_millis(25)
        } else {
            crate::hyper_link::BULK_QUEUE_LIMIT
        });
        link.set_bulk_jitter_tolerant(fast && self.jitter);
    }
}

/// A desktop left alone (no input) this long is idle…
const IDLE_AFTER: Duration = Duration::from_secs(2);

/// …and the capture and receive threads then wake this often (instead of
/// every 30 and 10 ms, ~130 wake-ups a second of a screen nobody's using).
/// A change on screen or a packet still ends either wait at once; only a
/// keyframe or repair asked for on the still screen may wait up to this.
const IDLE_LOOK: Duration = Duration::from_millis(100);

/// With no picture going out, the status (size, input ack: the client's sign
/// of life) every 250 ms — every second on an idle desktop (`idlestatus`):
/// still well inside the client's 1.5 s before it starts probing
/// (`liveness::PROBE_AFTER`), and three packets a second fewer to wake both
/// radios.
fn status_every(idle: bool) -> Duration {
    Duration::from_millis(if idle && crate::host_ab::ab("idlestatus", true) { 1000 } else { 250 })
}

/// The receive thread's socket wait while streaming: it also sends the
/// trailing input ack (within ~10 ms) and refreshes held touches.
const RX_ACTIVE: Duration = Duration::from_millis(10);

/// …and while the client's window is minimized (`pausepoll`). Each timeout is
/// a wake-up and a socket call (Windows counts it as "I/O other": ~100 a
/// second of the ~192 measured while paused). A packet ends the wait at
/// once, so the window coming back isn't held up; only the stream's end may
/// wait up to this for the thread.
const RX_PAUSED: Duration = Duration::from_millis(100);

/// The client's window minimized this long: the stream goes quiet (see
/// [`Latency`]). A glance at another window and back costs nothing.
const PAUSE_QUIET_AFTER: Duration = Duration::from_secs(5);

/// What a stream holds for latency's sake — and lets go once the client's
/// window has stayed minimized [`PAUSE_QUIET_AFTER`] (switch `pausequiet`):
/// nothing is encoded or sent then (93% of a measured laptop's streaming
/// hours), yet each kept it out of its idle states. The Wi-Fi radio awake
/// and on its channel (streaming mode, no background scans); the system
/// timer at 1 ms; the capture thread in MMCSS's "Games" class; and, held
/// apart in [`GpuClassDown`], the process's GPU scheduling class at
/// REALTIME. All taken again at once as the window comes back, before its
/// first frame. One of the two is held at a time, so nothing is put back
/// twice, and whichever is held as the stream ends goes with it. Made and
/// dropped on the capture thread (the MMCSS handle is the thread's).
struct Latency {
    _wifi: Option<crate::net_tune::WifiLowLatency>,
    _boost: Option<crate::net_tune::ThreadBoost>,
    _timer: crate::net_tune::FineTimer,
}

impl Latency {
    fn hold() -> Self {
        Self {
            _wifi: crate::net_tune::WifiLowLatency::enable(),
            _boost: crate::net_tune::ThreadBoost::games(),
            _timer: crate::net_tune::FineTimer::new(),
        }
    }
}

type KmtGetClass = unsafe extern "system" fn(windows::Win32::Foundation::HANDLE, *mut i32) -> i32;
type KmtSetClass = unsafe extern "system" fn(windows::Win32::Foundation::HANDLE, i32) -> i32;

/// gdi32's D3DKMT{Get,Set}ProcessSchedulingPriorityClass (no public binding).
fn kmt_class() -> Option<(KmtGetClass, KmtSetClass)> {
    static F: std::sync::OnceLock<Option<(KmtGetClass, KmtSetClass)>> = std::sync::OnceLock::new();
    *F.get_or_init(|| unsafe {
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        let gdi = LoadLibraryW(windows::core::w!("gdi32.dll")).ok()?;
        let get = GetProcAddress(gdi, windows::core::s!("D3DKMTGetProcessSchedulingPriorityClass"))?;
        let set = GetProcAddress(gdi, windows::core::s!("D3DKMTSetProcessSchedulingPriorityClass"))?;
        Some((std::mem::transmute::<_, KmtGetClass>(get), std::mem::transmute::<_, KmtSetClass>(set)))
    })
}

/// The process's GPU scheduling class at NORMAL while a paused stream is
/// quiet (see [`Latency`]), and back to what it was on drop: REALTIME for the
/// service's agent (HIGH otherwise), as the capture set it (`rdp_gpu::hyper`'s
/// `raise_gpu_priority`). The CPU's priority class is never raised (it stays
/// NORMAL); the stream's raised CPU scheduling is its threads', of which the
/// capture thread's MMCSS class goes with `Latency`. (`None` inside: nothing
/// was lowered.)
struct GpuClassDown(Option<i32>);

impl GpuClassDown {
    /// D3DKMT_SCHEDULINGPRIORITYCLASS_NORMAL.
    const NORMAL: i32 = 2;

    fn lower() -> Self {
        let Some((get, set)) = kmt_class() else { return Self(None) };
        unsafe {
            let process = windows::Win32::System::Threading::GetCurrentProcess();
            let mut was = 0i32;
            if get(process, &mut was) != 0 || was <= Self::NORMAL {
                return Self(None);
            }
            Self((set(process, Self::NORMAL) == 0).then_some(was))
        }
    }
}

impl Drop for GpuClassDown {
    fn drop(&mut self) {
        if let (Some(was), Some((_, set))) = (self.0, kmt_class()) {
            unsafe {
                set(windows::Win32::System::Threading::GetCurrentProcess(), was);
            }
        }
    }
}

/// How often a stream looks at the power source (see [`GpuClockFloor`]): a
/// cheap call, and a plug pulled mid-stream is followed within seconds.
const POWER_CHECK_EVERY: Duration = Duration::from_secs(3);

/// On battery the stream runs at most this many frames a second
/// (`battfps`): a 120 or 144 Hz stream encodes, sends and decodes twice
/// the frames for motion the eye barely tells apart on a laptop.
const BATTERY_FPS: u32 = 60;

/// Running on battery (as the client's own check, `hyper_client`; a desktop
/// says "unknown", which isn't battery).
fn on_battery() -> bool {
    use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    // (`RDPIO_POWER=battery` or `ac`: as if — for A/B runs of what
    // follows the power source, on whatever cable the test machine has.)
    match std::env::var("RDPIO_POWER").as_deref() {
        Ok("battery") => return true,
        Ok("ac") => return false,
        _ => {}
    }
    let mut s = SYSTEM_POWER_STATUS::default();
    // (ACLineStatus: 0 offline, 1 online, 255 unknown — a desktop.)
    unsafe { GetSystemPowerStatus(&mut s).is_ok() && s.ACLineStatus == 0 }
}

/// Set-up run on a helper thread beside the stream's start, taken
/// ([`take`](Self::take)) once it's needed. Dropped untaken (the stream
/// ended early), it's waited for and what it made is dropped here, so
/// anything it set up is put back before the stream returns. Run inline if
/// no thread can be had.
struct Beside<T: Send + 'static> {
    job: Option<std::thread::JoinHandle<T>>,
    done: Option<T>,
}

impl<T: Send + 'static> Beside<T> {
    fn start(name: &str, f: impl FnOnce() -> T + Send + 'static) -> Self {
        let f = std::sync::Arc::new(std::sync::Mutex::new(Some(f)));
        let run = f.clone();
        let spawned = std::thread::Builder::new().name(name.into()).spawn(move || {
            let f = run.lock().unwrap().take().expect("run once");
            f()
        });
        match spawned {
            Ok(job) => Self { job: Some(job), done: None },
            Err(_) => {
                let f = f.lock().unwrap().take().expect("not run");
                Self { job: None, done: Some(f()) }
            }
        }
    }

    /// What it made (`None`: the helper panicked).
    fn take(mut self) -> Option<T> {
        match self.job.take() {
            Some(job) => job.join().ok(),
            None => self.done.take(),
        }
    }
}

impl<T: Send + 'static> Drop for Beside<T> {
    fn drop(&mut self) {
        if let Some(job) = self.job.take() {
            drop(job.join());
        }
    }
}

/// Stream `device_name` to the signed-in client until it ends. `rejoin`: a
/// stream that breaks after it ran, or loses its virtual monitor, asks the
/// client to sign in again rather than ending the session (the direct agent,
/// which holds the console for it meanwhile).
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream(
    socket: UdpSocket,
    peer: SocketAddr,
    recv: Session,
    send: Arc<Session>,
    opts: &HostOptions,
    device_name: &str,
    fps: u32,
    codec: rdp_gpu::h264::Codec,
    route_audio: bool,
    rejoin: bool,
) -> Result<StreamEnd, Box<dyn std::error::Error>> {
    // The marker outlives this: the caller clears it once the displays are
    // back and the console is locked (`clear_streaming`).
    if route_audio {
        mark_streaming();
    }
    let farewell = (socket.try_clone().ok(), send.clone());
    let result = stream_inner(socket, peer, recv, send, opts, device_name, fps, codec, route_audio, rejoin);
    // A stream that failed (perhaps before it ever ran) says goodbye, so the
    // client doesn't wait out its silence timeout and sign in again.
    if let (Err(_), (Some(socket), send)) = (&result, farewell) {
        for _ in 0..3 {
            let packet = send.seal(Kind::Control, &Control::Bye.to_bytes());
            let _ = socket.send_to(&packet, peer);
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn stream_inner(
    socket: UdpSocket,
    peer: SocketAddr,
    recv: Session,
    send: Arc<Session>,
    opts: &HostOptions,
    device_name: &str,
    fps: u32,
    codec: rdp_gpu::h264::Codec,
    route_audio: bool,
    rejoin: bool,
) -> Result<StreamEnd, Box<dyn std::error::Error>> {
    // On a virtual monitor (the agent's: none other exists while it streams),
    // whose driver going away ends the stream for a new one.
    let on_virtual = rejoin && crate::virtual_display::showing();
    let started = Instant::now();
    // Game sound to the client (not the host's speakers), and a virtual mic
    // for the client's microphone — restored when the stream ends. Switched
    // beside the pipeline's opening (150-270 ms of default-device changes,
    // which used to come first), and taken before the receive thread needs
    // it. Every way out of here waits for it and puts the devices back (see
    // `Beside`); a panic on the helper unwinds its switches there.
    if route_audio {
        // (This thread restores them on drop: COM here, as before.)
        crate::wasapi::com_init();
    }
    let routing_job = route_audio.then(|| Beside::start("hyper-audio-route", crate::hyper_audio::HostRouting::set_up));
    // Clipboard sync too: its thread's start waits ~300 ms on COM and its
    // window. The link it reports over is made now; whatever it sends before
    // the link's pump starts (below) waits in the link.
    let link = crate::hyper_link::ReliableLink::new();
    let clipboard_job = {
        let link = link.clone();
        Beside::start("hyper-clipboard-start", move || crate::hyper_clipboard::ClipboardSync::start(link).map(Arc::new))
    };
    // A Wi-Fi host shouldn't nap or scan mid-stream either, this thread
    // (it captures and encodes) is scheduled like the game it streams, and
    // Media Foundation's waits (the encoder's too) are at 1 ms, not 15.6 ms —
    // while the client looks (see `Latency`). Its packets go out marked as
    // audio/video.
    let mut latency = Some(Latency::hold());
    let mut quiet: Option<GpuClassDown> = None;
    let _qos = crate::net_tune::QosFlow::tag(&socket, Some(peer));
    // The display stays on (a sleeping one gives no frames to capture) — and
    // one already asleep is woken.
    let _awake = crate::net_tune::KeepAwake::new();
    wake_display();
    let max_bps = opts.max_mbps.max(2) * 1_000_000;
    let (mut office, mut fast_text) = (opts.office, opts.fast_text);
    // What was agreed; the client's screen may later ask for less (a laptop
    // that drops to 60 Hz on battery), never for more.
    let agreed_fps = fps;
    let mut full_fps = fps;
    let (mut fps, mut tuning) = mode(office, fast_text, full_fps);
    // Office mode: the desktop at the client's own resolution, where the
    // monitor has it (crisp text, nothing scaled). Before the capture opens.
    let mut native = if office && route_audio { opts.fit_to.and_then(|s| NativeResolution::apply(device_name, s)) } else { None };
    // Warm start: a little over what this client's path sustained last time,
    // where that's under the usual start (`warmstart=0`: always the usual).
    let remembered = crate::hyper_rates::recall(peer.ip());
    let warm = remembered.filter(|_| crate::host_ab::ab("warmstart", true)).map(|b| (b as u64 * 6 / 5).min(u32::MAX as u64) as u32);
    let open_bps = resting_bps(office, (1920, 1080)).min(max_bps);
    let first_bps = warm.map_or(open_bps, |w| w.min(open_bps));
    let (cap, enc) = match open_pipeline(device_name, opts, fps, first_bps, codec, tuning) {
        Ok(p) => p,
        // A monitor only just made or changed: its output not listed yet, or
        // the desktop still moving onto it. Again for up to a second.
        Err(e) if output_settling(&*e) => {
            tracing::info!(error = %e, "the display isn't ready for capture yet; trying again");
            reopen_pipeline(device_name, opts, fps, first_bps, codec, tuning, on_virtual, SETTLE_TRIES)?
        }
        Err(e) => return Err(e),
    };
    // (The encoder takes the rate for the stream's real size with its first frame.)
    let limits = Limits { min_bps: Limits::default().min_bps, start_bps: resting_bps(office, cap.stream).min(max_bps), max_bps };
    let mut rate = RateController::new(limits);
    rate.set_switches(rate_switches());
    // On the LAN, the link's own rate is measured (`linkprobe=0`: not).
    rate.set_lan(crate::host_ab::ab("linkprobe", true) && crate::hyper_path::on_lan(peer.ip()));
    if let Some(w) = warm.filter(|&w| w < limits.start_bps) {
        rate.warm_start(w);
        tracing::info!(remembered_kbps = remembered.unwrap_or(0) / 1000, start_kbps = rate.bitrate_bps() / 1000, "warm start: this client's path sustained less last time");
    }
    // Office mode on the host's text: greyscale smoothing (not for a selftest).
    let mut grey_text = if office && route_audio { GreyText::apply() } else { None };
    let (w, h) = cap.stream;
    tracing::info!(width = w, height = h, fps, encoder = %enc.name, "Hyper stream starting");

    let shared = Arc::new(Shared {
        stop: AtomicBool::new(false),
        keyframe: AtomicBool::new(true),
        rate: Mutex::new(rate),
        send,
        peer: Mutex::new(peer),
        last_rx_us: AtomicU64::new(qpc_us()),
        input_ack: AtomicU32::new(0),
        status: Mutex::new((w as u16, h as u16, fps as u16)),
        pace_us: AtomicU64::new(0),
        paced: AtomicU32::new(0),
        paused: AtomicBool::new(false),
        idle: AtomicBool::new(false),
        office: AtomicBool::new(opts.office),
        fast_text: AtomicBool::new(opts.fast_text),
        recover: AtomicBool::new(false),
        ltr_acked: AtomicU32::new(u32::MAX),
        last_input_us: AtomicU64::new(0),
        client_hz: AtomicU32::new(0),
        camera_allowed: route_audio,
        camera_started: AtomicBool::new(false),
        camera: Mutex::new(None),
        view: Mutex::new(None),
        view_changed: AtomicBool::new(false),
        cursor_norm: AtomicU64::new(0),
        woken: Mutex::new(false),
        wake: std::sync::Condvar::new(),
    });
    // Frames leave from their own thread: pacing one overlaps capturing and
    // encoding the next, and the capture loop never waits on the network.
    let (frame_tx, frame_rx) = std::sync::mpsc::sync_channel::<Outgoing>(2);
    let sender = {
        let (s, sock) = (shared.clone(), socket.try_clone()?);
        std::thread::Builder::new().name("hyper-host-send".into()).spawn(move || sender_loop(sock, s, frame_rx))?
    };
    // Reliable channel: clipboard both ways, pointer shapes to the client.
    // Its bulk lane follows the rate controller (it yields to the stream).
    link.set_bulk_rate(Some(shared.rate.lock().unwrap().bulk_bps()));
    let pump_stop = Arc::new(AtomicBool::new(false));
    let pump = {
        let (s, sock) = (shared.clone(), socket.try_clone()?);
        link.spawn_pump(move |chunk| s.send(&sock, Kind::Reliable, chunk), pump_stop.clone())
    };
    let clipboard = clipboard_job.take().flatten();
    // Copies over TCP of their own to a client on the LAN (`bulktcp`; see
    // hyper_tcp).
    if crate::host_ab::ab("bulktcp", true) && crate::hyper_path::on_lan(peer.ip()) {
        crate::hyper_tcp::host_offer(opts.port, peer.ip(), rdp_hyper::bulk_tcp::MAX_STREAMS, link.clone(), clipboard.clone());
    }
    // (A helper that panicked set nothing up, and unwound what it had.)
    let routing = routing_job.and_then(Beside::take).unwrap_or_else(crate::hyper_audio::HostRouting::none);

    let rx_socket = socket.try_clone()?;
    let rx_shared = shared.clone();
    let desktop = cap.desktop;
    let mic_sink = routing.mic_sink.clone();
    let rx_link = link.clone();
    let rx_clipboard = clipboard.clone();
    // Game sound in 20 ms frames in office mode (a video's or a call's sound:
    // half the packets), 10 in game mode — once the client says it takes them.
    let audio_shape = Arc::new(crate::hyper_audio::AudioShape::default());
    audio_shape.long.store(shared.office.load(Ordering::Relaxed), Ordering::Relaxed);
    // Game sound's bitrate follows the video's (`audiorate`).
    let link_shared = shared.clone();
    let _ = audio_shape.link_bps.set(Box::new(move || link_shared.rate.lock().unwrap().bitrate_bps()));
    let rx_shape = audio_shape.clone();
    let receiver = std::thread::Builder::new()
        .name("hyper-host-rx".into())
        .spawn(move || receive_loop(rx_socket, recv, rx_shared, desktop, mic_sink, rx_link, rx_clipboard, rx_shape))?;

    let audio_socket = socket.try_clone()?;
    let audio_shared = shared.clone();
    let _game_audio = crate::hyper_audio::AudioSender::start(
        crate::hyper_audio::Source::Loopback,
        2,
        128_000,
        qpc_us,
        Arc::new(move |body: &[u8]| audio_shared.send(&audio_socket, Kind::Audio, body)),
        audio_shape,
    );
    // Tell the client to capture its mic only while a host app listens —
    // heard from Windows as apps start and stop recording (polled only where
    // that can't be had), and repeated every 2 s in case a packet is lost.
    let mic_changed = Arc::new(crate::hyper_audio::Changed::default());
    let mic_watch = routing.mic_source.clone().map(|source| {
        let (s, sock, changed) = (shared.clone(), socket.try_clone(), mic_changed.clone());
        std::thread::spawn(move || {
            let Ok(sock) = sock else { return };
            crate::wasapi::com_init();
            let mut watch = crate::hyper_audio::ListenerWatch::new(&source, changed);
            let mut on = false;
            let mut last_sent = Instant::now() - Duration::from_secs(10);
            // Apps told about already (once a stream each).
            let mut noticed = std::collections::HashSet::new();
            while !s.stop.load(Ordering::Relaxed) {
                // An app recording from another microphone: the client's sound
                // can't reach it there. Say so on the client's screen.
                if last_sent.elapsed() >= Duration::from_secs(2) {
                    for (app, mic) in crate::hyper_audio::other_mic_users(&source) {
                        if noticed.insert(app.clone()) {
                            tracing::info!(%app, %mic, "a host app records from another microphone than the stream's");
                            let text = format!("{app} on the host records from \"{mic}\": set its microphone to \"Default\" to hear this PC's");
                            s.send(&sock, Kind::Control, &Control::Notice { text }.to_bytes());
                        }
                    }
                }
                let now_on = match watch.as_mut() {
                    Some(w) => w.listening(),
                    None => crate::hyper_audio::endpoint_has_listeners(&source),
                };
                if now_on != on || last_sent.elapsed() > Duration::from_secs(2) {
                    if now_on != on {
                        tracing::info!(listening = now_on, "host app microphone use changed");
                    }
                    on = now_on;
                    s.send(&sock, Kind::Control, &Control::Mic { on }.to_bytes());
                    last_sent = Instant::now();
                }
                match &watch {
                    Some(w) => w.wait(Duration::from_secs(2).saturating_sub(last_sent.elapsed())),
                    None => std::thread::sleep(Duration::from_millis(300)),
                }
            }
        })
    });
    // How the client is reached (LAN, Tailscale direct or relayed): logged,
    // and told to the client for its stats line.
    let _path = {
        let (peer_shared, send_shared, sock) = (shared.clone(), shared.clone(), socket.try_clone()?);
        crate::hyper_path::PathReport::start(
            move || *peer_shared.peer.lock().unwrap(),
            move |body: &[u8]| send_shared.send(&sock, Kind::Control, body),
        )
    };
    // Ctrl+Alt+F12 at the host takes the PC back (see [`TakeoverWatch`]).
    let takeover_watch = TakeoverWatch::start();

    let mut frame_id = 0u32;
    // Each frame's packet bodies go in one buffer from here, given back once
    // the sender is done with them (not a Vec a packet).
    let shard_buffers = FrameBuffers::default();
    let mut last_tex = None;
    let mut capture_errors = 0u32;
    let mut last_size_check = Instant::now();
    let mut last_status = Instant::now();
    // What the next perf line covers (see PerfWindow).
    let mut perf = PerfWindow::new();
    // Frames are encoded at the client's rate even when the monitor runs
    // faster (a 240 Hz panel streaming to a 120 Hz laptop): each captured
    // frame earns its share of our frame interval as credit, and a frame is
    // encoded once a whole credit has accrued (a little jitter tolerated).
    // The newest skipped frame is kept, so a change that ends on a skipped
    // frame still reaches the client when the screen goes still.
    let mut interval_us = 1_000_000 / fps.max(1) as u64;
    let mut credit = 1.0f64;
    let mut last_present_us: Option<u64> = None;
    let mut skipped: Option<Captured> = None;
    // Office mode: once the screen goes still, the last picture goes in again
    // (up to a second's frames), each time sharper: the encoder spends the
    // frame budget refining it. Measured on a screen of new text with the
    // fast preset: luma 33 dB, then 45 at half a second and 52 at one —
    // past the quality preset's 42, which costs ~8 ms on every frame. Game
    // mode too, at low bits per pixel (`gamesharpen`; see GAME_SHARPEN_BPP).
    let mut sharpen_left = 0u32;
    let mut game_sharpen = crate::host_ab::ab("gamesharpen", true);
    let mut last_encoded_us = 0u64;
    let mut settle = Settle::default();
    // A big change was sent and its picture is still being sharpened, and
    // the last frame's size (see SETTLE_BOOST).
    let (mut moved, mut last_len) = (false, 0usize);
    let mut settle_boost = crate::host_ab::ab("settleboost", true);
    // Trickling (see TRICKLE_AFTER_INPUT_US).
    let mut trickle = Trickle::default();
    let mut ltr = Ltr::new(0, crate::host_ab::ab("repairok", true), crate::host_ab::ab("ltrkeep", true));
    // The frame rate follows the bitrate (`fpsfollow`), and the rate it
    // follows to now; drain mode as last logged; when the switches were last
    // read, and the path's rate last remembered.
    let (mut frame_rate, mut enc_fps, mut drain_logged) = (rdp_hyper::rate::FrameRate::default(), fps, None);
    let (mut switches_read, mut rate_saved) = (Instant::now(), Instant::now());
    let mut fps_follow = crate::host_ab::ab("fpsfollow", true);
    let mut idle_wait = crate::host_ab::ab("idlewait", true);
    // Office mode may go on down to 10 fps (`FrameRate::follow_office`).
    let mut office_fps = crate::host_ab::ab("officefps", true);
    // The other switches this loop follows, read with those once a second
    // (not on every pass or frame).
    let mut toggles = LoopSwitches::read();
    let mut last_roi_cursor: Option<(u32, u32)> = None;
    let mut roi_was_active = false;
    // A failed encoder or a lost GPU (driver reset, device removed) costs a
    // pipeline rebuild, not the session — in direct mode ending the stream
    // would lock the PC. Failures in a row with no frame sent between them
    // back off, and then give up (see `Rebuilds`).
    let mut rebuilds = Rebuilds::default();
    // A frame went to the client: from then on a failure is a break the
    // client can sign in again after (see StreamEnd::Broke).
    let mut delivered = false;
    let mut captures = CaptureTimes::default();
    let mut last_nudge = Instant::now();
    // The client's window as the stream last followed it, and when.
    let (mut applied_view, mut view_followed) = (None, Instant::now() - VIEW_REBUILD_EVERY);
    // Since when the client's window has been minimized (see `Latency`).
    let mut paused_at: Option<Instant> = None;
    // GPU clocks held up while a real stream runs unpaused (see GpuClockFloor),
    // on mains power only (`clockbatt`): the power source as last looked at.
    let mut clocks: Option<GpuClockFloor> = None;
    // Paused as the rate controller was last told.
    let mut rate_paused = false;
    // `battery`: the clock floor let go for it (`clockbatt`); `unplugged`:
    // on battery at all (a long pause lets the GPU go then; the floor is
    // the usual one).
    let (mut battery, mut unplugged, mut power_checked) = (false, false, Instant::now() - POWER_CHECK_EVERY);
    // The capture and encoder: `None` while a long pause has let them go
    // (`rdp_hyper::pause`, switch `pauserelease`), and when the client came
    // back from one (for the time to its first picture).
    let mut pipe = Some((cap, enc));
    let mut pause_release = PauseRelease::default();
    let mut resumed_at: Option<Instant> = None;
    // The stream's top frame rate: `fps`, or less on battery (see BATTERY_FPS).
    let mut top_fps = fps;
    // On battery, a still office desktop trickles slower (`battrickle`).
    let mut battery_trickle = false;
    // Focused text-input detection for touch clients (Android auto-keyboard):
    // polled lightly (~100 ms) so tapping a text box pops the soft keyboard.
    let mut last_text_input: Option<bool> = None;
    let mut text_input_checked = Instant::now() - Duration::from_secs(1);
    // The loop lives in a closure so every exit — the client leaving, going
    // quiet, or an encoder/capture error — runs the same cleanup below:
    // threads stopped, the client told, the host's audio restored.
    let mut run = || -> Result<StreamEnd, Box<dyn std::error::Error>> {
    while !shared.stop.load(Ordering::Relaxed) {
        if qpc_us().saturating_sub(shared.last_rx_us.load(Ordering::Relaxed)) > CLIENT_TIMEOUT.as_micros() as u64 {
            tracing::info!("client went quiet; ending the stream");
            return Ok(StreamEnd::Lost);
        }
        if crate::hyper_direct::client_returning() {
            return Ok(StreamEnd::Lost);
        }
        // Someone at the host pressed Ctrl+Alt+F12: give them the PC back.
        // The client is told after the loop, as a farewell like Bye.
        if takeover_watch.requested() {
            return Ok(StreamEnd::Takeover);
        }
        // The service is stopping (or the PC shutting down): end as if the
        // client said goodbye, so everything is put back and locked, but have
        // it reconnect (an update is back in seconds) — unless
        // the console moved to another session, whose agent the client
        // reconnects to.
        if crate::hyper_direct::stop_requested() {
            if console_moved() {
                tracing::info!("the console moved to another session; ending the stream for the agent there");
                return Ok(StreamEnd::Moved);
            }
            tracing::info!("Hyper service stopping; ending the stream (the client reconnects)");
            return Ok(StreamEnd::Stopping);
        }
        // Unplugged or plugged in, and it held (Host GPU: Auto): the client
        // signs in again and lands on the other GPU. A reconnect rather than
        // a move in place: the codec changes with the GPU (H.264 on Intel's),
        // and no client can switch decoders mid-stream. Polled once a second.
        if crate::host_battery::move_due().is_some() {
            return Ok(StreamEnd::GpuMove);
        }
        // The virtual monitor's driver stopped answering (its ping thread
        // noticed): the picture is frozen for good. The client signs in again
        // and gets a new monitor. (Paused and let go too.)
        if on_virtual && crate::virtual_display::lost() {
            tracing::warn!("the virtual monitor is gone; the client signs in again for a new one");
            return Ok(StreamEnd::DisplayLost);
        }
        // A long pause lets the GPU go: the NVENC session, and on battery the
        // capture with its NV12 converter, ring and the driver's frames (or
        // the duplication), and its D3D11 device. An open session held a
        // laptop's discrete GPU at P3, 25 W, with nothing encoded; on mains
        // the device stays, as making it again was most of the comeback
        // (`rdp_hyper::pause`). Only this thread touches them: the sender,
        // pacer and feedback threads see packets and atomics, never a
        // texture, so nothing races the release. After the stop and timeouts
        // above, so a stream that ends meanwhile ends as any other (with
        // nothing left to let go). A mode, refresh or size change meanwhile
        // is followed once rebuilt (below), at the cost of a second rebuild.
        if toggles.read_at.elapsed() >= Duration::from_secs(1) {
            toggles = LoopSwitches::read();
        }
        let step = pause_release.step(
            shared.paused.load(Ordering::Relaxed),
            shared.keyframe.load(Ordering::Relaxed),
            toggles.pause_release,
            pause::release_whole(toggles.pause_release_dev, unplugged),
            Instant::now(),
        );
        match step {
            pause::Step::Run => {}
            pause::Step::Release(what) => {
                let t = Instant::now();
                (skipped, last_present_us) = (None, None);
                captures = CaptureTimes::default();
                match what {
                    // (The last picture stays: its texture is the kept
                    // capture's, and a still screen's keyframe on coming back
                    // is coded from it at once.)
                    Released::Encoder => {
                        if let Some((_, enc)) = pipe.as_mut() {
                            enc.release();
                        }
                    }
                    Released::Pipeline => {
                        // What was taken from them first (a texture keeps its device).
                        last_tex = None;
                        if let Some((mut cap, mut enc)) = pipe.take() {
                            // The session before the device it uses from its
                            // own threads.
                            enc.release();
                            drop(enc);
                            cap.release();
                            drop(cap);
                        }
                    }
                }
                tracing::info!(?what, ms = t.elapsed().as_millis() as u64, "pause release: paused {} s, the GPU let go", pause::RELEASE_AFTER.as_secs());
                continue;
            }
            pause::Step::Wait => {
                if last_status.elapsed() > Duration::from_millis(1000) {
                    shared.send_status(&socket);
                    last_status = Instant::now();
                }
                // Until coming back, a keyframe request or goodbye — the
                // receive thread wakes this at once (`pausepoll`; else in
                // 50 ms steps) — or the next look.
                let resume = || {
                    !shared.paused.load(Ordering::Relaxed) || shared.keyframe.load(Ordering::Relaxed) || shared.stop.load(Ordering::Relaxed)
                };
                if toggles.pause_poll {
                    if !resume() {
                        shared.wait_wake(PAUSED_LOOK);
                    }
                } else {
                    for _ in 0..10 {
                        if resume() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
                continue;
            }
            pause::Step::Rebuild(what) => {
                let t = Instant::now();
                let bps = shared.rate.lock().unwrap().bitrate_bps();
                // Only the session went: a new one on the capture's device
                // (BGRA in where the capture hands that over).
                if let (Released::Encoder, Some((cap, enc))) = (what, pipe.as_mut()) {
                    let (w, h) = cap.stream;
                    match HwEncoder::new_tuned(&cap.device, cap.adapter_luid().ok(), w, h, fps, bps, cap.rgb, codec, tuning) {
                        Ok(e) => *enc = e,
                        Err(e) => {
                            tracing::info!(error = %e, "pause release: no encoder on the old capture; the whole pipeline then");
                            cap.release();
                            pipe = None;
                        }
                    }
                }
                // Straight away (`reopen_pipeline` waits 250 ms between tries
                // for a GPU back from a reset), and that way if it fails.
                if pipe.is_none() {
                    last_tex = None;
                    let view = viewed(opts, applied_view);
                    pipe = Some(match open_pipeline(device_name, &view, fps, bps, codec, tuning) {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::info!(error = %e, "pause release: pipeline not back at once; retrying");
                            match reopen_pipeline(device_name, &view, fps, bps, codec, tuning, on_virtual, REOPEN_TRIES) {
                                Ok(p) => p,
                                Err(e) => return display_gone(e),
                            }
                        }
                    });
                }
                (skipped, last_present_us, credit) = (None, None, 1.0);
                perf.restart();
                captures = CaptureTimes::default();
                capture_errors = 0;
                if let Some((cap, _)) = &pipe {
                    resized(&shared, &socket, cap.stream, fps);
                }
                shared.keyframe.store(true, Ordering::Relaxed);
                // A still desktop gives a new capture no frame: repaint at once.
                last_nudge = Instant::now() - Duration::from_secs(1);
                resumed_at = Some(t);
                let ms = t.elapsed().as_millis() as u64;
                tracing::info!(?what, ms, "pause release: rebuilt in {ms} ms");
                continue;
            }
        }
        // (Always there here: let go, the step above continued.)
        let Some((cap, enc)) = pipe.as_mut() else { continue };
        // Office or game mode, as the client asks (Ctrl+Shift+O): a new
        // encoder (frame budget, preset) and frame rate, and the host's text
        // smoothing to match.
        let want = (shared.office.load(Ordering::Relaxed), shared.fast_text.load(Ordering::Relaxed));
        // (Fast text only matters in office mode: game mode isn't rebuilt for it.)
        if !want.0 && !office {
            fast_text = want.1;
        }
        if want != (office, fast_text) {
            let mode_changed = want.0 != office;
            let t = Instant::now();
            (office, fast_text) = want;
            (fps, tuning) = mode(office, fast_text, full_fps);
            interval_us = 1_000_000 / fps.max(1) as u64;
            let bps = shared.rate.lock().unwrap().bitrate_bps();
            cap.release();
            enc.release();
            // The desktop's own resolution back, or the client's (office).
            if mode_changed {
                native = None;
                if office && route_audio {
                    native = opts.fit_to.and_then(|s| NativeResolution::apply(device_name, s));
                }
            }
            (*cap, *enc) = match open_or_reopen(device_name, &viewed(opts, applied_view), fps, bps, codec, tuning, on_virtual) {
                Ok(p) => p,
                Err(e) => return display_gone(e),
            };
            captures = CaptureTimes::default();
            (last_tex, skipped, last_present_us, credit) = (None, None, None, 1.0);
            perf.rebuilt();
            resized(&shared, &socket, cap.stream, fps);
            shared.keyframe.store(true, Ordering::Relaxed);
            // Office text wants a bigger budget to come back to after a lull.
            shared.rate.lock().unwrap().set_resting(resting_bps(office, cap.stream));
            if mode_changed {
                grey_text = None; // (the old setting back first)
                if office && route_audio {
                    grey_text = GreyText::apply();
                }
            }
            let ms = t.elapsed().as_millis() as u64;
            tracing::info!(office, fast_text, fps, ms, "stream mode changed");
            continue;
        }
        // The client's screen changed its refresh rate: the stream follows
        // (within what was agreed), with an encoder budgeted for the new rate.
        let hz = shared.client_hz.load(Ordering::Relaxed);
        let follow = if hz > 0 { hz.clamp(30.min(agreed_fps), agreed_fps) } else { agreed_fps };
        if follow != full_fps {
            full_fps = follow;
            let (new_fps, new_tuning) = mode(office, fast_text, full_fps);
            if new_fps != fps {
                let t = Instant::now();
                (fps, tuning) = (new_fps, new_tuning);
                interval_us = 1_000_000 / fps.max(1) as u64;
                let bps = shared.rate.lock().unwrap().bitrate_bps();
                cap.release();
                enc.release();
                (*cap, *enc) = match open_or_reopen(device_name, &viewed(opts, applied_view), fps, bps, codec, tuning, on_virtual) {
                    Ok(p) => p,
                    Err(e) => return display_gone(e),
                };
                captures = CaptureTimes::default();
                (last_tex, skipped, last_present_us, credit) = (None, None, None, 1.0);
                perf.rebuilt();
                resized(&shared, &socket, cap.stream, fps);
                shared.keyframe.store(true, Ordering::Relaxed);
                let ms = t.elapsed().as_millis() as u64;
                tracing::info!(fps, client_hz = hz, ms, "the client's screen changed its refresh rate; the stream follows");
                continue;
            }
        }
        // The client's window grew or shrank (or the user cycled resolution
        // scale via Ctrl+Shift+R): the stream fits it (scaled on the GPU, never
        // past the client's screen or this desktop).
        if shared.view_changed.load(Ordering::Relaxed) && view_followed.elapsed() >= VIEW_REBUILD_EVERY {
            shared.view_changed.store(false, Ordering::Relaxed);
            let view = *shared.view.lock().unwrap();
            let before = stream_size(&viewed(opts, applied_view), device_name);
            applied_view = view;
            let after = stream_size(&viewed(opts, view), device_name);
            if after != before {
                view_followed = Instant::now();
                let t = Instant::now();
                let bps = shared.rate.lock().unwrap().bitrate_bps();
                // Release references to the old ring textures before resizing
                // in place on the existing D3D11 device (~7 ms vs ~250 ms full
                // pipeline rebuild).
                last_tex = None;
                enc.release();
                let mut in_place = false;
                if matches!(cap.resize_stream(after), Ok(true)) {
                    let (w, h) = cap.stream;
                    match HwEncoder::new_tuned(&cap.device, cap.adapter_luid().ok(), w, h, fps, bps, false, codec, tuning) {
                        Ok(new_enc) => {
                            *enc = new_enc;
                            in_place = true;
                        }
                        Err(e) => {
                            tracing::info!(error = %e, "in-place view resize: encoder reopen failed; rebuilding pipeline");
                        }
                    }
                }
                if !in_place {
                    cap.release();
                    (*cap, *enc) = match open_or_reopen(device_name, &viewed(opts, applied_view), fps, bps, codec, tuning, on_virtual) {
                        Ok(p) => p,
                        Err(e) => return display_gone(e),
                    };
                }
                captures = CaptureTimes::default();
                (last_tex, skipped, last_present_us, credit) = (None, None, None, 1.0);
                (last_roi_cursor, roi_was_active) = (None, false);
                perf.rebuilt();
                resized(&shared, &socket, cap.stream, fps);
                shared.keyframe.store(true, Ordering::Relaxed);
                // Nudge a repaint so a still desktop immediately emits a frame at the new size.
                last_nudge = Instant::now() - Duration::from_secs(1);
                shared.rate.lock().unwrap().set_resting(resting_bps(office, cap.stream));
                let ((vw, vh), ms) = (cap.stream, t.elapsed().as_millis() as u64);
                tracing::info!(width = vw, height = vh, ms, in_place, "the client's window changed size; the stream follows");
                continue;
            }
        }
        let paused = shared.paused.load(Ordering::Relaxed);
        if power_checked.elapsed() >= POWER_CHECK_EVERY {
            power_checked = Instant::now();
            unplugged = on_battery();
            battery_trickle = unplugged && crate::host_ab::ab("battrickle", true);
            let top = if unplugged && crate::host_ab::ab("battfps", true) { fps.min(BATTERY_FPS) } else { fps };
            if top != top_fps {
                top_fps = top;
                tracing::info!(fps = top_fps, of = fps, "top frame rate {}", if top_fps < fps { "lowered: on battery" } else { "back" });
            }
            let now = crate::host_ab::ab("clockbatt", true) && unplugged;
            if now != battery {
                battery = now;
                tracing::info!(battery, "GPU clock floor {}", if battery { "let go: on battery" } else { "allowed again" });
            }
        }
        // (Not on an idle desktop either, `floorbusy`: nothing typed for 2 s,
        // only a caret or a clock changing. Input since takes it back at once
        // — here, and again once the capture's wait ends (below), before the
        // picture it brings is encoded. The floor exists for encode latency,
        // not for frames nobody's waiting on.)
        let idle_floor = shared.idle.load(Ordering::Relaxed) && toggles.floor_busy;
        let floor_allowed = (route_audio || SELFTEST_CLOCKS.load(Ordering::Relaxed)) && !paused && !battery;
        let floor_high = toggles.clock_high && !unplugged;
        let input_recent = |now_us: u64| now_us.saturating_sub(shared.last_input_us.load(Ordering::Relaxed)) < IDLE_AFTER.as_micros() as u64;
        follow_clock_floor(&mut clocks, floor_allowed && (!idle_floor || input_recent(qpc_us())), floor_high);
        // The rate holds while nothing is sent (see RateController::set_paused).
        if paused != rate_paused {
            rate_paused = paused;
            shared.rate.lock().unwrap().set_paused(paused);
        }
        let want_key = shared.keyframe.swap(false, Ordering::Relaxed);
        // Minimized a while: quiet (see `Latency`). Back the moment the window
        // is (or a keyframe is asked for), before this pass encodes anything.
        // A pause that ended starts the perf line afresh (see PerfWindow).
        if let (Some(t), false) = (paused_at, paused) {
            perf.paused(t.elapsed());
        }
        paused_at = if paused { paused_at.or_else(|| Some(Instant::now())) } else { None };
        // (Never while a copy goes: see hyper_link::copying; `copyholds`.)
        let go_quiet = paused
            && !want_key
            && paused_at.is_some_and(|t| t.elapsed() >= PAUSE_QUIET_AFTER)
            && !(toggles.copy_holds && crate::hyper_link::copying())
            && toggles.pause_quiet;
        if go_quiet && quiet.is_none() {
            drop(latency.take());
            quiet = Some(GpuClassDown::lower());
            tracing::info!("paused a while: Wi-Fi streaming mode, the 1 ms timer and the stream's priorities let go");
        } else if !go_quiet && quiet.is_some() {
            quiet = None;
            latency = Some(Latency::hold());
            tracing::info!("Wi-Fi streaming mode, the 1 ms timer and the stream's priorities back");
        }
        let input_seen_us = shared.last_input_us.load(Ordering::Relaxed);
        let since_input_us = qpc_us().saturating_sub(input_seen_us);
        let (mut pace_us, resumed) = trickle.pace(office, since_input_us, interval_us);
        if trickle.on && since_input_us > TRICKLE_DEEP_AFTER_US && battery_trickle {
            // (On battery: see TRICKLE_DEEP_BATTERY_US.)
            pace_us = pace_us.max(TRICKLE_DEEP_BATTERY_US);
        }
        if resumed {
            // Input (or a big change): the next picture goes at once.
            credit = credit.max(1.0);
        }
        // The pace without trickling, for input that comes during the
        // capture's wait (below).
        let mut untrickled_us = interval_us;
        // The rate controller's switches (A/B, %PUBLIC%\rdpio-hyper-switches.txt).
        if switches_read.elapsed() >= Duration::from_secs(1) {
            switches_read = Instant::now();
            let switches = rate_switches();
            // (The packets too: off, probes go as before trains.)
            rdp_hyper::video::set_probe_trains(switches.probe_train);
            shared.rate.lock().unwrap().set_switches(switches);
            fps_follow = crate::host_ab::ab("fpsfollow", true);
            idle_wait = crate::host_ab::ab("idlewait", true);
            cap.set_defer_duplication(crate::host_ab::ab("ddlater", true));
            office_fps = crate::host_ab::ab("officefps", true);
            game_sharpen = crate::host_ab::ab("gamesharpen", true);
            settle_boost = crate::host_ab::ab("settleboost", true);
        }
        // Fewer frames when the bitrate can't make them sharp (the encoder's
        // rate is scaled to match, below), and only a few while a standing
        // queue drains or a slow keyframe crosses (see `RateController`):
        // frames skipped before they're encoded, so every reference holds.
        let now_ms = qpc_us() / 1000;
        let (bps_now, drain, stalled) = {
            let r = shared.rate.lock().unwrap();
            (r.bitrate_bps(), r.drain_fps(now_ms), r.stalled())
        };
        let (sw, sh) = cap.stream;
        let pixels = sw as u64 * sh as u64;
        let follow = match (fps_follow, office && office_fps) {
            (false, _) => top_fps,
            (true, true) => frame_rate.follow_office(bps_now, pixels, top_fps, now_ms),
            (true, false) => frame_rate.follow(bps_now, pixels, top_fps, now_ms),
        };
        if follow != enc_fps {
            tracing::info!(fps = follow, of = fps, kbps = bps_now / 1000, "the frame rate follows the bitrate");
            enc_fps = follow;
        }
        pace_us = pace_us.max(1_000_000 / enc_fps.max(1) as u64);
        untrickled_us = untrickled_us.max(1_000_000 / enc_fps.max(1) as u64);
        // A still picture re-encoded sharper (see sharpen_left).
        let sharpen = sharpens(office, game_sharpen, bps_now, pixels, enc_fps);
        // (A stall's moment isn't logged: the perf line counts them.)
        let drain_to_log = drain.filter(|_| !stalled);
        if drain_to_log.is_some() != drain_logged.is_some() {
            match drain_to_log {
                Some(d) => tracing::info!(fps = d, kbps = bps_now / 1000, "drain mode: a queue stands on the path (or a keyframe crawls over it)"),
                None => tracing::info!("drain mode over"),
            }
            drain_logged = drain_to_log;
        }
        if let Some(d) = drain {
            pace_us = pace_us.max(1_000_000 / d.max(1) as u64);
            untrickled_us = untrickled_us.max(1_000_000 / d.max(1) as u64);
        }
        // Idle (see IDLE_AFTER): nothing waiting to go, nothing typed for a
        // while. (A caret blinking, a clock ticking still counts: each change
        // ends the wait at once anyway.)
        let idle = idle_wait
            && skipped.is_none()
            && !(office && sharpen_left > 0)
            && since_input_us > IDLE_AFTER.as_micros() as u64;
        if idle != shared.idle.load(Ordering::Relaxed) {
            shared.idle.store(idle, Ordering::Relaxed);
            tracing::debug!(idle, "the desktop is {}", if idle { "idle: longer waits" } else { "in use again" });
        }
        // While a skipped frame waits, wait for a newer one only until its turn.
        let until_us = |t: u64| t.saturating_sub(qpc_us()).div_ceil(1000).min(10) as u32;
        let wait_ms = match &skipped {
            Some(f) => until_us(f.stamp_us() + pace_us),
            None if sharpen && sharpen_left > 0 && last_tex.is_some() => until_us(last_encoded_us + pace_us),
            // A screen that changes wakes the wait at once; the timeout only
            // bounds the status and an answer to a keyframe request on a still
            // one — after a second without input, less often.
            None if idle => IDLE_LOOK.as_millis() as u32,
            None if since_input_us > 1_000_000 => 30,
            None => 10,
        };
        let captured = match if cap.defers() {
            cap.peek(wait_ms).map(|p| p.map(|present_us| Captured::Later { present_us, seen_us: qpc_us() }))
        } else {
            cap.acquire(wait_ms).map(|c| c.map(|f| Captured::Now(f, qpc_us())))
        } {
            Ok(c) => {
                capture_errors = 0;
                c
            }
            Err(e) => {
                capture_errors += 1;
                if capture_errors > 50 {
                    let wait = rebuild(&mut rebuilds, &e.to_string())?;
                    let bps = shared.rate.lock().unwrap().bitrate_bps();
                    cap.release();
                    enc.release();
                    if let Some(wait) = wait {
                        // The whole pipeline goes first, its D3D device too,
                        // and the GPU gets a moment.
                        pipe = None;
                        rest(&shared, &socket, wait);
                    }
                    let p = match reopen_pipeline(device_name, &viewed(opts, applied_view), fps, bps, codec, tuning, on_virtual, REOPEN_TRIES) {
                        Ok(p) => p,
                        Err(e) => return display_gone(e),
                    };
                    captures = CaptureTimes::default();
                    capture_errors = 0;
                    (last_tex, skipped) = (None, None);
                    perf.rebuilt();
                    resized(&shared, &socket, p.0.stream, fps);
                    pipe = Some(p);
                    shared.keyframe.store(true, Ordering::Relaxed);
                    continue;
                }
                tracing::debug!(error = %e, "capture error; retrying");
                std::thread::sleep(Duration::from_millis(20));
                None
            }
        };
        // A resolution change (the user, a game going fullscreen, the lock
        // screen): rebuild capture + encoder at the new size; the client
        // follows via the status message.
        if (captured.is_none() || capture_errors > 0) && last_size_check.elapsed() > Duration::from_millis(50) {
            last_size_check = Instant::now();
            if cap.size_changed() {
                let bps = shared.rate.lock().unwrap().bitrate_bps();
                cap.release();
                enc.release();
                (*cap, *enc) = match reopen_pipeline(device_name, &viewed(opts, applied_view), fps, bps, codec, tuning, on_virtual, REOPEN_TRIES) {
                    Ok(p) => p,
                    Err(e) => return display_gone(e),
                };
                captures = CaptureTimes::default();
                perf.rebuilt();
                let (nw, nh) = cap.stream;
                *shared.status.lock().unwrap() = (nw as u16, nh as u16, fps as u16);
                shared.send_status(&socket);
                last_tex = None;
                skipped = None;
                tracing::info!(width = nw, height = nh, "host display changed; stream resized");
                continue;
            }
        }
        for ev in cap.take_pointer_events() {
            link.send(&match ev {
                rdp_gpu::hyper::PointerEvent::Visible(v) => rdp_hyper::messages::Message::CursorVisible(v),
                rdp_gpu::hyper::PointerEvent::Shape { width, height, hot_x, hot_y, rgba } => {
                    rdp_hyper::messages::Message::CursorShape { width, height, hot_x, hot_y, rgba }
                }
            });
        }
        if !shared.paused.load(Ordering::Relaxed)
            && text_input_checked.elapsed() >= Duration::from_millis(100)
        {
            text_input_checked = Instant::now();
            let active = host_text_input_active();
            if last_text_input != Some(active) {
                last_text_input = Some(active);
                link.send(&rdp_hyper::messages::Message::TextInput(active));
            }
        }
        let acquired_us = qpc_us();
        // Input that came during the wait: this pass's pace and clock floor
        // were decided before it. In office trickle, the frame it brings goes
        // now at the stream's own rate (not a trickle interval later), and
        // the floor is taken back before it's encoded.
        if shared.last_input_us.load(Ordering::Relaxed) != input_seen_us {
            if trickle.on {
                pace_us = untrickled_us;
                credit = credit.max(1.0);
            }
            if clocks.is_none() && floor_allowed && input_recent(acquired_us) {
                follow_clock_floor(&mut clocks, true, floor_high);
            }
        }
        // No one can see the client's window: keep the capture going
        // (pointer, size changes, the picture to show on return) but encode
        // and send nothing — and look (and convert) only twice a second:
        // whatever changes meanwhile waits in the duplication, and the
        // keyframe that ends a pause takes the newest picture.
        if shared.paused.load(Ordering::Relaxed) && !want_key {
            // (Nothing newer, a frame skipped just before is the screen as it
            // is now: kept too, for the keyframe that ends the pause.)
            let newest = captured.or(skipped.take());
            skipped = None;
            if let Some((f, _)) = newest.and_then(|c| c.into_frame(cap)) {
                last_tex = Some(f.nv12);
            }
            if last_status.elapsed() > Duration::from_millis(1000) {
                shared.send_status(&socket);
                last_status = Instant::now();
            }
            // Until the next look — or at once when the window comes back, a
            // keyframe is asked for or the client leaves: woken by the receive
            // thread (`pausepoll`; else in 50 ms steps, 20 wake-ups a second
            // of a paused stream's ~250).
            let resume = || {
                !shared.paused.load(Ordering::Relaxed) || shared.keyframe.load(Ordering::Relaxed) || shared.stop.load(Ordering::Relaxed)
            };
            if toggles.pause_poll {
                if !resume() {
                    shared.wait_wake(PAUSED_LOOK);
                }
            } else {
                for _ in 0..10 {
                    if resume() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            continue;
        }
        let mut refresh = false;
        let left_before = sharpen_left;
        let frame = match captured {
            Some(f) => {
                let present_us = f.present_us();
                if let Some(prev) = last_present_us.replace(present_us) {
                    credit = (credit + present_us.saturating_sub(prev) as f64 / pace_us as f64).min(1.5);
                }
                if credit >= 0.9 || want_key {
                    credit = (credit - 1.0).max(0.0);
                    skipped = None;
                    sharpen_left = fps;
                    f.into_frame(cap).map(|(f, stamp_us)| (f.nv12, stamp_us))
                } else {
                    skipped = Some(f);
                    None
                }
            }
            None => match skipped.take() {
                // Nothing newer came: the screen went still on a skipped frame.
                Some(f) if want_key || acquired_us >= f.stamp_us() + pace_us => {
                    credit = 0.0;
                    sharpen_left = fps;
                    f.into_frame(cap).map(|(f, stamp_us)| (f.nv12, stamp_us))
                }
                Some(f) => {
                    skipped = Some(f);
                    None
                }
                // A static screen gives no frames; a keyframe request still
                // needs an answer (re-encode the last picture).
                None if want_key && last_tex.is_some() => Some((last_tex.clone().unwrap(), qpc_us())),
                // A repair asked for on a still screen: the last picture again,
                // coded from a reference the client has.
                None if shared.recover.load(Ordering::Relaxed) && last_tex.is_some() => Some((last_tex.clone().unwrap(), qpc_us())),
                // Still: the last picture again, sharper.
                None if sharpen && sharpen_left > 0 && last_tex.is_some() && acquired_us >= last_encoded_us + pace_us => {
                    sharpen_left -= 1;
                    refresh = true;
                    Some((last_tex.clone().unwrap(), qpc_us()))
                }
                None => None,
            },
        };
        let Some((tex, capture_us)) = frame else {
            if want_key {
                shared.keyframe.store(true, Ordering::Relaxed);
                // No picture yet: Desktop Duplication gets nothing from a
                // display that's asleep, or from a desktop that doesn't
                // change. Now and then, wake the displays and have every
                // window repaint, so there is one to send.
                if last_tex.is_none() && skipped.is_none() && last_nudge.elapsed() > Duration::from_millis(500) {
                    last_nudge = Instant::now();
                    wake_display();
                    unsafe {
                        let _ = windows::Win32::Graphics::Gdi::InvalidateRect(None, None, true);
                    }
                }
            }
            if last_status.elapsed() > status_every(shared.idle.load(Ordering::Relaxed)) {
                shared.send_status(&socket);
                last_status = Instant::now();
            }
            continue;
        };
        if want_key {
            enc.request_keyframe();
        }
        let (bps, fec, pace) = {
            let r = shared.rate.lock().unwrap();
            (r.bitrate_bps(), r.fec(), r.pace())
        };
        // The encoder's slow-link switches (rdp_gpu::hyper::LinkTuning; a
        // no-op unless one changed): the largest frame following the bitrate,
        // a slower preset at low bitrates, losses repaired gradually, game
        // mode's frames up to 100 ms of the link at low bits per pixel.
        enc.set_link_tuning(toggles.link_tuning);
        // (The frames it really gets: the stream's own rate, for that cap.)
        enc.set_encoded_fps(enc_fps);
        // Encoding fewer frames than it was opened for (the frame rate
        // following the bitrate), the encoder gets the rate scaled up to
        // match: its budget a frame is its rate over its frame rate, so each
        // frame gets the stream's rate over the frames it really gets — the
        // sharper pictures this is for. (Drain mode's skips aren't scaled:
        // they're meant to send less.)
        let mut enc_bps = (bps as u64 * fps as u64 / enc_fps.clamp(1, fps.max(1)) as u64).min(u32::MAX as u64) as u32;
        // Sharpening a still picture on the LAN — refresh frames, and small
        // changes after a big one (a caret, a spinner: each a pass too) —
        // the boost (see SETTLE_BOOST).
        let settling = settle_boost && moved && left_before > 0 && (refresh || last_len < SMALL_FRAME);
        if settling {
            // (This machine itself — the selftest — is a link without limit.)
            let local = shared.peer.lock().unwrap().ip().is_loopback();
            let r = shared.rate.lock().unwrap();
            let link = if r.lan() { r.link_bps() } else { local.then_some(u32::MAX) };
            if let Some(link) = link {
                let most = SETTLE_BOOST_MAX_BPS.min(link as u64 / 2).max(enc_bps as u64);
                enc_bps = (enc_bps as u64 * SETTLE_BOOST).min(most) as u32;
            }
        }
        if (enc_bps as i64 - enc.bitrate as i64).unsigned_abs() > enc.bitrate as u64 / 20 {
            enc.set_bitrate(enc_bps);
        }
        // Long-term references: keep one now and then; repair a loss from
        // the newest the client has (else a keyframe). After the bitrate
        // (a rebuilt encoder has none of the old one's).
        if ltr.encoder != enc.id {
            ltr = Ltr::new(enc.id, crate::host_ab::ab("repairok", true), crate::host_ab::ab("ltrkeep", true));
        }
        let acked = shared.ltr_acked.load(Ordering::Relaxed);
        if acked != u32::MAX {
            ltr.acked(acked);
        }
        let recover = shared.recover.swap(false, Ordering::Relaxed);
        match ltr.plan(enc.next_input(), recover, want_key || !enc.ltr, Instant::now()) {
            LtrPlan::Keyframe => {
                // A gradual refresh instead where a keyframe would hold a slow
                // link > 200 ms (switch `introfresh`); a keyframe the client
                // asked for (want_key) stays a keyframe.
                let gradual = enc.request_recovery(enc.prefers_gradual());
                // (Which of the two it was, when a loss brought it: nothing
                // kept that the client is known to hold, or repairs that
                // don't take. Empty: a keyframe that was coming anyway.)
                let why = if recover && !want_key && enc.ltr { ltr.key_why } else { "" };
                tracing::info!(gradual, why, "frames lost and no reference the client has: {}", if gradual { "a gradual refresh" } else { "a keyframe" });
            }
            LtrPlan::Encode { mark, from } => {
                if let Some(slot) = mark {
                    enc.mark_ltr(slot);
                }
                if let Some(mask) = from {
                    enc.use_ltr(mask);
                }
            }
        }
        // Cursor-foveated NVENC ROI QP delta map (`roiqp`): sharpens the active
        // work/text region around the user's pointer at low bitrates or in
        // office mode without inflating total frame bitrate.
        let use_roi = toggles.roi_qp && (bps < 12_000_000 || shared.office.load(Ordering::Relaxed));
        if use_roi {
            let packed = shared.cursor_norm.load(Ordering::Relaxed);
            if (packed >> 32) != 0 {
                let nx = (packed & 0xFFFF) as u64;
                let ny = ((packed >> 16) & 0xFFFF) as u64;
                let (sw, sh) = cap.stream;
                let cx = ((nx * sw.max(1) as u64) / 65535) as u32;
                let cy = ((ny * sh.max(1) as u64) / 65535) as u32;
                let moved = last_roi_cursor.is_none_or(|(px, py)| cx.abs_diff(px) >= 16 || cy.abs_diff(py) >= 16);
                if !roi_was_active || moved {
                    enc.set_roi(&[], Some((cx, cy)), -5, 3);
                    last_roi_cursor = Some((cx, cy));
                    roi_was_active = true;
                }
            }
        } else if roi_was_active {
            enc.clear_roi();
            roi_was_active = false;
            last_roi_cursor = None;
        }
        let t_enc = Instant::now();
        captures.note(capture_us);
        let out = match enc.encode(&tex) {
            Ok(Some(out)) => out,
            Ok(None) => continue,
            Err(e) => {
                let wait = rebuild(&mut rebuilds, &e.to_string())?;
                cap.release();
                enc.release();
                if let Some(wait) = wait {
                    // (As for a failed capture.)
                    pipe = None;
                    rest(&shared, &socket, wait);
                }
                let p = match reopen_pipeline(device_name, &viewed(opts, applied_view), fps, bps, codec, tuning, on_virtual, REOPEN_TRIES) {
                    Ok(p) => p,
                    Err(e) => return display_gone(e),
                };
                (last_tex, skipped) = (None, None);
                (last_roi_cursor, roi_was_active) = (None, false);
                captures = CaptureTimes::default();
                perf.rebuilt();
                resized(&shared, &socket, p.0.stream, fps);
                pipe = Some(p);
                shared.keyframe.store(true, Ordering::Relaxed);
                continue;
            }
        };
        perf.enc_us += t_enc.elapsed().as_micros() as u64;
        last_encoded_us = qpc_us();
        // Nothing left to refine: a quarter second in (a big change first
        // drains the frame budget, and those frames are tiny too), a frame
        // with next to nothing in it.
        let len = out.data.len();
        // A small change while a big one sharpens is a pass of its own: it
        // used to start the count over (two passes for a caret's blink), and
        // a terminal's blinking caret kept scrolled text blurry for seconds —
        // its unchanged parts never re-coded.
        let pass = settling && !refresh && !out.keyframe;
        if pass {
            sharpen_left = left_before - 1;
        }
        if (refresh || pass) && fps.saturating_sub(sharpen_left) >= fps / 4 && len < 1500 {
            sharpen_left = 0;
        }
        // How long a still picture took to sharpen (a run of four or more:
        // not a caret's blink): counted on the perf line, each at debug (at
        // info it was 43% of the host's log).
        if refresh || pass {
            let t = *settle.since.get_or_insert_with(Instant::now);
            (settle.frames, settle.bytes) = (settle.frames + 1, settle.bytes + out.data.len());
            if sharpen_left == 0 {
                moved = false;
                if settle.frames >= 4 {
                    perf.settles += 1;
                    tracing::debug!(frames = settle.frames, kb = settle.bytes / 1024, ms = t.elapsed().as_millis() as u64, boost = settle_boost, "settled");
                }
                settle = Settle::default();
            }
        } else {
            settle = Settle::default();
        }
        // A new picture: as much sharpening as the change was big, and small
        // ones in a row lead to trickling.
        if !refresh && !out.keyframe && !pass {
            sharpen_left = sharpen_frames(len, fps);
            // (The first small one after a big change keeps the big one's
            // count.)
            if settle_boost && moved && len < SMALL_FRAME {
                sharpen_left = sharpen_left.max(left_before);
            }
            moved = settle_boost && (moved || len >= SMALL_FRAME);
        }
        last_len = len;
        trickle.encoded(out.data.len(), refresh, out.keyframe);
        if trickle.on {
            perf.trickle_frames += 1;
        }
        last_tex = Some(tex);
        // This picture's access unit, then any an encoder held back (never on
        // NVENC), in order — each with its own picture's capture time.
        for out in std::iter::once(out).chain(std::iter::from_fn(|| enc.take_output())) {
            if out.data.is_empty() {
                continue;
            }
            let capture_us = captures.of(out.input, capture_us);
            let encode_us = qpc_us().saturating_sub(capture_us) as u32;
            let (is_ltr, recovery) = ltr.sent(out.input, frame_id, out.keyframe);
            if out.keyframe {
                if let Some(t) = resumed_at.take() {
                    tracing::info!(ms = t.elapsed().as_millis() as u64, "pause release: first picture out after coming back");
                }
            }
            // The data shards now; the sender thread adds parity once they're out.
            let (fec, pace_cap, probe, interleave) = {
                let mut r = shared.rate.lock().unwrap();
                // (A keyframe on its way: the client's repeated requests for
                // one are collapsed into it — see `receive_loop`.)
                if out.keyframe {
                    r.note_keyframe(frame_id, out.data.len(), qpc_us() / 1000);
                }
                // (Likewise a repair: see `Switches::one_repair`.)
                if recovery {
                    r.note_repair(frame_id, out.data.len(), qpc_us() / 1000);
                }
                (r.parity_for_frame(out.data.len(), out.keyframe, recovery), r.pace_cap_bps(), r.probe_due(out.data.len(), qpc_us() / 1000), r.switches().interleave)
            };
            let data = packetize_shards(
                &OutFrame { frame_id, data: &out.data, keyframe: out.keyframe, ltr: is_ltr, recovery, capture_us, encode_us, probe },
                fec,
                &shard_buffers,
            );
            frame_id = frame_id.wrapping_add(1);
            perf.frames += 1;
            perf.bytes += out.data.len() as u64;
            perf.encode_us += encode_us as u64;
            perf.acquire_us += acquired_us.saturating_sub(capture_us);
            if frame_tx.send(Outgoing { data, payload: out.data.len(), bps, fps: enc_fps, pace, fec, pace_cap, probe, interleave }).is_err() {
                return Err("the packet sender stopped".into());
            }
            if !delivered {
                // (From the stream's start: set-up, the pipeline, the first
                // picture captured and encoded.)
                let ms = started.elapsed().as_millis() as u64;
                tracing::info!(ms, "first picture sent");
            }
            delivered = true;
            rebuilds.delivered();
        }
        if last_status.elapsed() > status_every(shared.idle.load(Ordering::Relaxed)) {
            shared.send_status(&socket);
            last_status = Instant::now();
        }
        if perf.since.elapsed() > Duration::from_secs(5) {
            let secs = perf.since.elapsed().as_secs_f64();
            let frames = perf.frames;
            let pace_ms = shared.pace_us.swap(0, Ordering::Relaxed) as f64
                / shared.paced.swap(0, Ordering::Relaxed).max(1) as f64
                / 1000.0;
            // (Taken before the log line: a guard in its arguments lives to
            // the end of the statement, and a second lock() there deadlocks.)
            let (keys_collapsed, cuts, link, tail_repairs, spared, stalls, rebased, repairs_collapsed, brink) = {
                let mut r = shared.rate.lock().unwrap();
                (
                    r.take_collapsed(),
                    r.take_cuts(),
                    r.link_bps(),
                    r.take_tail_repairs(),
                    r.take_spared(),
                    r.take_stalls(),
                    r.take_rebased(),
                    r.take_repairs_collapsed(),
                    r.brink(qpc_us() / 1000),
                )
            };
            // What it didn't come down for, off the host's network (see
            // `Switches::noisy_path`): "loss:3 queue:1".
            let spared = rdp_hyper::rate::SPARED_NAMES
                .iter()
                .zip(spared)
                .filter(|(_, n)| *n > 0)
                .map(|(name, n)| format!("{name}:{n}"))
                .collect::<Vec<_>>()
                .join(" ");
            // Why the rate came down, if it did: "standing:2 gap:1".
            let cuts = rdp_hyper::rate::CUT_NAMES
                .iter()
                .zip(cuts)
                .filter(|(_, n)| *n > 0)
                .map(|(name, n)| format!("{name}:{n}"))
                .collect::<Vec<_>>()
                .join(" ");
            let (sw, sh) = cap.stream;
            tracing::info!(
                target: "perf",
                fps = format!("{:.1}", frames as f64 / secs),
                mbps = format!("{:.1}", perf.bytes as f64 * 8.0 / secs / 1e6),
                capture_to_sent_ms = format!("{:.2}", perf.encode_us as f64 / frames.max(1) as f64 / 1000.0),
                present_to_captured_ms = format!("{:.2}", perf.acquire_us as f64 / frames.max(1) as f64 / 1000.0),
                encode_ms = format!("{:.2}", perf.enc_us as f64 / frames.max(1) as f64 / 1000.0),
                pace_ms = format!("{pace_ms:.2}"),
                target_mbps = bps / 1_000_000,
                target_kbps = bps / 1000,
                enc_fps,
                drain_fps = drain.unwrap_or(0),
                keys_collapsed,
                repairs_collapsed,
                // (The newest frame lost in part before a still screen, and
                // repaired: see `RateController::tail_unresolved`.)
                tail_repairs,
                cuts,
                spared,
                // (Moments next to nothing sent arrived, and longer paths taken
                // for the baseline: `NOISY_STALL_MS`, `NOISY_REBASE_MS`.)
                stalls,
                rebased,
                // (The most the path carried lately: `Switches::brink`.)
                brink_kbps = brink.map_or(0, |b| b as u64 / 1000),
                link_mbps = link.map_or(0, |l| l / 1_000_000),
                fec_pct = (fec * 100.0) as u32,
                trickle_pct = perf.trickle_frames * 100 / frames.max(1),
                audio_pps = format!("{:.0}", crate::hyper_audio::take_sent() as f64 / secs),
                // (Only while the floor's held, on mains power: asked every 5 s
                // otherwise, NVML keeps an Optimus GPU from powering off.)
                gpu_mhz = clocks.as_ref().and_then(|_| gpu_clocks()).map(|(g, v)| format!("{g}/{v}")).unwrap_or_default(),
                // What the numbers are of: office or game mode, the virtual
                // monitor or the host's own, the driver's frames or Desktop
                // Duplication, the stream's size; and since the last line,
                // pipeline rebuilds, time paused and pictures sharpened to the
                // end ("settled").
                mode = if office { "office" } else { "game" },
                monitor = if on_virtual { "virtual" } else { "own" },
                capture = if cap.from_driver() { "driver" } else { "duplication" },
                size = format!("{sw}x{sh}"),
                rebuilds = perf.rebuilds,
                paused_ms = perf.paused_ms,
                settles = perf.settles,
                "hyper host"
            );
            perf.written();
            // What this client's path sustains, for the next stream's warm
            // start (now and then: a stream can end in a crash).
            if rate_saved.elapsed() >= Duration::from_secs(30) {
                rate_saved = Instant::now();
                if let Some(s) = shared.rate.lock().unwrap().sustained_bps() {
                    crate::hyper_rates::remember(shared.peer.lock().unwrap().ip(), s);
                }
            }
        }
    }
    Ok(StreamEnd::Bye)
    };
    let result = run();
    // A capture or encoder failure after the stream ran: the client signs in
    // again onto a fresh pipeline, unless streams keep breaking. One before
    // the first frame still ends the session (nothing to come back to).
    let result = match result {
        Err(e) if rejoin && delivered => {
            tracing::warn!(error = %e, "the stream broke; the client signs in again");
            come_back(StreamEnd::Broke, e)
        }
        Ok(StreamEnd::DisplayLost) => come_back(StreamEnd::DisplayLost, "the virtual monitor keeps going away".into()),
        r => r,
    };
    shared.stop.store(true, Ordering::Relaxed);
    if let Some(s) = shared.rate.lock().unwrap().sustained_bps() {
        crate::hyper_rates::remember(shared.peer.lock().unwrap().ip(), s);
    }
    drop(frame_tx); // the sender finishes the frame in hand, then ends
    let _ = sender.join();
    // Goodbye only for a real end: a client that went quiet may come back,
    // and one whose console moved (or whose stream changes GPU, broke, or
    // lost its monitor) reconnects — every client since Reconnect existed
    // does so at once (~250 ms).
    let farewell = match result {
        Ok(StreamEnd::Bye) => Some(Control::Bye),
        Ok(StreamEnd::Takeover) => Some(Control::HostTakeover),
        Ok(StreamEnd::Moved | StreamEnd::Stopping | StreamEnd::GpuMove | StreamEnd::DisplayLost | StreamEnd::Broke) => Some(Control::Reconnect),
        _ => None,
    };
    if let Some(f) = farewell {
        for _ in 0..3 {
            shared.send(&socket, Kind::Control, &f.to_bytes());
        }
    }
    let _ = receiver.join();
    pump_stop.store(true, Ordering::Relaxed);
    link.nudge();
    let _ = pump.join();
    crate::hyper_tcp::end_session();
    drop(clipboard);
    if let Some(t) = mic_watch {
        mic_changed.notify(); // (out of its wait at once)
        let _ = t.join();
    }
    // (The virtual camera goes with the stream.)
    drop(shared.camera.lock().unwrap().take());
    drop(_game_audio);
    drop(routing);
    match &result {
        Ok(end) => tracing::info!(?end, "Hyper stream ended"),
        Err(e) => tracing::warn!(error = %e, "Hyper stream failed"),
    }
    result
}

/// Whether the foreground thread on this Windows host currently has a text
/// input field focused (active caret, standard edit/terminal window class, or
/// system I-beam cursor). Used by touch clients (Android) to open/dismiss the
/// soft keyboard automatically.
fn host_text_input_active() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{
        GetClassNameW, GetCursorInfo, GetGUIThreadInfo, LoadCursorW, CURSORINFO, CURSOR_SHOWING,
        GUITHREADINFO, GUI_CARETBLINKING, IDC_IBEAM,
    };
    unsafe {
        let mut gui = GUITHREADINFO {
            cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        if GetGUIThreadInfo(0, &mut gui).is_ok() {
            if !gui.hwndCaret.0.is_null() || (gui.flags.0 & GUI_CARETBLINKING.0) != 0 {
                return true;
            }
            if !gui.hwndFocus.0.is_null() {
                let mut buf = [0u16; 64];
                let n = GetClassNameW(gui.hwndFocus, &mut buf) as usize;
                if n > 0 {
                    let cls = String::from_utf16_lossy(&buf[..n]);
                    if matches!(
                        cls.as_str(),
                        "Edit"
                            | "SearchEditBox"
                            | "TextBox"
                            | "Scintilla"
                            | "ConsoleWindowClass"
                            | "CASCADIA_HOSTING_WINDOW_CLASS"
                    ) || cls.starts_with("RichEdit")
                        || cls.starts_with("RICHEDIT")
                    {
                        return true;
                    }
                }
            }
        }
        let mut ci = CURSORINFO {
            cbSize: std::mem::size_of::<CURSORINFO>() as u32,
            ..Default::default()
        };
        if GetCursorInfo(&mut ci).is_ok() && (ci.flags.0 & CURSOR_SHOWING.0) != 0 {
            if let Ok(ibeam) = LoadCursorW(None, IDC_IBEAM) {
                if !ibeam.0.is_null() && ci.hCursor == ibeam {
                    return true;
                }
            }
        }
        false
    }
}

/// Capture times of the last few pictures by encode-call index, so an access
/// unit an encoder hands back late is paired with its own picture (the
/// latency stats and the rate controller's delay signal rely on it).
#[derive(Default)]
struct CaptureTimes {
    next: u64,
    recent: std::collections::VecDeque<(u64, u64)>,
}

impl CaptureTimes {
    /// Before each `encode()` call (they're counted from 0 per encoder).
    fn note(&mut self, capture_us: u64) {
        self.recent.push_back((self.next, capture_us));
        self.next += 1;
        if self.recent.len() > 16 {
            self.recent.pop_front();
        }
    }

    fn of(&self, input: u64, fallback: u64) -> u64 {
        self.recent.iter().rev().find(|(i, _)| *i == input).map_or(fallback, |&(_, c)| c)
    }
}

/// The A/B switches the stream loop looks at on every pass or frame, read
/// once a second (`host_ab` is a lock and a lookup a name; four of them came
/// with every frame).
#[derive(Clone, Copy)]
struct LoopSwitches {
    read_at: Instant,
    pause_release: bool,
    pause_release_dev: bool,
    pause_poll: bool,
    pause_quiet: bool,
    copy_holds: bool,
    floor_busy: bool,
    clock_high: bool,
    roi_qp: bool,
    link_tuning: rdp_gpu::hyper::LinkTuning,
}

impl LoopSwitches {
    fn read() -> Self {
        use crate::host_ab::ab;
        Self {
            read_at: Instant::now(),
            pause_release: ab("pauserelease", true),
            pause_release_dev: ab("pausereleasedev", true),
            pause_poll: ab("pausepoll", true),
            pause_quiet: ab("pausequiet", true),
            copy_holds: ab("copyholds", true),
            floor_busy: ab("floorbusy", true),
            clock_high: ab("clockhigh", true),
            roi_qp: ab("roiqp", false),
            link_tuning: rdp_gpu::hyper::LinkTuning {
                vbv_cap: ab("vbvcap", true),
                preset_follow: ab("presetfollow", false),
                intra_refresh: ab("introfresh", false),
                low_bpp_cap: ab("lowbppcap", true),
            },
        }
    }
}

/// What a host perf line covers: the frames sent since `since`, and their
/// sums. Started afresh ([`restart`](Self::restart)) when a pause ends and
/// after a pipeline rebuild: a line that spanned one averaged a frozen
/// stretch in (fps 0.5, present-to-captured 170 ms: the first frame back
/// carries the old picture's present time). Rebuilds and time paused count
/// across that, until the line is written.
struct PerfWindow {
    since: Instant,
    frames: u32,
    bytes: u64,
    /// Capture to handed to the sender, summed (µs).
    encode_us: u64,
    /// Present to seen by the stream, summed (µs).
    acquire_us: u64,
    /// The encoder's own time, summed (µs).
    enc_us: u64,
    trickle_frames: u32,
    /// Still pictures sharpened to the end (see `Settle`).
    settles: u32,
    rebuilds: u32,
    paused_ms: u64,
}

impl PerfWindow {
    fn new() -> Self {
        Self { since: Instant::now(), frames: 0, bytes: 0, encode_us: 0, acquire_us: 0, enc_us: 0, trickle_frames: 0, settles: 0, rebuilds: 0, paused_ms: 0 }
    }

    /// Frames from here on only (what's counted across stays).
    fn restart(&mut self) {
        *self = Self { rebuilds: self.rebuilds, paused_ms: self.paused_ms, settles: self.settles, ..Self::new() };
    }

    /// The pipeline was rebuilt.
    fn rebuilt(&mut self) {
        self.rebuilds += 1;
        self.restart();
    }

    /// A pause this long just ended.
    fn paused(&mut self, d: Duration) {
        self.paused_ms += d.as_millis() as u64;
        self.restart();
    }

    /// The line went out: everything starts over.
    fn written(&mut self) {
        *self = Self::new();
    }
}

/// [`open_pipeline`] at once, for a rebuild the client asked for (a mode,
/// refresh or window size): nothing to wait for, where `reopen_pipeline`
/// first waits 250 ms for a GPU back from a reset — a quarter second more of
/// frozen picture on every Ctrl+Shift+O and window resize. That way only if
/// this fails.
#[allow(clippy::too_many_arguments)]
fn open_or_reopen(
    device_name: &str,
    opts: &HostOptions,
    fps: u32,
    bps: u32,
    codec: rdp_gpu::h264::Codec,
    tuning: rdp_gpu::hyper::Tuning,
    on_virtual: bool,
) -> Result<(DesktopCapture, HwEncoder), Box<dyn std::error::Error>> {
    if on_virtual && crate::virtual_display::lost() {
        return Err(Box::new(DisplayGone("its driver stopped answering".into())));
    }
    match open_pipeline(device_name, opts, fps, bps, codec, tuning) {
        Ok(p) => Ok(p),
        Err(e) => {
            tracing::info!(error = %e, "pipeline not back at once; retrying");
            reopen_pipeline(device_name, opts, fps, bps, codec, tuning, on_virtual, REOPEN_TRIES)
        }
    }
}

/// Pipeline failures in a row (no frame sent between them) rebuilt at once;
/// from the next, the GPU gets a rest first ([`REBUILD_BACKOFF`], the whole
/// pipeline let go), and the stream gives up at [`REBUILD_GIVE_UP`] in a row
/// or [`REBUILD_GIVE_UP_AFTER`] into a run of them. A rebuild that works
/// takes about a second; one GPU stall made them take 2 to 16 s each, and a
/// count within a time window never filled: 8 minutes of frozen picture.
const REBUILD_AT_ONCE: u32 = 2;
const REBUILD_BACKOFF: [Duration; 3] = [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(4)];
const REBUILD_GIVE_UP: u32 = REBUILD_AT_ONCE + REBUILD_BACKOFF.len() as u32 + 1;
const REBUILD_GIVE_UP_AFTER: Duration = Duration::from_secs(60);

/// What a pipeline failure costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rebuild {
    /// Rebuilt at once.
    Now,
    /// Rebuilt after letting the GPU rest this long.
    After(Duration),
    /// The stream ends.
    GiveUp,
}

/// Pipeline failures since the last frame sent.
#[derive(Default)]
struct Rebuilds {
    streak: u32,
    since: Option<Instant>,
}

impl Rebuilds {
    /// A failure at `now`.
    fn failed(&mut self, now: Instant) -> Rebuild {
        self.streak += 1;
        let since = *self.since.get_or_insert(now);
        if self.streak >= REBUILD_GIVE_UP || now.saturating_duration_since(since) >= REBUILD_GIVE_UP_AFTER {
            return Rebuild::GiveUp;
        }
        match self.streak.checked_sub(REBUILD_AT_ONCE + 1) {
            None => Rebuild::Now,
            Some(i) => Rebuild::After(REBUILD_BACKOFF[(i as usize).min(REBUILD_BACKOFF.len() - 1)]),
        }
    }

    /// A frame went out: the pipeline works.
    fn delivered(&mut self) {
        if self.streak != 0 {
            *self = Self::default();
        }
    }
}

/// Note a pipeline failure (`error`): how long to let the GPU rest before the
/// rebuild, or an error once failures keep coming (the GPU is gone for good,
/// or something is badly wrong).
fn rebuild(rebuilds: &mut Rebuilds, error: &str) -> Result<Option<Duration>, Box<dyn std::error::Error>> {
    let wait = match rebuilds.failed(Instant::now()) {
        Rebuild::GiveUp => return Err(format!("capture/encode keeps failing ({} times in a row): {error}", rebuilds.streak).into()),
        Rebuild::Now => None,
        Rebuild::After(d) => Some(d),
    };
    let (failures, wait_ms) = (rebuilds.streak, wait.map_or(0, |d| d.as_millis() as u64));
    tracing::warn!(error, failures, wait_ms, "capture/encode failed; rebuilding the pipeline");
    Ok(wait)
}

/// Wait `how_long` with no pipeline (see [`Rebuild::After`]): the client is
/// still told the stream's size now and then, so it waits too. Over early
/// when the stream stops.
fn rest(shared: &Shared, socket: &UdpSocket, how_long: Duration) {
    let until = Instant::now() + how_long;
    let mut told = Instant::now();
    while Instant::now() < until && !shared.stop.load(Ordering::Relaxed) {
        if told.elapsed() >= Duration::from_secs(1) {
            shared.send_status(socket);
            told = Instant::now();
        }
        std::thread::sleep(until.saturating_duration_since(Instant::now()).min(Duration::from_millis(100)));
    }
}

/// How often [`reopen_pipeline`] tries: for about 5 s after a failure (after
/// a driver reset the GPU takes a moment to come back), about 1 s for the
/// stream's first pipeline.
const REOPEN_TRIES: u32 = 21;
const SETTLE_TRIES: u32 = 4;
/// Outputs not found in a row that mean a virtual monitor is gone.
const GONE_AFTER: u32 = 3;

/// The pipeline couldn't open because the stream's virtual monitor is gone.
#[derive(Debug)]
struct DisplayGone(String);

impl std::fmt::Display for DisplayGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the virtual monitor is gone: {}", self.0)
    }
}

impl std::error::Error for DisplayGone {}

/// A pipeline that couldn't reopen: [`StreamEnd::DisplayLost`] when its
/// virtual monitor is gone, else the error.
fn display_gone(e: Box<dyn std::error::Error>) -> Result<StreamEnd, Box<dyn std::error::Error>> {
    if e.is::<DisplayGone>() {
        tracing::warn!(error = %e, "the virtual monitor is gone; the client signs in again for a new one");
        Ok(StreamEnd::DisplayLost)
    } else {
        Err(e)
    }
}

/// Whether `e` says the output isn't there (yet) or the desktop moved under
/// the capture: a monitor that's only just been made, or changed.
fn output_settling(e: &(dyn std::error::Error + 'static)) -> bool {
    use windows::Win32::Graphics::Dxgi::{DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_NOT_FOUND};
    e.downcast_ref::<windows::core::Error>().is_some_and(|e| e.code() == DXGI_ERROR_NOT_FOUND || e.code() == DXGI_ERROR_ACCESS_LOST)
}

/// Whether `e` says the output isn't there.
fn output_missing(e: &(dyn std::error::Error + 'static)) -> bool {
    use windows::Win32::Graphics::Dxgi::DXGI_ERROR_NOT_FOUND;
    e.downcast_ref::<windows::core::Error>().is_some_and(|e| e.code() == DXGI_ERROR_NOT_FOUND)
}

/// [`open_pipeline`], tried up to `tries` times 250 ms apart. On a virtual
/// monitor (`on_virtual`) it stops as soon as the monitor is known gone (its
/// driver stopped answering, or its output missing [`GONE_AFTER`] times in a
/// row) with a [`DisplayGone`]: no use waiting for an output that won't come.
#[allow(clippy::too_many_arguments)]
fn reopen_pipeline(
    device_name: &str,
    opts: &HostOptions,
    fps: u32,
    bps: u32,
    codec: rdp_gpu::h264::Codec,
    tuning: rdp_gpu::hyper::Tuning,
    on_virtual: bool,
    tries: u32,
) -> Result<(DesktopCapture, HwEncoder), Box<dyn std::error::Error>> {
    let mut missing = 0;
    for n in 1..=tries.max(1) {
        std::thread::sleep(Duration::from_millis(250));
        if on_virtual && crate::virtual_display::lost() {
            return Err(Box::new(DisplayGone("its driver stopped answering".into())));
        }
        match open_pipeline(device_name, opts, fps, bps, codec, tuning) {
            Ok(p) => return Ok(p),
            Err(e) => {
                missing = if output_missing(&*e) { missing + 1 } else { 0 };
                if on_virtual && missing >= GONE_AFTER {
                    return Err(Box::new(DisplayGone(e.to_string())));
                }
                if n == tries.max(1) {
                    return Err(e);
                }
                tracing::debug!(error = %e, "pipeline not back yet");
            }
        }
    }
    unreachable!("the last try returns")
}

// (The encoder keeps as many long-term references as the plan has slots.)
const _: () = assert!(rdp_hyper::ltr::SLOTS == rdp_gpu::hyper::LTR_SLOTS as usize);

/// Tell the client the (possibly new) stream size.
fn resized(shared: &Shared, socket: &UdpSocket, (w, h): (u32, u32), fps: u32) {
    *shared.status.lock().unwrap() = (w as u16, h as u16, fps as u16);
    shared.send_status(socket);
}

/// Capture + encoder. At desktop size, prefer handing the encoder raw BGRA
/// (it converts on its own engine — measured 8.5 ms → see log while a game
/// loads the 3D engine); fall back to our NV12 conversion.
fn open_pipeline(
    device_name: &str,
    opts: &HostOptions,
    fps: u32,
    bps: u32,
    codec: rdp_gpu::h264::Codec,
    tuning: rdp_gpu::hyper::Tuning,
) -> Result<(DesktopCapture, HwEncoder), Box<dyn std::error::Error>> {
    let (mut cap, enc) = open_capture_encoder(device_name, opts, fps, bps, codec, tuning)?;
    // Desktop Duplication's frames converted only when they're sent (see
    // `set_defer_duplication`; switch `ddlater`).
    cap.set_defer_duplication(crate::host_ab::ab("ddlater", true));
    Ok((cap, enc))
}

fn open_capture_encoder(
    device_name: &str,
    opts: &HostOptions,
    fps: u32,
    bps: u32,
    codec: rdp_gpu::h264::Codec,
    tuning: rdp_gpu::hyper::Tuning,
) -> Result<(DesktopCapture, HwEncoder), Box<dyn std::error::Error>> {
    let size = stream_size(opts, device_name);
    // Prefer our single-pass HLSL compute shader BGRA → NV12 path (~0.3–0.9%
    // 3D GPU at 2560×1600@60 on RTX 4080 SUPER) over NVENC's internal ARGB
    // CUDA conversion (12–49% 3D GPU + redundant BGRA CopyResource).
    // Opt-in RDPIO_HYPER_RGB=1 keeps the legacy ARGB path for A/B testing.
    if size.is_none() && std::env::var("RDPIO_HYPER_RGB").is_ok_and(|v| v.trim() == "1") {
        if let Ok(cap) = DesktopCapture::new_rgb(device_name, 4) {
            let (w, h) = cap.stream;
            match HwEncoder::new_tuned(&cap.device, cap.adapter_luid().ok(), w, h, fps, bps, true, codec, tuning) {
                Ok(enc) => return Ok((cap, enc)),
                Err(e) => tracing::info!(error = %e, "encoder takes no RGB input; converting to NV12 ourselves"),
            }
        }
    }
    let cap = DesktopCapture::new(device_name, size, 4)?;
    let (w, h) = cap.stream;
    let enc = HwEncoder::new_tuned(&cap.device, cap.adapter_luid().ok(), w, h, fps, bps, false, codec, tuning)?;
    Ok((cap, enc))
}

/// Office mode's frame rate: text and video, not games.
const OFFICE_FPS: u32 = 60;

/// The rate controller's switches for A/B tests (`host_ab`; docs/hyper.md).
fn rate_switches() -> rdp_hyper::rate::Switches {
    use crate::host_ab::ab;
    rdp_hyper::rate::Switches {
        standing_queue: ab("standingq", true),
        drain: ab("drain", true),
        one_keyframe: ab("onekey", true),
        fec_floor: ab("fecfloor", true),
        key_probe: ab("keyprobe", true),
        gap_cut: ab("gapcut", true),
        slow_pace: ab("slowpace", false),
        grow_cap: ab("growcap", true),
        soft_slow: ab("softslow", true),
        probe_train: ab("probetrain", true),
        pause_hold: ab("pausehold", true),
        held_burst: ab("heldburst", true),
        own_queue: ab("ownq", true),
        lone_frame: ab("loneframe", true),
        interleave: ab("interleave", true),
        probe_idle: ab("probeidle", true),
        lan_floor: ab("lanfloor", true),
        link_memory: ab("linkmemory", true),
        repair_fec: ab("repairfec", true),
        exact_ack: ab("exactack", true),
        tail_repair: ab("tailrepair", true),
        key_queue_once: ab("keyqonce", true),
        noisy_path: ab("noisypath", true),
        one_repair: ab("onerepair", true),
        brink: ab("brink", true),
        stall_stays: ab("stallstays", true),
        trendline: ab("trendline", true),
        burst_fec: ab("burstfec", true),
    }
}

/// The rate a stream starts at and an idle one comes back to. Office text
/// wants more, and more again for more pixels: a page of new text costs bits
/// by its area. 30 Mbps at 1080p; a 3000x2120 tablet gets 60 (measured on
/// tablet-sized text: the first frame's luma 26 → 34 dB, and 45 dB in half a
/// second instead of a second), never more (the delay-based control still
/// backs off where the link can't carry it).
/// The selftest's `--text` scene: a 1280x900 window of text lines, drawn
/// with GDI, scrolled a few pixels a frame (60 a second) for 2 s, then left
/// still for 3, over and over (and still while `still`).
fn selftest_scroll_text(painting: &AtomicBool, still: &AtomicBool) {
    use windows::Win32::Graphics::Gdi::*;
    let Ok(window) = crate::window::Window::new("rdpio Hyper selftest", 1280, 900) else { return };
    let hwnd = windows::Win32::Foundation::HWND(window.hwnd_raw() as *mut _);
    let words = "the quick brown fox jumps over the lazy dog 0123456789 ({[ ]}) <=> fn main() -> Result<(), Error> ";
    let (mut offset, mut drawn) = (0i32, -1i32);
    let began = Instant::now();
    while painting.load(Ordering::Relaxed) {
        let _ = window.pump();
        if !still.load(Ordering::Relaxed) && began.elapsed().as_millis() % 5_000 < 2_000 {
            offset += 3;
        }
        // (Still: nothing drawn, so nothing new to capture.)
        if drawn == offset {
            std::thread::sleep(Duration::from_millis(16));
            continue;
        }
        drawn = offset;
        unsafe {
            let dc = GetDC(Some(hwnd));
            let rect = windows::Win32::Foundation::RECT { left: 0, top: 0, right: 1280, bottom: 900 };
            FillRect(dc, &rect, HBRUSH(GetStockObject(WHITE_BRUSH).0));
            SetBkMode(dc, TRANSPARENT);
            for i in 0..58 {
                let n = i + offset / 16;
                let line: Vec<u16> = format!("{n:5}  {}", &words[(n as usize * 7) % 40..]).encode_utf16().collect();
                let _ = TextOutW(dc, 8, i * 16 - offset % 16, &line);
            }
            ReleaseDC(Some(hwnd), dc);
        }
        std::thread::sleep(Duration::from_millis(16));
    }
}

fn resting_bps(office: bool, (w, h): (u32, u32)) -> u32 {
    if !office {
        return 20_000_000;
    }
    let scaled = 30_000_000u64 * w as u64 * h as u64 / (1920 * 1080);
    scaled.clamp(30_000_000, 60_000_000) as u32
}

/// The frame rate and encoder tuning for a mode: office — crisp text (see
/// [`rdp_gpu::hyper::Tuning::office`]) at up to 60 fps; game — the client's
/// own rate, tuned for latency.
fn mode(office: bool, fast_text: bool, client_fps: u32) -> (u32, rdp_gpu::hyper::Tuning) {
    if office {
        let fps = client_fps.clamp(1, OFFICE_FPS);
        let mut tuning = rdp_gpu::hyper::Tuning::office(fps);
        // Fast text: the big frame budget without the quality preset's ~6 ms.
        if fast_text {
            tuning.quality = 0;
        }
        (fps, tuning)
    } else {
        (client_fps, rdp_gpu::hyper::Tuning::GAMING)
    }
}

/// Greyscale font smoothing on the host while it lives (office mode).
/// ClearType tints glyph edges for the host's own LCD subpixels: colour
/// detail that 4:2:0 video halves (measured on office text: 5 dB lost) and
/// that's wrong on any other screen anyway. Set for the session only (never
/// saved), so even a crash undoes it at the next sign-out.
pub(crate) struct GreyText {
    previous: u32,
}

/// `FE_FONTSMOOTHINGSTANDARD`: greyscale. (`FE_FONTSMOOTHINGCLEARTYPE` = 2.)
const FONT_SMOOTHING_STANDARD: u32 = 1;

impl GreyText {
    fn apply() -> Option<Self> {
        let previous = set_font_smoothing(FONT_SMOOTHING_STANDARD)?;
        if previous == FONT_SMOOTHING_STANDARD {
            return None; // already greyscale: nothing to put back
        }
        tracing::info!("greyscale font smoothing on the host while in office mode");
        Some(Self { previous })
    }
}

impl Drop for GreyText {
    fn drop(&mut self) {
        if set_font_smoothing(self.previous).is_some() {
            tracing::info!("the host's font smoothing is back");
        }
    }
}

/// Set the signed-in user's font smoothing type; the one it had. From the
/// SYSTEM agent through a helper run as that user (the setting is theirs),
/// else here.
fn set_font_smoothing(kind: u32) -> Option<u32> {
    match crate::hyper_direct::run_as_user(current_session_id(), &format!("--hyper-font-smoothing {kind}")) {
        Ok(Some(previous)) if previous != 0 => Some(previous),
        Ok(_) => None,
        Err(_) => font_smoothing_here(kind),
    }
}

/// Set this session's font smoothing type, for now (not saved); the one it
/// had. `--hyper-font-smoothing <kind>` (exit code = the previous one).
pub(crate) fn font_smoothing_here(kind: u32) -> Option<u32> {
    use windows::Win32::UI::WindowsAndMessaging::*;
    unsafe {
        let mut previous = 0u32;
        SystemParametersInfoW(
            SPI_GETFONTSMOOTHINGTYPE,
            0,
            Some(&mut previous as *mut u32 as *mut core::ffi::c_void),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
        .ok()?;
        SystemParametersInfoW(SPI_SETFONTSMOOTHINGTYPE, 0, Some(kind as usize as *mut core::ffi::c_void), SPIF_SENDCHANGE).ok()?;
        Some(previous)
    }
}

/// One encoded frame for the sender thread.
struct Outgoing {
    /// The data shards' packet bodies ([`packetize_shards`]).
    data: Shards,
    /// Encoded size (the rate controller turns wire bytes back into this).
    payload: usize,
    bps: u32,
    fps: u32,
    pace: f32,
    fec: f32,
    /// Send no faster than this (bits per second; see
    /// `RateController::pace_cap_bps`), and let a newer frame wait its turn.
    pace_cap: Option<u32>,
    /// Unpaced: the client times it for what the link carries (see
    /// `RateController::probe_due`).
    probe: bool,
    /// Several blocks go a body of each in turn (`rdp_hyper::video::send_order`).
    interleave: bool,
}

/// The sender thread. Each frame's packets are spread over `pace` of a frame
/// interval (adaptive: tight on a clean path, wider under loss — see
/// `RateController::pace`) and no faster than 2.5× the target bitrate, so a
/// big frame doesn't hit a Wi-Fi radio or a router queue as one burst. Waits
/// sleep on a high-resolution timer, in micro-bursts (no spinning). Data
/// shards go first and parity is computed once they're out (the client
/// usually completes a frame from data alone). If the next frame is already
/// waiting, the rest of this one goes out at once: pacing never delays a
/// newer frame. Each packet is sealed right before it's sent, so audio and
/// control packets slot in between instead of waiting out a keyframe.
fn sender_loop(socket: UdpSocket, shared: Arc<Shared>, frames: std::sync::mpsc::Receiver<Outgoing>) {
    unsafe {
        use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_HIGHEST};
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    }
    let timer = HiResTimer::new();
    let mut next: Option<Outgoing> = None;
    // Each micro-burst's datagrams (one frame's are all one size) go to the
    // kernel in one call.
    let mut batch = crate::udp_batch::SendBatch::default();
    // Each frame's parity bodies (reused frame to frame).
    let mut parity = Shards::default();
    while let Some(f) = next.take().or_else(|| frames.recv().ok()) {
        let start = Instant::now();
        let peer = *shared.peer.lock().unwrap();
        let data_bytes: usize = f.data.iter().map(|b| b.len() + rdp_hyper::wire::OVERHEAD).sum();
        let window = (f.pace as f64 / f.fps.max(1) as f64).max(1e-4);
        let total = data_bytes as f64 * (1.0 + f.fec as f64);
        let rate = match f.pace_cap {
            _ if f.probe => f64::INFINITY,
            // A slow or queued link: the frame waits here, not in front of
            // the audio in the relay (see `RateController::pace_cap_bps`).
            Some(cap) => cap.max(100_000) as f64 / 8.0,
            None => (f.bps as f64 * 2.5).max(total * 8.0 / window) / 8.0, // bytes/s
        };
        // Sealed bytes so far (the schedule) and body bytes (what the client
        // reports as delivered, for the rate controller).
        let (mut sent, mut bodies) = (0usize, 0usize);
        let mut send = |body: &[u8], batch: &mut crate::udp_batch::SendBatch| {
            if next.is_none() {
                next = frames.try_recv().ok();
            }
            // On schedule, in micro-bursts: only a lead of more than half a
            // millisecond is slept off (the timer's own granularity) — a
            // small frame goes out at once, a keyframe is spread.
            let ahead = sent as f64 / rate - start.elapsed().as_secs_f64();
            if (next.is_none() || f.pace_cap.is_some()) && ahead > 0.000_5 {
                batch.flush(&socket);
                timer.sleep(Duration::from_secs_f64(ahead));
            }
            // Sealed straight into the batch lock-free (no packet alloc, no mutex).
            let len = body.len() + rdp_hyper::wire::OVERHEAD;
            batch.push_with(&socket, peer, len, |out| shared.send.seal_into(Kind::Video, body, out));
            sent += len;
            bodies += body.len();
        };
        // The data shards; parity once they're out (the client usually
        // completes a frame from data alone).
        for i in rdp_hyper::video::send_order(&f.data, f.interleave) {
            send(f.data.get(i), &mut batch);
        }
        batch.flush(&socket);
        parity_shards(&f.data, &mut parity);
        for i in rdp_hyper::video::send_order(&parity, f.interleave) {
            send(parity.get(i), &mut batch);
        }
        batch.flush(&socket);
        // (A probe's train padding isn't the stream's: see
        // `RateController::note_probe_padding`.)
        let pad = if f.probe { rdp_hyper::video::probe_padding(f.payload, f.fec).min(bodies) } else { 0 };
        let mut rate = shared.rate.lock().unwrap();
        rate.note_sent(f.payload, bodies - pad);
        rate.note_probe_padding(pad);
        drop(rate);
        shared.pace_us.fetch_add(start.elapsed().as_micros() as u64, Ordering::Relaxed);
        shared.paced.fetch_add(1, Ordering::Relaxed);
    }
}

/// A reusable high-resolution waitable timer: sub-millisecond sleeps without
/// spinning (a plain sleep rounds up to the system tick, often 1-15 ms).
struct HiResTimer(windows::Win32::Foundation::HANDLE);

impl HiResTimer {
    fn new() -> Self {
        use windows::Win32::System::Threading::{
            CreateWaitableTimerExW, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS,
        };
        let h = unsafe {
            CreateWaitableTimerExW(None, windows::core::PCWSTR::null(), CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS.0)
        };
        Self(h.unwrap_or_default())
    }

    fn sleep(&self, d: Duration) {
        use windows::Win32::System::Threading::{SetWaitableTimer, WaitForSingleObject};
        // Relative due time, in 100 ns units.
        let due = -((d.as_nanos() / 100).max(1) as i64);
        unsafe {
            if self.0.is_invalid() || SetWaitableTimer(self.0, &due, 0, None, None, false).is_err() {
                std::thread::sleep(d);
                return;
            }
            WaitForSingleObject(self.0, 1000);
        }
    }
}

impl Drop for HiResTimer {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

fn receive_loop(
    socket: UdpSocket,
    mut recv: Session,
    shared: Arc<Shared>,
    desktop: (u32, u32),
    mic_sink: Option<String>,
    link: Arc<crate::hyper_link::ReliableLink>,
    clipboard: Option<Arc<crate::hyper_clipboard::ClipboardSync>>,
    audio_shape: Arc<crate::hyper_audio::AudioShape>,
) {
    let mut timeout = RX_ACTIVE;
    let _ = socket.set_read_timeout(Some(timeout));
    // Input lands here: a game holding the CPU mustn't delay it.
    crate::net_tune::raise_thread();
    let mut input = InputReceiver::new();
    // This stream's fingers (see `hyper_touch::apply`).
    let touch_owner = {
        static STREAMS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        STREAMS.fetch_add(1, Ordering::Relaxed)
    };
    // Input acks are batched (a 1000 Hz mouse would otherwise get 1000 status
    // packets a second back); the trailing one still goes out within ~10 ms.
    let mut acked = 0u32;
    let mut last_ack = Instant::now();
    let mut held = crate::hyper_client::Held::default();
    let mut mic: Option<crate::hyper_audio::AudioSink> = None;
    let mut last_feedback = Instant::now();
    // The bulk lane's switches (see `bulk_lane`), re-read each second.
    let mut bulk_switches = (BulkLane::read(), Instant::now());
    // `pausepoll`, `rxwait` and `inputwake`, re-read each second too (not a
    // lookup on every wait and input packet).
    let rx_switches = || {
        use crate::host_ab::ab;
        (ab("pausepoll", true), ab("rxwait", true), ab("inputwake", true), Instant::now())
    };
    let (mut pause_poll, mut rx_wait, mut input_wake, mut rx_switches_read) = rx_switches();
    let mut buf = [0u8; 2048];
    let mut last_peer = *shared.peer.lock().unwrap();
    let mut input_events: Vec<InputEvent> = Vec::with_capacity(64);
    let mut inputs_scratch: Vec<windows::Win32::UI::Input::KeyboardAndMouse::INPUT> = Vec::with_capacity(64);
    while !shared.stop.load(Ordering::Relaxed) {
        if rx_switches_read.elapsed() >= Duration::from_secs(1) {
            (pause_poll, rx_wait, input_wake, rx_switches_read) = rx_switches();
        }
        crate::hyper_touch::keep_alive();
        if input.applied() != acked && last_ack.elapsed() >= Duration::from_millis(4) {
            acked = input.applied();
            last_ack = Instant::now();
            shared.send_status(&socket);
        }
        // Longer waits while paused, with no ack owed (see RX_PAUSED); idle
        // with no fingers resting, too (see IDLE_LOOK).
        let want = if input.applied() == acked && shared.paused.load(Ordering::Relaxed) && pause_poll {
            RX_PAUSED
        } else if input.applied() == acked
            && (shared.idle.load(Ordering::Relaxed) || rx_wait)
            && !crate::hyper_touch::resting()
        {
            // (The short wait is only for an owed ack, resting fingers and
            // noticing the stream's end: none of the first two, and a packet
            // ends the wait anyway — `rxwait`.)
            IDLE_LOOK
        } else {
            RX_ACTIVE
        };
        if want != timeout {
            timeout = want;
            let _ = socket.set_read_timeout(Some(timeout));
        }
        let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
        // The client signing in again (it took this stream for dead).
        if rdp_hyper::auth::is_auth(&buf[..n]) {
            let peer = *shared.peer.lock().unwrap();
            crate::hyper_direct::comeback(&socket, &buf[..n], from, peer);
            continue;
        }
        let Ok((kind, body)) = recv.open_in_place(&mut buf[..n]) else { continue };
        let rx_now_us = qpc_us();
        shared.last_rx_us.store(rx_now_us, Ordering::Relaxed);
        if from != last_peer {
            let mut peer = shared.peer.lock().unwrap();
            if *peer != from {
                tracing::info!(old = %*peer, new = %from, "client address changed");
                *peer = from;
            }
            last_peer = from;
        }
        match kind {
            Kind::Input => {
                shared.last_input_us.store(rx_now_us, Ordering::Relaxed);
                // Someone is using the stream, so someone sees it, whatever
                // the client last said (`inputwake`; see `INPUT_SHOWS_FOR`).
                if shared.paused.load(Ordering::Relaxed) && input_wake {
                    shared.paused.store(false, Ordering::Relaxed);
                    tracing::info!("input from a client marked hidden: streaming again");
                    shared.wake();
                }
                input.receive_into(body, &mut input_events);
                // Follow the input desktop (lock screen, UAC) — only possible
                // as SYSTEM; harmless otherwise.
                rdp_gpu::hyper::attach_input_desktop();
                for e in &input_events {
                    held.note(e);
                    match *e {
                        InputEvent::MouseAbs { x, y } | InputEvent::Touch { x, y, .. } => {
                            shared.cursor_norm.store((1u64 << 32) | ((y as u64) << 16) | (x as u64), Ordering::Relaxed);
                        }
                        _ => {}
                    }
                }
                inject_with_scratch(&input_events, desktop, touch_owner, &mut inputs_scratch);
                shared.input_ack.store(input.applied(), Ordering::Relaxed);
                if last_ack.elapsed() >= Duration::from_millis(4) {
                    acked = input.applied();
                    last_ack = Instant::now();
                    shared.send_status(&socket);
                }
            }
            Kind::Control => match Control::parse(body) {
                Some(Control::Ping { id, client_us }) => {
                    let pong = Control::Pong { id, client_us, host_us: qpc_us() };
                    shared.send(&socket, Kind::Control, &pong.to_bytes());
                }
                // While a keyframe is still on its way to the client, its
                // requests (repeated every ~100 ms until one decodes) and
                // repairs (only a keyframe could give one: the last cleared
                // every reference) are collapsed into it (`onekey`).
                Some(Control::KeyframeRequest) => {
                    // (What the log says is copied out first: no lock in its
                    // arguments.)
                    let now_ms = qpc_us() / 1000;
                    let answered = {
                        let mut r = shared.rate.lock().unwrap();
                        (!r.collapse_keyframe_request(now_ms)).then(|| r.key_state(now_ms))
                    };
                    if let Some((last_key, resolved, exact)) = answered {
                        shared.keyframe.store(true, Ordering::Relaxed);
                        let (last_key_id, last_key_ms) = last_key.map_or((None, None), |(id, ms)| (Some(id), Some(ms)));
                        tracing::info!(?last_key_id, ?last_key_ms, resolved, exact, "the client asked for a keyframe; sending one");
                    }
                    shared.paused.store(false, Ordering::Relaxed);
                    shared.wake();
                }
                Some(Control::Recover) => {
                    let now_ms = qpc_us() / 1000;
                    let collapsed = {
                        let mut r = shared.rate.lock().unwrap();
                        r.collapse_keyframe_request(now_ms) || r.collapse_repair_request(now_ms)
                    };
                    if !collapsed {
                        shared.recover.store(true, Ordering::Relaxed);
                    }
                    shared.paused.store(false, Ordering::Relaxed);
                    shared.wake();
                }
                Some(Control::Paused { paused }) => {
                    // (Not while its input says someone is there.)
                    let used = qpc_us().saturating_sub(shared.last_input_us.load(Ordering::Relaxed)) < INPUT_SHOWS_FOR.as_micros() as u64;
                    let paused = paused && !(used && input_wake);
                    if shared.paused.swap(paused, Ordering::Relaxed) != paused {
                        tracing::info!(paused, "client window minimized/restored");
                    }
                    if !paused {
                        shared.wake();
                    }
                }
                Some(Control::Mode { office, fast_text }) => {
                    shared.office.store(office, Ordering::Relaxed);
                    shared.fast_text.store(fast_text, Ordering::Relaxed);
                    audio_shape.long.store(office, Ordering::Relaxed);
                }
                Some(Control::AudioReport { frame_ms, lost }) => audio_shape.report(frame_ms, lost),
                Some(Control::Refresh { hz }) => {
                    shared.client_hz.store(hz as u32, Ordering::Relaxed);
                }
                Some(Control::View { width, height }) => {
                    let view = Some((width as u32, height as u32));
                    let mut v = shared.view.lock().unwrap();
                    if *v != view {
                        *v = view;
                        shared.view_changed.store(true, Ordering::Relaxed);
                    }
                }
                // The client has a camera: offer it to apps here, once.
                Some(Control::Cameras { count }) => {
                    if count > 0 && shared.camera_allowed && !shared.camera_started.swap(true, Ordering::Relaxed) {
                        if let Ok(sock) = socket.try_clone() {
                            let s = shared.clone();
                            let _ = std::thread::Builder::new().name("hyper-camera-setup".into()).spawn(move || {
                                let to_client = s.clone();
                                let control: Arc<dyn Fn(&Control) + Send + Sync> =
                                    Arc::new(move |c: &Control| to_client.send(&sock, Kind::Control, &c.to_bytes()));
                                match crate::hyper_camera::HostCamera::start(control) {
                                    // (Unless the stream ended meanwhile.)
                                    Ok(c) if !s.stop.load(Ordering::Relaxed) => *s.camera.lock().unwrap() = Some(c),
                                    Ok(_) => {}
                                    Err(e) => tracing::info!(reason = %e, "no virtual camera for this stream"),
                                }
                            });
                        }
                    }
                }
                Some(Control::Feedback(fb)) => {
                    if let Some(id) = fb.ltr_frame {
                        shared.ltr_acked.store(id, Ordering::Relaxed);
                    }
                    let arrived_ms = last_feedback.elapsed().as_millis().max(1) as u64;
                    last_feedback = Instant::now();
                    // The window the counts cover, as the client measured it
                    // (arrival spacing jitters with the uplink); older clients
                    // don't say.
                    let window_ms =
                        if fb.window_us > 0 { (fb.window_us as u64 / 1000).clamp(10, 1000) } else { arrived_ms };
                    let now_ms = qpc_us() / 1000;
                    let busy = link.bulk_backlog() > 0;
                    let (bulk, lan, tail, first_key_ms) = {
                        let mut r = shared.rate.lock().unwrap();
                        r.set_bulk_busy(busy);
                        r.update(&fb, window_ms, now_ms);
                        (r.bulk_bps(), r.lan(), r.tail_unresolved(now_ms), r.take_first_key())
                    };
                    // The newest frame lost in part, and a still screen after
                    // it: repaired now, not at the next change on screen.
                    if tail {
                        tracing::debug!("the client is missing the newest frame; repairing it");
                        shared.recover.store(true, Ordering::Relaxed);
                        shared.wake();
                    }
                    if let Some(ms) = first_key_ms {
                        tracing::info!(ms, exact = fb.resolved_frame.is_some(), "the client has the stream's first keyframe (or gave up on it)");
                    }
                    if bulk_switches.1.elapsed() >= Duration::from_secs(1) {
                        bulk_switches = (BulkLane::read(), Instant::now());
                    }
                    bulk_switches.0.apply(&link, bulk, lan);
                }
                Some(Control::Bye) => {
                    tracing::info!("client said goodbye");
                    shared.stop.store(true, Ordering::Relaxed);
                    shared.wake();
                }
                _ => {}
            },
            Kind::Reliable => {
                let (ack, msgs) = link.on_packet(&body);
                if let Some(a) = ack {
                    shared.send(&socket, Kind::Reliable, &a);
                }
                for m in msgs {
                    if let Some(c) = &clipboard {
                        c.apply(m);
                    }
                }
            }
            // The client's camera, into the virtual camera.
            Kind::Camera => {
                if let Some(c) = shared.camera.lock().unwrap().as_ref() {
                    c.push(&body);
                }
            }
            // The client's microphone, into the virtual mic.
            Kind::Audio => {
                if let Some(sink) = &mic_sink {
                    let m = mic.get_or_insert_with(|| crate::hyper_audio::AudioSink::start(Some(sink.clone())));
                    m.push(&body);
                    if let Some(report) = m.report() {
                        shared.send(&socket, Kind::Control, &report.to_bytes());
                    }
                }
            }
            // A client fetching this host's newer rdpio while it streams (it
            // paces its requests; see `hyper_client`).
            Kind::Update => {
                if let Some(msg) = rdp_hyper::update::UpdateMsg::parse(&body) {
                    let replies = match crate::updater::own_package() {
                        Some(p) => p.answer(&msg),
                        None => vec![rdp_hyper::update::UpdateMsg::Unavailable.to_bytes()],
                    };
                    for r in replies {
                        shared.send(&socket, Kind::Update, &r);
                    }
                }
            }
            _ => {}
        }
    }
    // A client that vanished mid-press would leave keys or buttons stuck down
    // on the host (a held W keeps the character running).
    crate::hyper_touch::release_all(touch_owner);
    let leftovers = held.release_all();
    if !leftovers.is_empty() {
        tracing::info!(count = leftovers.len(), "releasing keys/buttons the client left held");
        inject(&leftovers, desktop, touch_owner);
    }
}

/// Replay client input on this desktop.
fn inject(events: &[InputEvent], desktop: (u32, u32), owner: u64) {
    let mut inputs = Vec::with_capacity(events.len());
    inject_with_scratch(events, desktop, owner, &mut inputs);
}

fn inject_with_scratch(
    events: &[InputEvent],
    _desktop: (u32, u32),
    owner: u64,
    inputs: &mut Vec<windows::Win32::UI::Input::KeyboardAndMouse::INPUT>,
) {
    use windows::Win32::UI::Input::KeyboardAndMouse::*;
    inputs.clear();
    let mouse = |dx: i32, dy: i32, data: i32, flags: MOUSE_EVENT_FLAGS| INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT { dx, dy, mouseData: data as u32, dwFlags: flags, time: 0, dwExtraInfo: 0 },
        },
    };
    let key = |scan: u16, flags: KEYBD_EVENT_FLAGS| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT { wVk: VIRTUAL_KEY(0), wScan: scan, dwFlags: flags, time: 0, dwExtraInfo: 0 },
        },
    };
    let push_non_touch = |ev: InputEvent, inputs: &mut Vec<INPUT>| match ev {
        InputEvent::Key { scancode, extended, down } => {
            let mut f = KEYEVENTF_SCANCODE;
            if extended {
                f |= KEYEVENTF_EXTENDEDKEY;
            }
            if !down {
                f |= KEYEVENTF_KEYUP;
            }
            inputs.push(key(scancode, f));
        }
        InputEvent::Char { code, down } => {
            let mut f = KEYEVENTF_UNICODE;
            if !down {
                f |= KEYEVENTF_KEYUP;
            }
            inputs.push(key(code, f));
        }
        // 0..=65535 across the primary monitor, which is the one streamed.
        InputEvent::MouseAbs { x, y } => {
            inputs.push(mouse(x as i32, y as i32, 0, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE));
        }
        InputEvent::MouseRel { dx, dy } => inputs.push(mouse(dx as i32, dy as i32, 0, MOUSEEVENTF_MOVE)),
        InputEvent::Button { button, down } => {
            let (flags, data) = match (button, down) {
                (0, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                (0, false) => (MOUSEEVENTF_LEFTUP, 0),
                (1, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                (1, false) => (MOUSEEVENTF_RIGHTUP, 0),
                (2, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                (2, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                (3, true) => (MOUSEEVENTF_XDOWN, 1),
                (3, false) => (MOUSEEVENTF_XUP, 1),
                (4, true) => (MOUSEEVENTF_XDOWN, 2),
                (4, false) => (MOUSEEVENTF_XUP, 2),
                _ => return,
            };
            inputs.push(mouse(0, 0, data, flags));
        }
        InputEvent::Wheel { delta, horizontal } => {
            let flags = if horizontal { MOUSEEVENTF_HWHEEL } else { MOUSEEVENTF_WHEEL };
            inputs.push(mouse(0, 0, delta as i32, flags));
        }
        InputEvent::SecureAttention => send_sas(),
        InputEvent::Touch { .. } => {}
    };
    // Fast path: 99%+ of input packets are mouse/keyboard with no touch events —
    // avoid allocating the intermediate `Vec<Injection>`.
    if !events.iter().any(|e| matches!(e, InputEvent::Touch { .. })) {
        for &ev in events {
            push_non_touch(ev, inputs);
        }
    } else {
        for step in injections(events) {
            match step {
                Injection::Other(ev) => push_non_touch(ev, inputs),
                Injection::Touch(fingers) => {
                    // In order with the mouse and keys before it.
                    if !inputs.is_empty() {
                        unsafe {
                            SendInput(inputs, std::mem::size_of::<INPUT>() as i32);
                        }
                        inputs.clear();
                    }
                    crate::hyper_touch::apply_frame(owner, &fingers);
                }
            }
        }
    }
    if !inputs.is_empty() {
        unsafe {
            SendInput(inputs, std::mem::size_of::<INPUT>() as i32);
        }
    }
}

/// A finger's event as `hyper_touch` takes it: id, phase, position.
type Finger = (u8, rdp_hyper::input::TouchPhase, u16, u16);

/// What [`inject`] does next: a frame of touch, or one other event.
#[derive(Debug, PartialEq)]
enum Injection {
    /// The fingers of one moment, one event each.
    Touch(Vec<Finger>),
    Other(InputEvent),
}

/// `events` in order, with the fingers that follow one another gathered into
/// touch frames: Windows gets the fingers of one moment in one frame, as a
/// touch screen reports them (each finger in a frame of its own shows the
/// others standing still: two fingers moving together would spread and close
/// with every step). The client sends an event a finger a moment, so a frame
/// is over when a finger comes up again (see [`starts_new_frame`]), or
/// something that isn't a finger does.
fn injections(events: &[InputEvent]) -> Vec<Injection> {
    let mut out = Vec::with_capacity(events.len());
    for &ev in events {
        let InputEvent::Touch { id, phase, x, y } = ev else {
            out.push(Injection::Other(ev));
            continue;
        };
        if let Some(Injection::Touch(frame)) = out.last_mut() {
            if !starts_new_frame(frame, id, phase) {
                match frame.iter_mut().find(|f| f.0 == id) {
                    Some(f) => *f = (id, phase, x, y),
                    None => frame.push((id, phase, x, y)),
                }
                continue;
            }
        }
        out.push(Injection::Touch(vec![(id, phase, x, y)]));
    }
    out
}

/// Whether a finger's event is of a later moment than `frame`'s.
fn starts_new_frame(frame: &[Finger], id: u8, phase: rdp_hyper::input::TouchPhase) -> bool {
    use rdp_hyper::input::TouchPhase::{Cancel, Down, Move, Up};
    match frame.iter().find(|f| f.0 == id) {
        // A finger's later move replaces its earlier one (moves that waited on
        // the way come as a run: the finger goes to where it is now, not
        // through every place it was, each a frame of no time at all).
        // Anything else it does comes after what it did.
        Some(f) => !(f.1 == Move && phase == Move),
        // A finger landing takes the lowest free contact: not one a finger of
        // this frame is still lifting from.
        None => phase == Down && frame.iter().any(|f| matches!(f.1, Up | Cancel)),
    }
}

/// Turn sleeping displays back on. Asking Windows to keep them on doesn't
/// wake ones already off; input does — so a nudge of the pointer one count
/// right and back, which counts as the user's.
fn wake_display() {
    use windows::Win32::UI::Input::KeyboardAndMouse::*;
    let nudge = |dx: i32| INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 { mi: MOUSEINPUT { dx, dy: 0, mouseData: 0, dwFlags: MOUSEEVENTF_MOVE, time: 0, dwExtraInfo: 0 } },
    };
    unsafe {
        SendInput(&[nudge(1), nudge(-1)], std::mem::size_of::<INPUT>() as i32);
    }
}

/// Raise Ctrl+Alt+Del (the secure attention sequence). Only SYSTEM may, and
/// only with the SoftwareSASGeneration policy (set by the service install).
fn send_sas() {
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    type SendSas = unsafe extern "system" fn(i32);
    unsafe {
        // From System32 only: never a sas.dll planted next to this exe.
        let Ok(lib) = LoadLibraryExW(windows::core::w!("sas.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) else {
            tracing::warn!("Ctrl+Alt+Del unavailable (no sas.dll)");
            return;
        };
        if let Some(f) = GetProcAddress(lib, windows::core::s!("SendSAS")) {
            let f: SendSas = std::mem::transmute(f);
            f(0); // AsUser = FALSE: as a service
            tracing::info!("sent Ctrl+Alt+Del");
        }
    }
}

/// The RDP side channel, from the host end.
struct Channel(HANDLE);

impl Channel {
    fn open() -> Option<Self> {
        let name = std::ffi::CString::new(CHANNEL_NAME).ok()?;
        unsafe {
            WTSVirtualChannelOpenEx(WTS_CURRENT_SESSION, PCSTR(name.as_ptr() as *const u8), WTS_CHANNEL_OPTION_DYNAMIC)
                .ok()
                .filter(|h| !h.is_invalid())
                .map(Self)
        }
    }

    /// One message, or `None` on timeout. Dynamic-channel reads may carry an
    /// 8-byte CHANNEL_PDU_HEADER in front of the data; our messages are JSON,
    /// so anything not starting with `{` has it stripped.
    fn read(&self, timeout: Duration) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 64 * 1024];
        let mut n = 0u32;
        unsafe {
            WTSVirtualChannelRead(self.0, timeout.as_millis() as u32, &mut buf, &mut n).ok()?;
        }
        buf.truncate(n as usize);
        if buf.first() != Some(&b'{') && buf.len() > 8 {
            buf.drain(..8);
        }
        (!buf.is_empty()).then_some(buf)
    }

    fn write(&self, msg: &[u8]) {
        let mut n = 0u32;
        unsafe {
            if let Err(e) = WTSVirtualChannelWrite(self.0, msg, &mut n) {
                tracing::warn!(error = %e, "Hyper channel write failed");
            }
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        unsafe {
            let _ = WTSVirtualChannelClose(self.0);
        }
    }
}

/// Host monitors turned off for the stream because the client has fewer
/// screens — windows gather on the streamed (primary) one. Applied without
/// saving to the display database, so dropping this (or a reboot, or Win+P)
/// restores the user's own layout.
pub(crate) struct Consolidation;

/// How long a layout or mode change Windows turns down while the desktop
/// switches (the console locking or unlocking) is tried again.
const LAYOUT_RETRY: Duration = Duration::from_secs(2);

/// Wait until the monitors attached to the desktop are as `done` wants, for
/// at most `most`.
fn wait_for_monitors(most: Duration, done: impl Fn(&[rdp_gpu::hyper::MonitorInfo]) -> bool) {
    let until = Instant::now() + most;
    while Instant::now() < until {
        if list_monitors().is_ok_and(|m| done(&m)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(25).min(until.saturating_duration_since(Instant::now())));
    }
}

impl Consolidation {
    pub(crate) fn apply(client_monitors: u32) -> Option<Self> {
        use windows::Win32::Devices::Display::*;
        unsafe {
            let (mut np, mut nm) = (0u32, 0u32);
            if GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &mut np, &mut nm).0 != 0 {
                return None;
            }
            let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); np as usize];
            let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); nm as usize];
            if QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &mut np, paths.as_mut_ptr(), &mut nm, modes.as_mut_ptr(), None).0 != 0 {
                return None;
            }
            paths.truncate(np as usize);
            modes.truncate(nm as usize);
            if paths.len() as u32 <= client_monitors.max(1) {
                return None;
            }
            // The primary is the source positioned at the desktop origin.
            let source_mode = |p: &DISPLAYCONFIG_PATH_INFO| modes.get(p.sourceInfo.Anonymous.modeInfoIdx as usize).copied();
            let primary = *paths.iter().find(|p| {
                source_mode(p).is_some_and(|m| {
                    m.infoType == DISPLAYCONFIG_MODE_INFO_TYPE_SOURCE
                        && m.Anonymous.sourceMode.position.x == 0
                        && m.Anonymous.sourceMode.position.y == 0
                })
            })?;
            // Keep only that path, with just its two modes, re-indexed.
            let mut path = primary;
            let mut kept = Vec::new();
            if let Some(m) = modes.get(primary.sourceInfo.Anonymous.modeInfoIdx as usize) {
                path.sourceInfo.Anonymous.modeInfoIdx = kept.len() as u32;
                kept.push(*m);
            }
            if let Some(m) = modes.get(primary.targetInfo.Anonymous.modeInfoIdx as usize) {
                path.targetInfo.Anonymous.modeInfoIdx = kept.len() as u32;
                kept.push(*m);
            }
            let apply = || SetDisplayConfig(Some(&[path]), Some(&kept), SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES);
            // (Timed for the log: starts on the host's own monitors took
            // 1.2-9 s from here to the mode set, unsplit.)
            let t = Instant::now();
            let mut r = apply();
            // ERROR_ACCESS_DENIED: the desktop switching (a sign-in right
            // after the console locked), as in virtual_display's `show`:
            // follow it and try again (`displayretry`).
            let until = Instant::now() + LAYOUT_RETRY;
            while r == 5 && Instant::now() < until && crate::host_ab::ab("displayretry", true) {
                rdp_gpu::hyper::attach_input_desktop();
                std::thread::sleep(Duration::from_millis(250));
                r = apply();
            }
            if r != 0 {
                tracing::warn!(code = r, "could not turn off the extra host monitors");
                return None;
            }
            let set_ms = t.elapsed().as_millis() as u64;
            // Until the desktop shows the one monitor left (at most as long
            // as the fixed wait this was).
            wait_for_monitors(Duration::from_millis(500), |m| m.len() <= 1);
            let settled_ms = t.elapsed().as_millis() as u64;
            tracing::info!(host_monitors = paths.len(), client_monitors, set_ms, settled_ms, "extra host monitors off for the stream");
            Some(Self)
        }
    }
}

impl Drop for Consolidation {
    fn drop(&mut self) {
        use windows::Win32::Devices::Display::*;
        unsafe {
            let r = SetDisplayConfig(None, None, SDC_APPLY | SDC_USE_DATABASE_CURRENT);
            tracing::info!(code = r, "host monitor layout restored");
        }
    }
}

/// The monitor's display mode while streaming, restored on drop.
pub(crate) struct DisplayMode {
    device: Vec<u16>,
    pub(crate) fps: u32,
}

impl DisplayMode {
    /// Switch `device` to the mode [`choose_mode`] picks for a client screen
    /// of `client` size (`None`: the resolution stays) at `target` fps.
    /// The host's settings (see `HostSettings`), or `RDPIO_MATCH_RESOLUTION=0`
    /// on the host, keep the resolution too; `RDPIO_FAST_REFRESH=0` keeps the
    /// refresh rate at the stream's own.
    pub(crate) fn raise(device: &str, target: u32, client: Option<(u32, u32)>) -> Option<Self> {
        use windows::Win32::Graphics::Gdi::*;
        let settings = crate::hyper_direct::host_settings();
        let client = client.filter(|_| settings.match_resolution && std::env::var("RDPIO_MATCH_RESOLUTION").map_or(true, |v| v != "0"));
        let fastest = settings.fast_refresh && std::env::var("RDPIO_FAST_REFRESH").map_or(true, |v| v != "0");
        let wide: Vec<u16> = device.encode_utf16().chain(Some(0)).collect();
        let name = windows::core::PCWSTR(wide.as_ptr());
        // (Timed for the log: the modes' listing waited seconds behind a
        // layout change once; the change itself is a monitor's re-train.)
        let t = Instant::now();
        unsafe {
            let mut cur = DEVMODEW { dmSize: std::mem::size_of::<DEVMODEW>() as u16, ..Default::default() };
            if !EnumDisplaySettingsW(name, ENUM_CURRENT_SETTINGS, &mut cur).as_bool() {
                return None;
            }
            let mut modes = Vec::new();
            let mut i = 0;
            loop {
                let mut m = DEVMODEW { dmSize: std::mem::size_of::<DEVMODEW>() as u16, ..Default::default() };
                if !EnumDisplaySettingsW(name, ENUM_DISPLAY_SETTINGS_MODE(i), &mut m).as_bool() {
                    break;
                }
                i += 1;
                if m.dmBitsPerPel == cur.dmBitsPerPel && m.Anonymous2.dmDisplayFlags & 2 == 0 /* DM_INTERLACED */ {
                    modes.push((m.dmPelsWidth, m.dmPelsHeight, m.dmDisplayFrequency));
                }
            }
            let now = (cur.dmPelsWidth, cur.dmPelsHeight, cur.dmDisplayFrequency);
            let listed_ms = t.elapsed().as_millis() as u64;
            let Some((w, h, hz)) = choose_mode(&modes, now, client, target, fastest) else {
                // Already as fast or faster: the stream still runs at the
                // client's rate (the capture skips the extra frames).
                tracing::info!(width = now.0, height = now.1, hz = now.2, listed_ms, "monitor mode kept for streaming");
                return Some(Self { device: wide, fps: now.2.min(target) });
            };
            let mut best = cur;
            (best.dmPelsWidth, best.dmPelsHeight, best.dmDisplayFrequency) = (w, h, hz);
            best.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
            let t_set = Instant::now();
            let mut r = ChangeDisplaySettingsExW(name, Some(&best), None, CDS_TYPE(0), None);
            // A change Windows fails right after the console locked: the
            // desktop switching, as in `Consolidation::apply`.
            let until = Instant::now() + LAYOUT_RETRY;
            while r == DISP_CHANGE_FAILED && Instant::now() < until && crate::host_ab::ab("displayretry", true) {
                rdp_gpu::hyper::attach_input_desktop();
                std::thread::sleep(Duration::from_millis(250));
                r = ChangeDisplaySettingsExW(name, Some(&best), None, CDS_TYPE(0), None);
            }
            if r == DISP_CHANGE_SUCCESSFUL {
                let set_ms = t_set.elapsed().as_millis() as u64;
                // The mode change resets duplication: until the desktop shows
                // the new size (at most as long as the fixed wait this was).
                wait_for_monitors(Duration::from_millis(500), |m| m.iter().any(|m| m.device_name.eq_ignore_ascii_case(device) && (m.width, m.height) == (w, h)));
                let settled_ms = t_set.elapsed().as_millis() as u64;
                tracing::info!(
                    from = format!("{}x{}@{}", now.0, now.1, now.2),
                    to = format!("{w}x{h}@{hz}"),
                    client = ?client,
                    listed_ms,
                    set_ms,
                    settled_ms,
                    "monitor mode set for streaming"
                );
                Some(Self { device: wide, fps: hz.min(target) })
            } else {
                tracing::warn!(code = r.0, to = format!("{w}x{h}@{hz}"), "could not change the monitor's mode");
                Some(Self { device: wide, fps: now.2.min(target) })
            }
        }
    }
}

/// The mode (width, height, refresh) to stream a monitor at, from the `modes`
/// it offers, for a client screen of `client` size wanting `target` fps;
/// `None` keeps the `current` one.
///
/// The resolution: the client's own where the monitor has it, else the one
/// that fills the client's screen best (fewest black bars) without being
/// enlarged on it (that blurs), and of those the least shrunk. Never more
/// pixels than now, and never for fewer frames than the current resolution
/// would give.
///
/// The refresh rate: as many frames as the stream wants (`target`), then a
/// whole multiple of it, so the frames the stream skips are every second or
/// fourth, evenly (144 Hz for 120 fps would skip one in six: judder); of
/// those the fastest (`fastest`), else `target` itself. A frame waits for the
/// next refresh to be composed and captured, half a refresh on average, so
/// 240 Hz for a 120 fps stream takes ~2 ms off every frame.
pub(crate) fn choose_mode(
    modes: &[(u32, u32, u32)],
    current: (u32, u32, u32),
    client: Option<(u32, u32)>,
    target: u32,
    fastest: bool,
) -> Option<(u32, u32, u32)> {
    let (cw, ch, chz) = current;
    let target = target.max(1);
    let rank = |hz: u32| {
        let r = hz as f64 / target as f64;
        let even = hz >= target && (hz as f64 - r.round() * target as f64).abs() <= 0.02 * hz as f64;
        (hz.min(target), even, if even && fastest { hz } else { u32::MAX - hz })
    };
    // A resolution's best refresh rate for the stream.
    let rate = |w: u32, h: u32| modes.iter().filter(|m| (m.0, m.1) == (w, h)).map(|m| m.2).max_by_key(|&hz| rank(hz));
    let here = rate(cw, ch).filter(|&hz| rank(hz) > rank(chz));
    let fps_here = here.unwrap_or(chz).min(target);
    let keep = here.map(|hz| (cw, ch, hz));
    let Some((sw, sh)) = client.filter(|&(w, h)| w >= 320 && h >= 200) else { return keep };
    // How a resolution shows there: the share of the screen it fills (in
    // half-percent steps), and its scale (> 1 is enlarged).
    let shown = |w: u32, h: u32| {
        let s = (sw as f64 / w as f64).min(sh as f64 / h as f64);
        let fill = (w as f64 * s) * (h as f64 * s) / (sw as f64 * sh as f64);
        ((fill * 200.0).round() as u32, s)
    };
    let mut best = ((cw, ch), shown(cw, ch));
    for &(w, h, _) in modes {
        let (fill, scale) = shown(w, h);
        if (w, h) == best.0 || w as u64 * h as u64 > cw as u64 * ch as u64 || scale > 1.0 + 1e-9 {
            continue;
        }
        if rate(w, h).is_none_or(|hz| hz.min(target) < fps_here) {
            continue;
        }
        if fill > best.1 .0 || (fill == best.1 .0 && scale > best.1 .1) {
            best = ((w, h), (fill, scale));
        }
    }
    match best.0 {
        (w, h) if (w, h) != (cw, ch) => Some((w, h, rate(w, h)?)),
        _ => keep,
    }
}

/// Office mode: the monitor at the client's exact resolution while it lives —
/// the desktop drawn natively at the size the client shows (crisp text,
/// nothing scaled) — then the mode it had (resolution and refresh) again.
/// Only where the monitor offers that exact mode, and never larger than now:
/// a near miss would be scaled twice. (A crashed agent's successor resets the
/// display to the saved mode anyway.)
pub(crate) struct NativeResolution {
    device: Vec<u16>,
    previous: windows::Win32::Graphics::Gdi::DEVMODEW,
}

impl NativeResolution {
    fn apply(device: &str, (w, h): (u32, u32)) -> Option<Self> {
        use windows::Win32::Graphics::Gdi::*;
        let wide: Vec<u16> = device.encode_utf16().chain(Some(0)).collect();
        let name = windows::core::PCWSTR(wide.as_ptr());
        unsafe {
            let mut cur = DEVMODEW { dmSize: std::mem::size_of::<DEVMODEW>() as u16, ..Default::default() };
            if !EnumDisplaySettingsW(name, ENUM_CURRENT_SETTINGS, &mut cur).as_bool() {
                return None;
            }
            if (cur.dmPelsWidth, cur.dmPelsHeight) == (w, h) || (w as u64 * h as u64) >= (cur.dmPelsWidth as u64 * cur.dmPelsHeight as u64) {
                return None;
            }
            // That resolution at the refresh rate now, else the fastest offered.
            let mut best: Option<DEVMODEW> = None;
            let mut i = 0;
            loop {
                let mut m = DEVMODEW { dmSize: std::mem::size_of::<DEVMODEW>() as u16, ..Default::default() };
                if !EnumDisplaySettingsW(name, ENUM_DISPLAY_SETTINGS_MODE(i), &mut m).as_bool() {
                    break;
                }
                i += 1;
                if (m.dmPelsWidth, m.dmPelsHeight) != (w, h) || m.dmBitsPerPel != cur.dmBitsPerPel {
                    continue;
                }
                let rank = |d: &DEVMODEW| (d.dmDisplayFrequency == cur.dmDisplayFrequency, d.dmDisplayFrequency);
                if best.as_ref().is_none_or(|b| rank(&m) > rank(b)) {
                    best = Some(m);
                }
            }
            let Some(mut best) = best else {
                tracing::info!(width = w, height = h, "the host monitor has no mode at the client's resolution; scaling instead");
                return None;
            };
            best.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
            let r = ChangeDisplaySettingsExW(name, Some(&best), None, CDS_TYPE(0), None);
            if r != DISP_CHANGE_SUCCESSFUL {
                tracing::warn!(code = r.0, width = w, height = h, "could not switch the host monitor to the client's resolution");
                return None;
            }
            tracing::info!(
                from = format!("{}x{}", cur.dmPelsWidth, cur.dmPelsHeight),
                to = format!("{w}x{h}"),
                hz = best.dmDisplayFrequency,
                "host monitor at the client's resolution (office mode)"
            );
            // The mode change resets duplication: until the desktop shows the
            // new size (at most as long as the fixed wait this was).
            wait_for_monitors(Duration::from_millis(500), |m| m.iter().any(|m| m.device_name.eq_ignore_ascii_case(device) && (m.width, m.height) == (w, h)));
            cur.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
            Some(Self { device: wide, previous: cur })
        }
    }
}

impl Drop for NativeResolution {
    fn drop(&mut self) {
        use windows::Win32::Graphics::Gdi::*;
        unsafe {
            let r = ChangeDisplaySettingsExW(windows::core::PCWSTR(self.device.as_ptr()), Some(&self.previous), None, CDS_TYPE(0), None);
            tracing::info!(
                ok = r == DISP_CHANGE_SUCCESSFUL,
                to = format!("{}x{}", self.previous.dmPelsWidth, self.previous.dmPelsHeight),
                "host monitor resolution back"
            );
            // Until the desktop shows it (at most as long as the fixed wait
            // this was).
            let device = String::from_utf16_lossy(&self.device[..self.device.len().saturating_sub(1)]);
            let size = (self.previous.dmPelsWidth, self.previous.dmPelsHeight);
            wait_for_monitors(Duration::from_millis(300), |m| m.iter().any(|m| m.device_name.eq_ignore_ascii_case(&device) && (m.width, m.height) == size));
        }
    }
}

impl Drop for DisplayMode {
    fn drop(&mut self) {
        use windows::Win32::Graphics::Gdi::*;
        unsafe {
            // Back to the mode saved in the registry (the user's own setting).
            let _ = ChangeDisplaySettingsExW(windows::core::PCWSTR(self.device.as_ptr()), None, None, CDS_TYPE(0), None);
        }
    }
}

fn is_remote_session() -> bool {
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

fn current_session_id() -> u32 {
    let mut id = 0u32;
    unsafe {
        let _ = ProcessIdToSessionId(std::process::id(), &mut id);
    }
    id
}

fn is_elevated() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}


/// Host clock in µs on the same base as Desktop Duplication's present times.
pub fn qpc_us() -> u64 {
    use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
    // Cache frequency once per process (saves a second QPC syscall per call);
    // fast-path 10 MHz (standard Windows QPC) to exact `/ 10` (single constant-mul).
    static FREQ_SCALE: std::sync::OnceLock<(u64, f64)> = std::sync::OnceLock::new();
    let &(freq, scale) = FREQ_SCALE.get_or_init(|| {
        let mut f = 0i64;
        unsafe {
            let _ = QueryPerformanceFrequency(&mut f);
        }
        let fq = f.max(1) as u64;
        (fq, 1_000_000.0 / fq as f64)
    });
    let mut c = 0i64;
    unsafe {
        let _ = QueryPerformanceCounter(&mut c);
    }
    let c = c.max(0) as u64;
    if freq == 10_000_000 {
        c / 10
    } else {
        (c as f64 * scale) as u64
    }
}

/// `rdpio --hyper-install`: start the agent elevated at every logon, and let
/// its UDP port through the firewall.
pub fn install(uninstall: bool, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    const TASK: &str = "rdpio Hyper host";
    const RULE: &str = "rdpio Hyper (UDP)";
    if !is_elevated() {
        return Err("run this from an elevated (Administrator) PowerShell".into());
    }
    // System tools by absolute path (never a bare name an attacker could
    // plant next to this exe).
    let tool = crate::hyper_direct::system_tool;
    let firewall = |args: &[&str]| std::process::Command::new(tool("netsh.exe")).args(["advfirewall", "firewall"]).args(args).output();
    let _ = firewall(&["delete", "rule", &format!("name={RULE}")]);
    if uninstall {
        // (Captured, not printed: the service install calls this to clear an
        // old task, and "no such task" there is no error worth showing.)
        let s = std::process::Command::new(tool("schtasks.exe")).args(["/Delete", "/F", "/TN", TASK]).output()?;
        if !s.status.success() {
            return Err(format!("schtasks /Delete failed: {}", String::from_utf8_lossy(&s.stderr).trim()).into());
        }
        println!("Removed the '{TASK}' logon task and the '{RULE}' firewall rule.");
        return Ok(());
    }
    let added = firewall(&[
        "add",
        "rule",
        &format!("name={RULE}"),
        "dir=in",
        "action=allow",
        "protocol=UDP",
        &format!("localport={port}"),
    ])?;
    if !added.status.success() {
        return Err(format!("could not add the firewall rule: {}", String::from_utf8_lossy(&added.stdout).trim()).into());
    }
    // Direct mode's service would fight this agent over the port.
    // (it gets time to restore the console, and stops using the installed exe
    // that's about to be refreshed).
    let _ = crate::hyper_direct::remove_service();
    // The elevated task runs a copy only administrators can change (from a
    // user-writable folder, swapping the exe would be a free elevation).
    let exe = crate::hyper_direct::installed_exe()?;
    // Not the user's %TEMP%: an elevated process writing (and renaming) a
    // file in a folder the user controls can be redirected through links.
    let log = crate::hyper_direct::data_dir().join("hyper-host.log");
    let cmd = format!("\"{}\" --hyper-host --hyper-port {port} --log-file \"{}\"", exe.display(), log.display());
    let s = std::process::Command::new(tool("schtasks.exe"))
        .args(["/Create", "/F", "/TN", TASK, "/SC", "ONLOGON", "/RL", "HIGHEST", "/TR", &cmd])
        .status()?;
    if !s.success() {
        return Err("schtasks /Create failed (run this from an elevated PowerShell)".into());
    }
    // schtasks can't set these: Task Scheduler would kill the agent after 72 h
    // and on battery power.
    let _ = std::process::Command::new(tool(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "Set-ScheduledTask -TaskName '{TASK}' -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)) | Out-Null"
            ),
        ])
        .status();
    let _ = std::process::Command::new(tool("schtasks.exe")).args(["/Run", "/TN", TASK]).status();
    println!(
        "Installed the '{TASK}' logon task (started now and at every sign-in) and allowed UDP {port} through the firewall.\nAgent log: {}",
        log.display()
    );
    Ok(())
}

/// `rdpio --hyper-selftest [secs]`: the whole pipeline on this machine, no
/// RDP — capture the primary monitor (a small window flashes colours so there
/// is motion), encode, FEC + encrypt, send over loopback UDP, reassemble and
/// decode on a separate D3D11 device, and report frame rate and
/// capture→decoded latency on one shared clock.
pub fn selftest(secs: u64) -> Result<(), Box<dyn std::error::Error>> {
    use rdp_hyper::video::{Event, Reassembler};

    SELFTEST_CLOCKS.store(true, Ordering::Relaxed);
    let key = random_key();
    let host_sock = UdpSocket::bind("127.0.0.1:0")?;
    let client = UdpSocket::bind("127.0.0.1:0")?;
    crate::hyper_client::set_socket_buffers(&host_sock);
    crate::hyper_client::set_socket_buffers(&client);
    client.connect(host_sock.local_addr()?)?;
    let mut csend = Session::new(&key, Direction::ClientToHost);
    let mut crecv = Session::new(&key, Direction::ClientToHost);
    let mut hrecv = Session::new(&key, Direction::HostToClient);
    let hsend = Arc::new(Session::new(&key, Direction::HostToClient));
    // The first ping tells the host where the client is.
    client.send(&csend.seal(Kind::Control, &Control::Ping { id: 1, client_us: 0 }.to_bytes()))?;
    let mut buf = [0u8; 2048];
    let (n, peer) = host_sock.recv_from(&mut buf)?;
    hrecv.open(&buf[..n]).map_err(|e| format!("selftest ping: {e}"))?;

    let monitor = list_monitors()?.into_iter().next().ok_or("no monitor")?;
    // --hyper-office: start in office mode, switch to game mode halfway.
    let office = std::env::args().any(|a| a == "--hyper-office");
    // Office text as clients ask for it: fast unless `--hyper-text best`.
    let fast_text = !std::env::args().any(|a| a == "best");
    let opts = HostOptions { port: 0, max_fps: None, max_mbps: 80, stream_size: None, fit_to: None, office, fast_text, keep_monitors: true };
    let host = std::thread::spawn(move || {
        let codec = if std::env::args().any(|a| a == "--hevc") { rdp_gpu::h264::Codec::Hevc } else { rdp_gpu::h264::Codec::H264 };
        if let Err(e) = stream(host_sock, peer, hrecv, hsend, &opts, &monitor.device_name, 120, codec, false, false) {
            tracing::error!(error = %e, "selftest host failed");
        }
    });

    // Motion source, on its own thread so presenting never stalls the receiver.
    let painting = Arc::new(AtomicBool::new(true));
    let paint_flag = painting.clone();
    // Still while the client's minimized (`--pause-at`): a desktop nobody's
    // using, and the painter's own presents (~250 a second) aren't counted as
    // what a paused host costs.
    let still = Arc::new(AtomicBool::new(false));
    let still_flag = still.clone();
    let painter = std::thread::spawn(move || {
        crate::window::SHOW_INACTIVE.store(true, Ordering::Relaxed);
        // `--small-motion`: a speck of motion (a clock, a caret), not a scene.
        // `--text`: a page of small text scrolling, as in a terminal or a
        // browser — the detail a stream smears in motion and has to sharpen
        // after (see SETTLE_BOOST).
        if std::env::args().any(|a| a == "--text") {
            selftest_scroll_text(&paint_flag, &still_flag);
            return;
        }
        let (pw, ph) = if std::env::args().any(|a| a == "--small-motion") { (24, 24) } else { (480, 270) };
        let Ok(window) = crate::window::Window::new("rdpio Hyper selftest", pw, ph) else { return };
        let Ok(mut renderer) = rdp_gpu::Renderer::new(window.hwnd_raw(), pw, ph, rdp_gpu::Backend::D3D11) else { return };
        let mut color = 0u32;
        while paint_flag.load(Ordering::Relaxed) {
            if still_flag.load(Ordering::Relaxed) {
                let _ = window.pump();
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            color = color.wrapping_add(1);
            let c = (color % 64) as f32 / 63.0;
            let _ = window.pump();
            let _ = renderer.present_clear([c, 1.0 - c, (c * 3.0) % 1.0, 1.0]);
            // ~250 fps: plenty of motion without flooding the GPU queue the
            // encoder shares.
            std::thread::sleep(Duration::from_millis(4));
        }
    });

    // Client: decode on its own device, like a real client would.
    let (dev, ctx) = unsafe {
        use windows::Win32::Foundation::HMODULE;
        use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
        use windows::Win32::Graphics::Direct3D11::*;
        use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
        use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIAdapter, IDXGIFactory1};
        let (mut d, mut c) = (None, None);
        // `--client-igpu`: decode on the integrated GPU (Intel's), as a
        // client on battery does — otherwise this test's own client keeps a
        // hybrid laptop's discrete GPU awake, and a host that let it sleep
        // (paused, or on battery) couldn't show it.
        let igpu: Option<IDXGIAdapter> = std::env::args().any(|a| a == "--client-igpu").then(|| {
            let f: IDXGIFactory1 = CreateDXGIFactory1().ok()?;
            (0..8).filter_map(|i| f.EnumAdapters1(i).ok()).find(|a| {
                a.GetDesc1().is_ok_and(|d| String::from_utf16_lossy(&d.Description).contains("Intel"))
            }).and_then(|a| windows::core::Interface::cast(&a).ok())
        }).flatten();
        println!("selftest client decodes on {}", if igpu.is_some() { "the integrated GPU" } else { "the default GPU" });
        let driver = if igpu.is_some() { D3D_DRIVER_TYPE_UNKNOWN } else { D3D_DRIVER_TYPE_HARDWARE };
        D3D11CreateDevice(igpu.as_ref(), driver, HMODULE::default(),
            D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT, None,
            D3D11_SDK_VERSION, Some(&mut d), None, Some(&mut c))?;
        (d.unwrap(), c.unwrap())
    };
    let mut decoder: Option<rdp_gpu::h264::H264GpuDecoder> = None;
    let mut reasm = Reassembler::new();
    client.set_read_timeout(Some(Duration::from_millis(1)))?;
    let start = Instant::now();
    let mut lat = Vec::new();
    let (mut frames, mut keyframes, mut lost, mut bytes) = (0u32, 0u32, 0u32, 0u64);
    let mut last_fb = Instant::now();
    // `--drop-every MS`: every MS ms, 20 ms of video packets are lost on the
    // way, so frames go missing past what FEC rebuilds. The client then does
    // what the real one does: asks for a repair (a frame coded from a kept
    // reference it has), a keyframe if none comes.
    let drop_every = std::env::args()
        .skip_while(|a| a != "--drop-every")
        .nth(1)
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_millis);
    let (mut dropped, mut repairs, mut skipped) = (0u32, 0u32, 0u32);
    let (mut awaiting, mut can_repair, mut awaiting_since, mut last_ask) = (false, false, Instant::now(), Instant::now());
    let mut frozen = Duration::ZERO;
    let mut ltr_decoded: Option<u32> = None;
    let reliable = crate::hyper_link::ReliableLink::new();
    let (mut shapes, mut visibility) = (0u32, 0u32);
    let mut switched = !office;
    // `--view WxH`: a third of the way in, the client's window becomes that
    // size (`Control::View`); the stream follows and is decoded at its size.
    let view = std::env::args()
        .skip_while(|a| a != "--view")
        .nth(1)
        .and_then(|v| v.split_once('x').and_then(|(w, h)| Some((w.parse::<u16>().ok()?, h.parse::<u16>().ok()?))));
    let mut stream_size = (monitor_w(), monitor_h());
    // `--pause-at S --pause-for S`: the client's window minimized S seconds
    // in and restored S later (`Control::Paused`), as a real client's is
    // most of the time: what the host costs paused (this process's CPU),
    // and how soon a picture comes back after it.
    let secs_arg = |name: &str| std::env::args().skip_while(|a| a != name).nth(1).and_then(|v| v.parse::<f64>().ok());
    let pause = secs_arg("--pause-at").zip(secs_arg("--pause-for")).map(|(a, f)| (Duration::from_secs_f64(a), Duration::from_secs_f64(f)));
    // 0: not yet paused, 1: paused (since, CPU then), 2: restored (when).
    let (mut pause_stage, mut paused_at, mut paused_cpu_us, mut restored_at) = (0u8, Instant::now(), 0u64, None::<Instant>);
    let (mut paused_ms, mut resume_ms, mut frames_paused) = (0f64, None::<f64>, 0u32);
    let mut last_restore_ask = 0u128;
    // `--still-at S --still-for S`: the desktop goes still S seconds in, for
    // S, with the client's window open: what an idle desktop costs (this
    // process's CPU meanwhile).
    let still_win = secs_arg("--still-at").zip(secs_arg("--still-for")).map(|(a, f)| (Duration::from_secs_f64(a), Duration::from_secs_f64(f)));
    let (mut still_stage, mut still_from, mut still_cpu_us, mut still_ms) = (0u8, Instant::now(), 0u64, 0f64);
    let mut idle_reads = false;
    // Packets that came while still (each wakes the client's radio and CPU).
    let mut still_pkts = 0u32;
    let (mut view_told, mut since_resize) = (view.is_none(), None::<(Instant, u32, u64)>);
    while start.elapsed() < Duration::from_secs(secs) {
        if !view_told && start.elapsed() > Duration::from_secs(secs) / 3 {
            view_told = true;
            let (width, height) = view.unwrap();
            println!("the window becomes {width}x{height} after {frames} frames ({:.1} Mbps so far)", bytes as f64 * 8.0 / start.elapsed().as_secs_f64() / 1e6);
            let _ = client.send(&csend.seal(Kind::Control, &Control::View { width, height }.to_bytes()));
        }
        if !switched && start.elapsed() > Duration::from_secs(secs) / 2 {
            switched = true;
            println!("switching to game mode after {frames} frames");
            let _ = client.send(&csend.seal(Kind::Control, &Control::Mode { office: false, fast_text: false }.to_bytes()));
        }
        // No pump here: flush batched reliable acks by hand.
        for a in reliable.due_acks() {
            let _ = client.send(&csend.seal(Kind::Reliable, &a));
        }
        if let Some((at, len)) = pause {
            let t = start.elapsed();
            if pause_stage == 0 && t >= at {
                let _ = client.send(&csend.seal(Kind::Control, &Control::Paused { paused: true }.to_bytes()));
                still.store(true, Ordering::Relaxed);
                (pause_stage, paused_at, paused_cpu_us) = (1, Instant::now(), selftest_cpu_us());
                println!("selftest: paused after {frames} frames");
            } else if pause_stage == 1 && t >= at + len {
                paused_ms = paused_at.elapsed().as_secs_f64() * 1e3;
                paused_cpu_us = selftest_cpu_us().saturating_sub(paused_cpu_us);
                still.store(false, Ordering::Relaxed);
                let _ = client.send(&csend.seal(Kind::Control, &Control::Paused { paused: false }.to_bytes()));
                (pause_stage, restored_at) = (2, Some(Instant::now()));
            } else if let (2, Some(at), None) = (pause_stage, restored_at, resume_ms) {
                // No picture yet: say it again every 250 ms (a real client
                // asks for a keyframe, which also ends the pause).
                if at.elapsed().as_millis() / 250 > last_restore_ask {
                    last_restore_ask = at.elapsed().as_millis() / 250;
                    let _ = client.send(&csend.seal(Kind::Control, &Control::Paused { paused: false }.to_bytes()));
                }
            }
        }
        if let Some((at, len)) = still_win {
            let t = start.elapsed();
            if still_stage == 0 && t >= at {
                still.store(true, Ordering::Relaxed);
                (still_stage, still_from, still_cpu_us) = (1, Instant::now(), selftest_cpu_us());
                println!("selftest: still after {frames} frames");
            } else if still_stage == 1 && t >= at + len {
                still_ms = still_from.elapsed().as_secs_f64() * 1e3;
                still_cpu_us = selftest_cpu_us().saturating_sub(still_cpu_us);
                still.store(false, Ordering::Relaxed);
                still_stage = 2;
            }
        }
        // This client waits on its socket in 1 ms steps for latency; with
        // nothing coming (a still or paused stream), in 20 ms ones, so its own
        // wake-ups don't hide what the host's cost.
        let quiet_client = pause_stage == 1 || still_stage == 1;
        if quiet_client != idle_reads {
            idle_reads = quiet_client;
            client.set_read_timeout(Some(Duration::from_millis(if quiet_client { 20 } else { 1 })))?;
        }
        // Feedback on a timer, like the real client (it also keeps the host
        // from deciding the client went quiet while video pauses): every
        // 50 ms, every 250 ms paused or still (no video: the real one's idle pace).
        let fb_every = Duration::from_millis(if quiet_client { 250 } else { 50 });
        if last_fb.elapsed() > fb_every {
            let s = reasm.take_stats();
            let fb = rdp_hyper::control::Feedback {
                shards: s.shards,
                recovered: s.recovered,
                frames: s.frames,
                frames_lost: s.frames_lost,
                bytes: s.bytes,
                delay_min_us: 0,
                delay_avg_us: 0,
                window_us: last_fb.elapsed().as_micros() as u32,
                ltr_frame: ltr_decoded,
                link_kbps: s.link_kbps,
                resolved_frame: reasm.resolved_through(),
            };
            let _ = client.send(&csend.seal(Kind::Control, &Control::Feedback(fb).to_bytes()));
            last_fb = Instant::now();
        }
        if awaiting && last_ask.elapsed() > Duration::from_millis(100) {
            let repair = can_repair && awaiting_since.elapsed() < Duration::from_secs(1);
            let ask = if repair { Control::Recover } else { Control::KeyframeRequest };
            let _ = client.send(&csend.seal(Kind::Control, &ask.to_bytes()));
            last_ask = Instant::now();
        }
        let Ok(n) = client.recv(&mut buf) else { continue };
        if still_stage == 1 {
            still_pkts += 1;
        }
        let Ok((kind, body)) = crecv.open(&buf[..n]) else { continue };
        if kind == Kind::Reliable {
            let (ack, msgs) = reliable.on_packet(&body);
            if let Some(a) = ack {
                let _ = client.send(&csend.seal(Kind::Reliable, &a));
            }
            for m in msgs {
                match m {
                    rdp_hyper::messages::Message::CursorShape { .. } => shapes += 1,
                    rdp_hyper::messages::Message::CursorVisible(_) => visibility += 1,
                    _ => {}
                }
            }
            continue;
        }
        if kind == Kind::Control {
            if let Some(Control::Status { width, height, .. }) = Control::parse(&body) {
                let size = (width as u32, height as u32);
                if size != stream_size {
                    println!("stream resized to {}x{} after {frames} frames", size.0, size.1);
                    (stream_size, decoder) = (size, None);
                    since_resize = Some((Instant::now(), frames, bytes));
                }
            }
            continue;
        }
        if kind != Kind::Video {
            continue;
        }
        if drop_every.is_some_and(|every| start.elapsed().as_millis() % every.as_millis() < 20) {
            dropped += 1;
            continue;
        }
        bytes += n as u64;
        for ev in reasm.push(&body, qpc_us()) {
            match ev {
                Event::Lost { first, last } => {
                    lost += last.wrapping_sub(first) + 1;
                    if !awaiting {
                        (awaiting, awaiting_since) = (true, Instant::now());
                        last_ask = Instant::now() - Duration::from_secs(1);
                    }
                }
                Event::Frame(f) => {
                    if awaiting && !f.keyframe && !(f.recovery && can_repair) {
                        skipped += 1;
                        continue;
                    }
                    if awaiting {
                        frozen += awaiting_since.elapsed();
                        awaiting = false;
                        repairs += (f.recovery && !f.keyframe) as u32;
                    }
                    if f.keyframe {
                        can_repair = true;
                    }
                    if decoder.is_none() {
                        let codec = if std::env::args().any(|a| a == "--hevc") { rdp_gpu::h264::Codec::Hevc } else { rdp_gpu::h264::Codec::H264 };
                        decoder = Some(rdp_gpu::h264::H264GpuDecoder::with_codec(stream_size.0, stream_size.1, &dev, &ctx, codec)?);
                    }
                    let out = match decoder.as_mut().unwrap().decode(&f.data) {
                        Ok(out) => out,
                        Err(e) => {
                            println!("decode error on frame {} (recovery {}): {e}", f.frame_id, f.recovery);
                            (awaiting, can_repair, awaiting_since) = (true, false, Instant::now());
                            continue;
                        }
                    };
                    if f.ltr {
                        ltr_decoded = Some(f.frame_id);
                    }
                    if !out.is_empty() {
                        if pause_stage == 1 {
                            frames_paused += 1;
                        }
                        if let (2, Some(at), None) = (pause_stage, restored_at, resume_ms) {
                            resume_ms = Some(at.elapsed().as_secs_f64() * 1e3);
                        }
                        frames += 1;
                        keyframes += f.keyframe as u32;
                        lat.push((qpc_us() - f.capture_us) as f64 / 1000.0);
                    }
                }
            }
        }
    }
    let _ = client.send(&csend.seal(Kind::Control, &Control::Bye.to_bytes()));
    painting.store(false, Ordering::Relaxed);
    let _ = painter.join();
    let _ = host.join();
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p = |q: f64| lat.get(((lat.len().max(1) - 1) as f64 * q) as usize).copied().unwrap_or(0.0);
    let secs_f = start.elapsed().as_secs_f64();
    println!(
        "Hyper selftest: {frames} frames decoded ({:.1} fps, {keyframes} keyframes, {lost} lost), {:.1} Mbps\n\
         capture -> decoded latency: p50 {:.2} ms, p95 {:.2} ms, max {:.2} ms
         reliable channel: {shapes} cursor shapes, {visibility} visibility changes
         losses: {dropped} video packets dropped, {repairs} repaired by a reference frame, {skipped} frames skipped while waiting, {:.0} ms frozen in all",
        frames as f64 / secs_f,
        bytes as f64 * 8.0 / secs_f / 1e6,
        p(0.5),
        p(0.95),
        p(1.0),
        frozen.as_secs_f64() * 1e3
    );
    if pause.is_some() {
        // (Machine-readable for A/B runs: `selftest.<name>=<value>`.)
        println!(
            "paused {:.0} ms: {frames_paused} frames came meanwhile, {:.0} ms of CPU ({:.2}% of a core); first picture back after {}
             selftest.paused_ms={paused_ms:.0} selftest.paused_cpu_ms={:.1} selftest.resume_ms={:.1}",
            paused_ms,
            paused_cpu_us as f64 / 1e3,
            paused_cpu_us as f64 / 1e3 / paused_ms.max(1.0) * 100.0,
            resume_ms.map_or("never".into(), |m| format!("{m:.0} ms")),
            paused_cpu_us as f64 / 1e3,
            resume_ms.unwrap_or(-1.0),
        );
    }
    if still_win.is_some() {
        println!(
            "still {:.0} ms: {:.0} ms of CPU ({:.2}% of a core)
             selftest.still_ms={still_ms:.0} selftest.still_cpu_ms={:.1} selftest.still_pkts_s={:.1}",
            still_ms,
            still_cpu_us as f64 / 1e3,
            still_cpu_us as f64 / 1e3 / still_ms.max(1.0) * 100.0,
            still_cpu_us as f64 / 1e3,
            still_pkts as f64 / (still_ms / 1e3).max(0.001),
        );
    }
    if let Some((at, f0, b0)) = since_resize {
        let s = at.elapsed().as_secs_f64();
        println!("after the resize: {} frames decoded at {}x{}, {:.1} Mbps", frames - f0, stream_size.0, stream_size.1, (bytes - b0) as f64 * 8.0 / s / 1e6);
    } else if view.is_some() {
        println!("the stream never followed the window");
    }
    Ok(())
}

/// This process's CPU time so far (µs, kernel + user): the selftest's host
/// and client both, so what a paused host costs shows as what it adds.
fn selftest_cpu_us() -> u64 {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let (mut a, mut b, mut kernel, mut user) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    let ft = |f: FILETIME| ((f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64) / 10;
    unsafe {
        if GetProcessTimes(GetCurrentProcess(), &mut a, &mut b, &mut kernel, &mut user).is_err() {
            return 0;
        }
    }
    ft(kernel) + ft(user)
}

/// The selftest starts decoding at the primary monitor's size.
fn monitor_w() -> u32 {
    list_monitors().ok().and_then(|m| m.first().map(|m| m.width & !1)).unwrap_or(1920)
}
fn monitor_h() -> u32 {
    list_monitors().ok().and_then(|m| m.first().map(|m| m.height & !1)).unwrap_or(1080)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cpu_decoding_client_gets_at_most_its_screen() {
        // Same shape: exactly the screen.
        assert_eq!(fit_within((2560, 1440), (1920, 1080)), Some((1920, 1080)));
        // A 3:2 laptop: as wide as it is, the height to keep 16:9 (even).
        assert_eq!(fit_within((2560, 1440), (2256, 1504)), Some((2256, 1268)));
        // A portrait desktop on a landscape screen.
        assert_eq!(fit_within((1680, 2520), (1920, 1080)), Some((720, 1080)));
        // Already fits, or nothing sensible to fit to.
        assert_eq!(fit_within((1920, 1080), (2560, 1440)), None);
        assert_eq!(fit_within((1920, 1080), (1920, 1080)), None);
        assert_eq!(fit_within((2560, 1440), (0, 0)), None);
        assert_eq!(fit_within((0, 0), (1920, 1080)), None);
    }

    /// The fingers of one moment reach Windows in one frame; a frame ends
    /// where the next moment starts.
    #[test]
    fn fingers_are_gathered_into_the_frames_of_their_moments() {
        use rdp_hyper::input::TouchPhase::{Cancel, Down, Move, Up};
        let t = |id, phase, x| InputEvent::Touch { id, phase, x, y: 0 };
        let f = |id, phase, x| (id, phase, x, 0u16);
        let touch = |fingers: &[Finger]| Injection::Touch(fingers.to_vec());
        let key = InputEvent::Key { scancode: 0x1e, extended: false, down: true };

        // Two fingers landing, then moving together: a frame each.
        assert_eq!(
            injections(&[t(0, Down, 1), t(1, Down, 9), t(0, Move, 2), t(1, Move, 8)]),
            [touch(&[f(0, Down, 1), f(1, Down, 9)]), touch(&[f(0, Move, 2), f(1, Move, 8)])]
        );
        // Moving together twice in one packet (the first waited on the way):
        // both go to where they are now, together.
        assert_eq!(injections(&[t(0, Move, 2), t(1, Move, 8), t(0, Move, 3), t(1, Move, 7)]), [touch(&[f(0, Move, 3), f(1, Move, 7)])]);
        // One finger's moves that waited on the way: where it is now.
        assert_eq!(injections(&[t(0, Move, 2), t(0, Move, 3), t(0, Move, 4)]), [touch(&[f(0, Move, 4)])]);
        // A move, then the lift: the lift is a frame after (it lifts where
        // the move put it).
        assert_eq!(injections(&[t(0, Move, 2), t(0, Up, 2)]), [touch(&[f(0, Move, 2)]), touch(&[f(0, Up, 2)])]);
        // Lifting and landing again within a packet: a tap each.
        assert_eq!(injections(&[t(0, Up, 2), t(0, Down, 5), t(0, Up, 5)]), [touch(&[f(0, Up, 2)]), touch(&[f(0, Down, 5)]), touch(&[f(0, Up, 5)])]);
        // Another finger landing as one lifts: after the lift (its contact
        // would be the one just given up); another lifting or moving: with it.
        assert_eq!(injections(&[t(0, Up, 2), t(1, Down, 5)]), [touch(&[f(0, Up, 2)]), touch(&[f(1, Down, 5)])]);
        assert_eq!(injections(&[t(0, Cancel, 0), t(1, Cancel, 0)]), [touch(&[f(0, Cancel, 0), f(1, Cancel, 0)])]);
        assert_eq!(injections(&[t(0, Up, 2), t(1, Move, 5)]), [touch(&[f(0, Up, 2), f(1, Move, 5)])]);
        // A key between two fingers keeps its place.
        assert_eq!(injections(&[t(0, Down, 1), key, t(1, Down, 9)]), [touch(&[f(0, Down, 1)]), Injection::Other(key), touch(&[f(1, Down, 9)])]);
        assert_eq!(injections(&[key]), [Injection::Other(key)]);
        assert!(injections(&[]).is_empty());
    }

    /// This session's record reads back right (the lock and the crash marker
    /// rely on it): someone is signed in, and it isn't locked — run from a
    /// signed-in, unlocked desktop: `cargo test -p rdp-client --bin rdpio session_record -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn this_sessions_record_reads_back() {
        let info = session_info(current_session_id()).expect("WTSSessionInfoEx");
        println!("session {}: locked {:?}, logon time {}", current_session_id(), info.locked, info.logon_time);
        assert!(info.logon_time > 0, "a signed-in session has a sign-in time");
        assert_eq!(info.locked, Some(false), "the desktop running the test isn't locked");
        assert!(!console_moved() || std::env::var_os("SESSIONNAME").is_some_and(|s| s != "Console"));
    }

    /// Office mode's text smoothing switch takes, and goes back: run on a
    /// signed-in desktop (it flips the font smoothing for a moment).
    /// `cargo test -p rdp-client --bin rdpio font_smoothing -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn font_smoothing_switches_and_goes_back() {
        let original = font_smoothing_here(FONT_SMOOTHING_STANDARD).expect("set greyscale");
        let now = font_smoothing_here(original).expect("put it back");
        assert_eq!(now, FONT_SMOOTHING_STANDARD, "greyscale was set");
        let check = font_smoothing_here(original).unwrap();
        assert_eq!(check, original, "and the original is back");
        println!("font smoothing type {original} -> 1 -> {original}");
    }

    /// Office mode's native resolution: the primary monitor goes to 1920x1080
    /// and back to exactly what it was (it flickers for a moment).
    /// `cargo test -p rdp-client --bin rdpio native_resolution -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn native_resolution_switches_and_goes_back() {
        let m = list_monitors().unwrap().into_iter().next().unwrap();
        let before = (m.width, m.height);
        let native = NativeResolution::apply(&m.device_name, (1920, 1080)).expect("switched");
        let during = list_monitors().unwrap().into_iter().find(|x| x.device_name == m.device_name).unwrap();
        drop(native);
        let after = list_monitors().unwrap().into_iter().find(|x| x.device_name == m.device_name).unwrap();
        println!("{before:?} -> {:?} -> {:?}", (during.width, during.height), (after.width, after.height));
        assert_eq!((during.width, during.height), (1920, 1080));
        assert_eq!((after.width, after.height), before);
    }

    /// A 2560x1440 monitor at 144 Hz with the usual GPU-scaled modes.
    fn monitor_modes() -> Vec<(u32, u32, u32)> {
        let mut v = Vec::new();
        for (w, h) in [(2560, 1440), (1920, 1080), (1600, 900), (1366, 768), (1280, 720), (1920, 1200), (1680, 1050), (1600, 1200)] {
            for hz in [60, 120, 144] {
                v.push((w, h, hz));
            }
        }
        v.push((2560, 1600, 60)); // too big anyway
        v
    }

    #[test]
    fn the_host_takes_the_clients_resolution_or_the_closest() {
        let m = monitor_modes();
        let now = (2560, 1440, 144);
        let c = |modes: &[(u32, u32, u32)], now, client, fps| choose_mode(modes, now, client, fps, true);
        // Exactly the client's, at a whole multiple of the stream's rate
        // (144 Hz for 120 fps would skip unevenly).
        assert_eq!(c(&m, now, Some((1920, 1080)), 120), Some((1920, 1080, 120)));
        assert_eq!(c(&m, now, Some((1920, 1080)), 60), Some((1920, 1080, 120)));
        // 1920x1200 for a 16:10 screen.
        assert_eq!(c(&m, now, Some((1920, 1200)), 60), Some((1920, 1200, 120)));
        // The Surface (3:2, 2256x1504): nothing that size or larger fills
        // more without being enlarged, so the resolution stays (the rate
        // goes even).
        assert_eq!(c(&m, now, Some((2256, 1504)), 60), Some((2560, 1440, 120)));
        // A 1440x900 screen: 1680x1050 fills it, shrunk the least.
        assert_eq!(c(&m, now, Some((1440, 900)), 60), Some((1680, 1050, 120)));
        // 1600x900 for a 1536x864 screen (shrunk the least).
        assert_eq!(c(&m, now, Some((1536, 864)), 60), Some((1600, 900, 120)));
        // A client larger than the monitor: the resolution as it is.
        assert_eq!(c(&m, (2560, 1440, 120), Some((3840, 2160)), 60), None);
        // No client size: the rate only.
        assert_eq!(c(&m, (2560, 1440, 60), None, 120), Some((2560, 1440, 120)));
        assert_eq!(c(&m, (2560, 1440, 120), None, 60), None);
        // A resolution that would cost frames isn't taken.
        let slow = vec![(2560, 1440, 120), (1920, 1080, 60)];
        assert_eq!(c(&slow, (2560, 1440, 120), Some((1920, 1080)), 120), None);
        assert_eq!(c(&slow, (2560, 1440, 120), Some((1920, 1080)), 60), Some((1920, 1080, 60)));
    }

    #[test]
    fn a_240_hz_monitor_streams_120_fps_from_240_hz() {
        let m = vec![(2560, 1440, 60), (2560, 1440, 144), (2560, 1440, 240), (1920, 1080, 60), (1920, 1080, 120), (1920, 1080, 240)];
        let now = (2560, 1440, 60);
        assert_eq!(choose_mode(&m, now, Some((1920, 1080)), 120, true), Some((1920, 1080, 240)));
        assert_eq!(choose_mode(&m, now, Some((1920, 1080)), 60, true), Some((1920, 1080, 240)));
        assert_eq!(choose_mode(&m, now, Some((1920, 1080)), 120, false), Some((1920, 1080, 120)));
        // 144 fps: 240 isn't a multiple; 144 is.
        assert_eq!(choose_mode(&m, now, None, 144, true), Some((2560, 1440, 144)));
        // More frames come first: 165 fps from 240 Hz (none matches evenly).
        assert_eq!(choose_mode(&m, now, None, 165, true), Some((2560, 1440, 240)));
        // Already there.
        assert_eq!(choose_mode(&m, (2560, 1440, 240), None, 120, true), None);
        // A 59.94 Hz client (59): 240 Hz is still four of its frames.
        assert_eq!(choose_mode(&m, now, None, 59, true), Some((2560, 1440, 240)));
    }

    #[test]
    fn office_text_gets_bits_by_the_screens_area() {
        assert_eq!(resting_bps(false, (3000, 2120)), 20_000_000);
        assert_eq!(resting_bps(true, (1280, 800)), 30_000_000);
        assert_eq!(resting_bps(true, (1920, 1080)), 30_000_000);
        assert_eq!(resting_bps(true, (2256, 1504)), 49_088_888);
        assert_eq!(resting_bps(true, (3000, 2120)), 60_000_000);
    }

    #[test]
    fn a_still_screen_trickles_until_someone_acts() {
        let frame = 16_667; // 60 fps
        let mut t = Trickle::default();
        // Someone typing: full rate, however small the changes.
        for _ in 0..10 {
            assert_eq!(t.pace(true, 50_000, frame), (frame, false));
            t.encoded(300, false, false);
        }
        // Hands off for a moment: ~12 fps.
        assert_eq!(t.pace(true, 400_000, frame).0, TRICKLE_INTERVAL_US);
        // Sharpening and keyframes say nothing about the change.
        t.encoded(90_000, true, false);
        t.encoded(90_000, false, true);
        assert_eq!(t.pace(true, 500_000, frame).0, TRICKLE_INTERVAL_US);
        // A key press: full rate at once, and the next picture goes now.
        assert_eq!(t.pace(true, 1_000, frame), (frame, true));
        assert_eq!(t.pace(true, 2_000, frame), (frame, false));
        // A big change (a video, a page) with nobody at the controls: full rate.
        assert_eq!(t.pace(true, 600_000, frame).0, TRICKLE_INTERVAL_US);
        t.encoded(40_000, false, false);
        assert_eq!(t.pace(true, 700_000, frame), (frame, true));
        // Small again for three frames: trickling again.
        for _ in 0..3 {
            t.encoded(300, false, false);
        }
        assert_eq!(t.pace(true, 800_000, frame).0, TRICKLE_INTERVAL_US);
        // Hands off for longer: ~5 fps.
        assert_eq!(t.pace(true, 2_500_000, frame).0, TRICKLE_DEEP_INTERVAL_US);
        // Game mode never trickles.
        assert_eq!(t.pace(false, 800_000, 8_333).0, 8_333);
    }

    #[test]
    fn sharpening_scales_with_the_change() {
        assert_eq!(sharpen_frames(200, 60), 2, "a caret blink");
        assert_eq!(sharpen_frames(8 * 1024, 60), 8);
        assert_eq!(sharpen_frames(500_000, 60), 60, "a new page: a second's frames");
        assert_eq!(sharpen_frames(500_000, 1), 2);
    }

    #[test]
    fn game_mode_sharpens_only_short_of_bits() {
        let px = 2560 * 1440;
        assert!(sharpens(true, false, 50_000_000, px, 60), "office: always");
        assert!(sharpens(false, true, 5_000_000, px, 60), "1440p60 at 5 Mbps");
        assert!(!sharpens(false, true, 20_000_000, px, 60), "1440p60 at 20 Mbps: sharp already");
        assert!(sharpens(false, true, 1_000_000, px, 20), "1 Mbps at 20 fps");
        assert!(!sharpens(false, false, 1_000_000, px, 20), "switched off");
    }

    /// Holds the GPU's clocks up and lets them go (as administrator; told no
    /// otherwise). `cargo test -p rdp-client --bin rdpio gpu_clocks -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn gpu_clocks_are_held_and_let_go() {
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();
        println!("before: {:?}", gpu_clocks());
        let held = GpuClockFloor::hold(false);
        std::thread::sleep(Duration::from_millis(500));
        println!("held: {}; clocks now {:?}", held.is_some(), gpu_clocks());
        drop(held);
        let held = GpuClockFloor::hold(true);
        std::thread::sleep(Duration::from_millis(500));
        println!("held high: {}; clocks now {:?}", held.is_some(), gpu_clocks());
        drop(held);
        std::thread::sleep(Duration::from_millis(1500));
        println!("let go: {:?}", gpu_clocks());
    }

    #[test]
    fn the_clock_floor_is_higher_on_mains_and_never_over_the_top() {
        let floor = GpuClockFloor::floor_mhz;
        assert_eq!(floor(None, false, 3105), 1500, "the usual floor");
        assert_eq!(floor(None, true, 3105), 2328, "three quarters of an RTX 4080 SUPER's 3105");
        assert_eq!(floor(None, true, 3600), 2400, "at most 2400");
        assert_eq!(floor(None, true, 1800), 1500, "never under the usual one");
        assert_eq!(floor(None, false, 1200), 1200, "never over the top clock");
        assert_eq!(floor(Some(1800), true, 3105), 1800, "RDPIO_GPU_CLOCK_FLOOR wins");
        assert_eq!(floor(Some(9000), false, 3105), 3105);
    }

    /// A driver frame stamped with a vsync still ahead leaves with the time
    /// it was seen; one presented before it was seen, with its present time.
    #[test]
    fn a_frame_leaves_with_when_it_was_there() {
        let ahead = Captured::Later { present_us: 10_000, seen_us: 4_000 };
        assert_eq!((ahead.present_us(), ahead.stamp_us()), (10_000, 4_000));
        let past = Captured::Later { present_us: 3_000, seen_us: 4_000 };
        assert_eq!((past.present_us(), past.stamp_us()), (3_000, 3_000));
    }

    /// A perf line covers frames since a pause ended or the pipeline was
    /// rebuilt; the rebuilds and the time paused still show on it.
    #[test]
    fn a_perf_line_starts_after_a_pause_or_rebuild() {
        let mut p = PerfWindow::new();
        (p.frames, p.bytes, p.acquire_us, p.settles) = (30, 1000, 170_000, 2);
        p.paused(Duration::from_secs(40));
        assert_eq!((p.frames, p.bytes, p.acquire_us), (0, 0, 0));
        assert_eq!((p.paused_ms, p.settles), (40_000, 2));
        p.frames = 5;
        p.rebuilt();
        assert_eq!((p.frames, p.rebuilds, p.paused_ms), (0, 1, 40_000));
        p.written();
        assert_eq!((p.frames, p.rebuilds, p.paused_ms, p.settles), (0, 0, 0, 0));
    }

    /// Set-up beside the stream's start is taken when ready, and one the
    /// stream never took (it ended first) is waited for and dropped before
    /// the stream returns: what it set up is put back on every way out.
    #[test]
    fn set_up_beside_is_put_back_on_every_way_out() {
        struct Restores(Arc<AtomicU32>);
        impl Drop for Restores {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let restored = Arc::new(AtomicU32::new(0));
        let r = restored.clone();
        let taken = Beside::start("test-beside", move || Restores(r)).take();
        assert!(taken.is_some());
        drop(taken);
        assert_eq!(restored.load(Ordering::SeqCst), 1);
        let r = restored.clone();
        let untaken = Beside::start("test-beside", move || {
            std::thread::sleep(Duration::from_millis(50));
            Restores(r)
        });
        drop(untaken);
        assert_eq!(restored.load(Ordering::SeqCst), 2, "dropped untaken: waited for and put back");
        let panicked = Beside::<Restores>::start("test-beside", || panic!("set-up failed")).take();
        assert!(panicked.is_none());
    }

    /// A window smaller than the client's screen fits the stream to it too;
    /// a bigger one changes nothing; `--hyper-size` always wins.
    #[test]
    fn the_stream_fits_the_clients_window() {
        let opts = HostOptions { port: 0, max_fps: None, max_mbps: 80, stream_size: None, fit_to: Some((2256, 1504)), office: false, fast_text: false, keep_monitors: true };
        let fit = |view| viewed(&opts, view).fit_to.and_then(|s| fit_within((2560, 1440), s));
        assert_eq!(fit(None), Some((2256, 1268)), "the screen alone");
        assert_eq!(fit(Some((1200, 800))), Some((1200, 674)), "a tab");
        assert_eq!(fit(Some((3840, 2160))), fit(None), "a window past the screen");
        let handoff = HostOptions { fit_to: None, ..opts.clone() };
        assert_eq!(viewed(&handoff, Some((1280, 720))).fit_to, Some((1280, 720)));
        let sized = HostOptions { stream_size: Some((1280, 720)), ..opts };
        assert_eq!(viewed(&sized, Some((640, 400))).stream_size, Some((1280, 720)));
    }

    #[test]
    fn only_a_client_that_asks_is_scaled() {
        let opts = HostOptions { port: 0, max_fps: None, max_mbps: 80, stream_size: None, fit_to: None, office: false, fast_text: false, keep_monitors: true };
        let mut want = rdp_hyper::auth::Want {
            codecs: vec!["h264".into()],
            width: 1920,
            height: 1080,
            refresh_hz: 60,
            monitors: 1,
            fit: false,
            office: false,
            fast_text: false,
            cookie: None,
            scale: 0,
            ..Default::default()
        };
        assert_eq!(client_stream_size(&opts, (2560, 1440), &want), None);
        want.fit = true;
        assert_eq!(client_stream_size(&opts, (2560, 1440), &want), Some((1920, 1080)));
        // The host's own setting wins.
        let sized = HostOptions { stream_size: Some((1280, 720)), ..opts };
        assert_eq!(client_stream_size(&sized, (2560, 1440), &want), Some((1280, 720)));
    }

    #[test]
    fn failures_in_a_row_back_off_then_give_up() {
        let t0 = Instant::now();
        let s = |n: u64| t0 + Duration::from_secs(n);
        let mut r = Rebuilds::default();
        // Slow failures (one every 16 s, as in a GPU stall) still add up.
        assert_eq!(r.failed(s(0)), Rebuild::Now);
        assert_eq!(r.failed(s(16)), Rebuild::Now);
        assert_eq!(r.failed(s(32)), Rebuild::After(Duration::from_secs(1)));
        assert_eq!(r.failed(s(48)), Rebuild::After(Duration::from_secs(2)));
        // A minute into the run: over.
        assert_eq!(r.failed(s(64)), Rebuild::GiveUp);
        // Quick ones: the sixth in a row ends it.
        let mut r = Rebuilds::default();
        let plan: Vec<_> = (0..6).map(|i| r.failed(s(i))).collect();
        assert_eq!(
            plan,
            [
                Rebuild::Now,
                Rebuild::Now,
                Rebuild::After(Duration::from_secs(1)),
                Rebuild::After(Duration::from_secs(2)),
                Rebuild::After(Duration::from_secs(4)),
                Rebuild::GiveUp
            ]
        );
        // A frame sent between failures starts the count over.
        let mut r = Rebuilds::default();
        for i in 0..20 {
            assert_eq!(r.failed(s(i * 30)), Rebuild::Now);
            assert_eq!(r.failed(s(i * 30 + 1)), Rebuild::Now);
            r.delivered();
        }
    }

    #[test]
    fn a_stream_that_keeps_breaking_ends_the_session() {
        let t0 = Instant::now();
        let s = |n: u64| t0 + Duration::from_secs(n);
        let mut b = Breaks::default();
        assert!(b.note(s(0)));
        assert!(b.note(s(30)));
        // The third within two minutes.
        assert!(!b.note(s(60)));
        // Spread out, they don't add up.
        let mut b = Breaks::default();
        for i in 0..10 {
            assert!(b.note(s(i * 70)));
        }
    }
}
