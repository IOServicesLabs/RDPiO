//! Minimal Win32 window for M0.
//!
//! Registers a class, creates the HWND, and drives a non-blocking message pump
//! so the render loop can present every iteration. Window state (pending resize
//! and the quit flag) is shared through atomics — sufficient for the single
//! top-level window we own at M0; a per-window state pointer in `GWLP_USERDATA`
//! comes when we support multiple monitors.

use core::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

use windows::core::{w, BOOL, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, DeleteObject, EnumDisplayMonitors, GetMonitorInfoW,
    MonitorFromWindow, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, HBRUSH, HDC, HGDIOBJ, HMONITOR,
    MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
// `MONITORINFOF_PRIMARY` lives under WindowsAndMessaging (glob-imported below).
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, GetFocus, GetKeyState, SetFocus, VK_CAPITAL, VK_CONTROL, VK_MENU, VK_NUMLOCK,
    VK_SCROLL, VK_SHIFT,
};
use windows::Win32::UI::Input::{
    GetRawInputData, RegisterRawInputDevices, HRAWINPUT, MOUSE_MOVE_ABSOLUTE, RAWINPUT,
    RAWINPUTDEVICE, RAWINPUTDEVICE_FLAGS, RAWINPUTHEADER, RID_INPUT, RIM_TYPEMOUSE,
};
use windows::Win32::UI::Input::Touch::{
    CloseTouchInputHandle, GetTouchInputInfo, RegisterTouchWindow, HTOUCHINPUT, TOUCHINPUT,
    TOUCHEVENTF_DOWN, TOUCHEVENTF_MOVE, TOUCHEVENTF_PEN, TOUCHEVENTF_UP,
};
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, OpenClipboard, RemoveClipboardFormatListener,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::WindowsAndMessaging::*;

/// Auto-reset event the session worker signals when it queues a frame, so the
/// UI thread can wait for work instead of polling on a timer. `0` until
/// [`init_wake_event`] runs. See [`Window::wait_for_work`].
static WAKE_EVENT: AtomicIsize = AtomicIsize::new(0);

/// Windows made from now on show without taking the focus (the selftest's
/// motion source, while someone works at the PC).
pub static SHOW_INACTIVE: AtomicBool = AtomicBool::new(false);

/// Create the frame-ready event. Idempotent; called once at startup before the
/// session worker starts.
pub fn init_wake_event() {
    if WAKE_EVENT.load(Ordering::Acquire) != 0 {
        return;
    }
    unsafe {
        // Auto-reset, initially unsignalled: each wait consumes one signal.
        match windows::Win32::System::Threading::CreateEventW(None, false, false, None) {
            Ok(h) => {
                WAKE_EVENT.store(h.0 as isize, Ordering::Release);
            }
            Err(e) => tracing::warn!(error = %e, "no frame-wake event; UI will poll instead"),
        }
    }
}

/// Wake the UI thread — called by the session worker after queueing a frame.
/// Cheap (a single `SetEvent`) and safe to call from any thread.
pub fn signal_frame() {
    let handle = WAKE_EVENT.load(Ordering::Acquire);
    if handle != 0 {
        unsafe {
            let _ = windows::Win32::System::Threading::SetEvent(HANDLE(handle as *mut c_void));
        }
    }
}

/// Packed `width << 16 | height` of a pending resize, or 0 if none.
static PENDING_RESIZE: AtomicU32 = AtomicU32::new(0);
/// Set when a `WM_QUIT` is observed.
static QUIT: AtomicBool = AtomicBool::new(false);
/// Set when the machine resumes from sleep (`WM_POWERBROADCAST`).
static RESUMED: AtomicBool = AtomicBool::new(false);

/// Whether the machine resumed from sleep since the last call (clears the flag).
pub fn take_resumed() -> bool {
    RESUMED.swap(false, Ordering::SeqCst)
}
/// This PC's screen is off (the display timed out, the lid closed) — from
/// `GUID_CONSOLE_DISPLAY_STATE`. Dimmed still counts as on.
static DISPLAY_OFF: AtomicBool = AtomicBool::new(false);
/// Windows 11's Energy Saver is on — from `GUID_POWER_SAVING_STATUS`. The
/// stream's power holds go back early while it is (see `hyper_client`).
static ENERGY_SAVER: AtomicBool = AtomicBool::new(false);
/// This PC's session is locked (`WM_WTSSESSION_CHANGE`).
static SESSION_LOCKED: AtomicBool = AtomicBool::new(false);
/// Moves on whenever a display mode may have changed: `WM_DISPLAYCHANGE`, the
/// window crossing to another monitor (`WM_DPICHANGED`, a move), or the power
/// source switching (laptops change refresh rate with it).
static DISPLAY_EPOCH: AtomicU32 = AtomicU32::new(0);

/// See [`DISPLAY_EPOCH`]: compare with the last value seen.
pub fn display_epoch() -> u32 {
    DISPLAY_EPOCH.load(Ordering::Relaxed)
}

/// `GUID_CONSOLE_DISPLAY_STATE` (the SystemServices feature isn't built in).
const CONSOLE_DISPLAY_STATE: windows::core::GUID =
    windows::core::GUID::from_u128(0x6fe69556_704a_47a0_8f24_c28d936fda47);

/// `GUID_POWER_SAVING_STATUS` (ditto).
const POWER_SAVING_STATUS: windows::core::GUID =
    windows::core::GUID::from_u128(0xe00958c0_c213_4e31_ad0e_49e6e25cfff3);

/// Windows 11's Energy Saver is on (see [`ENERGY_SAVER`]).
pub fn energy_saver() -> bool {
    ENERGY_SAVER.load(Ordering::Relaxed)
}
/// Input events captured in the window procedure, drained by the UI loop.
static INPUT_QUEUE: Mutex<Vec<RawInput>> = Mutex::new(Vec::new());
/// The current server cursor (HCURSOR as isize; 0 = none → default arrow). The
/// window procedure reads this on `WM_SETCURSOR` so Windows doesn't reset the
/// cursor on every mouse move. A single top-level window → process-global is OK.
static CURSOR_HANDLE: AtomicIsize = AtomicIsize::new(0);
/// Set when the server asked to hide the cursor (`SYSPTR_NULL`).
static CURSOR_HIDDEN: AtomicBool = AtomicBool::new(false);
/// Mouse-capture ("game") mode, toggled with Ctrl+Shift+M: the cursor is
/// confined to the window (ClipCursor), and — when the server supports
/// TS_RELPOINTER_EVENT — motion is sent as raw relative deltas with the local
/// cursor hidden and recentred, so FPS aiming never pins at a window edge.
static CAPTURE: AtomicBool = AtomicBool::new(false);
/// The Hyper stats overlay, toggled with Ctrl+Shift+S.
static STATS: AtomicBool = AtomicBool::new(false);
/// In a Hyper session (see [`SystemKeysFollowCapture`]): the reserved system
/// keys (Win, Alt+Tab, Alt/Ctrl+Esc) go to the host unless Ctrl+Shift+K gave
/// them to this PC, or the mouse is locked in.
static SYSTEM_KEYS_NEED_CAPTURE: AtomicBool = AtomicBool::new(false);
/// Hyper: Ctrl+Shift+K gave the reserved system keys to this PC.
static SYSTEM_KEYS_LOCAL: AtomicBool = AtomicBool::new(false);
/// The window property marking a window that is topmost while its app is
/// active (see `WM_ACTIVATEAPP`): the borderless ones.
const TOPMOST_PROP: PCWSTR = w!("rdpio.topmost");

/// While alive (a Hyper session), the reserved system keys reach the host
/// while the stream's window is in front, unless Ctrl+Shift+K gives them back
/// to this PC (or the mouse is locked in, which takes them regardless).
/// Ctrl+Alt+Del and Ctrl+Shift+Q always stay here, so a fullscreen stream has
/// a way out.
pub struct SystemKeysFollowCapture(bool);

impl SystemKeysFollowCapture {
    pub fn on() -> Self {
        Self(SYSTEM_KEYS_NEED_CAPTURE.swap(true, Ordering::SeqCst))
    }
}

impl Drop for SystemKeysFollowCapture {
    fn drop(&mut self) {
        SYSTEM_KEYS_NEED_CAPTURE.store(self.0, Ordering::SeqCst);
    }
}

/// Where a finger on this PC's touch screen goes. Windows hands each finger
/// over twice: as `WM_TOUCH`, and the first finger again as mouse messages
/// (even when `WM_TOUCH` is handled). Whichever way reaches the remote side
/// as touch, the mouse copy must not follow it.
///
/// - [`TOUCH_VIA_RDP`] (no Hyper stream): the RDP session decides, by whether
///   its touch channel is live (`session::rdpei_active`).
/// - [`TOUCH_VIA_HYPER`]: a Hyper stream sends fingers as touch; their mouse
///   copies are dropped.
/// - [`TOUCH_AS_MOUSE`]: a Hyper stream whose host takes no touch (or the
///   `touch` switch is off): the mouse copy is all there is, and is kept.
///
/// A Hyper stream owns the choice while it runs: the RDP session's flag is
/// stale once the session has handed over.
static TOUCH_ROUTE: AtomicU8 = AtomicU8::new(TOUCH_VIA_RDP);
const TOUCH_VIA_RDP: u8 = 0;
const TOUCH_VIA_HYPER: u8 = 1;
const TOUCH_AS_MOUSE: u8 = 2;

/// While alive (a Hyper stream), fingers go the stream's way (see
/// [`TOUCH_ROUTE`]): as Windows touch when `as_touch`, else as the mouse
/// Windows makes of them.
pub struct HyperTouchRoute(u8);

impl HyperTouchRoute {
    pub fn on(as_touch: bool) -> Self {
        Self(TOUCH_ROUTE.swap(if as_touch { TOUCH_VIA_HYPER } else { TOUCH_AS_MOUSE }, Ordering::SeqCst))
    }
}

impl Drop for HyperTouchRoute {
    fn drop(&mut self) {
        TOUCH_ROUTE.store(self.0, Ordering::SeqCst);
    }
}

/// A Win key-down went to the remote side: its key-up goes there too.
static WIN_REMOTE: AtomicBool = AtomicBool::new(false);
/// The virtual key of a hotkey consumed on its key-down, whose key-up is
/// consumed too (0 = none).
static SWALLOW_UP: AtomicIsize = AtomicIsize::new(0);
/// Where the window was before Ctrl+Shift+F made it fullscreen (`None`: it
/// started fullscreen).
static WINDOWED_RECT: Mutex<Option<RECT>> = Mutex::new(None);

/// Ctrl+Shift+F: borderless fullscreen on the window's monitor, or a normal
/// window again — where it was, or three quarters of the monitor, centred.
/// The picture follows through `WM_SIZE` (a Hyper host fits the stream to
/// the window). Not in a Workspace tab, whose size is the tab's.
unsafe fn toggle_fullscreen(hwnd: HWND) {
    if EMBEDDED.load(Ordering::Relaxed) {
        return;
    }
    let mut info = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
    if !GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut info).as_bool() {
        return;
    }
    let flags = SWP_FRAMECHANGED | SWP_SHOWWINDOW;
    if (GetWindowLongPtrW(hwnd, GWL_STYLE) as u32) & WS_POPUP.0 != 0 {
        let r = WINDOWED_RECT.lock().unwrap().take().unwrap_or_else(|| {
            let work = info.rcWork;
            let (w, h) = ((work.right - work.left) * 3 / 4, (work.bottom - work.top) * 3 / 4);
            let (x, y) = (work.left + (work.right - work.left - w) / 2, work.top + (work.bottom - work.top - h) / 2);
            RECT { left: x, top: y, right: x + w, bottom: y + h }
        });
        let _ = RemovePropW(hwnd, TOPMOST_PROP);
        SetWindowLongPtrW(hwnd, GWL_STYLE, (WS_OVERLAPPEDWINDOW | WS_VISIBLE).0 as isize);
        let _ = SetWindowPos(hwnd, Some(HWND_NOTOPMOST), r.left, r.top, r.right - r.left, r.bottom - r.top, flags);
        tracing::info!("windowed (Ctrl+Shift+F)");
    } else {
        // (A maximized window comes back as it was before it was maximized.)
        if IsZoomed(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let mut r = RECT::default();
        if !IsIconic(hwnd).as_bool() && GetWindowRect(hwnd, &mut r).is_ok() {
            *WINDOWED_RECT.lock().unwrap() = Some(r);
        }
        let m = info.rcMonitor;
        SetWindowLongPtrW(hwnd, GWL_STYLE, (WS_POPUP | WS_VISIBLE).0 as isize);
        // Topmost, as a borderless window is (see WM_ACTIVATEAPP).
        let _ = SetPropW(hwnd, TOPMOST_PROP, Some(HANDLE(1 as *mut c_void)));
        let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), m.left, m.top, m.right - m.left, m.bottom - m.top, flags);
        tracing::info!("fullscreen (Ctrl+Shift+F)");
    }
}

/// Whether the reserved system keys go to the remote side right now.
fn system_keys_remote() -> bool {
    !SYSTEM_KEYS_NEED_CAPTURE.load(Ordering::SeqCst) || CAPTURE.load(Ordering::SeqCst) || !SYSTEM_KEYS_LOCAL.load(Ordering::SeqCst)
}

/// Hyper: start with the reserved system keys on this PC (`--hyper-local-keys`;
/// Ctrl+Shift+K switches).
pub fn set_system_keys_local(local: bool) {
    SYSTEM_KEYS_LOCAL.store(local, Ordering::SeqCst);
}

/// Hyper: whether Win, Alt+Tab and the like go to the host right now.
pub fn system_keys_to_host() -> bool {
    system_keys_remote()
}

/// Whether a Hyper stream (or its reconnect) has the window now.
pub fn in_hyper() -> bool {
    SYSTEM_KEYS_NEED_CAPTURE.load(Ordering::SeqCst)
}

/// Whether the stats overlay is on (Ctrl+Shift+S).
pub fn stats_overlay() -> bool {
    STATS.load(Ordering::Relaxed)
}

/// Ctrl+Shift+S's switch, for the connection bar's Stats button.
pub fn toggle_stats() {
    STATS.fetch_xor(true, Ordering::Relaxed);
    signal_frame();
}

/// Whether this process's window lives in a Workspace tab of the launcher.
pub fn embedded() -> bool {
    EMBEDDED.load(Ordering::Relaxed)
}

/// Ctrl+Shift+F's switch for `hwnd` (a session window of this process), for
/// the connection bar's Window button.
pub fn toggle_fullscreen_of(hwnd: isize) {
    unsafe {
        toggle_fullscreen(HWND(hwnd as *mut c_void));
    }
    signal_frame();
}

/// The connection's name, put before every session window's title (see
/// [`set_session_name`]).
static SESSION_NAME: OnceLock<String> = OnceLock::new();

/// Name this process's session windows after the connection ("Office PC"):
/// the taskbar and Alt+Tab then tell two sessions apart. Once, before the
/// first window.
pub fn set_session_name(name: &str) {
    let name = name.trim();
    if !name.is_empty() {
        let _ = SESSION_NAME.set(name.to_string());
    }
}

/// `title` with the connection's name before it.
fn titled(title: &str) -> String {
    match SESSION_NAME.get() {
        Some(name) => format!("{name} — {title}"),
        None => title.to_string(),
    }
}

/// Whether Ctrl and Alt are both held right now. main.rs maps
/// Ctrl+Alt+End to Ctrl+Alt+Del on the host (as mstsc does); the live
/// key state is checked because the End key event arrives alone.
pub fn ctrl_alt_held() -> bool {
    unsafe {
        (GetAsyncKeyState(VK_CONTROL.0 as i32) as u16 & 0x8000) != 0
            && (GetAsyncKeyState(VK_MENU.0 as i32) as u16 & 0x8000) != 0
    }
}

/// Hyper office mode (crisp text), toggled with Ctrl+Shift+O.
static OFFICE: AtomicBool = AtomicBool::new(false);

/// Whether Hyper office mode is on (Ctrl+Shift+O).
pub fn office_mode() -> bool {
    OFFICE.load(Ordering::Relaxed)
}

/// Start in office mode (`--hyper-office`) or not.
pub fn set_office_mode(on: bool) {
    OFFICE.store(on, Ordering::Relaxed);
}

/// Pending Ctrl+Shift+R presses (live resolution scale cycle: 100% → 75% → 50%).
static SCALE_CYCLE: AtomicU32 = AtomicU32::new(0);

/// Number of Ctrl+Shift+R presses since the last call (clears the counter).
pub fn take_scale_cycle() -> u32 {
    SCALE_CYCLE.swap(0, Ordering::Relaxed)
}

/// Pending Ctrl+Alt+Shift+S presses (live Windows DPI display scale cycle on
/// RDP / W365: 100% → 125% → 150% → 175% → 200% → 100%).
static DISPLAY_SCALE_CYCLE: AtomicU32 = AtomicU32::new(0);

/// Number of Ctrl+Alt+Shift+S presses since the last call (clears the counter).
pub fn take_display_scale_cycle() -> u32 {
    DISPLAY_SCALE_CYCLE.swap(0, Ordering::Relaxed)
}

/// Windows display scale (%) of the monitor currently holding the pointer
/// (falling back to the primary monitor; 100% if unavailable).
pub fn cursor_monitor_scale_percent() -> u32 {
    use windows::Win32::Foundation::POINT;
    use windows::Win32::Graphics::Gdi::{MonitorFromPoint, MONITOR_DEFAULTTOPRIMARY};
    use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
    use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;
    let mut pt = POINT::default();
    let _ = unsafe { GetCursorPos(&mut pt) };
    let mon = unsafe { MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY) };
    let (mut dx, mut dy) = (0u32, 0u32);
    if unsafe { GetDpiForMonitor(mon, MDT_EFFECTIVE_DPI, &mut dx, &mut dy) }.is_ok() && dx >= 96 {
        return ((dx * 100 + 48) / 96).clamp(100, 500);
    }
    100
}

/// Windows display scale (%) for an open window's current monitor.
pub fn hwnd_scale_percent(hwnd: HWND) -> u32 {
    let dpi = unsafe { windows::Win32::UI::HiDpi::GetDpiForWindow(hwnd) };
    if dpi >= 96 {
        ((dpi * 100 + 48) / 96).clamp(100, 500)
    } else {
        100
    }
}
/// Dedicated message-only (`HWND_MESSAGE`) window on the UI thread that owns
/// the `AddClipboardFormatListener` subscription and delayed-render clipboard
/// callbacks (`WM_CLIPBOARDUPDATE`, `WM_RENDERFORMAT`, `WM_DESTROYCLIPBOARD`).
///
/// Keeping clipboard listening on a message-only window instead of the visible
/// session `HWND` guarantees:
/// 1. Workspace tabs (`WS_CHILD` under the launcher process, hidden via
///    `SW_HIDE` or reparented on pop-out) never lose clipboard updates.
/// 2. `--per-monitor` mode (multiple `Window`s in one process) registers only
///    ONE clipboard listener instead of firing duplicate notifications.
static CLIP_HWND: AtomicIsize = AtomicIsize::new(0);

unsafe fn ensure_clipboard_window(hinstance: HINSTANCE) {
    if CLIP_HWND.load(Ordering::Acquire) != 0 {
        return;
    }
    let class_name = w!("rdpioClipboard");
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(clip_wndproc),
        hInstance: hinstance,
        lpszClassName: class_name,
        ..Default::default()
    };
    let _ = RegisterClassExW(&wc);
    match CreateWindowExW(
        WINDOW_EX_STYLE(0),
        class_name,
        w!(""),
        WINDOW_STYLE(0),
        0,
        0,
        0,
        0,
        Some(HWND_MESSAGE),
        None,
        Some(hinstance),
        None,
    ) {
        Ok(hwnd) => {
            if let Err(e) = AddClipboardFormatListener(hwnd) {
                tracing::warn!(error = %e, "AddClipboardFormatListener failed on message window");
            }
            CLIP_HWND.store(hwnd.0 as isize, Ordering::Release);
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed to create clipboard message window");
        }
    }
}

unsafe fn teardown_clipboard_window() {
    let raw = CLIP_HWND.swap(0, Ordering::AcqRel);
    if raw != 0 {
        let hwnd = HWND(raw as *mut c_void);
        let _ = RemoveClipboardFormatListener(hwnd);
        let _ = DestroyWindow(hwnd);
    }
}

unsafe extern "system" fn clip_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLIPBOARDUPDATE => {
            crate::session::clipboard_changed();
            LRESULT(0)
        }
        WM_RENDERFORMAT | WM_RENDERALLFORMATS => {
            let format = wparam.0 as u32;
            if msg == WM_RENDERALLFORMATS || format == crate::clipboard::CF_HDROP {
                let paths = crate::session::request_clipboard_files(
                    std::time::Duration::from_secs(180),
                );
                if !paths.is_empty() {
                    if msg == WM_RENDERALLFORMATS {
                        if OpenClipboard(Some(hwnd)).is_ok() {
                            crate::clipboard::render_hdrop(&paths);
                            let _ = CloseClipboard();
                        }
                    } else {
                        crate::clipboard::render_hdrop(&paths);
                    }
                }
            }
            LRESULT(0)
        }
        WM_DESTROYCLIPBOARD => {
            crate::session::clipboard_files_discarded();
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Raw-input mouse registration is process-wide and done once.
static RAW_REGISTERED: AtomicBool = AtomicBool::new(false);

/// The rdpio app icons (resource id 1 — the icon group `build.rs` embeds from
/// `res/rdpio.rc`), loaded once per process: `big` = taskbar button icon,
/// `small` = title-bar icon. Both are referenced by the registered window
/// class for the whole process lifetime, so the handles are intentionally never
/// destroyed (a deliberate, tiny process-lifetime allocation — one 32×32 and
/// one 16×16 icon).
///
/// `HICON` is `pub struct HICON(pub *mut c_void)` — a raw pointer, which is
/// neither `Send` nor `Sync`, so it cannot live directly in a `static`. The
/// handles here are immutable, process-lifetime GDI objects that are never
/// freed while any reference exists and are only ever handed back to GDI on the
/// GUI thread, so propagating `Send + Sync` through this plain-data wrapper is
/// sound.
#[derive(Clone, Copy)]
struct AppIcons {
    big: HICON,
    small: HICON,
}

// Soundness: `AppIcons` only contains `HICON`s that (a) are created once and
// never destroyed for the process lifetime, (b) are immutable after
// initialization, and (c) are only consumed by GDI functions that have no
// thread affinity requirement. The `OnceLock` guarantee (write-once, then
// read-only) therefore makes sharing references across threads safe.
unsafe impl Send for AppIcons {}
unsafe impl Sync for AppIcons {}

static APP_ICONS: OnceLock<AppIcons> = OnceLock::new();

/// Load `rdpio.ico` from the module instance. `MAKEINTRESOURCEW(1)` is simply
/// the pointer value `1` — the icon-group resource id declared in
/// `res/rdpio.rc`. `LR_DEFAULTSIZE` picks the icon's default size (32×32) for
/// the taskbar icon; the title-bar icon is loaded at exactly 16×16 so the small
/// frame from the .ico is used as-is. Any failure degrades gracefully to the
/// system default icon (null handles).
fn app_icons(hinstance: HINSTANCE) -> AppIcons {
    *APP_ICONS.get_or_init(|| unsafe {
        let res_id = PCWSTR(1 as *const u16); // MAKEINTRESOURCEW(1)
        let big = match LoadImageW(Some(hinstance), res_id, IMAGE_ICON, 0, 0, LR_DEFAULTSIZE) {
            Ok(h) => HICON(h.0),
            Err(e) => {
                tracing::warn!(error = %e, "LoadImageW(app icon, big) failed; using default icon");
                HICON::default()
            }
        };
        let small = match LoadImageW(Some(hinstance), res_id, IMAGE_ICON, 16, 16, IMAGE_FLAGS(0)) {
            Ok(h) => HICON(h.0),
            Err(e) => {
                tracing::warn!(error = %e, "LoadImageW(app icon, small) failed; using default icon");
                HICON::default()
            }
        };
        AppIcons { big, small }
    })
}

/// A raw, platform-decoded input event. The UI loop maps these to RDP input
/// PDUs (scaling mouse coordinates from client pixels to the desktop).
#[derive(Debug, Clone, Copy)]
pub enum RawInput {
    /// A key transition, identified by its hardware scancode (`extended` = the
    /// E0 prefix for nav/arrow/right-modifier keys).
    Key {
        scancode: u16,
        extended: bool,
        down: bool,
    },
    /// Absolute pointer move in window client pixels.
    MouseMove { x: i32, y: i32 },
    /// Relative pointer motion in raw device counts (capture mode only; the
    /// server must support TS_RELPOINTER_EVENT).
    MouseRel { dx: i32, dy: i32 },
    /// A mouse button transition (0 = left, 1 = right, 2 = middle).
    MouseButton {
        button: u8,
        x: i32,
        y: i32,
        down: bool,
    },
    /// An extended ("side") mouse button transition (0 = XBUTTON1/back,
    /// 1 = XBUTTON2/forward) — common on gaming mice.
    XButton {
        button: u8,
        x: i32,
        y: i32,
        down: bool,
    },
    /// Vertical wheel notch; `delta` is WHEEL_DELTA units (positive = up/away).
    MouseWheel { delta: i16 },
    /// Horizontal (tilt) wheel notch; `delta` is WHEEL_DELTA units
    /// (positive = right).
    MouseHWheel { delta: i16 },
    /// A Unicode character transition (IME-composed text with no scancode). Sent
    /// as a down/up pair so the server registers a keypress.
    Char { code: u16, down: bool },
    /// Synchronize the server's toggle-key (Caps/Num/Scroll Lock) state to the
    /// local keyboard, e.g. when the window regains focus. `toggle_flags` is a
    /// `TS_SYNC_*` mask.
    SyncLockKeys { toggle_flags: u32 },
    /// The window lost keyboard focus: anything held must be released (keys
    /// pressed now go to another window, so their key-ups never arrive here).
    FocusLost,
    /// A multi-touch contact in window client pixels and its contact id. The
    /// caller maps client coordinates to virtual-desktop coordinates and sends
    /// the frame over RDPEI.
    Touch {
        id: u32,
        x: i32,
        y: i32,
        /// `0` = down, `1` = up, `2` = move/update, matching the RDPEI contact
        /// state transitions.
        phase: u8,
    },
}

fn push_input(ev: RawInput) {
    if let Ok(mut q) = INPUT_QUEUE.lock() {
        // Bound the queue so a stalled UI loop can't grow it without limit.
        if q.len() < 4096 {
            q.push(ev);
        }
    }
}

/// Result of pumping the message queue once.
pub enum Frame {
    /// Keep running; apply `resize` (if any) before presenting.
    Continue { resize: Option<(u32, u32)> },
    /// The window is closing.
    Quit,
}

/// Mark the process Per-Monitor-V2 DPI aware so Win32 reports *true physical*
/// monitor geometry instead of coordinates virtualized to the primary monitor's
/// scale factor. Must run before any window creation or monitor enumeration.
///
/// Without this, a mixed-DPI / mixed-resolution multi-monitor layout is
/// misreported: `EnumDisplayMonitors` hands back scaled sizes/positions that
/// don't match the real pixels the DXGI swapchains present in, so the spanned
/// framebuffer slices (and the remote taskbar living at a monitor's bottom edge)
/// land off-screen. PER_MONITOR_AWARE_V2 also gives borderless windows the full
/// physical monitor rectangle, so they truly cover the local taskbar.
pub fn set_process_dpi_aware() {
    unsafe {
        // Best-effort: if the OS is too old for V2 the call fails harmlessly and
        // we keep the manifest/default awareness.
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

/// `HHOOK` of the installed low-level keyboard hook (0 = none). One per process.
static KEYBOARD_HOOK: AtomicIsize = AtomicIsize::new(0);

/// Install a `WH_KEYBOARD_LL` hook so the reserved system key combos Windows would
/// otherwise consume locally — the Win keys, Alt+Tab/Alt+Shift+Tab, Alt+Esc and
/// Ctrl+Esc — are forwarded to the remote session (and swallowed locally) while an
/// rdpio window is in the foreground. Installed in every mode (windowed and
/// borderless), and self-gated on our window being the foreground window, so
/// Alt+Tab reaches the session whenever the user is focused on it and returns to
/// the local OS as soon as they click another app. Idempotent. Call on the UI
/// (pumping) thread.
pub fn install_keyboard_hook() {
    if KEYBOARD_HOOK.load(Ordering::SeqCst) != 0 {
        return;
    }
    unsafe {
        let hmod = GetModuleHandleW(None).unwrap_or_default();
        match SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), Some(HINSTANCE(hmod.0)), 0) {
            Ok(h) => {
                KEYBOARD_HOOK.store(h.0 as isize, Ordering::SeqCst);
                tracing::info!("low-level keyboard hook installed (system keys → remote)");
            }
            Err(e) => {
                tracing::warn!(error = %e, "keyboard hook failed; Win/Alt+Tab stay local")
            }
        }
    }
}

/// True when the foreground window is one of ours (matches our window class), so
/// the hook only captures system keys while the user is actually in the session.
/// In a Workspace tab the foreground window is the launcher's (a tab is a
/// child window): there it counts while the launcher is in front and the
/// session itself has the keyboard. (The cross-process parent/child link
/// shares one input state, so `GetFocus` on this thread names the child.)
unsafe fn foreground_is_ours() -> bool {
    let fg = GetForegroundWindow();
    if is_ours(fg) {
        return true;
    }
    let tab = EMBEDDED_HWND.load(Ordering::Relaxed);
    if tab == 0 || fg.0.is_null() {
        return false;
    }
    let tab = HWND(tab as *mut c_void);
    GetAncestor(tab, GA_ROOT) == fg && GetFocus() == tab
}

/// Whether `hwnd` is one of this process's windows (our window class; another
/// rdpio's windows have it too).
unsafe fn is_ours(hwnd: HWND) -> bool {
    if hwnd.0.is_null() {
        return false;
    }
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, Some(&mut pid as *mut u32));
    if pid != std::process::id() {
        return false;
    }
    let mut buf = [0u16; 32];
    let n = GetClassNameW(hwnd, &mut buf);
    n > 0 && String::from_utf16_lossy(&buf[..n as usize]) == "rdpioWindowClass"
}

/// Low-level keyboard hook procedure: forward the reserved system combos to the
/// session and swallow them locally; everything else flows through untouched.
unsafe extern "system" fn ll_keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        let kb = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
        const VK_TAB: u32 = 0x09;
        const VK_ESCAPE: u32 = 0x1B;
        const VK_LWIN: u32 = 0x5B;
        const VK_RWIN: u32 = 0x5C;
        let down = matches!(wparam.0 as u32, WM_KEYDOWN | WM_SYSKEYDOWN);
        let win = matches!(kb.vkCode, VK_LWIN | VK_RWIN);
        let alt = kb.flags.0 & LLKHF_ALTDOWN.0 != 0;
        let ctrl = (GetAsyncKeyState(VK_CONTROL.0 as i32) as u16 & 0x8000) != 0;
        let reserved = win || (kb.vkCode == VK_TAB && alt) || (kb.vkCode == VK_ESCAPE && (alt || ctrl));
        // A Win key-up goes wherever its key-down went, whatever changed in
        // between (the lock toggled, the focus moved): else one side keeps it
        // held down.
        let remote = if win && !down {
            WIN_REMOTE.swap(false, Ordering::SeqCst)
        } else {
            reserved && system_keys_remote() && foreground_is_ours()
        };
        if reserved && remote {
            if win && down {
                WIN_REMOTE.store(true, Ordering::SeqCst);
            }
            push_input(RawInput::Key {
                scancode: kb.scanCode as u16,
                extended: kb.flags.0 & LLKHF_EXTENDED.0 != 0,
                down,
            });
            return LRESULT(1); // swallow locally; the remote acts on it
        }
    }
    CallNextHookEx(None, code, wparam, lparam)
}

/// A session window opened inside the launcher's Workspace tab tells the
/// launcher so: `wparam` = the window, `lparam` = this process.
pub const WM_RDPIO_EMBEDDED: u32 = WM_APP + 0x32;
/// The launcher asks a session window in a Workspace tab to become a window
/// of its own again ("Pop out").
pub const WM_RDPIO_POPOUT: u32 = WM_APP + 0x33;
/// This process's window lives inside the launcher (see [`embed_parent`]).
static EMBEDDED: AtomicBool = AtomicBool::new(false);
/// That window (0: none), for the keyboard hook (see [`foreground_is_ours`]).
static EMBEDDED_HWND: AtomicIsize = AtomicIsize::new(0);

/// The launcher window to open inside (a Workspace tab): `RDPIO_EMBED_PARENT`,
/// set by the launcher that started this session.
fn embed_parent() -> Option<HWND> {
    let raw: isize = std::env::var("RDPIO_EMBED_PARENT").ok()?.trim().parse().ok()?;
    let hwnd = HWND(raw as *mut c_void);
    unsafe { IsWindow(Some(hwnd)).as_bool() }.then_some(hwnd)
}

/// Someone is at this window (a key, a click, the focus): whatever said no one
/// can see it — a lock or screen-off notification that never got its "back"
/// (resumes from hibernation have lost them) — is out of date. Without this a
/// stale flag keeps the picture paused: a black window that never connects.
fn someone_is_here() {
    let locked = SESSION_LOCKED.swap(false, Ordering::Relaxed);
    let off = DISPLAY_OFF.swap(false, Ordering::Relaxed);
    if locked || off {
        tracing::info!(locked, screen_off = off, "input in a window marked unseen: showing the picture again");
        signal_frame();
    }
}

pub struct Window {
    hwnd: HWND,
}

impl Window {
    /// A visible, resizable top-level window of the requested client size
    /// (single-monitor / windowed mode). Position is left to the OS.
    pub fn new(title: &str, width: u32, height: u32) -> windows::core::Result<Self> {
        Self::create(
            title,
            WINDOW_EX_STYLE(0),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            width as i32,
            height as i32,
        )
    }

    /// A borderless window placed at `(x, y)` with exactly `width`×`height`
    /// pixels — used to span the virtual desktop across every physical monitor.
    /// `WS_POPUP` has no frame, so the client area equals the window rectangle
    /// and client pixels map 1:1 onto the spanned framebuffer.
    pub fn new_spanning(
        title: &str,
        x: i32,
        y: i32,
        width: u32,
        height: u32,
    ) -> windows::core::Result<Self> {
        // Topmost so the borderless surface covers the local always-on-top taskbar;
        // otherwise the remote desktop's own taskbar/Start is hidden behind it.
        Self::create(title, WS_EX_TOPMOST, WS_POPUP, x, y, width as i32, height as i32)
    }

    /// A borderless window for one physical monitor at screen position
    /// `(x, y)`, sized `width`×`height`. `offset` is this monitor's top-left
    /// within the shared remote-desktop framebuffer; it's stowed in the window's
    /// `GWLP_USERDATA` so the window procedure can translate mouse coordinates
    /// from this window's client space into absolute desktop space (so input is
    /// continuous across the per-monitor windows, and dragging spans the seam).
    pub fn new_monitor(
        title: &str,
        x: i32,
        y: i32,
        width: u32,
        height: u32,
        offset: (i32, i32),
    ) -> windows::core::Result<Self> {
        let win = Self::create(title, WS_EX_TOPMOST, WS_POPUP, x, y, width as i32, height as i32)?;
        unsafe {
            // Pack the non-negative framebuffer offset (each component < 2^31)
            // into the single isize GWLP_USERDATA slot: high 32 bits = x, low = y.
            let packed = (((offset.0 as i64) << 32) | (offset.1 as i64 & 0xffff_ffff)) as isize;
            SetWindowLongPtrW(win.hwnd, GWLP_USERDATA, packed);
        }
        Ok(win)
    }

    /// Register the window class (once per process) and create a visible window
    /// with the given style, position, and size.
    fn create(
        title: &str,
        ex_style: WINDOW_EX_STYLE,
        style: WINDOW_STYLE,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) -> windows::core::Result<Self> {
        unsafe {
            let module = GetModuleHandleW(None)?;
            let hinstance = HINSTANCE(module.0);
            let class_name = w!("rdpioWindowClass");
            let icons = app_icons(hinstance);

            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW | CS_OWNDC,
                lpfnWndProc: Some(wndproc),
                hInstance: hinstance,
                lpszClassName: class_name,
                hCursor: LoadCursorW(None, IDC_ARROW)?,
                hbrBackground: HBRUSH::default(),
                // rdpio.ico (embedded by build.rs as resource id 1): hIcon feeds
                // the taskbar button, hIconSm the title bar. Both are referenced
                // by the class for the process lifetime (never freed).
                hIcon: icons.big,
                hIconSm: icons.small,
                ..Default::default()
            };
            // Registering the same class twice fails; we only ever create one
            // window per process, so a non-zero atom (or first-call success) is
            // all we need. Ignore "class already exists" on the off chance.
            let _ = RegisterClassExW(&wc);

            let title_w: Vec<u16> = titled(title).encode_utf16().chain(std::iter::once(0)).collect();

            // A windowed session the launcher opened in a Workspace tab: a
            // child of the launcher's window, hidden until the launcher puts it
            // where the tab is.
            let parent = if style == WS_OVERLAPPEDWINDOW { embed_parent() } else { None };
            let (style, x, y) = match parent {
                Some(_) => (WS_CHILD | WS_CLIPSIBLINGS | WS_CLIPCHILDREN, 0, 0),
                None => (style, x, y),
            };
            EMBEDDED.store(parent.is_some(), Ordering::Relaxed);

            // windows 0.58 returns `Result<HWND>` (Err on failure); `?` propagates it.
            let hwnd = CreateWindowExW(
                ex_style,
                class_name,
                PCWSTR(title_w.as_ptr()),
                style,
                x,
                y,
                width,
                height,
                parent,
                None,
                Some(hinstance),
                None,
            )?;
            if ex_style.0 & WS_EX_TOPMOST.0 != 0 {
                let _ = SetPropW(hwnd, TOPMOST_PROP, Some(HANDLE(1 as *mut c_void)));
            }

            EMBEDDED_HWND.store(if parent.is_some() { hwnd.0 as isize } else { 0 }, Ordering::Relaxed);
            if let Some(p) = parent {
                tracing::info!("opening inside the launcher's Workspace");
                let _ = PostMessageW(Some(p), WM_RDPIO_EMBEDDED, WPARAM(hwnd.0 as usize), LPARAM(std::process::id() as isize));
            } else {
                // (The selftest's window shows without taking the focus.)
                let _ = ShowWindow(hwnd, if SHOW_INACTIVE.load(Ordering::Relaxed) { SW_SHOWNOACTIVATE } else { SW_SHOW });
            }
            // Register ONE dedicated message-only clipboard listener window on
            // the UI thread (pumped by `Window::pump` alongside this window),
            // immune to `WS_CHILD` Workspace-tab parenting/hiding and safe in
            // `--per-monitor` mode.
            ensure_clipboard_window(hinstance);
            // Register for WM_TOUCH so the client can forward multi-touch input.
            let _ = RegisterTouchWindow(hwnd, windows::Win32::UI::Input::Touch::REGISTER_TOUCH_WINDOW_FLAGS(0));
            // Screen on/off and lock/unlock: while no one can see the picture,
            // the session stops asking for one (see `output_hidden`). Both stay
            // registered for the window's life (and die with it).
            let _ = windows::Win32::System::Power::RegisterPowerSettingNotification(
                HANDLE(hwnd.0),
                &CONSOLE_DISPLAY_STATE,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            );
            // Energy Saver: the stream reads it to hand its power holds back
            // early on a dying battery.
            let _ = windows::Win32::System::Power::RegisterPowerSettingNotification(
                HANDLE(hwnd.0),
                &POWER_SAVING_STATUS,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            );
            let _ = windows::Win32::System::RemoteDesktop::WTSRegisterSessionNotification(
                hwnd,
                windows::Win32::System::RemoteDesktop::NOTIFY_FOR_THIS_SESSION,
            );
            Ok(Self { hwnd })
        }
    }

    /// The raw `HWND` value, for handing to the GPU backend.
    pub fn hwnd_raw(&self) -> isize {
        self.hwnd.0 as isize
    }

    /// Raw `HWND` of this process's dedicated clipboard window (for owning
    /// clipboard writes / delayed-render `CF_HDROP`), falling back to `hwnd`.
    pub fn clipboard_hwnd_raw(&self) -> isize {
        let clip = CLIP_HWND.load(Ordering::Acquire);
        if clip != 0 {
            clip
        } else {
            self.hwnd.0 as isize
        }
    }

    /// Windows display scale (%) of the monitor this window is currently on.
    pub fn scale_percent(&self) -> u32 {
        hwnd_scale_percent(self.hwnd)
    }

    /// The rectangle of the monitor the window is (mostly) on.
    pub fn monitor_rect(&self) -> Option<rdp_pdu::gcc::VirtualScreenRect> {
        monitor_rect_of(self.hwnd)
    }

    /// No one can see this window's picture: it's minimized, on another
    /// virtual desktop (cloaked), this PC's screen is off, or its session is
    /// locked. A session then stops the host sending pictures at all (RDP's
    /// Suppress Output, Hyper's pause) — nothing decoded, nothing presented,
    /// the radio idle — and asks for a fresh one when it's seen again.
    pub fn output_hidden(&self) -> bool {
        if DISPLAY_OFF.load(Ordering::Relaxed) || SESSION_LOCKED.load(Ordering::Relaxed) {
            return true;
        }
        unsafe {
            // (In a Workspace tab: a tab not in front is hidden, and the
            // launcher may be minimized or cloaked.)
            if !IsWindowVisible(self.hwnd).as_bool() {
                return true;
            }
            let root = GetAncestor(self.hwnd, GA_ROOT);
            let root = if root.0.is_null() { self.hwnd } else { root };
            if IsIconic(root).as_bool() {
                return true;
            }
            let mut cloaked = 0u32;
            windows::Win32::Graphics::Dwm::DwmGetWindowAttribute(
                root,
                windows::Win32::Graphics::Dwm::DWMWA_CLOAKED,
                &mut cloaked as *mut u32 as *mut c_void,
                std::mem::size_of::<u32>() as u32,
            )
            .is_ok()
                && cloaked != 0
        }
    }

    /// Every pixel of the picture is under other windows (visible, not
    /// minimized or on another desktop, not see-through): the stream showing
    /// behind a maximized browser, say. Layered and click-through windows
    /// (overlays, notifications) don't count as covering it, so a miss only
    /// keeps streaming. Walks the windows above this one: call it now and
    /// then, not every frame.
    pub fn covered(&self) -> bool {
        unsafe {
            let mut client = RECT::default();
            if GetClientRect(self.hwnd, &mut client).is_err() {
                return false;
            }
            let mut origin = windows::Win32::Foundation::POINT::default();
            let _ = windows::Win32::Graphics::Gdi::ClientToScreen(self.hwnd, &mut origin);
            let target = (origin.x, origin.y, origin.x + client.right, origin.y + client.bottom);
            let root = GetAncestor(self.hwnd, GA_ROOT);
            let mut above = Vec::new();
            let mut h = GetWindow(if root.0.is_null() { self.hwnd } else { root }, GW_HWNDPREV).unwrap_or_default();
            while !h.0.is_null() && above.len() < 512 {
                if covers(h) {
                    let mut r = RECT::default();
                    // (The frame as drawn: GetWindowRect adds the invisible
                    // resize borders and shadow.)
                    if windows::Win32::Graphics::Dwm::DwmGetWindowAttribute(
                        h,
                        windows::Win32::Graphics::Dwm::DWMWA_EXTENDED_FRAME_BOUNDS,
                        &mut r as *mut RECT as *mut c_void,
                        std::mem::size_of::<RECT>() as u32,
                    )
                    .is_ok()
                    {
                        above.push((r.left, r.top, r.right, r.bottom));
                    }
                }
                h = GetWindow(h, GW_HWNDPREV).unwrap_or_default();
            }
            fully_covered(target, &above)
        }
    }

    /// Update the window title (e.g. to show a reconnecting status), after the
    /// connection's name when there is one.
    pub fn set_title(&self, title: &str) {
        let title_w: Vec<u16> = titled(title).encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let _ = SetWindowTextW(self.hwnd, PCWSTR(title_w.as_ptr()));
        }
    }

    /// Drain all pending messages without blocking, returning whether to keep
    /// running and any resize to apply before the next present.
    /// Block until there is something to do: a frame queued by the session
    /// worker, a window message (input, resize, clipboard), or `timeout_ms`.
    ///
    /// This replaces polling the frame channel on a fixed sleep. A poll adds
    /// up to its whole interval to *every* frame and *every* keystroke, and
    /// burns a wakeup per interval whether or not anything happened; waiting on
    /// the worker's event plus the message queue delivers both the instant they
    /// arrive and leaves the CPU alone in between. The timeout is only a safety
    /// net for time-based work (frame pacing, the telemetry tick).
    pub fn wait_for_work(&self, timeout_ms: u32) {
        self.wait_for_work_or(timeout_ms, None);
    }

    /// [`wait_for_work`](Self::wait_for_work), or until `also` (a raw handle)
    /// is signalled: whether that's what ended the wait (the wait took its
    /// signal).
    pub fn wait_for_work_or(&self, timeout_ms: u32, also: Option<isize>) -> bool {
        self.wait_with_mask(timeout_ms, also, QS_ALLINPUT)
    }

    /// [`wait_for_work_or`](Self::wait_for_work_or) that sleeps through pointer
    /// motion (`WM_MOUSEMOVE`, raw input): for a caller that has motion waiting
    /// to be merged until `timeout_ms` anyway. Keys, buttons, the wheel, sent
    /// messages (the keyboard hook) and `also` still end it at once; the
    /// motion is read by the next pump.
    pub fn wait_for_work_but_motion(&self, timeout_ms: u32, also: Option<isize>) -> bool {
        self.wait_with_mask(timeout_ms, also, QUEUE_STATUS_FLAGS(QS_ALLINPUT.0 & !(QS_MOUSEMOVE.0 | QS_RAWINPUT.0)))
    }

    fn wait_with_mask(&self, timeout_ms: u32, also: Option<isize>, mask: QUEUE_STATUS_FLAGS) -> bool {
        let handle = WAKE_EVENT.load(Ordering::Acquire);
        unsafe {
            if handle == 0 {
                // No event yet (shouldn't happen) — fall back to a short sleep
                // rather than spinning.
                std::thread::sleep(std::time::Duration::from_millis(timeout_ms.min(8) as u64));
                return false;
            }
            let mut handles = vec![HANDLE(handle as *mut c_void)];
            if let Some(h) = also {
                handles.push(HANDLE(h as *mut c_void));
            }
            // MWMO_INPUTAVAILABLE also returns for messages already queued, so a
            // message that arrived between the pump and this wait can't be
            // missed and stall us for the whole timeout.
            let r = MsgWaitForMultipleObjectsEx(
                Some(&handles),
                timeout_ms,
                mask,
                MWMO_INPUTAVAILABLE,
            );
            also.is_some() && r.0 == 1
        }
    }

    pub fn pump(&self) -> Frame {
        unsafe {
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    QUIT.store(true, Ordering::SeqCst);
                } else {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }

        if QUIT.load(Ordering::SeqCst) {
            return Frame::Quit;
        }
        // The connection bar of a full-screen session, in every loop that
        // pumps (Remote Desktop, Hyper, their reconnect waits).
        crate::connbar::tick(self.hwnd.0 as isize);

        let packed = PENDING_RESIZE.swap(0, Ordering::SeqCst);
        let resize = (packed != 0).then_some(((packed >> 16) & 0xffff, packed & 0xffff));
        Frame::Continue { resize }
    }

    /// Take all input events captured since the last call.
    pub fn drain_input(&self) -> Vec<RawInput> {
        match INPUT_QUEUE.lock() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(_) => Vec::new(),
        }
    }

    /// Realise a server cursor update as the window's cursor. Builds an HCURSOR
    /// from the shape's RGBA, swaps it in (destroying the previous one), and
    /// applies it immediately; `WM_SETCURSOR` re-applies it as the mouse moves.
    /// Must be called on the UI thread (the one that owns the window).
    pub fn set_cursor(&self, update: crate::session::CursorUpdate) {
        use crate::session::CursorUpdate;
        unsafe {
            match update {
                CursorUpdate::Hide => {
                    CURSOR_HIDDEN.store(true, Ordering::SeqCst);
                    let _ = SetCursor(Some(HCURSOR::default()));
                }
                CursorUpdate::Default => {
                    CURSOR_HIDDEN.store(false, Ordering::SeqCst);
                    let old = CURSOR_HANDLE.swap(0, Ordering::SeqCst);
                    if old != 0 {
                        let _ = DestroyCursor(HCURSOR(old as *mut c_void));
                    }
                    if let Ok(arrow) = LoadCursorW(None, IDC_ARROW) {
                        let _ = SetCursor(Some(arrow));
                    }
                }
                CursorUpdate::Shape {
                    width,
                    height,
                    hot_x,
                    hot_y,
                    rgba,
                } => match build_cursor(width, height, hot_x, hot_y, &rgba) {
                    Some(hcursor) => {
                        CURSOR_HIDDEN.store(false, Ordering::SeqCst);
                        let new = hcursor.0 as isize;
                        let old = CURSOR_HANDLE.swap(new, Ordering::SeqCst);
                        if old != 0 && old != new {
                            let _ = DestroyCursor(HCURSOR(old as *mut c_void));
                        }
                        let _ = SetCursor(Some(hcursor));
                    }
                    None => tracing::debug!("could not build cursor; keeping the current one"),
                },
            }
        }
    }
}

/// The client's physical monitor layout, enumerated from Win32, plus the
/// virtual-screen origin and bounding-box size. Used to span the RDP desktop
/// across every monitor.
#[derive(Debug, Clone)]
pub struct VirtualDesktop {
    /// Raw `rcMonitor` rectangles (right/bottom exclusive; origin may be
    /// negative) with the primary flag, in enumeration order.
    pub rects: Vec<rdp_pdu::gcc::VirtualScreenRect>,
    /// Virtual-screen origin (`SM_XVIRTUALSCREEN`, `SM_YVIRTUALSCREEN`); the
    /// top-left corner of the bounding box, which may be negative.
    pub origin: (i32, i32),
    /// Bounding-box size (`SM_CXVIRTUALSCREEN`, `SM_CYVIRTUALSCREEN`).
    pub size: (u32, u32),
}

impl VirtualDesktop {
    /// The RDP monitor layout (primary at `(0, 0)`, inclusive edges; see
    /// [`rdp_pdu::gcc::normalize_monitor_layout`]).
    pub fn monitor_defs(&self) -> Vec<rdp_pdu::gcc::MonitorDef> {
        rdp_pdu::gcc::normalize_monitor_layout(&self.rects)
    }

    /// The primary monitor's rectangle (the one flagged primary, else the first
    /// enumerated). `None` if no monitors were found.
    pub fn primary_rect(&self) -> Option<rdp_pdu::gcc::VirtualScreenRect> {
        self.rects
            .iter()
            .find(|r| r.primary)
            .or_else(|| self.rects.first())
            .copied()
    }

    /// The monitor a session started now goes full screen on: the one the
    /// pointer is on (a session the launcher starts is started from a click
    /// in it, so that's the launcher's screen), else the primary.
    pub fn launch_rect(&self) -> Option<rdp_pdu::gcc::VirtualScreenRect> {
        let mut pt = windows::Win32::Foundation::POINT::default();
        if unsafe { GetCursorPos(&mut pt) }.is_err() {
            return self.primary_rect();
        }
        monitor_at(&self.rects, (pt.x, pt.y)).or_else(|| self.primary_rect())
    }
}

/// The rectangle of the monitor `hwnd` is (mostly) on.
pub fn monitor_rect_of(hwnd: HWND) -> Option<rdp_pdu::gcc::VirtualScreenRect> {
    let mut info = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
    unsafe { GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut info) }
        .as_bool()
        .then(|| {
            let r = info.rcMonitor;
            rdp_pdu::gcc::VirtualScreenRect {
                left: r.left,
                top: r.top,
                right: r.right,
                bottom: r.bottom,
                primary: (info.dwFlags & MONITORINFOF_PRIMARY) != 0,
            }
        })
}

/// The monitor among `rects` (right and bottom exclusive) that holds `pt`.
fn monitor_at(rects: &[rdp_pdu::gcc::VirtualScreenRect], (x, y): (i32, i32)) -> Option<rdp_pdu::gcc::VirtualScreenRect> {
    rects.iter().find(|r| x >= r.left && x < r.right && y >= r.top && y < r.bottom).copied()
}

/// `EnumDisplayMonitors` callback: append each monitor's `rcMonitor` rectangle
/// and primary flag to the `Vec<VirtualScreenRect>` passed via `lparam`.
unsafe extern "system" fn monitor_enum_proc(
    hmon: HMONITOR,
    _hdc: HDC,
    _clip: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    let rects = &mut *(lparam.0 as *mut Vec<rdp_pdu::gcc::VirtualScreenRect>);
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if GetMonitorInfoW(hmon, &mut info).as_bool() {
        let r = info.rcMonitor;
        rects.push(rdp_pdu::gcc::VirtualScreenRect {
            left: r.left,
            top: r.top,
            right: r.right,
            bottom: r.bottom,
            primary: (info.dwFlags & MONITORINFOF_PRIMARY) != 0,
        });
    }
    BOOL(1) // keep enumerating
}

/// Enumerate the client's physical monitors and the virtual-screen geometry.
pub fn enumerate_monitors() -> VirtualDesktop {
    unsafe {
        let mut rects: Vec<rdp_pdu::gcc::VirtualScreenRect> = Vec::new();
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(monitor_enum_proc),
            LPARAM(&mut rects as *mut _ as isize),
        );
        let origin = (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
        );
        let size = (
            GetSystemMetrics(SM_CXVIRTUALSCREEN).max(0) as u32,
            GetSystemMetrics(SM_CYVIRTUALSCREEN).max(0) as u32,
        );
        VirtualDesktop {
            rects,
            origin,
            size,
        }
    }
}

/// Build a colour HCURSOR from top-down RGBA8 (`width*height*4` bytes) with a
/// hotspot. Uses a 32-bpp top-down DIB section for the colour plane (alpha
/// preserved) plus an all-zero monochrome AND mask. Returns `None` on bad
/// dimensions or any GDI failure.
unsafe fn build_cursor(width: u16, height: u16, hot_x: u16, hot_y: u16, rgba: &[u8]) -> Option<HCURSOR> {
    let (w, h) = (width as usize, height as usize);
    if w == 0 || h == 0 || rgba.len() < w * h * 4 {
        return None;
    }

    // 32-bpp top-down DIB (negative height) for the colour plane.
    let mut bmi: BITMAPINFO = std::mem::zeroed();
    bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = w as i32;
    bmi.bmiHeader.biHeight = -(h as i32);
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = 0; // BI_RGB

    let mut bits: *mut c_void = std::ptr::null_mut();
    let hbm_color = CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits, None, 0).ok()?;
    if bits.is_null() {
        let _ = DeleteObject(HGDIOBJ(hbm_color.0));
        return None;
    }
    // RGBA (our layout) → BGRA (Windows DIB layout), alpha preserved.
    let dst = std::slice::from_raw_parts_mut(bits as *mut u8, w * h * 4);
    for i in 0..w * h {
        dst[i * 4] = rgba[i * 4 + 2]; // B
        dst[i * 4 + 1] = rgba[i * 4 + 1]; // G
        dst[i * 4 + 2] = rgba[i * 4]; // R
        dst[i * 4 + 3] = rgba[i * 4 + 3]; // A
    }

    // All-zero monochrome AND mask (alpha governs transparency for the colour).
    let hbm_mask = CreateBitmap(w as i32, h as i32, 1, 1, None);

    let icon_info = ICONINFO {
        fIcon: BOOL(0), // FALSE → a cursor (not an icon)
        xHotspot: hot_x as u32,
        yHotspot: hot_y as u32,
        hbmMask: hbm_mask,
        hbmColor: hbm_color,
    };
    let cursor = CreateIconIndirect(&icon_info).ok();

    // CreateIconIndirect copies the bitmaps; free our originals either way.
    let _ = DeleteObject(HGDIOBJ(hbm_color.0));
    if !hbm_mask.is_invalid() {
        let _ = DeleteObject(HGDIOBJ(hbm_mask.0));
    }
    cursor.map(|hicon| HCURSOR(hicon.0))
}

/// Signed LOWORD / HIWORD of an `LPARAM` (mouse coordinates can be negative).
#[inline]
fn loword_i32(v: isize) -> i32 {
    (v & 0xffff) as u16 as i16 as i32
}
#[inline]
fn hiword_i32(v: isize) -> i32 {
    ((v >> 16) & 0xffff) as u16 as i16 as i32
}

/// The framebuffer offset stowed in a window's `GWLP_USERDATA` (see
/// [`Window::new_monitor`]). `(0, 0)` for ordinary single windows, which leaves
/// their client coordinates unchanged.
#[inline]
unsafe fn window_offset(hwnd: HWND) -> (i32, i32) {
    let v = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    (((v >> 32) & 0xffff_ffff) as i32, (v & 0xffff_ffff) as i32)
}

/// Whether the mouse message being processed is Windows' copy of a finger (or
/// pen) that already goes to the remote side as touch (see [`TOUCH_ROUTE`]),
/// so must not go again as a mouse. Synthesized messages carry a documented
/// signature in the message extra info (upper 24 bits 0xFF5157). Only
/// meaningful while handling the message on its own thread.
unsafe fn promoted_and_sent_as_touch() -> bool {
    let extra = windows::Win32::UI::WindowsAndMessaging::GetMessageExtraInfo();
    sent_as_touch(extra.0 as u32, TOUCH_ROUTE.load(Ordering::Relaxed), crate::session::rdpei_active())
}

/// [`promoted_and_sent_as_touch`] for a message's extra info, the route and
/// whether the RDP session's touch channel is live.
fn sent_as_touch(extra: u32, route: u8, rdpei: bool) -> bool {
    const MI_WP_SIGNATURE: u32 = 0xFF51_5700;
    const SIGNATURE_MASK: u32 = 0xFFFF_FF00;
    /// Set for a finger, clear for a pen.
    const FINGER: u32 = 0x80;
    if extra & SIGNATURE_MASK != MI_WP_SIGNATURE {
        return false;
    }
    match route {
        // (Only fingers go as touch: a pen stays the mouse it is today.)
        TOUCH_VIA_HYPER => extra & FINGER != 0,
        TOUCH_AS_MOUSE => false,
        _ => rdpei,
    }
}

/// Whether mouse-capture (game) mode is engaged.
pub fn capture_mode() -> bool {
    CAPTURE.load(Ordering::SeqCst)
}

/// The window's client rectangle in SCREEN coordinates (None if degenerate).
unsafe fn client_rect_on_screen(hwnd: HWND) -> Option<RECT> {
    let mut rc = RECT::default();
    if GetClientRect(hwnd, &mut rc).is_err() || rc.right <= rc.left || rc.bottom <= rc.top {
        return None;
    }
    let mut tl = windows::Win32::Foundation::POINT { x: rc.left, y: rc.top };
    let mut br = windows::Win32::Foundation::POINT { x: rc.right, y: rc.bottom };
    let _ = windows::Win32::Graphics::Gdi::ClientToScreen(hwnd, &mut tl);
    let _ = windows::Win32::Graphics::Gdi::ClientToScreen(hwnd, &mut br);
    Some(RECT { left: tl.x, top: tl.y, right: br.x, bottom: br.y })
}

/// Confine the cursor to the window's client area (capture mode, focused).
unsafe fn capture_clip(hwnd: HWND) {
    if let Some(rc) = client_rect_on_screen(hwnd) {
        let _ = ClipCursor(Some(&rc as *const RECT));
    }
}

/// Park the local cursor at the window centre so relative motion never runs out
/// of room. (`SetCursorPos` injects an ABSOLUTE raw-input packet, which the
/// WM_INPUT handler ignores — no feedback loop.)
unsafe fn capture_recenter(hwnd: HWND) {
    if let Some(rc) = client_rect_on_screen(hwnd) {
        let _ = SetCursorPos((rc.left + rc.right) / 2, (rc.top + rc.bottom) / 2);
    }
}

/// How often relative motion parks the cursor again (see the WM_INPUT handler).
const RECENTER_EVERY_MS: u32 = 100;
/// The message time (`GetMessageTime`, ms) of the last park from WM_INPUT.
static LAST_RECENTER: AtomicU32 = AtomicU32::new(0);

/// Register for raw mouse input (usage page 1, usage 2) delivered as WM_INPUT
/// to this window. Process-wide, once.
unsafe fn ensure_raw_mouse(hwnd: HWND) {
    if RAW_REGISTERED.swap(true, Ordering::SeqCst) {
        return;
    }
    let rid = RAWINPUTDEVICE {
        usUsagePage: 0x01,
        usUsage: 0x02,
        dwFlags: RAWINPUTDEVICE_FLAGS(0),
        hwndTarget: hwnd,
    };
    if let Err(e) = RegisterRawInputDevices(&[rid], std::mem::size_of::<RAWINPUTDEVICE>() as u32)
    {
        tracing::warn!(?e, "raw mouse registration failed; capture falls back to clip-only");
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_DESTROY => {
            let _ = RemovePropW(hwnd, TOPMOST_PROP);
            let _ = ClipCursor(None);
            teardown_clipboard_window();
            PostQuitMessage(0);
            LRESULT(0)
        }
        WM_SIZE => {
            // LOWORD = new client width, HIWORD = new client height.
            let width = (lparam.0 & 0xffff) as u32;
            let height = ((lparam.0 >> 16) & 0xffff) as u32;
            if width > 0 && height > 0 {
                PENDING_RESIZE.store((width << 16) | height, Ordering::SeqCst);
                // (On-screen notices are sized for the window's screen.)
                crate::hyper_overlay::set_view(width, windows::Win32::UI::HiDpi::GetDpiForWindow(hwnd));
            }
            if CAPTURE.load(Ordering::SeqCst) && GetFocus() == hwnd {
                capture_clip(hwnd);
            }
            LRESULT(0)
        }
        WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP => {
            // VK_PROCESSKEY (0xE5): the IME is composing this keystroke — don't
            // forward the raw scancode; the composed text arrives via WM_IME_CHAR
            // (so we never double-send IME input alongside scancodes).
            const VK_PROCESSKEY: usize = 0xE5;
            if wparam.0 == VK_PROCESSKEY {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            let down = matches!(msg, WM_KEYDOWN | WM_SYSKEYDOWN);
            if down {
                someone_is_here();
            }
            // The key-up of a hotkey consumed below is consumed too: the
            // remote side never saw its key-down.
            if !down && wparam.0 as isize == SWALLOW_UP.load(Ordering::Relaxed) {
                SWALLOW_UP.store(0, Ordering::Relaxed);
                return LRESULT(0);
            }
            // Local hotkeys, consumed here: Ctrl+Shift+Q closes the client
            // (borderless windows have no frame or system menu, and every other
            // key is forwarded, which otherwise leaves no way to quit);
            // Ctrl+Shift+M toggles the mouse lock (game mode); Ctrl+Shift+S the
            // Hyper stats, Ctrl+Shift+O its office mode, Ctrl+Shift+K where
            // the system keys go and Ctrl+Shift+F fullscreen or a window — only
            // in a Hyper session (elsewhere they're the remote app's own).
            const VK_Q: usize = 0x51;
            const VK_S: usize = 0x53;
            const VK_M: usize = 0x4D;
            const VK_O: usize = 0x4F;
            const VK_K: usize = 0x4B;
            const VK_F: usize = 0x46;
            const VK_R: usize = 0x52;
            // Ctrl+Alt+Shift+S: cycle remote Windows DPI display scale (RDP/W365)
            // without conflicting with browser/editor Ctrl+Shift+* shortcuts.
            if down
                && wparam.0 == VK_S
                && (GetKeyState(VK_CONTROL.0 as i32) as i16) < 0
                && (GetKeyState(VK_SHIFT.0 as i32) as i16) < 0
                && (GetKeyState(VK_MENU.0 as i32) as i16) < 0
            {
                SWALLOW_UP.store(wparam.0 as isize, Ordering::Relaxed);
                if (lparam.0 & (1 << 30)) == 0 {
                    DISPLAY_SCALE_CYCLE.fetch_add(1, Ordering::Relaxed);
                    signal_frame();
                }
                return LRESULT(0);
            }
            let hotkey = matches!(wparam.0, VK_Q | VK_M)
                || (matches!(wparam.0, VK_S | VK_O | VK_K | VK_F | VK_R) && SYSTEM_KEYS_NEED_CAPTURE.load(Ordering::SeqCst));
            if down && hotkey && (GetKeyState(VK_CONTROL.0 as i32) as i16) < 0 && (GetKeyState(VK_SHIFT.0 as i32) as i16) < 0 {
                SWALLOW_UP.store(wparam.0 as isize, Ordering::Relaxed);
                // A fresh press acts, auto-repeat doesn't (holding Ctrl+Shift+M
                // would flip the lock back and forth).
                if (lparam.0 & (1 << 30)) != 0 {
                    return LRESULT(0);
                }
                if wparam.0 == VK_Q {
                    PostQuitMessage(0);
                    return LRESULT(0);
                }
                if wparam.0 == VK_S {
                    let on = !STATS.load(Ordering::Relaxed);
                    STATS.store(on, Ordering::Relaxed);
                    signal_frame();
                    return LRESULT(0);
                }
                if wparam.0 == VK_O {
                    OFFICE.fetch_xor(true, Ordering::Relaxed);
                    signal_frame();
                    return LRESULT(0);
                }
                if wparam.0 == VK_R {
                    SCALE_CYCLE.fetch_add(1, Ordering::Relaxed);
                    signal_frame();
                    return LRESULT(0);
                }
                if wparam.0 == VK_F {
                    toggle_fullscreen(hwnd);
                    signal_frame();
                    return LRESULT(0);
                }
                if wparam.0 == VK_K {
                    let local = !SYSTEM_KEYS_LOCAL.fetch_xor(true, Ordering::SeqCst);
                    tracing::info!(to = if local { "this PC" } else { "the host" }, "Win, Alt+Tab and Ctrl+Esc (Ctrl+Shift+K)");
                    signal_frame();
                    return LRESULT(0);
                }
                let on = !CAPTURE.load(Ordering::SeqCst);
                CAPTURE.store(on, Ordering::SeqCst);
                if on {
                    ensure_raw_mouse(hwnd);
                    capture_clip(hwnd);
                    if crate::session::rel_mouse_supported() {
                        capture_recenter(hwnd);
                    }
                } else {
                    // (Released mid-window, as when it was parked per packet.)
                    if crate::session::rel_mouse_supported() {
                        capture_recenter(hwnd);
                    }
                    let _ = ClipCursor(None);
                }
                // Re-evaluate cursor visibility immediately.
                let _ = PostMessageW(Some(hwnd), WM_SETCURSOR, WPARAM(hwnd.0 as usize), LPARAM(HTCLIENT as isize));
                tracing::info!(
                    on,
                    relative = crate::session::rel_mouse_supported(),
                    "mouse capture toggled (Ctrl+Shift+M)"
                );
                return LRESULT(0);
            }
            // In a Hyper session the Win keys that reach this window are this
            // PC's (the remote side's go through the keyboard hook): forwarding
            // them too would open both Start menus.
            const VK_LWIN_KEY: usize = 0x5B;
            const VK_RWIN_KEY: usize = 0x5C;
            if matches!(wparam.0, VK_LWIN_KEY | VK_RWIN_KEY) && SYSTEM_KEYS_NEED_CAPTURE.load(Ordering::SeqCst) {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            push_input(RawInput::Key {
                scancode: ((lparam.0 >> 16) & 0xff) as u16,
                extended: (lparam.0 & (1 << 24)) != 0,
                down,
            });
            // A Hyper session with the system keys at the host: Alt+F4 and
            // Alt+Space are the host app's, not this window's (closing it
            // would end the stream).
            const VK_F4_KEY: usize = 0x73;
            const VK_SPACE_KEY: usize = 0x20;
            if matches!(msg, WM_SYSKEYDOWN | WM_SYSKEYUP)
                && matches!(wparam.0, VK_F4_KEY | VK_SPACE_KEY)
                && SYSTEM_KEYS_NEED_CAPTURE.load(Ordering::SeqCst)
                && system_keys_remote()
            {
                return LRESULT(0);
            }
            // System keys still reach DefWindowProc so Alt+F4 etc. work locally;
            // ordinary keys are consumed (forwarded to the remote session).
            if matches!(msg, WM_SYSKEYDOWN | WM_SYSKEYUP) {
                DefWindowProcW(hwnd, msg, wparam, lparam)
            } else {
                LRESULT(0)
            }
        }
        WM_IME_CHAR => {
            // An IME-composed Unicode character (wParam = the UTF-16 code unit),
            // which has no scancode. Forward it as a Unicode down/up pair.
            let code = (wparam.0 & 0xffff) as u16;
            push_input(RawInput::Char { code, down: true });
            push_input(RawInput::Char { code, down: false });
            LRESULT(0)
        }
        WM_INPUT => {
            // Raw mouse motion for capture mode: read the RAWINPUT packet and
            // forward RELATIVE deltas (absolute packets — injected moves, tablet
            // mice — are ignored). Outside capture mode raw input is unused.
            if CAPTURE.load(Ordering::SeqCst) && crate::session::rel_mouse_supported() {
                let mut raw = RAWINPUT::default();
                let mut size = std::mem::size_of::<RAWINPUT>() as u32;
                let got = GetRawInputData(
                    HRAWINPUT(lparam.0 as *mut c_void),
                    RID_INPUT,
                    Some(&mut raw as *mut RAWINPUT as *mut c_void),
                    &mut size,
                    std::mem::size_of::<RAWINPUTHEADER>() as u32,
                );
                if got != u32::MAX && raw.header.dwType == RIM_TYPEMOUSE.0 {
                    let m = raw.data.mouse;
                    if m.usFlags.0 & MOUSE_MOVE_ABSOLUTE.0 == 0
                        && (m.lLastX != 0 || m.lLastY != 0)
                    {
                        push_input(RawInput::MouseRel {
                            dx: m.lLastX,
                            dy: m.lLastY,
                        });
                        // Keep the (hidden) local cursor parked mid-window — every
                        // RECENTER_EVERY_MS, not per packet: a 1-8 kHz mouse made
                        // that thousands of SetCursorPos a second, each injecting
                        // a packet and a WM_MOUSEMOVE of its own. ClipCursor keeps
                        // it in the window meanwhile, raw deltas don't depend on
                        // where it is, and clicks in this mode carry no position.
                        let now = GetMessageTime() as u32;
                        if now.wrapping_sub(LAST_RECENTER.load(Ordering::Relaxed)) >= RECENTER_EVERY_MS {
                            LAST_RECENTER.store(now, Ordering::Relaxed);
                            capture_recenter(hwnd);
                        }
                    }
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_MOUSEMOVE => {
            // A finger on the touchscreen arrives twice: as WM_TOUCH and again
            // as promoted mouse messages (measured on Win11: promotion happens
            // even when WM_TOUCH is processed). While the touch channel is
            // live, forwarding the promoted copy makes every finger drive the
            // remote cursor and stomp the touch stream — swallow it. Without
            // RDPEI the promotion is deliberately kept: it is the only touch
            // functionality (tap = click) the session can offer. (A Hyper
            // stream: the same, by whether its host takes touch.)
            if promoted_and_sent_as_touch() {
                return LRESULT(0);
            }
            // In relative capture mode absolute moves are noise (the cursor is
            // parked at the window centre); motion flows via WM_INPUT instead.
            if CAPTURE.load(Ordering::SeqCst) && crate::session::rel_mouse_supported() {
                return LRESULT(0);
            }
            let (ox, oy) = window_offset(hwnd);
            push_input(RawInput::MouseMove {
                x: loword_i32(lparam.0) + ox,
                y: hiword_i32(lparam.0) + oy,
            });
            LRESULT(0)
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP | WM_MBUTTONDOWN
        | WM_MBUTTONUP => {
            // Touch-promoted buttons (incl. press-and-hold right-click): same
            // dedup as WM_MOUSEMOVE above — the contact already went as touch.
            if promoted_and_sent_as_touch() {
                return LRESULT(0);
            }
            let (button, down) = match msg {
                WM_LBUTTONDOWN => (0u8, true),
                WM_LBUTTONUP => (0, false),
                WM_RBUTTONDOWN => (1, true),
                WM_RBUTTONUP => (1, false),
                WM_MBUTTONDOWN => (2, true),
                _ => (2, false),
            };
            let (ox, oy) = window_offset(hwnd);
            push_input(RawInput::MouseButton {
                button,
                x: loword_i32(lparam.0) + ox,
                y: hiword_i32(lparam.0) + oy,
                down,
            });
            LRESULT(0)
        }
        WM_XBUTTONDOWN | WM_XBUTTONUP => {
            // HIWORD(wparam) tells which X button (XBUTTON1=0x0001, XBUTTON2=0x0002).
            let down = msg == WM_XBUTTONDOWN;
            let which = ((wparam.0 >> 16) & 0xffff) as u16;
            let button = match which {
                0x0001 => 0u8, // XBUTTON1 (back)
                0x0002 => 1,   // XBUTTON2 (forward)
                _ => return LRESULT(1),
            };
            let (ox, oy) = window_offset(hwnd);
            push_input(RawInput::XButton {
                button,
                x: loword_i32(lparam.0) + ox,
                y: hiword_i32(lparam.0) + oy,
                down,
            });
            // MSDN: return TRUE when an X button message is processed.
            LRESULT(1)
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam.0 >> 16) & 0xffff) as u16 as i16;
            push_input(RawInput::MouseWheel { delta });
            LRESULT(0)
        }
        WM_MOUSEHWHEEL => {
            let delta = ((wparam.0 >> 16) & 0xffff) as u16 as i16;
            push_input(RawInput::MouseHWheel { delta });
            LRESULT(0)
        }
        WM_TOUCH => {
            // Multi-touch input: wParam holds the contact count and lParam a touch
            // input handle that we must close after reading.
            let count = (wparam.0 & 0xffff) as u32;
            let htouch = HTOUCHINPUT(lparam.0 as *mut c_void);
            let mut inputs = vec![TOUCHINPUT::default(); count as usize];
            let cb = std::mem::size_of::<TOUCHINPUT>() as i32;
            let ok = GetTouchInputInfo(htouch, &mut inputs, cb).is_ok();
            if ok {
                let (ox, oy) = window_offset(hwnd);
                // A Hyper stream sends fingers only: a pen stays a mouse there
                // (its mouse copy is kept; see `sent_as_touch`).
                let fingers_only = TOUCH_ROUTE.load(Ordering::Relaxed) != TOUCH_VIA_RDP;
                for ti in inputs {
                    if fingers_only && (ti.dwFlags.0 & TOUCHEVENTF_PEN.0) != 0 {
                        continue;
                    }
                    // TOUCHINPUT coordinates are hundredths of a *screen*
                    // pixel — unlike mouse messages, which arrive in client
                    // coordinates. Convert to client space first, then apply
                    // the multi-monitor desktop offset like every other
                    // pointer path.
                    let mut pt = windows::Win32::Foundation::POINT {
                        x: (ti.x as i32) / 100,
                        y: (ti.y as i32) / 100,
                    };
                    let _ = windows::Win32::Graphics::Gdi::ScreenToClient(hwnd, &mut pt);
                    let x = pt.x + ox;
                    let y = pt.y + oy;
                    let flags = ti.dwFlags;
                    let phase = if (flags.0 & TOUCHEVENTF_DOWN.0) != 0 {
                        0u8
                    } else if (flags.0 & TOUCHEVENTF_UP.0) != 0 {
                        1
                    } else if (flags.0 & TOUCHEVENTF_MOVE.0) != 0 {
                        2
                    } else {
                        continue;
                    };
                    push_input(RawInput::Touch {
                        id: ti.dwID,
                        x,
                        y,
                        phase,
                    });
                }
            }
            let _ = CloseTouchInputHandle(htouch);
            // MSDN: an application that processes WM_TOUCH returns zero.
            LRESULT(0)
        }
        WM_ACTIVATEAPP => {
            // A borderless window is topmost, to cover the taskbar — which
            // would also keep it over whatever the user switches to (another
            // app, Task Manager, Start). While another app is active it sits
            // just under that app's window — at the bottom when there's none
            // to name — and it's topmost again once ours is active. (Every one
            // of our windows gets this, so per-monitor windows move together.)
            if !GetPropW(hwnd, TOPMOST_PROP).is_invalid() {
                let flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
                if wparam.0 != 0 {
                    let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), 0, 0, 0, 0, flags);
                } else {
                    // (By now the other app's window is the foreground one.)
                    let next = GetForegroundWindow();
                    if next.0.is_null() {
                        let _ = SetWindowPos(hwnd, Some(HWND_BOTTOM), 0, 0, 0, 0, flags);
                    } else if !is_ours(next) {
                        let _ = SetWindowPos(hwnd, Some(HWND_NOTOPMOST), 0, 0, 0, 0, flags);
                        if (GetWindowLongPtrW(next, GWL_EXSTYLE) as u32) & WS_EX_TOPMOST.0 == 0 {
                            let _ = SetWindowPos(hwnd, Some(next), 0, 0, 0, 0, flags);
                        }
                    }
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_POWERBROADCAST => {
            // Back from sleep/hibernate: the connection almost certainly died
            // while the machine was out, but nothing tells the socket so — the
            // server's FIN/RST was lost and we send nothing on an idle session —
            // so the window would sit on a frozen desktop. Flag it; the UI loop
            // drops the connection and reconnects.
            const PBT_APMRESUMESUSPEND: usize = 0x7;
            const PBT_APMRESUMEAUTOMATIC: usize = 0x12;
            if matches!(wparam.0, PBT_APMRESUMESUSPEND | PBT_APMRESUMEAUTOMATIC) {
                RESUMED.store(true, Ordering::SeqCst);
                // (The screen is on again; were it not, its notification says so.)
                DISPLAY_OFF.store(false, Ordering::Relaxed);
                tracing::info!("this PC resumed from sleep");
                signal_frame();
            }
            // On battery or plugged in: a laptop's panel may change its rate.
            const PBT_APMPOWERSTATUSCHANGE: usize = 0xA;
            if wparam.0 == PBT_APMPOWERSTATUSCHANGE {
                DISPLAY_EPOCH.fetch_add(1, Ordering::Relaxed);
            }
            // The screen went off or came back (see `Window::output_hidden`).
            const PBT_POWERSETTINGCHANGE: usize = 0x8013;
            if wparam.0 == PBT_POWERSETTINGCHANGE && lparam.0 != 0 {
                let s = &*(lparam.0 as *const windows::Win32::System::Power::POWERBROADCAST_SETTING);
                if s.PowerSetting == CONSOLE_DISPLAY_STATE && s.DataLength >= 1 {
                    // (0 off, 1 on, 2 dimmed.)
                    let off = s.Data[0] == 0;
                    if DISPLAY_OFF.swap(off, Ordering::Relaxed) != off {
                        tracing::info!(screen_off = off, "this PC's screen changed");
                        signal_frame();
                    }
                }
                if s.PowerSetting == POWER_SAVING_STATUS && s.DataLength >= 4 {
                    // (Data is typed [u8; 1]; the DWORD follows it in the
                    // message — read it through the raw pointer.)
                    let data = std::slice::from_raw_parts(s.Data.as_ptr(), s.DataLength as usize);
                    let on = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) != 0;
                    if ENERGY_SAVER.swap(on, Ordering::Relaxed) != on {
                        tracing::info!(energy_saver = on, "Windows Energy Saver changed");
                    }
                }
            }
            LRESULT(1)
        }
        WM_DISPLAYCHANGE => {
            DISPLAY_EPOCH.fetch_add(1, Ordering::Relaxed);
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_WTSSESSION_CHANGE => {
            const WTS_SESSION_LOCK: usize = 0x7;
            const WTS_SESSION_UNLOCK: usize = 0x8;
            if matches!(wparam.0, WTS_SESSION_LOCK | WTS_SESSION_UNLOCK) {
                let locked = wparam.0 == WTS_SESSION_LOCK;
                if SESSION_LOCKED.swap(locked, Ordering::Relaxed) != locked {
                    tracing::info!(locked, "this PC's session changed");
                    signal_frame();
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_KILLFOCUS => {
            // Never hold the cursor hostage while another window has focus.
            if CAPTURE.load(Ordering::SeqCst) {
                let _ = ClipCursor(None);
            }
            push_input(RawInput::FocusLost);
            LRESULT(0)
        }
        WM_MOVE => {
            // (Perhaps onto another monitor, at another refresh rate.)
            DISPLAY_EPOCH.fetch_add(1, Ordering::Relaxed);
            // A moved window invalidates the capture clip rectangle.
            if CAPTURE.load(Ordering::SeqCst) && GetFocus() == hwnd {
                capture_clip(hwnd);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_MOUSEACTIVATE if EMBEDDED.load(Ordering::Relaxed) => {
            // In a Workspace tab a click doesn't focus a child window by itself.
            let _ = SetFocus(Some(hwnd));
            LRESULT(MA_ACTIVATE as isize)
        }
        WM_RDPIO_POPOUT => {
            // Out of the Workspace tab: a window of its own, where the tab was.
            if EMBEDDED.swap(false, Ordering::Relaxed) {
                EMBEDDED_HWND.store(0, Ordering::Relaxed);
                let mut r = RECT::default();
                let _ = GetWindowRect(hwnd, &mut r);
                let _ = SetParent(hwnd, None);
                SetWindowLongPtrW(hwnd, GWL_STYLE, (WS_OVERLAPPEDWINDOW | WS_VISIBLE).0 as isize);
                let _ = AdjustWindowRectEx(&mut r, WS_OVERLAPPEDWINDOW, false, WINDOW_EX_STYLE(0));
                let _ = SetWindowPos(hwnd, None, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_FRAMECHANGED | SWP_SHOWWINDOW | SWP_NOZORDER);
                let _ = SetForegroundWindow(hwnd);
                tracing::info!("popped out of the launcher's Workspace");
            }
            LRESULT(0)
        }
        WM_SETFOCUS => {
            someone_is_here();
            // Focus regained: restore the capture confinement.
            if CAPTURE.load(Ordering::SeqCst) {
                capture_clip(hwnd);
                if crate::session::rel_mouse_supported() {
                    capture_recenter(hwnd);
                }
            }
            // Re-sync the server's lock-key state to the local keyboard so Caps/
            // Num/Scroll Lock match after focus changes (TS_SYNC_* flags).
            const TS_SYNC_SCROLL_LOCK: u32 = 0x01;
            const TS_SYNC_NUM_LOCK: u32 = 0x02;
            const TS_SYNC_CAPS_LOCK: u32 = 0x04;
            let mut flags = 0u32;
            if GetKeyState(VK_CAPITAL.0 as i32) & 1 != 0 {
                flags |= TS_SYNC_CAPS_LOCK;
            }
            if GetKeyState(VK_NUMLOCK.0 as i32) & 1 != 0 {
                flags |= TS_SYNC_NUM_LOCK;
            }
            if GetKeyState(VK_SCROLL.0 as i32) & 1 != 0 {
                flags |= TS_SYNC_SCROLL_LOCK;
            }
            push_input(RawInput::SyncLockKeys { toggle_flags: flags });
            // Re-sync the local clipboard to this session if it changed while
            // another session or local app was active.
            crate::session::sync_clipboard_on_focus();
            LRESULT(0)
        }
        WM_CLIPBOARDUPDATE => {
            // The local clipboard changed; flag it for the session to re-advertise.
            crate::session::clipboard_changed();
            LRESULT(0)
        }
        WM_RENDERFORMAT | WM_RENDERALLFORMATS => {
            // Someone is pasting the files the session copied. We advertised
            // them with delayed rendering (no data), so the bytes are fetched
            // NOW: ask the session worker to stage them and wait for it. The
            // worker runs on its own thread and keeps draining the socket, so
            // this blocks only this paste — bounded, then gives up empty.
            let format = wparam.0 as u32;
            if msg == WM_RENDERALLFORMATS || format == crate::clipboard::CF_HDROP {
                let paths = crate::session::request_clipboard_files(
                    std::time::Duration::from_secs(180),
                );
                if !paths.is_empty() {
                    // WM_RENDERALLFORMATS renders into a clipboard we must open
                    // ourselves; WM_RENDERFORMAT is already in that state.
                    if msg == WM_RENDERALLFORMATS {
                        if OpenClipboard(Some(hwnd)).is_ok() {
                            crate::clipboard::render_hdrop(&paths);
                            let _ = CloseClipboard();
                        }
                    } else {
                        crate::clipboard::render_hdrop(&paths);
                    }
                }
            }
            LRESULT(0)
        }
        WM_DESTROYCLIPBOARD => {
            // Our advertised copy was replaced: the staged files are dead
            // weight, so let the provider drop them.
            crate::session::clipboard_files_discarded();
            LRESULT(0)
        }
        WM_SETCURSOR => {
            // Re-apply the server cursor while the pointer is over the client
            // area (LOWORD == HTCLIENT); let the frame keep system cursors.
            if (lparam.0 & 0xffff) as u32 == HTCLIENT {
                // Relative capture: the local cursor is a parked artifact —
                // hide it (the remote cursor is what the game shows, if any).
                // (Only while it's ours to hide: over a window in the background
                // the user needs to see the pointer.)
                if CAPTURE.load(Ordering::SeqCst) && crate::session::rel_mouse_supported() && GetForegroundWindow() == hwnd {
                    let _ = SetCursor(Some(HCURSOR::default()));
                    return LRESULT(1);
                }
                if CURSOR_HIDDEN.load(Ordering::SeqCst) {
                    let _ = SetCursor(Some(HCURSOR::default()));
                    return LRESULT(1);
                }
                let h = CURSOR_HANDLE.load(Ordering::SeqCst);
                if h != 0 {
                    let _ = SetCursor(Some(HCURSOR(h as *mut c_void)));
                    return LRESULT(1);
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Whether window `h` hides what's under it: shown, not minimized, not on
/// another virtual desktop, and opaque (not layered or click-through).
unsafe fn covers(h: HWND) -> bool {
    if !IsWindowVisible(h).as_bool() || IsIconic(h).as_bool() {
        return false;
    }
    let ex = GetWindowLongW(h, GWL_EXSTYLE) as u32;
    if ex & (WS_EX_LAYERED.0 | WS_EX_TRANSPARENT.0 | WS_EX_NOREDIRECTIONBITMAP.0) != 0 {
        return false;
    }
    let mut cloaked = 0u32;
    !(windows::Win32::Graphics::Dwm::DwmGetWindowAttribute(
        h,
        windows::Win32::Graphics::Dwm::DWMWA_CLOAKED,
        &mut cloaked as *mut u32 as *mut c_void,
        std::mem::size_of::<u32>() as u32,
    )
    .is_ok()
        && cloaked != 0)
}

/// Whether the rectangles `above` (left, top, right, bottom) together cover
/// all of `target`: what's left of it after each is cut away.
fn fully_covered(target: (i32, i32, i32, i32), above: &[(i32, i32, i32, i32)]) -> bool {
    let mut left = vec![target];
    left.retain(|&(l, t, r, b)| r > l && b > t);
    for &(cl, ct, cr, cb) in above {
        let mut next = Vec::with_capacity(left.len() + 4);
        for (l, t, r, b) in left {
            // No overlap: kept whole.
            if cr <= l || cl >= r || cb <= t || ct >= b {
                next.push((l, t, r, b));
                continue;
            }
            // The parts above, below, left and right of the overlap.
            if ct > t {
                next.push((l, t, r, ct));
            }
            if cb < b {
                next.push((l, cb, r, b));
            }
            let (mt, mb) = (t.max(ct), b.min(cb));
            if cl > l {
                next.push((l, mt, cl, mb));
            }
            if cr < r {
                next.push((cr, mt, r, mb));
            }
        }
        left = next;
        if left.is_empty() {
            return true;
        }
    }
    left.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Full screen goes to the screen the pointer is on; a pointer between
    /// screens (or none found) leaves it to the primary.
    #[test]
    fn the_screen_under_the_pointer() {
        let r = |left, top, right, bottom, primary| rdp_pdu::gcc::VirtualScreenRect { left, top, right, bottom, primary };
        let screens = [r(0, 0, 1920, 1080, true), r(1920, -200, 4480, 1240, false)];
        assert_eq!(monitor_at(&screens, (100, 100)).map(|m| m.left), Some(0));
        assert_eq!(monitor_at(&screens, (1920, 0)).map(|m| m.left), Some(1920));
        assert_eq!(monitor_at(&screens, (1919, 1079)).map(|m| m.left), Some(0));
        assert_eq!(monitor_at(&screens, (100, 1100)), None);
    }

    /// Windows' mouse copy of a finger is dropped exactly when the finger
    /// itself goes to the remote side as touch.
    #[test]
    fn a_fingers_mouse_copy_goes_only_when_the_finger_doesnt() {
        const FINGER: u32 = 0xFF51_5780;
        const PEN: u32 = 0xFF51_5700;
        const MOUSE: u32 = 0;
        // Remote Desktop: by its touch channel (fingers and pen alike, as before).
        assert!(sent_as_touch(FINGER, TOUCH_VIA_RDP, true));
        assert!(sent_as_touch(PEN, TOUCH_VIA_RDP, true));
        assert!(!sent_as_touch(FINGER, TOUCH_VIA_RDP, false));
        // A Hyper stream to a host that takes touch: fingers go as touch,
        // whatever a Remote Desktop session before it left behind; a pen
        // stays a mouse.
        assert!(sent_as_touch(FINGER, TOUCH_VIA_HYPER, false));
        assert!(!sent_as_touch(PEN, TOUCH_VIA_HYPER, true));
        // One that doesn't: the mouse copy is all there is.
        assert!(!sent_as_touch(FINGER, TOUCH_AS_MOUSE, true));
        // A real mouse is never anyone's copy.
        for route in [TOUCH_VIA_RDP, TOUCH_VIA_HYPER, TOUCH_AS_MOUSE] {
            assert!(!sent_as_touch(MOUSE, route, true));
        }
        // The stream's choice lasts as long as the stream.
        assert_eq!(TOUCH_ROUTE.load(Ordering::SeqCst), TOUCH_VIA_RDP);
        {
            let _stream = HyperTouchRoute::on(true);
            assert_eq!(TOUCH_ROUTE.load(Ordering::SeqCst), TOUCH_VIA_HYPER);
        }
        assert_eq!(TOUCH_ROUTE.load(Ordering::SeqCst), TOUCH_VIA_RDP);
    }

    /// Real windows: one put over another covers it; moved aside, it doesn't.
    /// `cargo test -p rdp-client --bin rdpio covered_by_a_window -- --ignored`
    #[test]
    #[ignore = "opens windows"]
    fn covered_by_a_window() {
        let under = Window::new("rdpio cover test (under)", 400, 300).unwrap();
        let over = Window::new("rdpio cover test (over)", 400, 300).unwrap();
        let place = |w: &Window, x: i32, y: i32, cx: i32, cy: i32, top: bool| unsafe {
            let _ = SetWindowPos(HWND(w.hwnd_raw() as _), if top { Some(HWND_TOP) } else { None }, x, y, cx, cy, SWP_SHOWWINDOW | if top { SET_WINDOW_POS_FLAGS(0) } else { SWP_NOZORDER });
        };
        let settle = |a: &Window, b: &Window| {
            for _ in 0..20 {
                let _ = a.pump();
                let _ = b.pump();
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        };
        place(&under, 200, 200, 400, 300, true);
        place(&over, 900, 200, 400, 300, true);
        settle(&under, &over);
        assert!(!under.covered(), "side by side");
        place(&over, 150, 150, 600, 450, true);
        settle(&under, &over);
        assert!(under.covered(), "under a bigger window");
        place(&under, 200, 200, 400, 300, true);
        settle(&under, &over);
        assert!(!under.covered(), "brought to the front");
    }

    #[test]
    fn a_window_is_covered_only_when_every_pixel_is() {
        let w = (100, 100, 900, 700);
        assert!(!fully_covered(w, &[]));
        assert!(fully_covered(w, &[(0, 0, 1920, 1080)]));
        // Two halves together.
        assert!(fully_covered(w, &[(0, 0, 500, 1080), (500, 0, 1920, 1080)]));
        // A one-pixel strip still shows.
        assert!(!fully_covered(w, &[(0, 0, 899, 1080)]));
        assert!(!fully_covered(w, &[(0, 0, 500, 1080), (501, 0, 1920, 1080)]));
        // A window in the middle, then one over the rest in four pieces.
        assert!(fully_covered(w, &[(300, 300, 400, 400), (0, 0, 1920, 300), (0, 400, 1920, 1080), (0, 300, 300, 400), (400, 300, 1920, 400)]));
        assert!(!fully_covered(w, &[(0, 0, 1920, 300), (0, 400, 1920, 1080), (0, 300, 300, 400), (400, 300, 1920, 400)]));
        // Elsewhere entirely.
        assert!(!fully_covered(w, &[(1000, 0, 1920, 1080)]));
    }

    /// A real window: Ctrl+Shift+F's toggle covers its monitor, then puts it
    /// back where it was. `cargo test -p rdp-client --bin rdpio fullscreen -- --ignored`
    #[test]
    #[ignore = "opens a window"]
    fn fullscreen_and_back() {
        let window = Window::new("rdpio fullscreen test", 800, 500).unwrap();
        let hwnd = window.hwnd;
        let rect = || unsafe {
            let mut r = RECT::default();
            GetWindowRect(hwnd, &mut r).unwrap();
            r
        };
        let before = rect();
        unsafe { toggle_fullscreen(hwnd) };
        let mut info = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
        unsafe { GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut info).ok().unwrap() };
        let full = rect();
        assert_eq!((full.left, full.top, full.right, full.bottom), (info.rcMonitor.left, info.rcMonitor.top, info.rcMonitor.right, info.rcMonitor.bottom));
        assert!(unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as u32 & WS_POPUP.0 != 0);
        assert!(!unsafe { GetPropW(hwnd, TOPMOST_PROP) }.is_invalid());
        unsafe { toggle_fullscreen(hwnd) };
        let after = rect();
        assert_eq!((after.left, after.top, after.right, after.bottom), (before.left, before.top, before.right, before.bottom));
        assert!(unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as u32 & WS_CAPTION.0 == WS_CAPTION.0);
        assert!(unsafe { GetPropW(hwnd, TOPMOST_PROP) }.is_invalid());
        assert!(unsafe { GetWindowLongPtrW(hwnd, GWL_EXSTYLE) } as u32 & WS_EX_TOPMOST.0 == 0);
        println!("window {before:?} -> monitor {full:?} -> {after:?}");
    }
}
