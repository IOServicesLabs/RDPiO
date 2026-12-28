//! Host Microsoft's `rdpnanoTransport.dll` (W365 RDP Shortpath / "Basix DCT")
//! directly via its exported C API, instead of reimplementing the proprietary
//! ICE + Smiles + URCP + schannel transport stack in Rust.
//!
//! Why host the DLL: the Shortpath signaling (ICE SessionDescription) is
//! exchanged inside a nested TLS session that is NOT schannel, so it can't be
//! captured passively; and the transport itself is a full boost.asio/schannel
//! C++ library. `msrdc.exe` drives it purely through the exports below, and the
//! DLL depends only on stock Windows system DLLs (WS2_32/MSWSOCK/bcrypt/Secur32/
//! ADVAPI32/CRYPT32/ntdll/KERNEL32/IPHLPAPI/ole32/OLEAUT32 + delay WINHTTP), so
//! rdpio can `LoadLibrary` it standalone. See memory `rdpio-nano-dll-internals`.
//!
//! ## Reversed API surface (v3.2506, static analysis)
//! Every `Create*` export has the uniform shape
//! `HRESULT Create*(u32 ifaceVersion /*ecx*/, IUnknown** out /*rdx*/)`:
//! it validates `ifaceVersion` against a per-type constant (else `E_NOINTERFACE`),
//! requires `out != null` (else `E_POINTER`/`E_INVALIDARG`), constructs the
//! object, (for transport/connector) `QueryInterface`s it for a known IID, and
//! writes it to `*out`. Returned objects are IUnknown-derived COM objects:
//! `vtable[0]=QueryInterface, [1]=AddRef, [2]=Release`, interface methods at [3+].
//! Objects implement multiple interfaces (multiple vtables), classic COM.
//!
//! `RdpNanoInitialize2(arg1, u16 version /*must==0x7B08*/, void** outTable /*6 fns*/)`
//! is the versioned loader entrypoint (`rdpnanodll\loader.cpp`); it returns a
//! dispatch table of 6 function pointers. The named exports remain callable
//! directly, which is what we use here.
//!
//! ## Status
//! Loader + object creation + IUnknown lifetime are complete and final. The
//! per-interface method *semantics* (the 11-slot UDP stream vtable, the WS
//! wrapper, connector wiring, config structs, completion callbacks) are still
//! being reversed dynamically (Frida hooks on the vtable slots during a live
//! msrdc connection). Until then this module can load the DLL and mint objects,
//! but not yet drive a connection — so it stays `dead_code` and unwired.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::ffi::{c_char, c_void, CString};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use windows::core::{GUID, HRESULT, PCSTR, PCWSTR};
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
};

/// `ifaceVersion` (ecx) constants each factory validates. Wrong value → E_NOINTERFACE.
pub mod iface {
    pub const CLIENT_SIDE_TRANSPORT: u32 = 5;
    pub const SERVER_SIDE_TRANSPORT: u32 = 6; // unverified; server path, not used by a client
    pub const TRANSPORT_CONNECTOR: u32 = 4;
    pub const WEBSOCKET_STREAM_WRAPPER: u32 = 1;
    pub const UDP_STREAM_WRAPPER: u32 = 0xB;
}

/// Magic passed to `RdpNanoInitialize2` as the `version` (dx) argument.
pub const NANO_INIT_VERSION: u16 = 0x7B08;

/// IID QueryInterface'd by `CreateRdpNanoClientSideTransport` — {3174AAFB-94C2-4BD0-95FE-100A1FCA0E45}.
pub const IID_CLIENT_SIDE_TRANSPORT: GUID =
    GUID::from_u128(0x3174AAFB_94C2_4BD0_95FE_100A1FCA0E45);
/// IID QueryInterface'd by `CreateRdpNanoTransportConnector` — {ABAB65C5-812B-4EBC-9B10-BF3AD274A02F}.
pub const IID_TRANSPORT_CONNECTOR: GUID =
    GUID::from_u128(0xABAB65C5_812B_4EBC_9B10_BF3AD274A02F);

/// `HRESULT Create*(u32 ifaceVersion, void** out)` — the shared factory ABI.
type CreateFn = unsafe extern "system" fn(u32, *mut *mut c_void) -> HRESULT;
/// `HRESULT RdpNanoInitialize2(u32 mode /*3*/, u16 version /*0x7B08*/, void* outTable[6], u8 flags)`.
type InitializeFn = unsafe extern "system" fn(u32, u16, *mut [*mut c_void; 6], u8) -> HRESULT;
/// `HRESULT CreateIceWrapper(IRdpNanoIceWrapper** out)` — `outTable[0]`.
type CreateIceWrapperFn = unsafe extern "system" fn(*mut *mut c_void) -> HRESULT;
/// `HRESULT DestroyIceWrapper(IRdpNanoIceWrapper* ptr)` — `outTable[1]`.
type DestroyIceWrapperFn = unsafe extern "system" fn(*mut c_void) -> HRESULT;
/// `void RdpNanoFreeTaskMemory(void* p)` — frees DLL-allocated task memory.
type FreeTaskMemoryFn = unsafe extern "system" fn(*mut c_void);

/// Struct version validated by `IceWrapperImpl::Initialize` (`rdpnanoTransport.dll` v3.2611).
pub const NANO_ICE_INIT_VERSION: u16 = 0x0117;

/// `NanoIceInitParams.flags` bits (from `rdclientax.dll` `PrepareNanoIceInitializationParameters`
/// and `rdpnanoTransport.dll` `IceWrapperImpl::Initialize`).
pub mod ice_flags {
    pub const ENABLE_ICE: u64 = 0x0001;
    pub const ENABLE_TURN: u64 = 0x0002;
    pub const RENDEZVOUS_USE_WINHTTP: u64 = 0x0400;
    pub const RENDEZVOUS_MODE_4: u64 = 0x0800;
}

/// Exact `#[repr(C)]` layout of the parameter block passed to
/// `IRdpNanoIceWrapper::Initialize(0x0117, &params)` (192 bytes / `0xC0`).
#[repr(C)]
pub struct NanoIceInitParams {
    pub data_callback: *mut c_void,          // 0x00 (required)
    pub state_callback: *mut c_void,         // 0x08 (required)
    pub instrumentation_callback: *mut c_void, // 0x10 (nullable)
    pub port_allocator: *mut c_void,         // 0x18 (nullable → ephemeral OS ports)
    pub is_server: u32,                      // 0x20 (0 = client, 1 = server)
    pub reserved_24: u32,                    // 0x24
    pub activity_id: [u8; 16],               // 0x28 (GUID)
    pub activity_hint: *const c_char,        // 0x38 (UTF-8, nullable)
    pub flags: u64,                          // 0x40 (ice_flags::*)
    pub reserved_48: [u64; 4],               // 0x48..0x68
    pub timing_params: *const [u32; 3],      // 0x68 (&[50, 100, 3])
    pub reserved_70: u64,                    // 0x70
    pub smiles_version: i32,                 // 0x78 (e.g. 3)
    pub pad_7c: u32,                         // 0x7C
    pub rendezvous_url: *const c_char,       // 0x80 (UTF-8 clientRendezvousLocation)
    pub aad_auth_token: *const c_char,       // 0x88 (UTF-8 Entra ID access token)
    pub rendezvous_mode: u32,                // 0x90 (e.g. 4)
    pub pad_94: u32,                         // 0x94
    pub ice_servers_json: *const c_char,     // 0x98 (UTF-8 raw iceServersConfig JSON)
    pub auto_reconnect_timeout_s: u32,       // 0xA0
    pub network_inactivity_timeout_s: u32,   // 0xA4 (e.g. 22)
    pub secondary_link_penalty_minimal: f64, // 0xA8
    pub secondary_link_penalty_factor: f64,  // 0xB0
    pub operational_delay_factor: f64,       // 0xB8
}

/// `IRdpNanoIceWrapper` vtable (`rdpnanoTransport.dll`, 9 slots).
#[repr(C)]
struct IRdpNanoIceWrapperVtbl {
    dtor: unsafe extern "system" fn(*mut c_void, u32),
    initialize: unsafe extern "system" fn(*mut c_void, u16, *const NanoIceInitParams) -> HRESULT,
    write: unsafe extern "system" fn(*mut c_void, *const u8, u32, *mut c_void, *mut c_void) -> HRESULT,
    close: unsafe extern "system" fn(*mut c_void, u32, *mut [u8; 64]) -> HRESULT,
    get_current_connection_info: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
    slot5: *const c_void,
    register_shortcut: *const c_void,
    write_sideband_data: *const c_void,
    slot8: *const c_void,
}

/// Plain C++ 2-slot vtable for `RdpNanoIceWrapperDataCallback`.
#[repr(C)]
struct IceDataCallbackVtbl {
    on_ice_data_available:
        unsafe extern "system" fn(*mut IceDataCallbackObj, *mut c_void, *const u8, u32) -> HRESULT,
    on_ice_sideband_data_available: unsafe extern "system" fn(
        *mut IceDataCallbackObj,
        *mut c_void,
        u16,
        *const u8,
        u32,
    ) -> HRESULT,
}

#[repr(C)]
struct IceDataCallbackObj {
    vtbl: *const IceDataCallbackVtbl,
    shared: Arc<NanoIceShared>,
}

/// Plain C++ 7-slot vtable for `RdpNanoIceWrapperStateCallback`.
#[repr(C)]
struct IceStateCallbackVtbl {
    on_ice_transport_opened:
        unsafe extern "system" fn(*mut IceStateCallbackObj, *mut c_void, u32) -> HRESULT,
    on_ice_transport_reset:
        unsafe extern "system" fn(*mut IceStateCallbackObj, *mut c_void) -> HRESULT,
    on_ice_transport_closed:
        unsafe extern "system" fn(*mut IceStateCallbackObj, HRESULT, *mut c_void) -> HRESULT,
    on_update_current_transport_link_type:
        unsafe extern "system" fn(*mut IceStateCallbackObj, u32) -> HRESULT,
    token_refresh: unsafe extern "system" fn(*mut IceStateCallbackObj) -> HRESULT,
    on_transport_auto_reconnect_state_change:
        unsafe extern "system" fn(*mut IceStateCallbackObj, u32) -> HRESULT,
    token_refresh_with_claims:
        unsafe extern "system" fn(*mut IceStateCallbackObj, *const c_char) -> HRESULT,
}

#[repr(C)]
struct IceStateCallbackObj {
    vtbl: *const IceStateCallbackVtbl,
    shared: Arc<NanoIceShared>,
}

struct NanoIceShared {
    opened: AtomicBool,
    closed: AtomicBool,
    link_type: AtomicU32,
    rx_packets: AtomicU64,
    state_mu: Mutex<()>,
    state_cv: Condvar,
    rx_mu: Mutex<VecDeque<Vec<u8>>>,
    rx_cv: Condvar,
}

impl NanoIceShared {
    fn new() -> Self {
        Self {
            opened: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            link_type: AtomicU32::new(0),
            rx_packets: AtomicU64::new(0),
            state_mu: Mutex::new(()),
            state_cv: Condvar::new(),
            rx_mu: Mutex::new(VecDeque::with_capacity(256)),
            rx_cv: Condvar::new(),
        }
    }
}

unsafe extern "system" fn cb_on_ice_data_available(
    this: *mut IceDataCallbackObj,
    _handle: *mut c_void,
    data: *const u8,
    len: u32,
) -> HRESULT {
    if this.is_null() || data.is_null() || len == 0 {
        return HRESULT(0);
    }
    let slice = std::slice::from_raw_parts(data, len as usize);
    let shared = &(*this).shared;
    let n = shared.rx_packets.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= 3 {
        tracing::info!(
            packet = n,
            len,
            "Shortpath NanoICE received inbound datagram"
        );
        crate::shortpath_capture::record(
            "nano_ice_rx_sample",
            serde_json::json!({
                "packet": n,
                "len": len,
                "head_hex": slice.iter().take(32).map(|b| format!("{b:02x}")).collect::<String>(),
            }),
        );
    }
    if let Ok(mut q) = shared.rx_mu.lock() {
        // Bound memory if the upper layer hasn't attached yet.
        if q.len() >= 1024 {
            q.pop_front();
        }
        q.push_back(slice.to_vec());
        shared.rx_cv.notify_one();
    }
    crate::net_wait::worker_wake::signal();
    HRESULT(0)
}

unsafe extern "system" fn cb_on_ice_sideband_data_available(
    _this: *mut IceDataCallbackObj,
    _handle: *mut c_void,
    sb_type: u16,
    data: *const u8,
    len: u32,
) -> HRESULT {
    let head_hex = if !data.is_null() && len > 0 {
        let slice = std::slice::from_raw_parts(data, (len as usize).min(64));
        slice.iter().map(|b| format!("{b:02x}")).collect::<String>()
    } else {
        String::new()
    };
    tracing::info!(sb_type, len, "Shortpath NanoICE sideband data received");
    crate::shortpath_capture::record(
        "nano_ice_sideband",
        serde_json::json!({ "type": sb_type, "len": len, "head_hex": head_hex }),
    );
    HRESULT(0)
}

unsafe extern "system" fn cb_on_ice_transport_opened(
    this: *mut IceStateCallbackObj,
    _handle: *mut c_void,
    link_type: u32,
) -> HRESULT {
    if !this.is_null() {
        let shared = &(*this).shared;
        shared.link_type.store(link_type, Ordering::Relaxed);
        shared.opened.store(true, Ordering::Release);
        if let Ok(_g) = shared.state_mu.lock() {
            shared.state_cv.notify_all();
        }
    }
    tracing::info!(link_type, "Shortpath NanoICE transport OPENED (UDP/Smiles link ready)");
    crate::shortpath_capture::record(
        "nano_ice_opened",
        serde_json::json!({ "link_type": link_type }),
    );
    HRESULT(0)
}

unsafe extern "system" fn cb_on_ice_transport_reset(
    _this: *mut IceStateCallbackObj,
    _handle: *mut c_void,
) -> HRESULT {
    tracing::info!("Shortpath NanoICE transport reset");
    crate::shortpath_capture::record("nano_ice_reset", serde_json::json!({}));
    HRESULT(0)
}

unsafe extern "system" fn cb_on_ice_transport_closed(
    this: *mut IceStateCallbackObj,
    hr: HRESULT,
    _ctx: *mut c_void,
) -> HRESULT {
    if !this.is_null() {
        let shared = &(*this).shared;
        shared.closed.store(true, Ordering::Release);
        if let Ok(_g) = shared.state_mu.lock() {
            shared.state_cv.notify_all();
        }
        if let Ok(_g) = shared.rx_mu.lock() {
            shared.rx_cv.notify_all();
        }
    }
    tracing::info!(hr = format!("0x{:08X}", hr.0 as u32), "Shortpath NanoICE transport closed");
    crate::shortpath_capture::record(
        "nano_ice_closed",
        serde_json::json!({ "hr": format!("0x{:08X}", hr.0 as u32) }),
    );
    HRESULT(0)
}

unsafe extern "system" fn cb_on_update_link_type(
    this: *mut IceStateCallbackObj,
    link_type: u32,
) -> HRESULT {
    if !this.is_null() {
        let shared = &(*this).shared;
        shared.link_type.store(link_type, Ordering::Relaxed);
    }
    tracing::info!(link_type, "Shortpath NanoICE link type updated");
    crate::shortpath_capture::record(
        "nano_ice_link_type",
        serde_json::json!({ "link_type": link_type }),
    );
    HRESULT(0)
}

unsafe extern "system" fn cb_token_refresh(_this: *mut IceStateCallbackObj) -> HRESULT {
    tracing::debug!("Shortpath NanoICE requested token refresh");
    HRESULT(0)
}

unsafe extern "system" fn cb_on_auto_reconnect_state(
    _this: *mut IceStateCallbackObj,
    state: u32,
) -> HRESULT {
    tracing::info!(state, "Shortpath NanoICE auto-reconnect state changed");
    HRESULT(0)
}

unsafe extern "system" fn cb_token_refresh_with_claims(
    _this: *mut IceStateCallbackObj,
    _claims: *const c_char,
) -> HRESULT {
    tracing::debug!("Shortpath NanoICE requested token refresh with claims");
    HRESULT(0)
}

static ICE_DATA_CB_VTBL: IceDataCallbackVtbl = IceDataCallbackVtbl {
    on_ice_data_available: cb_on_ice_data_available,
    on_ice_sideband_data_available: cb_on_ice_sideband_data_available,
};

static ICE_STATE_CB_VTBL: IceStateCallbackVtbl = IceStateCallbackVtbl {
    on_ice_transport_opened: cb_on_ice_transport_opened,
    on_ice_transport_reset: cb_on_ice_transport_reset,
    on_ice_transport_closed: cb_on_ice_transport_closed,
    on_update_current_transport_link_type: cb_on_update_link_type,
    token_refresh: cb_token_refresh,
    on_transport_auto_reconnect_state_change: cb_on_auto_reconnect_state,
    token_refresh_with_claims: cb_token_refresh_with_claims,
};

/// A minimal IUnknown vtable prefix (all nano objects start with this).
#[repr(C)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

/// Owned pointer to a nano COM object; releases on drop.
pub struct NanoObject(*mut c_void);

impl NanoObject {
    #[inline]
    fn vtbl(&self) -> *const IUnknownVtbl {
        // *obj == pointer to the object's first (IUnknown) vtable.
        unsafe { *(self.0 as *const *const IUnknownVtbl) }
    }
    /// Raw object pointer (for calling interface methods once their layout is known).
    pub fn as_ptr(&self) -> *mut c_void {
        self.0
    }
    /// QueryInterface for another interface on this object.
    pub fn query_interface(&self, iid: &GUID) -> windows::core::Result<NanoObject> {
        let mut out: *mut c_void = std::ptr::null_mut();
        let hr = unsafe { ((*self.vtbl()).query_interface)(self.0, iid, &mut out) };
        hr.ok()?;
        if out.is_null() {
            return Err(windows::core::Error::from(HRESULT(0x8000_4002u32 as i32)));
        }
        Ok(NanoObject(out))
    }
}

impl Drop for NanoObject {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { ((*self.vtbl()).release)(self.0) };
            self.0 = std::ptr::null_mut();
        }
    }
}

/// The loaded `rdpnanoTransport.dll` and its resolved exports.
pub struct NanoLib {
    module: HMODULE,
    create_client_side_transport: CreateFn,
    create_transport_connector: CreateFn,
    create_websocket_stream_wrapper: CreateFn,
    create_udp_stream_wrapper: CreateFn,
    initialize2: InitializeFn,
    free_task_memory: FreeTaskMemoryFn,
}

// SAFETY: the DLL's objects are internally thread-safe (boost.asio io_context);
// the HMODULE + fn pointers are immutable after load.
unsafe impl Send for NanoLib {}
unsafe impl Sync for NanoLib {}

impl NanoLib {
    /// Load the DLL, resolving it from `RDPIO_NANO_DLL`, next to our exe, or the
    /// installed Windows App / AVD HostApp package (copied out of `WindowsApps`
    /// via `runnable_copy` so `LoadLibraryExW` succeeds past the package ACL).
    pub fn load() -> windows::core::Result<Self> {
        let path = resolve_dll_path().ok_or_else(|| {
            windows::core::Error::new(
                HRESULT(0x8007_0002u32 as i32), // ERROR_FILE_NOT_FOUND
                "rdpnanoTransport.dll not found next to rdpio.exe or in the Windows App / AVD HostApp package",
            )
        })?;
        let runnable = crate::webrtc_addin::runnable_copy(&path);
        let wide: Vec<u16> = runnable
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let module = unsafe {
            LoadLibraryExW(PCWSTR(wide.as_ptr()), None, LOAD_WITH_ALTERED_SEARCH_PATH)?
        };

        // Resolve exports; any missing one is a version mismatch we must not paper over.
        unsafe fn proc<T>(m: HMODULE, name: &[u8]) -> windows::core::Result<T> {
            match GetProcAddress(m, PCSTR(name.as_ptr())) {
                Some(p) => Ok(std::mem::transmute_copy::<_, T>(&p)),
                None => Err(windows::core::Error::new(
                    HRESULT(0x8007_007Fu32 as i32), // ERROR_PROC_NOT_FOUND
                    format!("missing export {}", String::from_utf8_lossy(name)),
                )),
            }
        }
        let lib = unsafe {
            NanoLib {
                create_client_side_transport: proc(module, b"CreateRdpNanoClientSideTransport\0")?,
                create_transport_connector: proc(module, b"CreateRdpNanoTransportConnector\0")?,
                create_websocket_stream_wrapper: proc(module, b"CreateRdpWebSocketStreamWrapper\0")?,
                create_udp_stream_wrapper: proc(module, b"CreateRdpUdpStreamWrapper\0")?,
                initialize2: proc(module, b"RdpNanoInitialize2\0")?,
                free_task_memory: proc(module, b"RdpNanoFreeTaskMemory\0")?,
                module,
            }
        };
        Ok(lib)
    }

    fn create(&self, f: CreateFn, preferred_version: u32) -> windows::core::Result<(u32, NanoObject)> {
        // Try the known ifaceVersion first, then scan newer versions (v3.2611+
        // bumped factory interface versions relative to v3.2506).
        let mut last_err = HRESULT(0x8000_4002u32 as i32); // E_NOINTERFACE
        for ver in std::iter::once(preferred_version).chain((1..=32).filter(|&v| v != preferred_version)) {
            let mut out: *mut c_void = std::ptr::null_mut();
            let hr = unsafe { f(ver, &mut out) };
            if hr.is_ok() && !out.is_null() {
                return Ok((ver, NanoObject(out)));
            }
            last_err = hr;
        }
        Err(windows::core::Error::from(last_err))
    }

    pub fn create_client_side_transport(&self) -> windows::core::Result<(u32, NanoObject)> {
        self.create(self.create_client_side_transport, iface::CLIENT_SIDE_TRANSPORT)
    }
    pub fn create_transport_connector(&self) -> windows::core::Result<(u32, NanoObject)> {
        self.create(self.create_transport_connector, iface::TRANSPORT_CONNECTOR)
    }
    pub fn create_websocket_stream_wrapper(&self) -> windows::core::Result<(u32, NanoObject)> {
        self.create(self.create_websocket_stream_wrapper, iface::WEBSOCKET_STREAM_WRAPPER)
    }
    pub fn create_udp_stream_wrapper(&self) -> windows::core::Result<(u32, NanoObject)> {
        self.create(self.create_udp_stream_wrapper, iface::UDP_STREAM_WRAPPER)
    }

    /// Free memory the DLL allocated for us (task/out params documented as such).
    pub unsafe fn free_task_memory(&self, p: *mut c_void) {
        (self.free_task_memory)(p)
    }

    /// Call `RdpNanoInitialize2(3, 0x7B08, &mut table, 0)` and return the
    /// `(CreateIceWrapper, DestroyIceWrapper)` function pair.
    pub fn init_ice_factories(&self) -> windows::core::Result<(CreateIceWrapperFn, DestroyIceWrapperFn)> {
        let mut table: [*mut c_void; 6] = [std::ptr::null_mut(); 6];
        let hr = unsafe { (self.initialize2)(3, NANO_INIT_VERSION, &mut table, 0) };
        hr.ok()?;
        if table[0].is_null() || table[1].is_null() {
            return Err(windows::core::Error::new(
                HRESULT(0x8000_4005u32 as i32),
                "RdpNanoInitialize2 returned null factory pointers",
            ));
        }
        unsafe {
            let create: CreateIceWrapperFn = std::mem::transmute(table[0]);
            let destroy: DestroyIceWrapperFn = std::mem::transmute(table[1]);
            Ok((create, destroy))
        }
    }
}

/// Live W365 Shortpath `IRdpNanoIceWrapper` session hosted via
/// `rdpnanoTransport.dll`. Drives the Rendezvous WebSocket, ICE/STUN/TURN
/// candidate exchange, Pseudo-TLS, and Smiles v3 multi-link bonding inside
/// Microsoft's native library, and exposes raw UDP datagram `send` / `recv`
/// to `UdpTunnel` (`MS-RDPEUDP` + TLS + `MS-RDPEMT`).
pub struct NanoIceSession {
    wrapper: *mut c_void,
    destroy_fn: DestroyIceWrapperFn,
    shared: Arc<NanoIceShared>,
    // Keep pinned callbacks, timing params, and C strings alive until AFTER
    // Close() + DestroyIceWrapper() complete in Drop.
    _data_cb: Box<IceDataCallbackObj>,
    _state_cb: Box<IceStateCallbackObj>,
    _timing: Box<[u32; 3]>,
    _rendezvous_url: CString,
    _auth_token: CString,
    _ice_servers_json: CString,
    _activity_hint: CString,
    _lib: NanoLib,
}

// SAFETY: `IRdpNanoIceWrapper` is internally thread-safe (boost.asio + atomics);
// `NanoIceSession` is shared via `Arc<NanoIceSession>` between the connect
// phase and the `UdpTunnel` driver, and `Close` + `Destroy` only run once on
// final `Arc` drop.
unsafe impl Send for NanoIceSession {}
unsafe impl Sync for NanoIceSession {}

impl NanoIceSession {
    /// Load `rdpnanoTransport.dll`, mint an `IRdpNanoIceWrapper`, and kick off
    /// asynchronous Shortpath ICE + Rendezvous + Smiles v3 negotiation.
    pub fn start(
        shortpath: &crate::arm_broker::ShortpathConfig,
        access_token: &str,
    ) -> io::Result<Arc<Self>> {
        let rendezvous_url_str = shortpath
            .client_rendezvous_location
            .as_deref()
            .ok_or_else(|| io::Error::other("missing clientRendezvousLocation"))?;
        let ice_json_str = shortpath
            .raw_ice_servers_json
            .as_deref()
            .unwrap_or("{}");

        let lib = NanoLib::load().map_err(|e| io::Error::other(format!("NanoLib::load: {e}")))?;
        let (create_fn, destroy_fn) = lib
            .init_ice_factories()
            .map_err(|e| io::Error::other(format!("RdpNanoInitialize2: {e}")))?;

        let mut wrapper: *mut c_void = std::ptr::null_mut();
        let hr = unsafe { create_fn(&mut wrapper) };
        if hr.is_err() || wrapper.is_null() {
            return Err(io::Error::other(format!(
                "CreateIceWrapper failed: 0x{:08X}",
                hr.0 as u32
            )));
        }

        let shared = Arc::new(NanoIceShared::new());
        let mut data_cb = Box::new(IceDataCallbackObj {
            vtbl: &ICE_DATA_CB_VTBL,
            shared: Arc::clone(&shared),
        });
        let mut state_cb = Box::new(IceStateCallbackObj {
            vtbl: &ICE_STATE_CB_VTBL,
            shared: Arc::clone(&shared),
        });
        let timing = Box::new([50u32, 100u32, 3u32]);
        let rendezvous_url = CString::new(rendezvous_url_str)
            .map_err(|_| io::Error::other("rendezvous URL contains NUL"))?;
        let auth_token = CString::new(access_token)
            .map_err(|_| io::Error::other("access token contains NUL"))?;
        let ice_servers_json = CString::new(ice_json_str)
            .map_err(|_| io::Error::other("iceServersConfig JSON contains NUL"))?;
        let activity_hint = CString::new("rdpio").unwrap();

        let mut activity_id = [0u8; 16];
        crate::rng::fill(&mut activity_id);

        let smiles_version = if shortpath.smiles_version > 0 {
            shortpath.smiles_version as i32
        } else {
            3
        };
        let rendezvous_mode = if shortpath.rendezvous_mode > 0 {
            shortpath.rendezvous_mode
        } else {
            4
        };
        let mut flags = ice_flags::ENABLE_ICE | ice_flags::RENDEZVOUS_USE_WINHTTP;
        if shortpath.turn_enabled || !shortpath.turn_servers.is_empty() {
            flags |= ice_flags::ENABLE_TURN;
        }
        if rendezvous_mode == 4 {
            flags |= ice_flags::RENDEZVOUS_MODE_4;
        }
        let inactivity_s = if shortpath.network_inactivity_timeout_s > 0 {
            shortpath.network_inactivity_timeout_s
        } else {
            22
        };

        let params = NanoIceInitParams {
            data_callback: (&mut *data_cb as *mut IceDataCallbackObj).cast(),
            state_callback: (&mut *state_cb as *mut IceStateCallbackObj).cast(),
            instrumentation_callback: std::ptr::null_mut(),
            port_allocator: std::ptr::null_mut(),
            is_server: 0,
            reserved_24: 0,
            activity_id,
            activity_hint: activity_hint.as_ptr(),
            flags,
            reserved_48: [0; 4],
            timing_params: &*timing as *const [u32; 3],
            reserved_70: 0,
            smiles_version,
            pad_7c: 0,
            rendezvous_url: rendezvous_url.as_ptr(),
            aad_auth_token: auth_token.as_ptr(),
            rendezvous_mode,
            pad_94: 0,
            ice_servers_json: ice_servers_json.as_ptr(),
            auto_reconnect_timeout_s: 0,
            network_inactivity_timeout_s: inactivity_s,
            secondary_link_penalty_minimal: 0.0,
            secondary_link_penalty_factor: 0.0,
            operational_delay_factor: 0.0,
        };

        let init_hr = unsafe {
            let vtbl = *(wrapper as *const *const IRdpNanoIceWrapperVtbl);
            ((*vtbl).initialize)(wrapper, NANO_ICE_INIT_VERSION, &params)
        };
        tracing::info!(
            hr = format!("0x{:08X}", init_hr.0 as u32),
            smiles_version,
            rendezvous_mode,
            flags = format!("0x{flags:x}"),
            "IRdpNanoIceWrapper::Initialize returned"
        );
        crate::shortpath_capture::record(
            "nano_ice_init",
            serde_json::json!({
                "hr": format!("0x{:08X}", init_hr.0 as u32),
                "ok": init_hr.is_ok(),
                "smiles_version": smiles_version,
                "rendezvous_mode": rendezvous_mode,
                "flags": format!("0x{flags:x}"),
            }),
        );
        if init_hr.is_err() {
            unsafe {
                let _ = destroy_fn(wrapper);
            }
            return Err(io::Error::other(format!(
                "IRdpNanoIceWrapper::Initialize failed: 0x{:08X}",
                init_hr.0 as u32
            )));
        }

        Ok(Arc::new(Self {
            wrapper,
            destroy_fn,
            shared,
            _data_cb: data_cb,
            _state_cb: state_cb,
            _timing: timing,
            _rendezvous_url: rendezvous_url,
            _auth_token: auth_token,
            _ice_servers_json: ice_servers_json,
            _activity_hint: activity_hint,
            _lib: lib,
        }))
    }

    /// Wait up to `timeout` for `OnICETransportOpened` (returns `true` if open,
    /// `false` if closed or timed out).
    pub fn wait_opened(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self.shared.state_mu.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.shared.opened.load(Ordering::Acquire) {
                return true;
            }
            if self.shared.closed.load(Ordering::Acquire) {
                return false;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            let (g, _) = self
                .shared
                .state_cv
                .wait_timeout(guard, rem)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
    }

    /// True if the ICE/Smiles link has opened and not yet closed.
    pub fn is_open(&self) -> bool {
        self.shared.opened.load(Ordering::Acquire) && !self.shared.closed.load(Ordering::Acquire)
    }

    /// Send one datagram over the opened ICE/Smiles transport.
    pub fn send_datagram(&self, data: &[u8]) -> io::Result<usize> {
        if !self.is_open() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "NanoICE transport not open",
            ));
        }
        let hr = unsafe {
            let vtbl = *(self.wrapper as *const *const IRdpNanoIceWrapperVtbl);
            ((*vtbl).write)(
                self.wrapper,
                data.as_ptr(),
                data.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if hr.is_err() {
            return Err(io::Error::other(format!(
                "IRdpNanoIceWrapper::Write failed: 0x{:08X}",
                hr.0 as u32
            )));
        }
        Ok(data.len())
    }

    /// Receive the next inbound datagram from `OnICEDataAvailable`, waiting up
    /// to `timeout` (`None` = non-blocking poll). Returns `TimedOut` when empty.
    pub fn recv_datagram(&self, buf: &mut [u8], timeout: Option<Duration>) -> io::Result<usize> {
        let mut q = self.shared.rx_mu.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = timeout.map(|d| Instant::now() + d);
        loop {
            if let Some(pkt) = q.pop_front() {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                return Ok(n);
            }
            if self.shared.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "NanoICE transport closed",
                ));
            }
            let Some(dl) = deadline else {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "no NanoICE datagram"));
            };
            let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "NanoICE recv timeout"));
            };
            let (g, _) = self
                .shared
                .rx_cv
                .wait_timeout(q, rem)
                .unwrap_or_else(|e| e.into_inner());
            q = g;
        }
    }
}

impl Drop for NanoIceSession {
    fn drop(&mut self) {
        if !self.wrapper.is_null() {
            let mut stats = [0u8; 64];
            unsafe {
                let vtbl = *(self.wrapper as *const *const IRdpNanoIceWrapperVtbl);
                let _ = ((*vtbl).close)(self.wrapper, 1, &mut stats);
                let _ = (self.destroy_fn)(self.wrapper);
            }
            self.wrapper = std::ptr::null_mut();
        }
    }
}

impl Drop for NanoLib {
    fn drop(&mut self) {
        // FreeLibrary on shutdown; ignore failure (process is exiting anyway).
        unsafe {
            let _ = FreeLibrary(self.module);
        }
    }
}

use std::os::windows::ffi::OsStrExt;

/// Locate `rdpnanoTransport.dll`: `RDPIO_NANO_DLL` override, bundled next to
/// our exe, or the installed Windows App (`MicrosoftCorporationII.Windows365`)
/// / AVD HostApp package (including the `msrdc\` subdirectory).
pub fn resolve_dll_path() -> Option<PathBuf> {
    crate::webrtc_addin::resolve_dll("rdpnanoTransport.dll", Some("RDPIO_NANO_DLL"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Offline local verification: load Microsoft's `rdpnanoTransport.dll` from
    /// the installed Windows App and mint each core COM object.
    #[test]
    #[ignore = "loads the Windows App's real rdpnanoTransport.dll locally"]
    fn nano_dll_loads_and_mints_objects() {
        let path = resolve_dll_path().expect("rdpnanoTransport.dll not installed");
        println!("rdpnanoTransport.dll at {}", path.display());
        let lib = NanoLib::load().expect("NanoLib::load failed");
        let (v_tr, transport) = lib.create_client_side_transport().expect("CreateRdpNanoClientSideTransport");
        let (v_conn, connector) = lib.create_transport_connector().expect("CreateRdpNanoTransportConnector");
        let (v_ws, ws) = lib.create_websocket_stream_wrapper().expect("CreateRdpWebSocketStreamWrapper");
        let (v_udp, udp) = lib.create_udp_stream_wrapper().expect("CreateRdpUdpStreamWrapper");
        assert!(!transport.as_ptr().is_null());
        assert!(!connector.as_ptr().is_null());
        assert!(!ws.as_ptr().is_null());
        assert!(!udp.as_ptr().is_null());
        println!(
            "minted objects OK: transport(v{v_tr})={:p} connector(v{v_conn})={:p} ws(v{v_ws})={:p} udp(v{v_udp})={:p}",
            transport.as_ptr(),
            connector.as_ptr(),
            ws.as_ptr(),
            udp.as_ptr()
        );
    }

    #[test]
    fn nano_ice_init_params_layout_matches_abi() {
        assert_eq!(std::mem::size_of::<NanoIceInitParams>(), 0xC0);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, data_callback), 0x00);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, state_callback), 0x08);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, port_allocator), 0x18);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, is_server), 0x20);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, activity_id), 0x28);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, activity_hint), 0x38);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, flags), 0x40);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, timing_params), 0x68);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, smiles_version), 0x78);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, rendezvous_url), 0x80);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, aad_auth_token), 0x88);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, rendezvous_mode), 0x90);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, ice_servers_json), 0x98);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, auto_reconnect_timeout_s), 0xA0);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, network_inactivity_timeout_s), 0xA4);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, secondary_link_penalty_minimal), 0xA8);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, secondary_link_penalty_factor), 0xB0);
        assert_eq!(std::mem::offset_of!(NanoIceInitParams, operational_delay_factor), 0xB8);
    }

    /// Offline local verification: call `RdpNanoInitialize2(3, 0x7B08, ...)`
    /// and create + destroy an `IRdpNanoIceWrapper` instance locally without
    /// touching any network endpoint.
    #[test]
    #[ignore = "loads the Windows App's real rdpnanoTransport.dll locally"]
    fn nano_ice_wrapper_creates_and_destroys() {
        let lib = NanoLib::load().expect("NanoLib::load failed");
        let (create_fn, destroy_fn) = lib.init_ice_factories().expect("RdpNanoInitialize2 failed");
        let mut wrapper: *mut c_void = std::ptr::null_mut();
        let hr = unsafe { create_fn(&mut wrapper) };
        assert!(hr.is_ok(), "CreateIceWrapper failed: 0x{:08X}", hr.0 as u32);
        assert!(!wrapper.is_null());
        let hr2 = unsafe { destroy_fn(wrapper) };
        assert!(hr2.is_ok(), "DestroyIceWrapper failed: 0x{:08X}", hr2.0 as u32);
        println!("IRdpNanoIceWrapper created ({wrapper:p}) and destroyed cleanly");
    }
}
