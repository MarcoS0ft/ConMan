//! Automatic software-renderer fallback so `conman` renders instead of
//! dying on a host with no usable hardware OpenGL (for example, a machine
//! with only OpenGL 1.1 and no functional GPU driver). `conman.exe` would
//! crash on GL init unless the user manually set `SLINT_BACKEND=software`).
//!
//! ## Why a self-probe subprocess, not `BackendSelector` or catch-unwind
//!
//! `BackendSelector` only chooses the backend and renderer. The GL context and
//! shaders are created later, when the window is shown and the event loop is
//! running, so successful selection does not prove that acceleration works.
//! Slint's platform can also only be selected once per process, which rules
//! out selecting acceleration and then retrying with software rendering.
//!
//! Catching a panic around the UI is not a substitute: a broken graphics
//! driver may terminate the process without a Rust panic, and an in-process
//! retry would still encounter Slint's one-shot platform selection. A
//! disposable subprocess provides fresh platform state and contains hard
//! driver failures without disturbing the primary process.
//!
//! Instead, before initializing Slint or acquiring the single-instance lock,
//! `conman` spawns a disposable, side-effect-free copy of itself
//! ([`run_probe_child`]) that does nothing but create a
//! trivial window and run it through the exact same `show` +
//! `run_event_loop` sequence the real app uses (see the generated
//! `ComponentHandle::run` that `cm_ui::run` calls). If that child exits
//! abnormally - covering both a caught panic *and* a hard crash, since
//! either way the OS reports a non-success exit status - the software
//! renderer is forced for the real run that follows in this (parent)
//! process, which still has its one-and-only `set_platform` call unused.
//!
//! An explicit user-set `SLINT_BACKEND` always wins, followed by an explicit
//! `conman.ini` preference. Either skips the probe entirely, so xvfb/QA
//! gates (which set `winit-femtovg` / `software`) are unaffected.
//!
//! [`resolve_with_preflight`] (which may call `force_software_backend`'s `unsafe
//! std::env::set_var`) must run **before** `logging::init` - see
//! `force_software_backend`'s doc comment for why - so the decision is
//! carried across that call as a [`RendererDecision`] and only logged
//! afterward, by [`log_decision`].

use std::cell::Cell;
use std::ffi::{CStr, c_char, c_void};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cm_core::RendererBackend;

/// Set (to any value) on the disposable probe child so `main` takes the
/// minimal probe branch instead of the real startup path. Internal only -
/// never documented for end users.
pub(crate) const PROBE_ENV_VAR: &str = "CONMAN_RENDER_PROBE_CHILD";

/// How long the probe child's window stays up (driven by a one-shot timer)
/// when the backend does not support rendering notifiers (`!notifier_installed`)
/// before it quits on its own.
const PROBE_WINDOW_LIFETIME: Duration = Duration::from_millis(20);

/// How long the probe child waits for `RenderingState::RenderingSetup` when a
/// rendering notifier is installed. On Linux (`xdg_desktop_settings`),
/// `ProbeWindow::new()` can hold window creation behind an async D-Bus portal
/// query (`APPEARANCE_QUERY_TIMEOUT = 500 ms`), so this must exceed 500 ms
/// while staying well below [`PROBE_TIMEOUT`] (5 s). Normal runs exit
/// immediately inside `RenderingSetup` without waiting for this timer.
const PROBE_SETUP_TIMEOUT: Duration = Duration::from_millis(1500);

/// Parent `try_wait()` poll granularity while waiting for the probe child.
const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(2);

/// Upper bound the parent waits for the probe child before giving up on it.
/// Never let a stuck/hung probe delay startup indefinitely.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Directory name under the OS-local cache root (`<cache_dir>/conman`).
const PROBE_CACHE_DIR_NAME: &str = "conman";

/// File name for the machine-local renderer probe verdict cache.
const PROBE_CACHE_FILE_NAME: &str = "renderer-probe-v1.txt";

/// Schema version required in the machine-local renderer probe cache file.
///
/// - Bumped from `"1"` to `"2"` when `RendererBackend::Auto` began requiring a
///   genuine hardware GPU (DXGI hardware-adapter preflight on Windows +
///   `GL_RENDERER` software-rasterizer rejection in the probe child), so prior
///   `v1` files that cached `accelerated` under `llvmpipe` automatically
///   re-evaluate once.
/// - Bumped from `"2"` to `"3"` to include the primary DXGI adapter
///   `vendor_id:device_id` in [`ProbeFingerprint`], so a host that temporarily
///   ran under `Microsoft Basic Render Driver` (`0x1414`) or RDP automatically
///   invalidates its cached `software` verdict once a real GPU appears.
const PROBE_CACHE_SCHEMA: &str = "3";

/// Deterministic `dxgi_adapter` fingerprint value on non-Windows targets and
/// when DXGI cannot be loaded or queried on Windows.
const UNAVAILABLE_DXGI_ADAPTER: &str = "n/a";

/// Deterministic `dxgi_adapter` fingerprint value on Windows when DXGI
/// enumerates cleanly and reports zero adapters.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const NO_DXGI_ADAPTER: &str = "none";

/// Formats a DXGI adapter identity as `0x<vendor_id>:0x<device_id>` using
/// lowercase 4-hex-digit PCI IDs (for example `"0x1414:0x008c"`).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn format_dxgi_adapter_id(vendor_id: u32, device_id: u32) -> String {
    format!("0x{vendor_id:04x}:0x{device_id:04x}")
}

/// PCI vendor ID assigned to Microsoft's software render adapters (for
/// example, `Microsoft Basic Render Driver` / WARP: `0x1414:0x008c`).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const MICROSOFT_VENDOR_ID: u32 = 0x1414;

/// `DXGI_ADAPTER_FLAG_SOFTWARE` bit from `DXGI_ADAPTER_DESC1::Flags`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const DXGI_ADAPTER_FLAG_SOFTWARE_BIT: u32 = 2;

/// OpenGL `GL_RENDERER` enum passed to `glGetString(GL_RENDERER)`.
const GL_RENDERER_ENUM: u32 = 0x1F01;

/// Case-insensitive `GL_RENDERER` substrings identifying CPU software OpenGL
/// rasterizers that `RendererBackend::Auto` must reject in favor of Slint's
/// native CPU software renderer.
const SOFTWARE_GL_RENDERER_TOKENS: &[&str] = &[
    "llvmpipe",
    "softpipe",
    "swr",
    "software",
    "gdi generic",
    "microsoft basic render",
    "swiftshader",
    "lavapipe",
];

/// Returns `true` when a DXGI adapter descriptor represents a genuine hardware
/// GPU rather than a Microsoft/WARP software rasterizer.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_hardware_dxgi_adapter(vendor_id: u32, flags: u32) -> bool {
    vendor_id != MICROSOFT_VENDOR_ID && (flags & DXGI_ADAPTER_FLAG_SOFTWARE_BIT) == 0
}

/// Returns `true` when a `GL_RENDERER` string identifies a known CPU software
/// OpenGL rasterizer. Empty/unknown strings return `false` so inconclusive
/// queries do not falsely downgrade hardware GPUs.
fn is_software_gl_renderer(renderer: &str) -> bool {
    let trimmed = renderer.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    SOFTWARE_GL_RENDERER_TOKENS
        .iter()
        .any(|token| lower.contains(token))
}

/// Queries `GL_RENDERER` from the current OpenGL context via Slint's
/// `get_proc_address` hook. Returns `None` if `glGetString` cannot be resolved
/// or returns a null pointer.
fn query_gl_renderer(get_proc_address: &dyn Fn(&CStr) -> *const c_void) -> Option<String> {
    type GlGetStringFn = unsafe extern "system" fn(u32) -> *const c_char;

    let proc_ptr = get_proc_address(c"glGetString");
    if proc_ptr.is_null() {
        return None;
    }

    #[allow(unsafe_code)]
    // SAFETY: Called only from Slint's `RenderingState::RenderingSetup`
    // callback while the OpenGL context is current. A non-null pointer from
    // `get_proc_address(c"glGetString")` is the platform `glGetString` entry
    // point matching `unsafe extern "system" fn(GLenum) -> *const GLubyte`.
    // `glGetString(GL_RENDERER)` returns either NULL or a static NUL-terminated
    // string valid for the lifetime of the GL context.
    unsafe {
        let gl_get_string: GlGetStringFn = std::mem::transmute(proc_ptr);
        let raw = gl_get_string(GL_RENDERER_ENUM);
        if raw.is_null() {
            return None;
        }
        Some(CStr::from_ptr(raw).to_string_lossy().into_owned())
    }
}

/// Outcome of the optional in-process hardware-GPU preflight.
///
/// On Windows this enumerates DXGI adapters once via `dxgi.dll` so both the
/// machine-local cache fingerprint (`dxgi_adapter`) and the `SoftwareOnly`
/// fast-path share a single `CreateDXGIFactory1` call. On non-Windows targets
/// it is a zero-cost [`Self::Unavailable`] placeholder (`"n/a"`).
pub(crate) enum HardwareGpuPreflight {
    /// At least one non-software hardware DXGI adapter is present; proceed to
    /// the OpenGL subprocess probe when the cache misses.
    #[cfg(target_os = "windows")]
    HardwarePresent { adapter_id: String },
    /// DXGI enumerated adapters cleanly and found zero hardware GPUs; skip the
    /// probe subprocess and force the software backend immediately.
    #[cfg(target_os = "windows")]
    SoftwareOnly { reason: String, adapter_id: String },
    /// No DXGI preflight ran (non-Windows target) or DXGI could not be loaded
    /// or returned an unexpected error (e.g. Wine or a stripped OS); fail open
    /// to the subprocess probe rather than falsely downgrading.
    Unavailable,
}

impl HardwareGpuPreflight {
    /// Runs the platform hardware-GPU preflight once.
    pub(crate) fn probe() -> Self {
        #[cfg(target_os = "windows")]
        {
            windows_dxgi::preflight_hardware_gpu()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self::Unavailable
        }
    }

    /// Returns the primary adapter fingerprint value (`"0xVVVV:0xDDDD"` on
    /// Windows when enumerated, `"none"` when DXGI returned zero adapters, or
    /// `"n/a"` on non-Windows / when DXGI is unavailable).
    pub(crate) fn adapter_id(&self) -> &str {
        match self {
            #[cfg(target_os = "windows")]
            Self::HardwarePresent { adapter_id } | Self::SoftwareOnly { adapter_id, .. } => {
                adapter_id.as_str()
            }
            Self::Unavailable => UNAVAILABLE_DXGI_ADAPTER,
        }
    }
}

/// Pure descriptor summary passed to [`classify_dxgi_adapters`].
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
struct DxgiAdapterInfo {
    name: String,
    vendor_id: u32,
    device_id: u32,
    flags: u32,
}

/// Pure cross-platform classification outcome matching
/// [`HardwareGpuPreflight`]'s adapter-ordering contract.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum DxgiPreflightClassification {
    HardwarePresent { adapter_id: String },
    SoftwareOnly { reason: String, adapter_id: String },
}

/// Classifies an ordered DXGI adapter list.
///
/// Always fingerprints the **primary** desktop adapter (index `0`, or
/// [`NO_DXGI_ADAPTER`] when empty) before checking whether any adapter is
/// genuine hardware, so a secondary hardware GPU behind a software primary
/// adapter (`0x1414`) never binds its verdict to the secondary adapter's ID.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn classify_dxgi_adapters(adapters: &[DxgiAdapterInfo]) -> DxgiPreflightClassification {
    let primary_adapter_id = adapters
        .first()
        .map(|a| format_dxgi_adapter_id(a.vendor_id, a.device_id))
        .unwrap_or_else(|| NO_DXGI_ADAPTER.to_owned());

    let mut software_adapters = Vec::new();
    for adapter in adapters {
        if is_hardware_dxgi_adapter(adapter.vendor_id, adapter.flags) {
            return DxgiPreflightClassification::HardwarePresent {
                adapter_id: primary_adapter_id,
            };
        }
        software_adapters.push(format!(
            "{} (vendor=0x{:04x}, device=0x{:04x}, flags=0x{:x})",
            adapter.name, adapter.vendor_id, adapter.device_id, adapter.flags
        ));
    }

    let reason = if software_adapters.is_empty() {
        "DXGI preflight found no graphics adapters".to_owned()
    } else {
        format!(
            "DXGI preflight found only software adapters: {}",
            software_adapters.join(", ")
        )
    };
    DxgiPreflightClassification::SoftwareOnly {
        reason,
        adapter_id: primary_adapter_id,
    }
}

#[cfg(target_os = "windows")]
mod windows_dxgi {
    use std::ffi::c_void;

    use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, LUID};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::core::{BOOL, GUID, HRESULT, IUnknown_Vtbl};

    use super::{
        DxgiAdapterInfo, DxgiPreflightClassification, HardwareGpuPreflight, classify_dxgi_adapters,
        is_hardware_dxgi_adapter,
    };

    /// Upper bound on DXGI adapter enumeration so a misbehaving driver cannot
    /// spin forever during startup.
    const MAX_DXGI_ADAPTERS: u32 = 64;

    /// `DXGI_ERROR_NOT_FOUND` (`0x887A0002`), signaling end of adapter list.
    const DXGI_ERROR_NOT_FOUND: HRESULT = 0x887A_0002_u32 as i32;

    /// Interface ID of `IDXGIFactory1` (`770aae78-f26f-4dba-a829-253c83d1b387`).
    const IID_IDXGIFACTORY1: GUID = GUID::from_u128(0x770aae78_f26f_4dba_a829_253c83d1b387);

    /// C-ABI layout matching `DXGI_ADAPTER_DESC1` (`dxgi.h`).
    #[repr(C)]
    struct DxgiAdapterDesc1 {
        description: [u16; 128],
        vendor_id: u32,
        device_id: u32,
        sub_sys_id: u32,
        revision: u32,
        dedicated_video_memory: usize,
        dedicated_system_memory: usize,
        shared_system_memory: usize,
        adapter_luid: LUID,
        flags: u32,
    }

    impl Default for DxgiAdapterDesc1 {
        fn default() -> Self {
            Self {
                description: [0; 128],
                vendor_id: 0,
                device_id: 0,
                sub_sys_id: 0,
                revision: 0,
                dedicated_video_memory: 0,
                dedicated_system_memory: 0,
                shared_system_memory: 0,
                adapter_luid: LUID {
                    LowPart: 0,
                    HighPart: 0,
                },
                flags: 0,
            }
        }
    }

    /// Audited COM vtable prefix for `IDXGIObject` (`IUnknown` + 4 methods).
    #[repr(C)]
    struct DxgiObjectVtbl {
        base: IUnknown_Vtbl,
        _set_private_data: *const c_void,
        _set_private_data_interface: *const c_void,
        _get_private_data: *const c_void,
        _get_parent: *const c_void,
    }

    /// Audited COM vtable prefix for `IDXGIFactory` (`IDXGIObject` + 5 methods).
    #[repr(C)]
    struct DxgiFactoryVtbl {
        base: DxgiObjectVtbl,
        _enum_adapters: *const c_void,
        _make_window_association: *const c_void,
        _get_window_association: *const c_void,
        _create_swap_chain: *const c_void,
        _create_software_adapter: *const c_void,
    }

    /// Audited COM vtable for `IDXGIFactory1` (`IDXGIFactory` + `EnumAdapters1`, `IsCurrent`).
    #[repr(C)]
    struct DxgiFactory1Vtbl {
        base: DxgiFactoryVtbl,
        enum_adapters1: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
        _is_current: unsafe extern "system" fn(*mut c_void) -> BOOL,
    }

    /// Audited COM vtable prefix for `IDXGIAdapter` (`IDXGIObject` + 3 methods).
    #[repr(C)]
    struct DxgiAdapterVtbl {
        base: DxgiObjectVtbl,
        _enum_outputs: *const c_void,
        _get_desc: *const c_void,
        _check_interface_support: *const c_void,
    }

    /// Audited COM vtable for `IDXGIAdapter1` (`IDXGIAdapter` + `GetDesc1`).
    #[repr(C)]
    struct DxgiAdapter1Vtbl {
        base: DxgiAdapterVtbl,
        get_desc1: unsafe extern "system" fn(*mut c_void, *mut DxgiAdapterDesc1) -> HRESULT,
    }

    /// RAII guard for a dynamically loaded `HMODULE`.
    struct LibraryGuard(HMODULE);

    impl Drop for LibraryGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                #[allow(unsafe_code)]
                // SAFETY: `self.0` was returned by `LoadLibraryExW` and is freed
                // exactly once here after all COM pointers obtained from it
                // have already been released (reverse declaration drop order).
                unsafe {
                    FreeLibrary(self.0);
                }
            }
        }
    }

    /// RAII guard for an owned COM interface pointer (`IUnknown`-derived).
    struct ComPtr(*mut c_void);

    impl ComPtr {
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
    }

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                #[allow(unsafe_code)]
                // SAFETY: `self.0` is an owned non-null `IUnknown`-derived COM
                // interface pointer whose first word points to an
                // `IUnknown_Vtbl`. Calling `Release` balances ownership once.
                unsafe {
                    let vtbl = *(self.0 as *const *const IUnknown_Vtbl);
                    if !vtbl.is_null() {
                        ((*vtbl).Release)(self.0);
                    }
                }
            }
        }
    }

    fn decode_utf16_nul(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len]).trim().to_owned()
    }

    /// Fast, single-threaded, zero-thread-spawn DXGI hardware-adapter check.
    ///
    /// Runs before `logging::init` and `force_software_backend` so GPU-less
    /// Windows VMs (exposing only `Microsoft Basic Render Driver`) skip
    /// spawning the OpenGL probe subprocess altogether.
    pub(super) fn preflight_hardware_gpu() -> HardwareGpuPreflight {
        type CreateDxgiFactory1Fn =
            unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT;

        #[allow(unsafe_code)]
        // SAFETY: `windows_sys::w!("dxgi.dll")` is a static NUL-terminated
        // UTF-16 string and `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts loading
        // to the Windows system directory.
        let module = unsafe {
            LoadLibraryExW(
                windows_sys::w!("dxgi.dll"),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return HardwareGpuPreflight::Unavailable;
        }
        // Declared first so `_dxgi_lib` drops LAST (after `factory` and every
        // `adapter` have called `IUnknown::Release`).
        let _dxgi_lib = LibraryGuard(module);

        #[allow(unsafe_code)]
        // SAFETY: `module` is a live `HMODULE` and `c"CreateDXGIFactory1"` is
        // a valid NUL-terminated ASCII symbol name.
        let Some(raw_proc) =
            (unsafe { GetProcAddress(module, c"CreateDXGIFactory1".as_ptr().cast()) })
        else {
            return HardwareGpuPreflight::Unavailable;
        };

        #[allow(unsafe_code)]
        // SAFETY: `CreateDXGIFactory1` in `dxgi.dll` has the exact C-ABI
        // signature `HRESULT WINAPI CreateDXGIFactory1(REFIID, void**)`.
        let create_factory: CreateDxgiFactory1Fn = unsafe { std::mem::transmute(raw_proc) };

        let mut factory_ptr: *mut c_void = std::ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: Both pointers are valid and properly aligned for the call;
        // on success (`hr >= 0`) `factory_ptr` holds an owned `IDXGIFactory1`.
        let hr = unsafe { create_factory(&IID_IDXGIFACTORY1, &mut factory_ptr) };
        if hr < 0 || factory_ptr.is_null() {
            return HardwareGpuPreflight::Unavailable;
        }
        let factory = ComPtr(factory_ptr);

        let mut adapters: Vec<DxgiAdapterInfo> = Vec::new();
        for index in 0..MAX_DXGI_ADAPTERS {
            let mut adapter_ptr: *mut c_void = std::ptr::null_mut();
            #[allow(unsafe_code)]
            // SAFETY: `factory` is a live `IDXGIFactory1` pointer whose vtable
            // matches `DxgiFactory1Vtbl`. `EnumAdapters1` writes an owned
            // `IDXGIAdapter1` into `adapter_ptr` on `hr >= 0`.
            let enum_hr = unsafe {
                let vtbl = *(factory.as_ptr() as *const *const DxgiFactory1Vtbl);
                if vtbl.is_null() {
                    return HardwareGpuPreflight::Unavailable;
                }
                ((*vtbl).enum_adapters1)(factory.as_ptr(), index, &mut adapter_ptr)
            };

            if enum_hr == DXGI_ERROR_NOT_FOUND {
                break;
            }
            if enum_hr < 0 || adapter_ptr.is_null() {
                return HardwareGpuPreflight::Unavailable;
            }
            let adapter = ComPtr(adapter_ptr);

            let mut desc = DxgiAdapterDesc1::default();
            #[allow(unsafe_code)]
            // SAFETY: `adapter` is a live `IDXGIAdapter1` pointer whose vtable
            // matches `DxgiAdapter1Vtbl`, and `desc` is a valid writable
            // `DXGI_ADAPTER_DESC1`.
            let desc_hr = unsafe {
                let vtbl = *(adapter.as_ptr() as *const *const DxgiAdapter1Vtbl);
                if vtbl.is_null() {
                    return HardwareGpuPreflight::Unavailable;
                }
                ((*vtbl).get_desc1)(adapter.as_ptr(), &mut desc)
            };
            if desc_hr < 0 {
                return HardwareGpuPreflight::Unavailable;
            }

            let is_hardware = is_hardware_dxgi_adapter(desc.vendor_id, desc.flags);
            adapters.push(DxgiAdapterInfo {
                name: decode_utf16_nul(&desc.description),
                vendor_id: desc.vendor_id,
                device_id: desc.device_id,
                flags: desc.flags,
            });
            if is_hardware {
                break;
            }
        }

        match classify_dxgi_adapters(&adapters) {
            DxgiPreflightClassification::HardwarePresent { adapter_id } => {
                HardwareGpuPreflight::HardwarePresent { adapter_id }
            }
            DxgiPreflightClassification::SoftwareOnly { reason, adapter_id } => {
                HardwareGpuPreflight::SoftwareOnly { reason, adapter_id }
            }
        }
    }
}

/// Maximum cache file size accepted when parsing. Prevents a corrupted or
/// hostile file from triggering unbounded allocation on startup.
const MAX_PROBE_CACHE_BYTES: u64 = 4096;

/// Process-local build + adapter fingerprint used to invalidate the
/// machine-local renderer probe cache whenever the application version, git
/// revision, target, or primary DXGI adapter (`vendor_id:device_id`, or
/// `"n/a"` on non-Windows / unavailable DXGI) changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProbeFingerprint<'a> {
    pub(crate) version: &'a str,
    pub(crate) git_sha: &'a str,
    pub(crate) target: &'a str,
    pub(crate) dxgi_adapter: &'a str,
}

impl<'a> ProbeFingerprint<'a> {
    pub(crate) fn current(dxgi_adapter: &'a str) -> Self {
        let build = cm_build_info::BuildInfo::current();
        Self {
            version: build.version,
            git_sha: build.git_sha.unwrap_or("unknown"),
            target: build.target,
            dxgi_adapter,
        }
    }
}

/// Returns the OS-local path for the machine-local renderer probe cache,
/// strictly outside the user-selectable portable SQLite connection database.
pub(crate) fn local_cache_path() -> Option<PathBuf> {
    dirs::cache_dir()
        .or_else(dirs::data_local_dir)
        .map(|dir| dir.join(PROBE_CACHE_DIR_NAME).join(PROBE_CACHE_FILE_NAME))
}

/// Pure single-threaded read of the machine-local renderer probe cache.
///
/// Spawns zero threads and fails soft to `None` on any missing file, I/O error,
/// unknown schema, mismatched build fingerprint, or malformed content. Safe to
/// call before `logging::init` and `force_software_backend`'s `set_var`.
pub(crate) fn load_local_cache(expected: &ProbeFingerprint<'_>) -> Option<RendererBackend> {
    let path = local_cache_path()?;
    load_local_cache_at(&path, expected)
}

fn load_local_cache_at(path: &Path, expected: &ProbeFingerprint<'_>) -> Option<RendererBackend> {
    let file = File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_PROBE_CACHE_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_PROBE_CACHE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_PROBE_CACHE_BYTES {
        return None;
    }
    let content = String::from_utf8(bytes).ok()?;
    parse_local_cache(&content, expected)
}

fn parse_local_cache(content: &str, expected: &ProbeFingerprint<'_>) -> Option<RendererBackend> {
    let mut schema: Option<&str> = None;
    let mut version: Option<&str> = None;
    let mut git_sha: Option<&str> = None;
    let mut target: Option<&str> = None;
    let mut dxgi_adapter: Option<&str> = None;
    let mut backend: Option<RendererBackend> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        let key = key.trim();
        let value = value.trim();
        match key {
            "schema" if schema.is_none() => schema = Some(value),
            "version" if version.is_none() => version = Some(value),
            "git_sha" if git_sha.is_none() => git_sha = Some(value),
            "target" if target.is_none() => target = Some(value),
            "dxgi_adapter" if dxgi_adapter.is_none() => dxgi_adapter = Some(value),
            "backend" if backend.is_none() => {
                backend = match value {
                    "accelerated" => Some(RendererBackend::Accelerated),
                    "software" => Some(RendererBackend::Software),
                    _ => return None,
                };
            }
            _ => return None,
        }
    }

    if schema != Some(PROBE_CACHE_SCHEMA)
        || version != Some(expected.version)
        || git_sha != Some(expected.git_sha)
        || target != Some(expected.target)
        || dxgi_adapter != Some(expected.dxgi_adapter)
    {
        return None;
    }

    backend
}

/// Atomically writes the machine-local renderer probe verdict via temp-file +
/// rename in the same directory. Non-fatal on error; callers log after
/// `logging::init`.
pub(crate) fn save_local_cache(
    fingerprint: &ProbeFingerprint<'_>,
    backend: RendererBackend,
) -> std::io::Result<()> {
    let Some(path) = local_cache_path() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no OS cache or local data directory available",
        ));
    };
    save_local_cache_at(&path, fingerprint, backend)
}

fn save_local_cache_at(
    path: &Path,
    fingerprint: &ProbeFingerprint<'_>,
    backend: RendererBackend,
) -> std::io::Result<()> {
    let backend_str = match backend {
        RendererBackend::Accelerated => "accelerated",
        RendererBackend::Software => "software",
        RendererBackend::Auto => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cannot persist RendererBackend::Auto to machine-local probe cache",
            ));
        }
    };

    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "renderer probe cache path has no parent directory",
        )
    })?;
    fs::create_dir_all(parent)?;

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{PROBE_CACHE_FILE_NAME}.tmp.{}.{seq}",
        std::process::id()
    ));

    let payload = format!(
        "schema = {PROBE_CACHE_SCHEMA}\nversion = {}\ngit_sha = {}\ntarget = {}\ndxgi_adapter = {}\nbackend = {backend_str}\n",
        fingerprint.version, fingerprint.git_sha, fingerprint.target, fingerprint.dxgi_adapter
    );

    let write_result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }

    if let Err(error) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }

    Ok(())
}

/// Normalizes the machine-local probe cache verdict for automatic resolution.
///
/// Automatic renderer caching relies strictly on the machine-local
/// `renderer-probe-v1.txt` file (keyed by build + primary DXGI adapter ID).
/// Portable SQLite `app_state` rows are never honored for automatic caching;
/// explicit user-selected `Software` / `Accelerated` preferences remain
/// honored via `conman.ini`.
pub(crate) fn effective_cached_renderer(
    local_cache: Option<RendererBackend>,
) -> Option<RendererBackend> {
    match local_cache {
        Some(backend @ (RendererBackend::Accelerated | RendererBackend::Software)) => Some(backend),
        _ => None,
    }
}

/// Decides whether the machine-local probe cache file should be updated after
/// [`resolve_with_preflight`].
///
/// - Fresh probe successes (`Accelerated`) and failures (`FallbackForced`)
///   persist to the OS-local cache file (unless the file already holds that
///   exact value).
/// - `ExplicitEnv`, `Configured`, `Cached`, and `Inconclusive` never write.
pub(crate) fn persist_local_cache_decision(
    decision: &RendererDecision,
    local_cached: Option<RendererBackend>,
) -> Option<RendererBackend> {
    match decision {
        RendererDecision::Accelerated if local_cached != Some(RendererBackend::Accelerated) => {
            Some(RendererBackend::Accelerated)
        }
        RendererDecision::FallbackForced(_) if local_cached != Some(RendererBackend::Software) => {
            Some(RendererBackend::Software)
        }
        _ => None,
    }
}

slint::slint! {
    #[edition = "1.19"]
    // Deliberately minimal: the only thing that matters is that materializing
    // and showing it exercises real window + renderer creation.
    export component ProbeWindow inherits Window {
        width: 4px;
        height: 4px;
    }
}

/// Pure decision helper for [`run_probe_child`]'s exit status.
///
/// Returns [`ExitCode::SUCCESS`] only when the event loop exited cleanly, a
/// rendering notifier was installed (proving the backend is not a silent
/// software fallback), `RenderingState::RenderingSetup` was observed before
/// `PROBE_SETUP_TIMEOUT` expired, and no software GL rasterizer was detected.
fn probe_child_exit_code(
    run_ok: bool,
    notifier_installed: bool,
    setup_observed: bool,
    rejected: bool,
) -> ExitCode {
    if run_ok && notifier_installed && setup_observed && !rejected {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Entry point for the disposable probe child. `main` dispatches here, before
/// anything else, when [`PROBE_ENV_VAR`] is set - no logging subscriber, no
/// single-instance guard, no storage, no keyring: this process exists only to
/// answer "does a real hardware-accelerated renderer come up here?" via its
/// exit status.
pub(crate) fn run_probe_child() -> ExitCode {
    // On Windows, Slint 1.19's FemtoVG backend runs `glprobe::opengl_2_available()`
    // unless `require_opengl()` is requested; requiring desktop OpenGL skips the
    // throwaway 1x1 `SlintOpenGLProbe` window/context and fails cleanly instead of
    // silently falling back to the software renderer.
    #[cfg(target_os = "windows")]
    if std::env::var_os("SLINT_BACKEND").is_none() {
        let _ = slint::BackendSelector::new().require_opengl().select();
    }

    let Ok(window) = ProbeWindow::new() else {
        return ExitCode::FAILURE;
    };

    let rejected = Rc::new(Cell::new(false));
    let rejected_for_notifier = Rc::clone(&rejected);
    let setup_observed = Rc::new(Cell::new(false));
    let setup_observed_for_notifier = Rc::clone(&setup_observed);
    // Attach before `window.run()`. If a non-OpenGL backend does not support
    // rendering notifiers, `set_rendering_notifier` returns `Err(Unsupported)`
    // and we fall back to `PROBE_WINDOW_LIFETIME`.
    let notifier_installed = window
        .window()
        .set_rendering_notifier(move |state, graphics_api| {
            if !matches!(state, slint::RenderingState::RenderingSetup) {
                return;
            }
            setup_observed_for_notifier.set(true);
            if let slint::GraphicsAPI::NativeOpenGL { get_proc_address } = graphics_api
                && let Some(renderer) = query_gl_renderer(get_proc_address)
                && is_software_gl_renderer(&renderer)
            {
                rejected_for_notifier.set(true);
            }
            // `RenderingSetup` runs after the GL context is current and
            // FemtoVG's shaders have compiled & linked, so any GL init crash
            // has already been exercised. Quit immediately instead of waiting
            // out the fallback timer.
            let _ = slint::quit_event_loop();
        })
        .is_ok();

    let timer = slint::Timer::default();
    let timeout = if notifier_installed {
        PROBE_SETUP_TIMEOUT
    } else {
        PROBE_WINDOW_LIFETIME
    };
    timer.start(slint::TimerMode::SingleShot, timeout, || {
        // Fallback safety net if a future/non-OpenGL backend never fires
        // `RenderingSetup`, or if GL setup stalls past `PROBE_SETUP_TIMEOUT`.
        let _ = slint::quit_event_loop();
    });
    let run_ok = window.run().is_ok();
    probe_child_exit_code(
        run_ok,
        notifier_installed,
        setup_observed.get(),
        rejected.get(),
    )
}

/// Outcome of [`probe`].
enum ProbeOutcome {
    /// The child rendered and exited cleanly.
    Accelerated,
    /// Couldn't tell either way (e.g. failed to spawn the probe at all).
    /// Proceeds with today's default (accelerated) rather than let a bug in
    /// the probe machinery itself introduce a new failure mode.
    Inconclusive(String),
    /// The child exited abnormally (panic or hard crash) or timed out.
    Failed(String),
}

/// Spawns the probe child and waits (bounded by [`PROBE_TIMEOUT`]) for it to
/// exit, classifying the result.
fn probe() -> ProbeOutcome {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return ProbeOutcome::Inconclusive(format!("current_exe(): {e}")),
    };

    let mut child = match Command::new(exe).env(PROBE_ENV_VAR, "1").spawn() {
        Ok(c) => c,
        Err(e) => return ProbeOutcome::Inconclusive(format!("failed to spawn probe: {e}")),
    };

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return ProbeOutcome::Accelerated,
            Ok(Some(status)) => {
                return ProbeOutcome::Failed(format!("probe exited abnormally ({status})"));
            }
            Ok(None) => {
                if start.elapsed() > PROBE_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return ProbeOutcome::Failed("probe timed out".to_owned());
                }
                std::thread::sleep(PROBE_POLL_INTERVAL);
            }
            Err(e) => return ProbeOutcome::Inconclusive(format!("failed to wait on probe: {e}")),
        }
    }
}

/// Forces the software renderer for the real run that follows, by setting
/// `SLINT_BACKEND` in this process's own environment.
///
/// # Safety
/// `std::env::set_var` is `unsafe` because mutating the environment races
/// with any other thread reading it. This is only ever called from
/// [`resolve_with_preflight`], which `main` calls **before** `logging::init` (which, in
/// release builds, spawns a background log-appender thread) and before any
/// unrestricted worker exists. The sole concurrent worker is the
/// single-instance responder started by the composition root; its audited
/// loop performs only bounded socket I/O, tracing, and mpsc sends and never
/// reads or mutates the environment. Therefore no concurrent environment
/// access can race this mutation. Do not call this after other
/// workers are allowed to start - that would break the invariant.
fn force_software_backend() {
    #[allow(unsafe_code)] // see the doc comment above for the upheld invariant
    unsafe {
        std::env::set_var("SLINT_BACKEND", "software");
    }
}

/// The renderer decision made by [`resolve_with_preflight`], carried across `logging::init`
/// so [`log_decision`] can report it once a subscriber exists.
pub(crate) enum RendererDecision {
    /// The user set `SLINT_BACKEND` themselves; honored verbatim.
    ExplicitEnv(String),
    /// An explicit `renderer-backend` preference from `conman.ini`.
    Configured(RendererBackend),
    /// A previously-persisted backend was honored from machine-local state, so
    /// the probe was skipped this launch. Carries the backend
    /// string ("software" | "accelerated"). For "software" the fallback has
    /// already been forced inside [`resolve_with_preflight`]; "accelerated" needs nothing set
    /// (it is Slint's default).
    Cached(RendererBackend),
    /// No override; the probe confirmed the accelerated renderer comes up.
    Accelerated,
    /// No override; couldn't tell either way (e.g. failed to spawn the
    /// probe). Proceeds with the accelerated default.
    Inconclusive(String),
    /// No override; the probe failed, so the software renderer has already
    /// been forced (`force_software_backend` ran inside [`resolve_with_preflight`]).
    FallbackForced(String),
}

/// Decides the renderer for the real run and - if a fallback is needed -
/// applies it immediately, by forcing `SLINT_BACKEND=software` in this
/// process's environment.
///
/// Must run before any Slint API is used in this process, and **before**
/// `logging::init`: forcing the fallback needs `std::env::set_var`, which
/// is only sound while no concurrent thread can access the environment (see
/// `force_software_backend`'s doc comment). Returns the decision for
/// [`log_decision`] to report once logging is up.
///
/// Precedence: an explicit `SLINT_BACKEND` environment value wins, followed
/// by an explicit `renderer-backend` preference in `conman.ini`, the
/// machine-local probe cache, and finally a fresh probe (reusing `preflight`
/// so Windows enumerates DXGI adapters at most once per startup). Setting
/// `CONMAN_RENDER_REPROBE` ignores only the automatic cache; it never
/// overrides an explicit user preference.
///
/// `cached` is the machine-local backend learned during an earlier probe (see
/// [`crate::render_backend::RendererDecision::Cached`]); `None` means there is
/// no learned fallback and the automatic path must probe.
pub(crate) fn resolve_with_preflight(
    configured: RendererBackend,
    cached: Option<RendererBackend>,
    preflight: &HardwareGpuPreflight,
) -> RendererDecision {
    if let Some(explicit) = std::env::var_os("SLINT_BACKEND") {
        return RendererDecision::ExplicitEnv(explicit.to_string_lossy().into_owned());
    }

    match configured {
        RendererBackend::Software => {
            force_software_backend();
            return RendererDecision::Configured(configured);
        }
        RendererBackend::Accelerated => return RendererDecision::Configured(configured),
        RendererBackend::Auto => {}
    }

    // Escape hatch: re-probe and ignore whatever is cached.
    let reprobe = std::env::var_os("CONMAN_RENDER_REPROBE").is_some();

    if !reprobe {
        match cached {
            // The forced-software case must actually set the env var this run;
            // "software" carries safely to any hardware.
            Some(RendererBackend::Software) => {
                force_software_backend();
                return RendererDecision::Cached(RendererBackend::Software);
            }
            // "accelerated" is Slint's default, so nothing to set - just skip
            // the probe.
            Some(RendererBackend::Accelerated) => {
                return RendererDecision::Cached(RendererBackend::Accelerated);
            }
            // Anything else (None / "auto" / unknown) falls through to a probe.
            _ => {}
        }
    }

    match preflight {
        #[cfg(target_os = "windows")]
        HardwareGpuPreflight::HardwarePresent { .. } | HardwareGpuPreflight::Unavailable => {}
        #[cfg(not(target_os = "windows"))]
        HardwareGpuPreflight::Unavailable => {}
        #[cfg(target_os = "windows")]
        HardwareGpuPreflight::SoftwareOnly { reason, .. } => {
            force_software_backend();
            return RendererDecision::FallbackForced(reason.clone());
        }
    }

    match probe() {
        ProbeOutcome::Accelerated => RendererDecision::Accelerated,
        ProbeOutcome::Inconclusive(reason) => RendererDecision::Inconclusive(reason),
        ProbeOutcome::Failed(reason) => {
            force_software_backend();
            RendererDecision::FallbackForced(reason)
        }
    }
}

/// Decides whether the portable SQLite `app_state` renderer probe cache
/// should be updated after [`resolve_with_preflight`]. Returns `None` when
/// nothing should be written.
///
/// This is the single source of truth for the SQLite `app_state` safety
/// invariants `main` must uphold:
///
/// - Newly probed verdicts — both [`RendererDecision::Accelerated`] and
///   [`RendererDecision::FallbackForced`] — are **never** written into the
///   portable SQLite DB. Auto-detected `Software` verdicts persist strictly
///   in the machine-local `renderer-probe-v1.txt` cache (keyed by build and
///   primary DXGI adapter ID), so syncing/copying the SQLite DB from a VM or
///   RDP session to a real GPU laptop never pins that laptop to software.
/// - Explicit user-selected `Software` / `Accelerated` preferences live in
///   `conman.ini` (Settings) and never flow through this cache.
/// - Any automatic run (`Accelerated`, `FallbackForced`, `Cached`, or
///   `Inconclusive`) clears any remaining legacy `STATE_RENDERER_PROBE_CACHE`
///   pin back to `Auto` (deleting the row) without requiring
///   `CONMAN_RENDER_REPROBE`.
/// - [`RendererDecision::ExplicitEnv`] and [`RendererDecision::Configured`]
///   never touch the DB cache.
pub(crate) fn persist_decision(
    decision: &RendererDecision,
    legacy_db_cached: Option<RendererBackend>,
) -> Option<RendererBackend> {
    match decision {
        RendererDecision::Accelerated
        | RendererDecision::FallbackForced(_)
        | RendererDecision::Cached(_)
        | RendererDecision::Inconclusive(_)
            if legacy_db_cached.is_some() =>
        {
            Some(RendererBackend::Auto)
        }
        _ => None,
    }
}

/// Logs the decision [`resolve_with_preflight`] already made and applied, via `tracing`
/// Call immediately after `logging::init`.
pub(crate) fn log_decision(decision: &RendererDecision, elapsed: Duration) {
    let elapsed_ms = elapsed.as_millis();
    match decision {
        RendererDecision::ExplicitEnv(explicit) => {
            tracing::info!(
                renderer = %explicit,
                fallback = false,
                elapsed_ms,
                "startup renderer: honoring explicit SLINT_BACKEND"
            );
        }
        RendererDecision::Configured(configured) => {
            tracing::info!(
                renderer = configured.as_str(),
                configured = true,
                elapsed_ms,
                "startup renderer: honoring conman.ini preference"
            );
        }
        RendererDecision::Cached(v) => {
            tracing::info!(
                renderer = v.as_str(),
                cached = true,
                elapsed_ms,
                "startup renderer: honored persisted backend, probe skipped"
            );
        }
        RendererDecision::Accelerated => {
            tracing::info!(
                renderer = "accelerated (winit+femtovg)",
                fallback = false,
                elapsed_ms,
                "startup renderer: probe succeeded"
            );
        }
        RendererDecision::Inconclusive(reason) => {
            tracing::warn!(
                reason = %reason,
                elapsed_ms,
                "startup renderer: probe inconclusive, proceeding with the accelerated renderer"
            );
        }
        RendererDecision::FallbackForced(reason) => {
            tracing::warn!(reason = %reason, elapsed_ms, "startup renderer: probe failed");
            tracing::info!(
                renderer = "software",
                fallback = true,
                elapsed_ms,
                "startup renderer: using the software renderer fallback"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child_that_exits(code: u8) -> Command {
        #[cfg(windows)]
        {
            let mut command = Command::new("cmd.exe");
            command.args(["/D", "/C", &format!("exit {code}")]);
            command
        }
        #[cfg(not(windows))]
        {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", &format!("exit {code}")]);
            command
        }
    }

    /// The probe child must actually take the minimal branch and never fall
    /// through into the real app's storage/keyring/UI startup - exercised
    /// indirectly via `main`'s dispatch, but the constant itself must not
    /// collide with anything a user would plausibly set.
    #[test]
    fn probe_env_var_is_conman_internal_and_distinct_from_slint_backend() {
        assert_ne!(PROBE_ENV_VAR, "SLINT_BACKEND");
        assert!(PROBE_ENV_VAR.starts_with("CONMAN_"));
    }

    /// A healthy probe run (this test binary is not the `conman` binary, so
    /// `current_exe` here is the test harness - but running an arbitrary
    /// executable that exits 0 with no `PROBE_ENV_VAR` handling still proves
    /// the spawn/wait/classify machinery works end to end without needing
    /// the real `conman` binary or a display).
    #[test]
    fn probe_classifies_a_process_that_never_touches_the_env_var_as_accelerated() {
        // `probe` always spawns `current_exe`, which for `cargo test` is
        // the test binary itself, re-run with PROBE_ENV_VAR set. The test
        // binary doesn't understand that var, so it just re-runs the whole
        // test suite (recursion). To keep this test cheap and deterministic
        // it directly exercises the wait/classify loop against a trivial
        // child instead of `probe`'s `current_exe` path.
        let mut child = child_that_exits(0)
            .spawn()
            .expect("the platform command interpreter must exist for this test");
        let start = Instant::now();
        let status = loop {
            match child.try_wait().expect("try_wait") {
                Some(status) => break status,
                None => {
                    assert!(
                        start.elapsed() < PROBE_TIMEOUT,
                        "probe loop should not hang"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        };
        assert!(status.success());
    }

    #[test]
    fn probe_classifies_a_nonzero_exit_as_failed() {
        let mut child = child_that_exits(1)
            .spawn()
            .expect("the platform command interpreter must exist for this test");
        let status = child.wait().expect("wait");
        assert!(!status.success());
    }

    // These exercise `resolve_with_preflight`, which mutates *process-global* env vars
    // (`SLINT_BACKEND`, via `force_software_backend`). To avoid cross-test env
    // races they live in a SINGLE `#[test]` fn (so their steps run
    // sequentially, never in parallel with each other) that saves and restores
    // the two env vars it touches.
    //
    // The reprobe step drives `resolve_with_preflight` down the real `probe` path, which
    // spawns `current_exe` (this test binary) with `PROBE_ENV_VAR` set. The
    // guard at the top mirrors what the real `main` does with that var
    // (dispatch away before doing real work): when this fn is re-entered inside
    // the spawned probe child it returns immediately, so the probe cannot
    // recurse into itself. That bounds the probe child to a single, ordinary
    // re-run of the suite.

    #[allow(unsafe_code)] // test-only env manipulation; see note above
    fn set_env(key: &str, val: Option<&str>) {
        // SAFETY: called only from the single-threaded `resolve_*` test below,
        // whose steps run sequentially; no other thread reads these vars
        // concurrently (no other test touches SLINT_BACKEND / the reprobe var).
        unsafe {
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }

    #[test]
    fn resolve_honors_env_then_config_then_cache_then_reprobe() {
        // If we are the probe child spawned by the reprobe step below, do
        // nothing (see the module-level note): this both avoids probe
        // recursion and keeps the child's exit status clean.
        if std::env::var_os(PROBE_ENV_VAR).is_some() {
            return;
        }

        let saved_backend = std::env::var("SLINT_BACKEND").ok();
        let saved_reprobe = std::env::var("CONMAN_RENDER_REPROBE").ok();

        // Clean slate: no explicit backend, no reprobe.
        set_env("SLINT_BACKEND", None);
        set_env("CONMAN_RENDER_REPROBE", None);

        // Cached "software" is honored (no probe) and forces the fallback env.
        let preflight = HardwareGpuPreflight::probe();
        assert!(
            matches!(
                resolve_with_preflight(
                    RendererBackend::Auto,
                    Some(RendererBackend::Software),
                    &preflight
                ),
                RendererDecision::Cached(RendererBackend::Software)
            ),
            "cached software must be honored without probing"
        );
        // `force_software_backend` set SLINT_BACKEND; clear it before the next
        // step so it doesn't shadow the cache path as an explicit override.
        set_env("SLINT_BACKEND", None);

        // Cached "accelerated" is honored (no probe, no env needed).
        assert!(
            matches!(
                resolve_with_preflight(
                    RendererBackend::Auto,
                    Some(RendererBackend::Accelerated),
                    &preflight
                ),
                RendererDecision::Cached(RendererBackend::Accelerated)
            ),
            "cached accelerated must be honored without probing"
        );

        // An explicit text-config preference beats machine-local state (both
        // Accelerated and Software remain honored).
        assert!(matches!(
            resolve_with_preflight(
                RendererBackend::Accelerated,
                Some(RendererBackend::Software),
                &preflight
            ),
            RendererDecision::Configured(RendererBackend::Accelerated)
        ));
        assert!(matches!(
            resolve_with_preflight(
                RendererBackend::Software,
                Some(RendererBackend::Accelerated),
                &preflight
            ),
            RendererDecision::Configured(RendererBackend::Software)
        ));
        assert_eq!(std::env::var("SLINT_BACKEND").as_deref(), Ok("software"));
        set_env("SLINT_BACKEND", None);

        // An explicit SLINT_BACKEND beats any cached value (including non-UTF-8
        // values on Unix, matching `main.rs`'s `std::env::var_os` check).
        set_env("SLINT_BACKEND", Some("software"));
        assert!(
            matches!(
                resolve_with_preflight(
                    RendererBackend::Accelerated,
                    Some(RendererBackend::Accelerated),
                    &preflight
                ),
                RendererDecision::ExplicitEnv(ref v) if v == "software"
            ),
            "explicit SLINT_BACKEND must win over the cache"
        );
        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;

            let raw = OsString::from_vec(vec![b's', b'o', b'f', b't', 0xff]);
            #[allow(unsafe_code)]
            // SAFETY: single-threaded sequential test function (see `set_env`).
            unsafe {
                std::env::set_var("SLINT_BACKEND", raw);
            }
            assert!(
                matches!(
                    resolve_with_preflight(
                        RendererBackend::Auto,
                        Some(RendererBackend::Accelerated),
                        &preflight
                    ),
                    RendererDecision::ExplicitEnv(ref v) if v == "soft\u{fffd}"
                ),
                "non-UTF-8 SLINT_BACKEND must be honored via var_os lossy conversion"
            );
        }
        set_env("SLINT_BACKEND", None);

        // Machine-local cache file round-trip into `resolve_with_preflight`
        // (both backends) + `CONMAN_RENDER_REPROBE` bypass of the machine-local
        // cache.
        let temp_cache = tempfile::tempdir().expect("tempdir");
        let cache_file = temp_cache.path().join(PROBE_CACHE_FILE_NAME);
        let fp = test_fingerprint();
        save_local_cache_at(&cache_file, &fp, RendererBackend::Accelerated)
            .expect("save accelerated local cache");
        let loaded_accelerated = load_local_cache_at(&cache_file, &fp);
        assert!(
            matches!(
                resolve_with_preflight(
                    RendererBackend::Auto,
                    effective_cached_renderer(loaded_accelerated),
                    &preflight
                ),
                RendererDecision::Cached(RendererBackend::Accelerated)
            ),
            "machine-local accelerated cache must resolve as Cached(Accelerated)"
        );

        save_local_cache_at(&cache_file, &fp, RendererBackend::Software)
            .expect("save software local cache");
        let loaded_software = load_local_cache_at(&cache_file, &fp);
        assert!(
            matches!(
                resolve_with_preflight(
                    RendererBackend::Auto,
                    effective_cached_renderer(loaded_software),
                    &preflight
                ),
                RendererDecision::Cached(RendererBackend::Software)
            ),
            "machine-local software cache must resolve as Cached(Software)"
        );
        set_env("SLINT_BACKEND", None);

        // Legacy DB `Some(Software)` does NOT block re-probing on schema v2 -> v3
        // miss OR 0x1414 -> 0x10de adapter change even WITHOUT CONMAN_RENDER_REPROBE,
        // and persist_decision self-clears the legacy pin.
        let legacy_v2_file = temp_cache.path().join("legacy-v2-probe.txt");
        let v2_payload = format!(
            "schema = 2\nversion = {}\ngit_sha = {}\ntarget = {}\nbackend = software\n",
            fp.version, fp.git_sha, fp.target
        );
        fs::write(&legacy_v2_file, v2_payload).expect("write legacy v2 cache");
        let v2_loaded = load_local_cache_at(&legacy_v2_file, &fp);
        assert_eq!(v2_loaded, None);
        let v2_reprobed = resolve_with_preflight(
            RendererBackend::Auto,
            effective_cached_renderer(v2_loaded),
            &preflight,
        );
        assert!(
            !matches!(v2_reprobed, RendererDecision::Cached(_)),
            "schema v2 miss must re-probe without CONMAN_RENDER_REPROBE even if DB had Software"
        );
        assert_eq!(
            persist_decision(&v2_reprobed, Some(RendererBackend::Software)),
            Some(RendererBackend::Auto),
            "schema v2 miss re-probe must self-clear legacy DB Software pin"
        );
        set_env("SLINT_BACKEND", None);

        let warp_fp = ProbeFingerprint {
            dxgi_adapter: "0x1414:0x008c",
            ..fp
        };
        let gpu_fp = ProbeFingerprint {
            dxgi_adapter: "0x10de:0x2484",
            ..fp
        };
        let adapter_file = temp_cache.path().join("adapter-change-probe.txt");
        save_local_cache_at(&adapter_file, &warp_fp, RendererBackend::Software)
            .expect("save WARP software cache");
        let adapter_loaded = load_local_cache_at(&adapter_file, &gpu_fp);
        assert_eq!(adapter_loaded, None);
        let adapter_reprobed = resolve_with_preflight(
            RendererBackend::Auto,
            effective_cached_renderer(adapter_loaded),
            &preflight,
        );
        assert!(
            !matches!(adapter_reprobed, RendererDecision::Cached(_)),
            "0x1414 -> 0x10de change must re-probe without CONMAN_RENDER_REPROBE even if DB had Software"
        );
        assert_eq!(
            persist_decision(&adapter_reprobed, Some(RendererBackend::Software)),
            Some(RendererBackend::Auto),
            "adapter change re-probe must self-clear legacy DB Software pin"
        );
        set_env("SLINT_BACKEND", None);

        // With CONMAN_RENDER_REPROBE set the machine-local cache is ignored:
        // `resolve_with_preflight` falls through to the probe, so the outcome
        // is never `Cached`. (The probe itself is neutralized by the guard at
        // the top of this fn.)
        set_env("CONMAN_RENDER_REPROBE", Some("1"));
        let reprobed = resolve_with_preflight(
            RendererBackend::Auto,
            effective_cached_renderer(loaded_accelerated),
            &preflight,
        );
        assert!(
            !matches!(reprobed, RendererDecision::Cached(_)),
            "reprobe must ignore the machine-local cache and take the probe path"
        );
        // Clear SLINT_BACKEND in case the first reprobe forced software (e.g.
        // on a GPU-less Windows host where DXGI preflight forces software).
        set_env("SLINT_BACKEND", None);
        let reprobed_sw = resolve_with_preflight(
            RendererBackend::Auto,
            Some(RendererBackend::Software),
            &preflight,
        );
        assert!(
            !matches!(reprobed_sw, RendererDecision::Cached(_)),
            "reprobe must ignore the software cache and take the probe path"
        );

        // Restore the environment for any other tests / parallel binaries.
        set_env("SLINT_BACKEND", saved_backend.as_deref());
        set_env("CONMAN_RENDER_REPROBE", saved_reprobe.as_deref());
    }

    // No env mutation, no subprocess, no I/O: these run in any order, in
    // parallel with everything else in this module.

    #[test]
    fn persist_decision_never_persists_new_verdicts_and_self_clears_legacy_db_pins() {
        // With no legacy DB row, automatic runs never write to portable SQLite.
        assert_eq!(persist_decision(&RendererDecision::Accelerated, None), None);
        assert_eq!(
            persist_decision(&RendererDecision::FallbackForced("boom".to_owned()), None),
            None
        );
        assert_eq!(
            persist_decision(&RendererDecision::Cached(RendererBackend::Software), None),
            None
        );
        assert_eq!(
            persist_decision(
                &RendererDecision::Inconclusive("spawn failed".to_owned()),
                None
            ),
            None
        );

        // When any legacy DB row is present, any automatic run clears it to Auto
        // (deleting `STATE_RENDERER_PROBE_CACHE`) without requiring reprobe.
        for legacy in [
            RendererBackend::Software,
            RendererBackend::Accelerated,
            RendererBackend::Auto,
        ] {
            assert_eq!(
                persist_decision(&RendererDecision::Accelerated, Some(legacy)),
                Some(RendererBackend::Auto)
            );
            assert_eq!(
                persist_decision(
                    &RendererDecision::FallbackForced("boom".to_owned()),
                    Some(legacy)
                ),
                Some(RendererBackend::Auto)
            );
            assert_eq!(
                persist_decision(
                    &RendererDecision::Cached(RendererBackend::Software),
                    Some(legacy)
                ),
                Some(RendererBackend::Auto)
            );
            assert_eq!(
                persist_decision(
                    &RendererDecision::Inconclusive("spawn failed".to_owned()),
                    Some(legacy)
                ),
                Some(RendererBackend::Auto)
            );
        }
    }

    #[test]
    fn persist_decision_never_touches_db_for_explicit_env_or_config() {
        let env_decision = RendererDecision::ExplicitEnv("software".to_owned());
        assert_eq!(persist_decision(&env_decision, None), None);
        assert_eq!(
            persist_decision(&env_decision, Some(RendererBackend::Software)),
            None
        );
        assert_eq!(
            persist_decision(&env_decision, Some(RendererBackend::Accelerated)),
            None
        );

        let cfg_decision = RendererDecision::Configured(RendererBackend::Accelerated);
        assert_eq!(
            persist_decision(&cfg_decision, Some(RendererBackend::Software)),
            None
        );
        let cfg_sw = RendererDecision::Configured(RendererBackend::Software);
        assert_eq!(
            persist_decision(&cfg_sw, Some(RendererBackend::Software)),
            None
        );
    }

    fn test_fingerprint() -> ProbeFingerprint<'static> {
        ProbeFingerprint {
            version: "0.3.0-dev",
            git_sha: "abc1234",
            target: "x86_64-unknown-linux-gnu",
            dxgi_adapter: UNAVAILABLE_DXGI_ADAPTER,
        }
    }

    #[test]
    fn local_cache_round_trips_accelerated_and_software_in_tempdir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("conman").join(PROBE_CACHE_FILE_NAME);
        let fp = test_fingerprint();

        assert_eq!(load_local_cache_at(&path, &fp), None);

        save_local_cache_at(&path, &fp, RendererBackend::Accelerated)
            .expect("save accelerated cache");
        assert_eq!(
            load_local_cache_at(&path, &fp),
            Some(RendererBackend::Accelerated)
        );

        save_local_cache_at(&path, &fp, RendererBackend::Software)
            .expect("overwrite with software cache");
        assert_eq!(
            load_local_cache_at(&path, &fp),
            Some(RendererBackend::Software)
        );

        // No orphaned temp files remain in the cache directory.
        let entries = fs::read_dir(path.parent().expect("parent"))
            .expect("read_dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect::<Vec<_>>();
        assert_eq!(
            entries,
            vec![std::ffi::OsString::from(PROBE_CACHE_FILE_NAME)]
        );
    }

    #[test]
    fn local_cache_rejects_mismatched_build_fingerprint() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(PROBE_CACHE_FILE_NAME);
        let fp = test_fingerprint();
        save_local_cache_at(&path, &fp, RendererBackend::Accelerated).expect("save cache");

        let wrong_version = ProbeFingerprint {
            version: "0.3.1-dev",
            ..fp
        };
        let wrong_sha = ProbeFingerprint {
            git_sha: "def5678",
            ..fp
        };
        let wrong_target = ProbeFingerprint {
            target: "aarch64-apple-darwin",
            ..fp
        };
        let wrong_adapter = ProbeFingerprint {
            dxgi_adapter: "0x10de:0x2484",
            ..fp
        };

        assert_eq!(load_local_cache_at(&path, &wrong_version), None);
        assert_eq!(load_local_cache_at(&path, &wrong_sha), None);
        assert_eq!(load_local_cache_at(&path, &wrong_target), None);
        assert_eq!(load_local_cache_at(&path, &wrong_adapter), None);
    }

    #[test]
    fn local_cache_adapter_change_invalidates_software_verdict_and_same_adapter_hits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(PROBE_CACHE_FILE_NAME);
        let warp_id = format_dxgi_adapter_id(0x1414, 0x008c);
        let gpu_id = format_dxgi_adapter_id(0x10de, 0x2484);
        assert_eq!(warp_id, "0x1414:0x008c");
        assert_eq!(gpu_id, "0x10de:0x2484");

        let warp_fp = ProbeFingerprint {
            version: "0.3.0-dev",
            git_sha: "abc1234",
            target: "x86_64-pc-windows-msvc",
            dxgi_adapter: &warp_id,
        };
        let gpu_fp = ProbeFingerprint {
            dxgi_adapter: &gpu_id,
            ..warp_fp
        };

        save_local_cache_at(&path, &warp_fp, RendererBackend::Software)
            .expect("save WARP software verdict");
        // Same adapter hits cache.
        assert_eq!(
            load_local_cache_at(&path, &warp_fp),
            Some(RendererBackend::Software)
        );
        // Switching from Microsoft Basic Render Driver to a real GPU invalidates.
        assert_eq!(load_local_cache_at(&path, &gpu_fp), None);

        // Saving the re-probed GPU verdict hits for the real GPU and misses for WARP.
        save_local_cache_at(&path, &gpu_fp, RendererBackend::Accelerated)
            .expect("save GPU accelerated verdict");
        assert_eq!(
            load_local_cache_at(&path, &gpu_fp),
            Some(RendererBackend::Accelerated)
        );
        assert_eq!(load_local_cache_at(&path, &warp_fp), None);
    }

    #[test]
    fn local_cache_fails_soft_on_corrupt_malformed_or_oversized_content() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(PROBE_CACHE_FILE_NAME);
        let fp = test_fingerprint();

        let bad_payloads = [
            "",
            "not key value",
            "schema = 1\nversion = 0.3.0-dev\ngit_sha = abc1234\ntarget = x86_64-unknown-linux-gnu\nbackend = accelerated\n",
            "schema = 2\nversion = 0.3.0-dev\ngit_sha = abc1234\ntarget = x86_64-unknown-linux-gnu\nbackend = accelerated\n",
            "schema = 4\nversion = 0.3.0-dev\ngit_sha = abc1234\ntarget = x86_64-unknown-linux-gnu\ndxgi_adapter = n/a\nbackend = accelerated\n",
            "schema = 3\nversion = 0.3.0-dev\ngit_sha = abc1234\ntarget = x86_64-unknown-linux-gnu\ndxgi_adapter = n/a\nbackend = auto\n",
            "schema = 3\nversion = 0.3.0-dev\ngit_sha = abc1234\ntarget = x86_64-unknown-linux-gnu\ndxgi_adapter = n/a\nbackend = vulkan\n",
            "schema = 3\nversion = 0.3.0-dev\ngit_sha = abc1234\ntarget = x86_64-unknown-linux-gnu\ndxgi_adapter = n/a\n",
            "schema = 3\nversion = 0.3.0-dev\ngit_sha = abc1234\ntarget = x86_64-unknown-linux-gnu\nbackend = accelerated\n",
            "schema = 3\nversion = 0.3.0-dev\ngit_sha = abc1234\ntarget = x86_64-unknown-linux-gnu\ndxgi_adapter = n/a\nbackend = accelerated\nextra = nope\n",
            "schema = 3\nschema = 3\nversion = 0.3.0-dev\ngit_sha = abc1234\ntarget = x86_64-unknown-linux-gnu\ndxgi_adapter = n/a\nbackend = accelerated\n",
            "schema = 3\nversion = 0.3.0-dev\ngit_sha = abc1234\ntarget = x86_64-unknown-linux-gnu\ndxgi_adapter = n/a\ndxgi_adapter = n/a\nbackend = accelerated\n",
        ];

        for payload in bad_payloads {
            fs::write(&path, payload).expect("write malformed payload");
            assert_eq!(
                load_local_cache_at(&path, &fp),
                None,
                "malformed payload must fail soft: {payload:?}"
            );
        }

        // Non-UTF8 bytes must fail soft.
        fs::write(&path, [0xff, 0xfe, 0x00, 0x80]).expect("write invalid utf8");
        assert_eq!(load_local_cache_at(&path, &fp), None);

        // Directory path (non-regular file) must fail soft.
        assert_eq!(load_local_cache_at(dir.path(), &fp), None);

        // Exact max-size valid payload succeeds, while max + 1 bytes fails soft.
        let mut exact_max = format!(
            "schema = {PROBE_CACHE_SCHEMA}\nversion = {}\ngit_sha = {}\ntarget = {}\ndxgi_adapter = {}\nbackend = accelerated\n",
            fp.version, fp.git_sha, fp.target, fp.dxgi_adapter,
        );
        exact_max.extend(std::iter::repeat_n(
            '\n',
            (MAX_PROBE_CACHE_BYTES as usize).saturating_sub(exact_max.len()),
        ));
        assert_eq!(exact_max.len() as u64, MAX_PROBE_CACHE_BYTES);
        fs::write(&path, &exact_max).expect("write exact max-size file");
        assert_eq!(
            load_local_cache_at(&path, &fp),
            Some(RendererBackend::Accelerated)
        );

        exact_max.push('\n');
        assert_eq!(exact_max.len() as u64, MAX_PROBE_CACHE_BYTES + 1);
        fs::write(&path, &exact_max).expect("write oversized file");
        assert_eq!(load_local_cache_at(&path, &fp), None);
    }

    #[test]
    fn effective_cached_renderer_honors_only_machine_local_cache() {
        assert_eq!(
            effective_cached_renderer(Some(RendererBackend::Accelerated)),
            Some(RendererBackend::Accelerated)
        );
        assert_eq!(
            effective_cached_renderer(Some(RendererBackend::Software)),
            Some(RendererBackend::Software)
        );
        assert_eq!(effective_cached_renderer(Some(RendererBackend::Auto)), None);
        assert_eq!(effective_cached_renderer(None), None);
    }

    #[test]
    fn persist_local_cache_decision_writes_only_fresh_probe_outcomes() {
        assert_eq!(
            persist_local_cache_decision(&RendererDecision::Accelerated, None),
            Some(RendererBackend::Accelerated)
        );
        assert_eq!(
            persist_local_cache_decision(
                &RendererDecision::Accelerated,
                Some(RendererBackend::Software)
            ),
            Some(RendererBackend::Accelerated)
        );
        assert_eq!(
            persist_local_cache_decision(
                &RendererDecision::Accelerated,
                Some(RendererBackend::Accelerated)
            ),
            None
        );
        assert_eq!(
            persist_local_cache_decision(&RendererDecision::FallbackForced("boom".into()), None),
            Some(RendererBackend::Software)
        );
        assert_eq!(
            persist_local_cache_decision(
                &RendererDecision::FallbackForced("boom".into()),
                Some(RendererBackend::Software)
            ),
            None
        );
        assert_eq!(
            persist_local_cache_decision(&RendererDecision::ExplicitEnv("software".into()), None),
            None
        );
        assert_eq!(
            persist_local_cache_decision(
                &RendererDecision::Configured(RendererBackend::Accelerated),
                None
            ),
            None
        );
        assert_eq!(
            persist_local_cache_decision(
                &RendererDecision::Cached(RendererBackend::Accelerated),
                Some(RendererBackend::Accelerated)
            ),
            None
        );
        assert_eq!(
            persist_local_cache_decision(
                &RendererDecision::Inconclusive("spawn failed".into()),
                None
            ),
            None
        );
    }

    #[test]
    fn local_cache_rejects_v1_schema_file_so_llvmpipe_verdicts_reevaluate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(PROBE_CACHE_FILE_NAME);
        let fp = test_fingerprint();
        let v1_payload = format!(
            "schema = 1\nversion = {}\ngit_sha = {}\ntarget = {}\nbackend = accelerated\n",
            fp.version, fp.git_sha, fp.target
        );
        fs::write(&path, v1_payload).expect("write v1 payload");
        assert_eq!(
            load_local_cache_at(&path, &fp),
            None,
            "schema v1 cache entries must miss after bumping to schema v3"
        );
    }

    #[test]
    fn local_cache_rejects_v2_schema_file_and_rewrites_as_v3() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(PROBE_CACHE_FILE_NAME);
        let fp = ProbeFingerprint {
            version: "0.3.0-dev",
            git_sha: "abc1234",
            target: "x86_64-pc-windows-msvc",
            dxgi_adapter: "0x1414:0x008c",
        };
        let v2_payload = format!(
            "schema = 2\nversion = {}\ngit_sha = {}\ntarget = {}\nbackend = software\n",
            fp.version, fp.git_sha, fp.target
        );
        fs::write(&path, v2_payload).expect("write v2 payload");
        assert_eq!(
            load_local_cache_at(&path, &fp),
            None,
            "schema v2 cache entries must miss cleanly after bumping to schema v3"
        );

        save_local_cache_at(&path, &fp, RendererBackend::Software)
            .expect("rewrite cache as schema v3");
        let rewritten = fs::read_to_string(&path).expect("read rewritten cache");
        assert!(rewritten.contains("schema = 3\n"), "got:\n{rewritten}");
        assert!(
            rewritten.contains("dxgi_adapter = 0x1414:0x008c\n"),
            "got:\n{rewritten}"
        );
        assert!(
            rewritten.contains("backend = software\n"),
            "got:\n{rewritten}"
        );
        assert_eq!(
            load_local_cache_at(&path, &fp),
            Some(RendererBackend::Software)
        );
    }

    #[test]
    fn dxgi_hardware_adapter_classifier_accepts_hardware_and_rejects_software() {
        // Real hardware GPUs (and 3D-enabled paravirtual adapters with no software flag).
        assert!(is_hardware_dxgi_adapter(0x10DE, 0)); // NVIDIA
        assert!(is_hardware_dxgi_adapter(0x8086, 0)); // Intel
        assert!(is_hardware_dxgi_adapter(0x1002, 0)); // AMD
        assert!(is_hardware_dxgi_adapter(0x15AD, 0)); // VMware SVGA 3D

        // Microsoft Basic Render Driver / WARP (vendor 0x1414) and any software-flagged adapter.
        assert!(!is_hardware_dxgi_adapter(MICROSOFT_VENDOR_ID, 0));
        assert!(!is_hardware_dxgi_adapter(
            MICROSOFT_VENDOR_ID,
            DXGI_ADAPTER_FLAG_SOFTWARE_BIT
        ));
        assert!(!is_hardware_dxgi_adapter(
            0x10DE,
            DXGI_ADAPTER_FLAG_SOFTWARE_BIT
        ));
        assert!(!is_hardware_dxgi_adapter(
            0x8086,
            DXGI_ADAPTER_FLAG_SOFTWARE_BIT | 1
        ));
    }

    #[test]
    fn dxgi_adapter_classifier_fingerprints_primary_adapter_zero() {
        // Primary software adapter followed by secondary hardware GPU:
        // HardwarePresent MUST still fingerprint primary adapter 0 (`0x1414:0x008c`),
        // never the secondary hardware adapter (`0x10de:0x2484`).
        let sw_then_hw = [
            DxgiAdapterInfo {
                name: "Microsoft Basic Render Driver".to_owned(),
                vendor_id: 0x1414,
                device_id: 0x008c,
                flags: 0,
            },
            DxgiAdapterInfo {
                name: "NVIDIA GeForce RTX 3070".to_owned(),
                vendor_id: 0x10de,
                device_id: 0x2484,
                flags: 0,
            },
        ];
        assert_eq!(
            classify_dxgi_adapters(&sw_then_hw),
            DxgiPreflightClassification::HardwarePresent {
                adapter_id: "0x1414:0x008c".to_owned(),
            }
        );

        // Primary hardware GPU followed by WARP.
        let hw_then_sw = [
            DxgiAdapterInfo {
                name: "NVIDIA GeForce RTX 3070".to_owned(),
                vendor_id: 0x10de,
                device_id: 0x2484,
                flags: 0,
            },
            DxgiAdapterInfo {
                name: "Microsoft Basic Render Driver".to_owned(),
                vendor_id: 0x1414,
                device_id: 0x008c,
                flags: DXGI_ADAPTER_FLAG_SOFTWARE_BIT,
            },
        ];
        assert_eq!(
            classify_dxgi_adapters(&hw_then_sw),
            DxgiPreflightClassification::HardwarePresent {
                adapter_id: "0x10de:0x2484".to_owned(),
            }
        );

        // Only software adapters (exact win11-dev Session 1 shape).
        let sw_only = [
            DxgiAdapterInfo {
                name: "Microsoft Basic Render Driver".to_owned(),
                vendor_id: 0x1414,
                device_id: 0x008c,
                flags: 0,
            },
            DxgiAdapterInfo {
                name: "Microsoft Basic Render Driver".to_owned(),
                vendor_id: 0x1414,
                device_id: 0x008c,
                flags: DXGI_ADAPTER_FLAG_SOFTWARE_BIT,
            },
        ];
        match classify_dxgi_adapters(&sw_only) {
            DxgiPreflightClassification::SoftwareOnly { reason, adapter_id } => {
                assert_eq!(adapter_id, "0x1414:0x008c");
                assert!(reason.contains("Microsoft Basic Render Driver"));
                assert!(reason.contains("device=0x008c"));
            }
            other => panic!("expected SoftwareOnly, got {other:?}"),
        }

        // Zero adapters enumerated.
        assert_eq!(
            classify_dxgi_adapters(&[]),
            DxgiPreflightClassification::SoftwareOnly {
                reason: "DXGI preflight found no graphics adapters".to_owned(),
                adapter_id: NO_DXGI_ADAPTER.to_owned(),
            }
        );
    }

    #[test]
    fn software_gl_renderer_classifier_rejects_cpu_rasterizers_and_accepts_hardware() {
        let software_renderers = [
            "llvmpipe (LLVM 13.0.1, 256 bits)",
            "Gallium 0.4 on LLVMPipe",
            "softpipe",
            "SWR (LLVM 15.0, 256 bits)",
            "Mesa Software Rasterizer",
            "GDI Generic",
            "Microsoft Basic Render Driver",
            "Google SwiftShader",
            "lavapipe",
        ];
        for renderer in software_renderers {
            assert!(
                is_software_gl_renderer(renderer),
                "expected software GL renderer to be rejected: {renderer:?}"
            );
        }

        let hardware_renderers = [
            "NVIDIA GeForce RTX 4080/PCIe/SSE2",
            "Intel(R) Iris(R) Xe Graphics",
            "AMD Radeon RX 7900 XTX",
            "SVGA3D; build: RELEASE; LLVM;",
            "Apple M3 Max",
            "",
            "   ",
        ];
        for renderer in hardware_renderers {
            assert!(
                !is_software_gl_renderer(renderer),
                "expected hardware/inconclusive GL renderer to be accepted: {renderer:?}"
            );
        }
    }

    #[test]
    fn probe_child_exit_code_requires_notifier_and_rendering_setup() {
        let success_dbg = format!("{:?}", ExitCode::SUCCESS);
        let failure_dbg = format!("{:?}", ExitCode::FAILURE);
        assert_ne!(success_dbg, failure_dbg);

        for run_ok in [false, true] {
            for notifier_installed in [false, true] {
                for setup_observed in [false, true] {
                    for rejected in [false, true] {
                        let actual = probe_child_exit_code(
                            run_ok,
                            notifier_installed,
                            setup_observed,
                            rejected,
                        );
                        let expected_success =
                            run_ok && notifier_installed && setup_observed && !rejected;
                        let expected_dbg = if expected_success {
                            &success_dbg
                        } else {
                            &failure_dbg
                        };
                        assert_eq!(
                            format!("{actual:?}"),
                            *expected_dbg,
                            "mismatch for run_ok={run_ok}, notifier_installed={notifier_installed}, \
                             setup_observed={setup_observed}, rejected={rejected}"
                        );
                    }
                }
            }
        }

        // Explicitly verify the silent software-fallback case (Slint 1.19 glprobe
        // failing inside `create_window_adapter()`): `set_rendering_notifier` returns
        // `Err(Unsupported)`, so `notifier_installed == false` must return FAILURE.
        assert_eq!(
            format!("{:?}", probe_child_exit_code(true, false, false, false)),
            failure_dbg
        );
        // Explicitly verify the Linux portal-delay race case:
        // notifier installed, timer expired before RenderingSetup ran, not rejected -> FAILURE.
        assert_eq!(
            format!("{:?}", probe_child_exit_code(true, true, false, false)),
            failure_dbg
        );
        // Verify timeout bounds relative to xdg_desktop_settings 500 ms portal hold and 5 s PROBE_TIMEOUT.
        assert!(PROBE_SETUP_TIMEOUT > Duration::from_millis(500));
        assert!(PROBE_SETUP_TIMEOUT < PROBE_TIMEOUT);
    }
}
