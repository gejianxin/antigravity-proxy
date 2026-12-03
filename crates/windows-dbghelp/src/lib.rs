//! `dbghelp.dll` shim for Antigravity CLI (`agy.exe` / `antigravity-cli.exe`).
//!
//! `agy.exe` imports `dbghelp.dll` instead of `version.dll`, so placing `dbghelp.dll`,
//! `antigravity_proxy.dll`, and `config.json` in the `agy.exe` directory lets
//! `agy.exe` load the proxy transparently without any wrapper launcher.

#[cfg(windows)]
mod shim {
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::{Once, OnceLock};

    use windows_sys::Win32::Foundation::{HMODULE, SetLastError, ERROR_PROC_NOT_FOUND};
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleExW, GetProcAddress, LoadLibraryExW,
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        LOAD_WITH_ALTERED_SEARCH_PATH,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    static SYSTEM_DBGHELP: OnceLock<usize> = OnceLock::new();
    static PROXY_LOAD: Once = Once::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn our_dir() -> Option<PathBuf> {
        let mut module: HMODULE = std::ptr::null_mut();
        let ok = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                ensure_proxy_loaded as *const () as *const u16,
                &mut module,
            )
        };
        if ok == 0 || module.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 {
            return None;
        }
        let path = PathBuf::from(String::from_utf16_lossy(&buf[..n as usize]));
        path.parent().map(|p| p.to_path_buf())
    }

    fn is_cli_process() -> bool {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
            .map(|name| name == "agy.exe" || name == "antigravity-cli.exe")
            .unwrap_or(false)
    }

    pub fn ensure_proxy_loaded() {
        if !is_cli_process() {
            return;
        }
        PROXY_LOAD.call_once(|| {
            let Some(dir) = our_dir() else {
                return;
            };
            for dll_name in ["antigravity_proxy.dll", "version.dll"] {
                let candidate = dir.join(dll_name);
                if candidate.is_file() {
                    let w = wide(&candidate.display().to_string());
                    unsafe {
                        let h = LoadLibraryExW(w.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
                        if !h.is_null() {
                            break;
                        }
                    }
                }
            }
        });
    }

    #[ctor::ctor]
    fn on_attach() {
        ensure_proxy_loaded();
    }

    fn system_dbghelp() -> HMODULE {
        *SYSTEM_DBGHELP.get_or_init(|| unsafe {
            let mut dir = [0u16; 520];
            let n = GetSystemDirectoryW(dir.as_mut_ptr(), dir.len() as u32);
            if n == 0 || (n as usize) + 16 >= dir.len() {
                return 0;
            }
            let mut path = String::from_utf16_lossy(&dir[..n as usize]);
            path.push_str("\\dbghelp.dll");
            let w = wide(&path);
            LoadLibraryExW(w.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) as usize
        }) as HMODULE
    }

    unsafe fn resolve_export(name: &[u8]) -> usize {
        ensure_proxy_loaded();
        let module = system_dbghelp();
        if module.is_null() {
            return 0;
        }
        match GetProcAddress(module, name.as_ptr()) {
            Some(fp) => fp as usize,
            None => {
                SetLastError(ERROR_PROC_NOT_FOUND);
                0
            }
        }
    }

    macro_rules! forward {
        ($name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty) => {
            #[no_mangle]
            pub unsafe extern "system" fn $name($($arg: $ty),*) -> $ret {
                type Fn = unsafe extern "system" fn($($ty),*) -> $ret;
                let fp = resolve_export(concat!(stringify!($name), "\0").as_bytes());
                if fp == 0 {
                    return std::mem::zeroed();
                }
                let f: Fn = std::mem::transmute(fp);
                f($($arg),*)
            }
        };
    }

    forward!(SymFromAddr(process: *mut c_void, address: u64, displacement: *mut u64, symbol: *mut c_void) -> i32);
    forward!(SymFromAddrW(process: *mut c_void, address: u64, displacement: *mut u64, symbol: *mut c_void) -> i32);
    forward!(SymFromName(process: *mut c_void, name: *const u8, symbol: *mut c_void) -> i32);
    forward!(SymFromNameW(process: *mut c_void, name: *const u16, symbol: *mut c_void) -> i32);
    forward!(SymInitialize(process: *mut c_void, search_path: *const u8, invade: i32) -> i32);
    forward!(SymInitializeW(process: *mut c_void, search_path: *const u16, invade: i32) -> i32);
    forward!(SymCleanup(process: *mut c_void) -> i32);
    forward!(SymGetOptions() -> u32);
    forward!(SymSetOptions(options: u32) -> u32);
    forward!(SymGetLineFromAddr64(process: *mut c_void, addr: u64, displacement: *mut u32, line: *mut c_void) -> i32);
    forward!(SymGetLineFromAddrW64(process: *mut c_void, addr: u64, displacement: *mut u32, line: *mut c_void) -> i32);
    forward!(SymGetModuleBase64(process: *mut c_void, addr: u64) -> u64);
    forward!(SymGetModuleInfo64(process: *mut c_void, addr: u64, info: *mut c_void) -> i32);
    forward!(SymGetModuleInfoW64(process: *mut c_void, addr: u64, info: *mut c_void) -> i32);
    forward!(StackWalk64(
        machine_type: u32,
        process: *mut c_void,
        thread: *mut c_void,
        stack_frame: *mut c_void,
        context: *mut c_void,
        read_memory: *mut c_void,
        function_table: *mut c_void,
        module_base: *mut c_void,
        translate_address: *mut c_void
    ) -> i32);
    forward!(EnumerateLoadedModules64(process: *mut c_void, callback: *mut c_void, context: *mut c_void) -> i32);
    forward!(EnumerateLoadedModulesW64(process: *mut c_void, callback: *mut c_void, context: *mut c_void) -> i32);
    forward!(SymEnumSymbols(process: *mut c_void, base: u64, mask: *const u8, callback: *mut c_void, context: *mut c_void) -> i32);
    forward!(SymEnumSymbolsW(process: *mut c_void, base: u64, mask: *const u16, callback: *mut c_void, context: *mut c_void) -> i32);
    forward!(SymRegisterCallback64(process: *mut c_void, callback: *mut c_void, context: u64) -> i32);
    forward!(SymRegisterCallbackW64(process: *mut c_void, callback: *mut c_void, context: u64) -> i32);
    forward!(UnDecorateSymbolName(name: *const u8, output: *mut u8, output_len: u32, flags: u32) -> u32);
    forward!(UnDecorateSymbolNameW(name: *const u16, output: *mut u16, output_len: u32, flags: u32) -> u32);
    forward!(MiniDumpWriteDump(
        process: *mut c_void,
        pid: u32,
        file: *mut c_void,
        dump_type: u32,
        exception_info: *const c_void,
        user_streams: *const c_void,
        callback_info: *const c_void
    ) -> i32);
    forward!(MiniDumpReadDumpStream(
        dump: *mut c_void,
        stream_number: u32,
        directory: *mut *mut c_void,
        stream: *mut *mut c_void,
        stream_size: *mut u32
    ) -> i32);
}

#[cfg(not(windows))]
#[no_mangle]
pub extern "C" fn agy_windows_dbghelp_unavailable() -> i32 {
    1
}
