use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, DETACHED_PROCESS, PROCESS_INFORMATION, STARTUPINFOW,
};

use super::{current_process_name, dll_dir_and_path};

const RESTORE_SCRIPT: &str = r#"# Antigravity Proxy：客户端更新恢复器（由 version.dll 在识别到更新安装器后启动）
param(
  [int]$InstallerPid,
  [string]$InstallerName,
  [string]$GuardDir,
  [string]$InstallDir,
  [string]$Exe,
  [switch]$ForceRun
)
$ErrorActionPreference = 'Stop'
$logDir = Join-Path (Split-Path -Parent $GuardDir) 'logs'
$logFile = Join-Path $logDir 'client-update-restore.log'
$utf8 = New-Object System.Text.UTF8Encoding $false
$errors = @{}

function Write-Log([string]$msg) {
  try {
    if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
    if ((Test-Path -LiteralPath $logFile) -and (Get-Item -LiteralPath $logFile).Length -gt 65536) { Remove-Item -LiteralPath $logFile -Force }
    $line = '{0} [恢复器 {1}] {2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff'), $PID, $msg
    [System.IO.File]::AppendAllText($logFile, $line + "`r`n", $utf8)
  } catch { }
}

function Test-InstallerAlive {
  if ($script:proc) {
    try { if (-not $script:proc.HasExited) { return $true } } catch { if (Get-Process -Id $InstallerPid -ErrorAction SilentlyContinue) { return $true } }
  }
  if ($InstallerName -and (Get-Process -Name $InstallerName -ErrorAction SilentlyContinue)) { return $true }
  return $false
}

function Get-ExeStamp {
  try { if (Test-Path -LiteralPath $Exe -PathType Leaf) { return (Get-Item -LiteralPath $Exe).LastWriteTimeUtc.Ticks } } catch { }
  return $null
}

function Restore-File([string]$src, [string]$dst) {
  if (-not (Test-Path -LiteralPath $src -PathType Leaf) -or (Test-Path -LiteralPath $dst)) { return }
  $name = Split-Path -Leaf $dst
  $tmp = $dst + '.agp-restore'
  try {
    Copy-Item -LiteralPath $src -Destination $tmp -Force
    Move-Item -LiteralPath $tmp -Destination $dst
    Write-Log ('已恢复 ' + $name)
  } catch {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    $errors[$name] = 1 + [int]$errors[$name]
    if ($errors[$name] -le 3) { Write-Log ('恢复 ' + $name + ' 失败：' + $_.Exception.Message) }
  }
}

function Restore-All {
  Restore-File (Join-Path $GuardDir 'version.dll') (Join-Path $InstallDir 'version.dll')
  Restore-File (Join-Path $GuardDir 'config.json') (Join-Path $InstallDir 'config.json')
}

Write-Log ('启动：安装器 PID {0}（{1}），安装目录 {2}，ForceRun={3}' -f $InstallerPid, $InstallerName, $InstallDir, [bool]$ForceRun)
$script:proc = $null
try { $script:proc = Get-Process -Id $InstallerPid -ErrorAction Stop } catch { }
$startStamp = Get-ExeStamp
$seenGone = $false
$deadline = (Get-Date).AddMinutes(15)
while ((Get-Date) -lt $deadline -and (Test-InstallerAlive)) {
  $stamp = Get-ExeStamp
  if ($null -eq $stamp) {
    if (-not $seenGone) { Write-Log '旧版本文件已移走，等待新版本落地' }
    $seenGone = $true
  } elseif ($seenGone -or $stamp -ne $startStamp) {
    Restore-All
  }
  Start-Sleep -Milliseconds 200
}
if ((Get-Date) -ge $deadline) { Write-Log '等待安装器超过 15 分钟，停止等待' } else { Write-Log '安装器已退出，最后检查一次' }
if ($null -ne (Get-ExeStamp)) { Restore-All }

if ($ForceRun) {
  $base = [System.IO.Path]::GetFileNameWithoutExtension($Exe)
  $running = $false
  for ($i = 0; $i -lt 75 -and -not $running; $i++) {
    $running = [bool](Get-Process -Name $base -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Exe })
    if (-not $running) { Start-Sleep -Milliseconds 200 }
  }
  if ($running) { Write-Log '客户端已由安装器启动' }
  elseif (Test-Path -LiteralPath $Exe -PathType Leaf) {
    try {
      Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ('"' + $Exe + '"')
      Write-Log '安装器没有启动客户端，已代为启动'
    } catch { Write-Log ('代为启动客户端失败：' + $_.Exception.Message) }
  } else { Write-Log '客户端主程序不存在，不启动' }
}
Write-Log '结束'
"#;

pub struct UpdateGuardJob {
    pub ps_exe: String,
    pub script: PathBuf,
    pub installer_name: String,
    pub guard_dir: PathBuf,
    pub install_dir: PathBuf,
    pub client_exe: PathBuf,
    pub force_run: bool,
}

pub fn has_arg_token(cmd: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let lc = cmd.to_ascii_lowercase();
    let lt = token.to_ascii_lowercase();
    let bytes = lc.as_bytes();
    let is_edge = |b: u8| b.is_ascii_whitespace() || b == b'"';

    let mut pos = 0;
    while let Some(idx) = lc[pos..].find(&lt) {
        let start = pos + idx;
        let end = start + lt.len();
        let left_ok = start == 0 || is_edge(bytes[start - 1]);
        let right_ok = end == bytes.len() || is_edge(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

fn norm_dir(d: &str) -> String {
    let replaced = d.replace('/', "\\");
    replaced.trim_end_matches('\\').to_ascii_lowercase()
}

pub fn installer_image_name(app: &str, cmd: &str, updater_dir: &str) -> Option<String> {
    let dir = norm_dir(updater_dir);
    if dir.is_empty() {
        return None;
    }
    let needle = format!("{dir}\\");
    for src in [app, cmd] {
        let norm = src.replace('/', "\\");
        let lc = norm.to_ascii_lowercase();
        let Some(at) = lc.find(&needle) else {
            continue;
        };
        let search_from = at + needle.len();
        let Some(rel_exe) = lc[search_from..].find(".exe") else {
            continue;
        };
        let exe_pos = search_from + rel_exe;
        if lc[at..exe_pos].contains('"') {
            continue;
        }
        let slash = lc[..exe_pos].rfind('\\').map(|i| i + 1).unwrap_or(0);
        let name = &norm[slash..exe_pos];
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn is_updater_install(app: &str, cmd: &str, updater_dir: &str) -> bool {
    has_arg_token(cmd, "--updated") && installer_image_name(app, cmd, updater_dir).is_some()
}

fn quote_arg(s: &str) -> String {
    let clean = s.trim_end_matches('\\');
    format!("\"{clean}\"")
}

pub fn build_restorer_command_line(
    ps_exe: &str,
    script: &Path,
    installer_pid: u32,
    installer_name: &str,
    guard_dir: &Path,
    install_dir: &Path,
    client_exe: &Path,
    force_run: bool,
) -> String {
    let mut c = format!(
        "{} -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {} -InstallerPid {} -InstallerName {} -GuardDir {} -InstallDir {} -Exe {}",
        quote_arg(ps_exe),
        quote_arg(&script.display().to_string()),
        installer_pid,
        quote_arg(installer_name),
        quote_arg(&guard_dir.display().to_string()),
        quote_arg(&install_dir.display().to_string()),
        quote_arg(&client_exe.display().to_string()),
    );
    if force_run {
        c.push_str(" -ForceRun");
    }
    c
}

fn is_antigravity_host(proc_name: &str) -> bool {
    let lower = proc_name.trim().to_ascii_lowercase();
    lower == "antigravity.exe" || lower == "antigravity ide.exe"
}

pub fn prepare(app: &str, cmd: &str) -> Option<UpdateGuardJob> {
    if !is_antigravity_host(&current_process_name()) {
        return None;
    }
    let local_app_data = std::env::var_os("LOCALAPPDATA")?;
    let updater_dir = PathBuf::from(&local_app_data).join("antigravity-updater");
    let installer_name = installer_image_name(app, cmd, &updater_dir.display().to_string())?;
    if !has_arg_token(cmd, "--updated") {
        return None;
    }

    let (install_dir, dll_path) = dll_dir_and_path()?;
    let client_exe = std::env::current_exe().ok()?;
    let guard_dir = PathBuf::from(&local_app_data)
        .join("antigravity-proxy")
        .join("client-guard");
    std::fs::create_dir_all(&guard_dir).ok()?;

    // Stage version.dll and config.json into guard_dir
    let _ = std::fs::copy(&dll_path, guard_dir.join("version.dll"));
    let cfg_src = install_dir.join("config.json");
    if cfg_src.is_file() {
        let _ = std::fs::copy(&cfg_src, guard_dir.join("config.json"));
    }

    // Write UTF-8 with BOM for PowerShell 5.1 compatibility
    let script_path = guard_dir.join("restore.ps1");
    let mut bytes = Vec::with_capacity(RESTORE_SCRIPT.len() + 3);
    bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    bytes.extend_from_slice(RESTORE_SCRIPT.as_bytes());
    std::fs::write(&script_path, bytes).ok()?;

    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let ps_exe = format!(r"{sys_root}\System32\WindowsPowerShell\v1.0\powershell.exe");

    Some(UpdateGuardJob {
        ps_exe,
        script: script_path,
        installer_name,
        guard_dir,
        install_dir,
        client_exe,
        force_run: has_arg_token(cmd, "--force-run"),
    })
}

pub unsafe fn launch_restorer(job: &UpdateGuardJob, installer_pid: u32, raw_create_process_w: usize) {
    let cmd_str = build_restorer_command_line(
        &job.ps_exe,
        &job.script,
        installer_pid,
        &job.installer_name,
        &job.guard_dir,
        &job.install_dir,
        &job.client_exe,
        job.force_run,
    );
    let mut wide_cmd: Vec<u16> = cmd_str.encode_utf16().chain(Some(0)).collect();
    let wide_ps: Vec<u16> = job.ps_exe.encode_utf16().chain(Some(0)).collect();

    type CreateProcessWFn = unsafe extern "system" fn(
        *const u16,
        *mut u16,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        i32,
        u32,
        *mut core::ffi::c_void,
        *const u16,
        *mut core::ffi::c_void,
        *mut PROCESS_INFORMATION,
    ) -> i32;

    let f: CreateProcessWFn = std::mem::transmute(raw_create_process_w);
    let mut si: STARTUPINFOW = std::mem::zeroed();
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

    let ok = f(
        wide_ps.as_ptr(),
        wide_cmd.as_mut_ptr(),
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        0,
        CREATE_NO_WINDOW | DETACHED_PROCESS,
        std::ptr::null_mut(),
        std::ptr::null(),
        &mut si as *mut _ as *mut core::ffi::c_void,
        &mut pi,
    );
    if ok != 0 {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        super::log::info(&format!(
            "[更新守护] 已启动客户端更新恢复器 (installer_pid={}, installer={})",
            installer_pid, job.installer_name
        ));
    } else {
        super::log::warn("[更新守护] 启动恢复器失败");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_updater_install_and_extracts_name() {
        let dir = r"C:\Users\u\AppData\Local\antigravity-updater";
        let cmd = r#""C:\Users\u\AppData\Local\antigravity-updater\pending\Antigravity-x64.exe" --updated --force-run"#;
        assert!(is_updater_install("", cmd, dir));
        assert_eq!(
            installer_image_name("", cmd, dir).as_deref(),
            Some("Antigravity-x64")
        );
        assert!(!has_arg_token("--updated-foo", "--updated"));
    }
}
