#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! 도화가 CLEANER v0.1.0 — 프로그램 삭제 전용 백엔드.
//!
//! 안전 원칙:
//! - 프론트가 준 삭제 명령 문자열은 믿지 않고, 레지스트리 키 식별자로 다시 조회해 실행한다.
//! - 잔여 항목 삭제 전 경로를 검증하고, 레지스트리는 .reg 백업 후에만 삭제한다.
//! - 파일/폴더는 기본 휴지통으로 보낸다.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

const RELEASES_API: &str =
    "https://api.github.com/repos/LeeYuJ1n/dohwa-cleaner/releases/latest";
const DOWNLOAD_PREFIX: &str =
    "https://github.com/LeeYuJ1n/dohwa-cleaner/releases/download/";
const RELEASE_PAGE_PREFIX: &str = "https://github.com/LeeYuJ1n/dohwa-cleaner/";


// ---------------------------------------------------------------------------
// 공통 헬퍼 (뒤 구간에서도 사용)
// ---------------------------------------------------------------------------

/// SHGetKnownFolderPath용 GUID.
#[cfg(windows)]
#[repr(C)]
struct KnownFolderGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[cfg(windows)]
const fn known_guid(
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
) -> KnownFolderGuid {
    KnownFolderGuid {
        data1,
        data2,
        data3,
        data4,
    }
}

/// SHGetKnownFolderPath로 알려진 폴더 경로를 얻는다.
/// 환경변수 폴백은 쓰지 않는다 (환경변수는 호출자가 바꿀 수 있다).
#[cfg(windows)]
fn known_folder_path(guid: &KnownFolderGuid) -> Option<PathBuf> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const KnownFolderGuid,
            dw_flags: u32,
            h_token: *mut c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }
    let mut raw: *mut u16 = std::ptr::null_mut();
    let hr = unsafe {
        SHGetKnownFolderPath(guid, 0, std::ptr::null_mut(), &mut raw)
    };
    if hr < 0 || raw.is_null() {
        return None;
    }
    let mut len = 0usize;
    while unsafe { *raw.add(len) } != 0 {
        len += 1;
        if len > 32768 {
            break;
        }
    }
    let wide = unsafe { std::slice::from_raw_parts(raw, len) };
    let path = PathBuf::from(std::ffi::OsString::from_wide(wide));
    unsafe { CoTaskMemFree(raw as *mut c_void) };
    if path.as_os_str().is_empty() {
        None
    } else {
        Some(path)
    }
}

#[cfg(not(windows))]
fn known_folder_path(_guid: &()) -> Option<PathBuf> {
    None
}

/// 환경변수 이름에 대응하는 시스템 폴더를 알려진 폴더 API로 얻는다.
/// TEMP/TMP는 GetTempPathW, OneDrive류만 사용자 설정이라 환경변수를 쓴다.
fn known_folder_for_env(var: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let guid = match var.to_lowercase().as_str() {
            // FOLDERID_ProgramFiles / ProgramFilesX86 / ProgramFilesX64
            "programfiles" => {
                known_guid(0x905e63b6, 0xc1bf, 0x494e, [0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a])
            }
            "programfiles(x86)" => {
                known_guid(0x7c5a40ef, 0xa0fb, 0x4bfc, [0x87, 0x4a, 0xc0, 0xf2, 0xe0, 0xb9, 0xfa, 0x8e])
            }
            "programw6432" => {
                known_guid(0x6d809377, 0x6af0, 0x444b, [0x89, 0x57, 0xa3, 0x77, 0x3f, 0x02, 0x20, 0x0e])
            }
            // FOLDERID_ProgramData
            "programdata" | "allusersprofile" => {
                known_guid(0x62ab5d82, 0xfdc1, 0x4dc3, [0xa9, 0xdd, 0x07, 0x0d, 0x1d, 0x49, 0x5d, 0x97])
            }
            // FOLDERID_Profile / Public
            "userprofile" => {
                known_guid(0x5e6c858f, 0x0e22, 0x4760, [0x9a, 0xfe, 0xea, 0x33, 0x17, 0xb6, 0x71, 0x73])
            }
            "public" => {
                known_guid(0xdfdf76a2, 0xc82a, 0x4d63, [0x90, 0x6a, 0x56, 0x44, 0xac, 0x45, 0x73, 0x85])
            }
            // FOLDERID_LocalAppData / RoamingAppData / LocalAppDataLow
            "localappdata" => {
                known_guid(0xf1b32785, 0x6fba, 0x4fcf, [0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91])
            }
            "appdata" => {
                known_guid(0x3eb685db, 0x65f9, 0x4cf6, [0xa0, 0x3a, 0xe3, 0xef, 0x65, 0x72, 0x9f, 0x3d])
            }
            "localappdatalow" => {
                known_guid(0xa520a1a4, 0x1780, 0x4ff6, [0xbd, 0x18, 0x16, 0x73, 0x43, 0xc5, 0xaf, 0x16])
            }
            _ => return None,
        };
        known_folder_path(&guid)
    }
    #[cfg(not(windows))]
    {
        let _ = var;
        None
    }
}

/// GetWindowsDirectoryW / GetSystemDirectoryW 공통 호출.
#[cfg(windows)]
fn windows_directory(system: bool) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetWindowsDirectoryW(buffer: *mut u16, size: u32) -> u32;
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buffer = vec![0u16; 32768];
    let len = unsafe {
        if system {
            GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
        } else {
            GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
        }
    } as usize;
    if len == 0 || len >= buffer.len() {
        return None;
    }
    buffer.truncate(len);
    let path = PathBuf::from(std::ffi::OsString::from_wide(&buffer));
    if path.as_os_str().is_empty() {
        None
    } else {
        Some(path)
    }
}

/// Windows 설치 루트. GetWindowsDirectoryW로만 얻고 환경변수/C:\Windows
/// 폴백은 쓰지 않는다. 실패하면 존재하지 않는 절대 경로를 돌려줘
/// 시스템 실행 파일 실행이 실패하게 한다(fail-closed).
#[allow(dead_code)]
fn windows_root() -> PathBuf {
    #[cfg(windows)]
    {
        windows_directory(false)
            .unwrap_or_else(|| PathBuf::from(r"\__dohwa_windows_unavailable__"))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(r"C:\Windows")
    }
}

/// System32(32비트 프로세스면 SysWOW64) 폴더. GetSystemDirectoryW 사용.
#[allow(dead_code)]
fn system_dir() -> PathBuf {
    #[cfg(windows)]
    {
        windows_directory(true)
            .unwrap_or_else(|| windows_root().join("System32"))
    }
    #[cfg(not(windows))]
    {
        windows_root().join("System32")
    }
}

/// 시스템 실행 파일의 절대 경로를 반환한다. PATH/현재 폴더 탐색에 의존하지 않는다.
/// - "powershell"/"powershell.exe" → System32\WindowsPowerShell\v1.0\powershell.exe
/// - "curl"/"curl.exe" → System32\curl.exe
/// - "explorer"/"explorer.exe" → Windows 폴더\explorer.exe
/// - 그 외 이름 → System32\<파일명> (경로 구분자가 섞여 있으면 파일명만 취한다)
#[allow(dead_code)]
fn system32_exe(name: &str) -> PathBuf {
    let lower = name.trim().to_lowercase();
    match lower.as_str() {
        "powershell" | "powershell.exe" => system_dir()
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe"),
        "curl" | "curl.exe" => system_dir().join("curl.exe"),
        "explorer" | "explorer.exe" => windows_root().join("explorer.exe"),
        _ => {
            let file_name = Path::new(name.trim())
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| name.trim().to_string());
            system_dir().join(file_name)
        }
    }
}

/// Windows PowerShell 절대 경로.
#[allow(dead_code)]
fn powershell_exe() -> PathBuf {
    system32_exe("powershell.exe")
}

/// Windows 내장 curl 절대 경로.
#[allow(dead_code)]
fn curl_exe() -> PathBuf {
    system32_exe("curl.exe")
}

/// Windows 탐색기 절대 경로.
#[allow(dead_code)]
fn explorer_exe() -> PathBuf {
    system32_exe("explorer.exe")
}

/// PowerShell 스크립트 앞에 UTF-8 출력 강제를 붙인다.
/// 이미 붙어 있으면 중복하지 않는다.
fn wrap_powershell_script(script: &str) -> String {
    const PREFIX: &str =
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $OutputEncoding=[Text.Encoding]::UTF8; ";
    if script.contains("[Console]::OutputEncoding") {
        script.to_string()
    } else {
        format!("{PREFIX}{script}")
    }
}

/// 콘솔 출력 바이트를 문자열로 디코딩한다.
/// - UTF-8 BOM/UTF-16 BOM은 그 인코딩으로 읽는다.
/// - 엄격한 UTF-8로 유효하면 UTF-8로 읽는다(PowerShell/winget 출력 보호).
/// - 아니면 OEM 코드페이지(GetOEMCP + MultiByteToWideChar)로 읽는다
///   (netsh/schtasks/pnputil/sc 등 한국어 Windows 콘솔 출력).
fn decode_console_output(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).to_string();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetOEMCP() -> u32;
            fn MultiByteToWideChar(
                code_page: u32,
                flags: u32,
                multi_byte_str: *const u8,
                multi_byte_len: i32,
                wide_char_str: *mut u16,
                wide_char_len: i32,
            ) -> i32;
        }
        let code_page = unsafe { GetOEMCP() };
        if code_page != 0 && code_page != 65001 && !bytes.is_empty() {
            let needed = unsafe {
                MultiByteToWideChar(
                    code_page,
                    0,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = unsafe {
                    MultiByteToWideChar(
                        code_page,
                        0,
                        bytes.as_ptr(),
                        bytes.len() as i32,
                        wide.as_mut_ptr(),
                        needed,
                    )
                };
                if written > 0 {
                    wide.truncate(written as usize);
                    return String::from_utf16_lossy(&wide);
                }
            }
        }
    }
    String::from_utf8_lossy(bytes).to_string()
}

/// 프로세스 트리를 종료한다 (taskkill /T /F). 자기 자신/시스템 PID는 거부.
/// 승격된 자식은 권한이 모자라 못 죽일 수 있어 best-effort다.
fn kill_process_tree(pid: u32) {
    if pid <= 4 || pid == std::process::id() {
        return;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let spawned = std::process::Command::new(system32_exe("taskkill.exe"))
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
        if let Ok(mut child) = spawned {
            let deadline =
                std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => {
                        if std::time::Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
    }
}

/// 명령을 실행하고 stdout/stderr를 각각 최대 4MB까지 수집한다(초과분은 버리되
/// 파이프는 계속 비워 자식이 막히지 않게 한다).
/// 반환: (성공 여부, 종료 코드, stdout, stderr). 출력은 UTF-8 우선,
/// 아니면 OEM 코드페이지로 디코딩한다(decode_console_output).
/// `timeout_secs`가 0이면 타임아웃 없음, 그 외에는 초과 시 프로세스
/// 트리를 종료하고 Err.
/// Windows에서는 콘솔 창을 숨긴다(CREATE_NO_WINDOW). 창이 보여야 하는
/// 제거 프로그램처럼 보이는 실행에는 이 헬퍼를 쓰지 말 것.
#[allow(dead_code)]
fn run_command_timeout(
    cmd: &mut std::process::Command,
    timeout_secs: u64,
) -> Result<(bool, Option<i32>, String, String), String> {
    use std::io::Read;
    const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("명령 실행 실패: {e}"))?;

    // 수집 스레드가 파이프를 비우고 결과를 채널로 보낸다. 손자 프로세스가
    // 파이프를 붙잡고 있어도 join으로 영원히 막히지 않게 채널 수신에
    // 짧은 유예 시간만 준다.
    fn spawn_reader<R: Read + Send + 'static>(
        mut pipe: Option<R>,
    ) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut captured: Vec<u8> = Vec::new();
            if let Some(pipe) = pipe.as_mut() {
                let mut buf = [0u8; 8192];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if captured.len() < MAX_CAPTURE_BYTES {
                                let take = (MAX_CAPTURE_BYTES - captured.len()).min(n);
                                captured.extend_from_slice(&buf[..take]);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            let _ = tx.send(captured);
        });
        rx
    }
    let stdout_rx = spawn_reader(child.stdout.take());
    let stderr_rx = spawn_reader(child.stderr.take());
    let collect = |rx: std::sync::mpsc::Receiver<Vec<u8>>| -> String {
        let bytes = rx
            .recv_timeout(std::time::Duration::from_millis(500))
            .unwrap_or_default();
        decode_console_output(&bytes)
    };

    let deadline = if timeout_secs == 0 {
        None
    } else {
        Some(std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs))
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if let Some(deadline) = deadline {
                    if std::time::Instant::now() >= deadline {
                        kill_process_tree(child.id());
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = collect(stdout_rx);
                        let _ = collect(stderr_rx);
                        return Err(format!(
                            "명령이 {timeout_secs}초 안에 끝나지 않아 중단했어요."
                        ));
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(format!("명령 상태 확인 실패: {e}")),
        }
    };
    Ok((
        status.success(),
        status.code(),
        collect(stdout_rx),
        collect(stderr_rx),
    ))
}

/// OS 난수 기반 hex 32자 토큰. Windows는 BCryptGenRandom을 직접 호출하고,
/// 실패하거나 비Windows면 시간+pid+카운터 해시로 폴백한다.
#[allow(dead_code)]
fn random_token() -> String {
    #[allow(unused_mut, unused_variables)]
    let mut bytes = [0u8; 16];
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("{}|{}|{counter}", nanos, std::process::id());
    sha256_hex(seed.as_bytes())[..32].to_string()
}

/// 기록 JSON 파일 크기 상한. 이보다 크면 손상/비정상으로 보고 읽지 않는다.
const MAX_RECORD_JSON_BYTES: u64 = 32 * 1024 * 1024;

/// 기존 파일의 DACL을 임시 파일에 복사한다 (교체 시 명시적 ACL 보존).
/// 소유자/그룹/SACL은 복사하지 않는다(권한이 필요하고 기록 파일에는
/// 보통 상속 ACL만 있어 같은 폴더 임시 파일이 이미 같은 ACL을 받는다).
/// DACL을 읽거나 적용하지 못하면 원본을 건드리지 않고 실패한다.
#[cfg(windows)]
fn copy_file_dacl(from: &Path, to: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "advapi32")]
    extern "system" {
        fn GetFileSecurityW(
            file_name: *const u16,
            requested_information: u32,
            security_descriptor: *mut std::ffi::c_void,
            length: u32,
            length_needed: *mut u32,
        ) -> i32;
        fn SetFileSecurityW(
            file_name: *const u16,
            security_information: u32,
            security_descriptor: *const std::ffi::c_void,
        ) -> i32;
    }
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    let wide = |p: &Path| -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    };
    let from_wide = wide(from);
    let mut needed: u32 = 0;
    let ok = unsafe {
        GetFileSecurityW(
            from_wide.as_ptr(),
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if ok == 0 && needed == 0 {
        return Err(format!(
            "기존 파일 권한을 확인하지 못해 저장하지 않았어요: {}",
            std::io::Error::last_os_error()
        ));
    }
    if needed == 0 || needed > 1024 * 1024 {
        return Err("기존 파일 권한 정보가 비정상이라 저장하지 않았어요.".into());
    }
    // SECURITY_DESCRIPTOR 정렬을 위해 u32 버퍼를 쓴다.
    let mut buffer = vec![0u32; (needed as usize).div_ceil(4)];
    let ok = unsafe {
        GetFileSecurityW(
            from_wide.as_ptr(),
            DACL_SECURITY_INFORMATION,
            buffer.as_mut_ptr() as *mut std::ffi::c_void,
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(format!(
            "기존 파일 권한을 읽지 못해 저장하지 않았어요: {}",
            std::io::Error::last_os_error()
        ));
    }
    let to_wide = wide(to);
    let ok = unsafe {
        SetFileSecurityW(
            to_wide.as_ptr(),
            DACL_SECURITY_INFORMATION,
            buffer.as_ptr() as *const std::ffi::c_void,
        )
    };
    if ok == 0 {
        return Err(format!(
            "파일 권한을 보존하지 못해 저장하지 않았어요: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn copy_file_dacl(_from: &Path, _to: &Path) -> Result<(), String> {
    Ok(())
}

/// 같은 폴더에 짧은 난수 이름 임시 파일로 쓰고 sync한 뒤 rename으로 교체한다.
/// (원본 파일명을 임시 이름에 넣지 않아 긴 파일명에서도 MAX_PATH를 덜 넘는다.)
/// 부모 폴더가 없으면 만든다. Windows에서는 MoveFileExW(REPLACE_EXISTING)로
/// 기존 파일을 원자적으로 교체하고, 기존 파일 DACL을 임시 파일에 먼저 복사한다.
#[allow(dead_code)]
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if bytes.len() as u64 > MAX_RECORD_JSON_BYTES {
        return Err("저장할 내용이 너무 커서 저장하지 않았어요.".into());
    }
    if path.file_name().map(|n| n.is_empty()).unwrap_or(true) {
        return Err("저장할 파일 이름을 확인하지 못했어요.".into());
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&parent)
        .map_err(|e| format!("폴더 생성 실패 ({}): {e}", parent.display()))?;

    // 충돌 시 짧은 이름으로 몇 번 재시도한다.
    let mut tmp_path = parent.join(format!(".tmp-{}", &random_token()[..16]));
    let mut file = None;
    for _ in 0..8 {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(opened) => {
                file = Some(opened);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                tmp_path = parent.join(format!(".tmp-{}", &random_token()[..16]));
            }
            Err(e) => return Err(format!("임시 파일 생성 실패: {e}")),
        }
    }
    let Some(mut file) = file else {
        return Err("임시 파일 이름을 만들지 못했어요.".into());
    };
    let write_result = (|| -> Result<(), String> {
        file.write_all(bytes)
            .map_err(|e| format!("파일 쓰기 실패: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("파일 동기화 실패: {e}"))?;
        drop(file);
        if path.is_file() {
            copy_file_dacl(path, &tmp_path)?;
        }
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
        let wide = |p: &Path| -> Vec<u16> {
            p.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        };
        let ok = unsafe {
            MoveFileExW(
                wide(&tmp_path).as_ptr(),
                wide(path).as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("파일 교체 실패 ({}): {err}", path.display()));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(&tmp_path, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            format!("파일 교체 실패 ({}): {e}", path.display())
        })
    }
}

/// JSON 파일을 읽는다. 파일이 없으면 Ok(None), 파싱에 실패하면 원본을
/// `<파일명>.corrupt-<토큰>`으로 격리(rename)하고 Err를 반환해
/// "없음"과 "손상"을 구분할 수 있게 한다. 그 외 읽기 오류도 Err.
#[allow(dead_code)]
fn read_json_file_or_quarantine<T: serde::de::DeserializeOwned>(
    path: &Path,
) -> Result<Option<T>, String> {
    // 크기 상한을 먼저 확인해 거대한 파일로 메모리를 채우지 않는다.
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_RECORD_JSON_BYTES => {
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "data.json".to_string());
            let quarantined =
                path.with_file_name(format!("{file_name}.corrupt-{}", &random_token()[..16]));
            let _ = std::fs::rename(path, &quarantined);
            return Err(format!(
                "기록 파일이 너무 커서 읽지 않았어요: {}",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {}
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("파일 읽기 실패 ({}): {e}", path.display())),
    };
    match serde_json::from_slice::<T>(&bytes) {
        Ok(value) => Ok(Some(value)),
        Err(parse_err) => {
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "data.json".to_string());
            let quarantined = path.with_file_name(format!(
                "{file_name}.corrupt-{}",
                &random_token()[..16]
            ));
            match std::fs::rename(path, &quarantined) {
                Ok(()) => Err(format!(
                    "손상된 파일을 격리했어요: {} (해석 실패: {parse_err})",
                    quarantined.display()
                )),
                Err(rename_err) => Err(format!(
                    "파일 해석에 실패했고 격리도 못 했어요 ({}): {parse_err} / {rename_err}",
                    path.display()
                )),
            }
        }
    }
}

/// `read_json_file_or_quarantine`의 serde_json::Value 버전.
#[allow(dead_code)]
fn read_json_value_or_quarantine(
    path: &Path,
) -> Result<Option<serde_json::Value>, String> {
    read_json_file_or_quarantine::<serde_json::Value>(path)
}

/// 순수 Rust SHA-256 hex 문자열 (업데이트 파일 검증용).
#[allow(dead_code)]
fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
        0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
        0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(bytes.len() + 72);
    msg.extend_from_slice(bytes);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|word| format!("{word:08x}")).collect()
}

/// 경로 비교용 정규화: 슬래시 통일, 소문자화, verbatim 접두사 제거,
/// 중복 구분자/끝 구분자 정리, `.`/`..` 어휘적 해소.
/// `\\?\UNC\서버\공유`는 `\\서버\공유`가 된다. 절대 경로에서는 루트/공유
/// 위로 올라가는 `..`를 버리고, 상대 경로에서는 앞쪽 `..`를 유지한다.
#[allow(dead_code)]
fn normalize_path_for_compare(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\").to_lowercase();
    let raw = if let Some(rest) = raw.strip_prefix(r"\\?\unc\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw
    };
    // 접두사 종류 판정: UNC / 드라이브 절대(c:\) / 드라이브 상대(c:) /
    // 루트 상대(\) / 상대
    let bytes = raw.as_bytes();
    let (prefix, rest, absolute) = if raw.starts_with(r"\\") {
        // UNC: \\서버\공유까지가 접두사
        let mut parts = raw[2..].splitn(3, '\\');
        let server = parts.next().unwrap_or_default();
        let share = parts.next().unwrap_or_default();
        let rest = parts.next().unwrap_or_default();
        (format!(r"\\{server}\{share}"), rest.to_string(), true)
    } else if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() >= 3 && bytes[2] == b'\\' {
            (raw[..3].to_string(), raw[3..].to_string(), true)
        } else {
            (raw[..2].to_string(), raw[2..].to_string(), false)
        }
    } else if raw.starts_with('\\') {
        ("\\".to_string(), raw[1..].to_string(), true)
    } else {
        (String::new(), raw.clone(), false)
    };
    let mut components: Vec<&str> = Vec::new();
    for part in rest.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                if components.last().map(|c| *c != "..").unwrap_or(false) {
                    components.pop();
                } else if !absolute {
                    components.push("..");
                }
            }
            other => components.push(other),
        }
    }
    let mut out = prefix;
    for component in components {
        if !out.is_empty() && !out.ends_with('\\') {
            out.push('\\');
        }
        out.push_str(component);
    }
    while out.len() > 1 && out.ends_with('\\') && !out.ends_with(r":\") {
        out.pop();
    }
    out
}

/// Windows 절대 경로인지 검사한다. 드라이브 절대(`C:\...`)와 UNC
/// (`\\서버\공유\...`)만 허용하고 상대/드라이브 상대(`C:foo`)/
/// 루트 상대(`\foo`)는 거부한다.
#[allow(dead_code)]
fn is_absolute_windows_path(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('/', "\\");
    let lower = raw.to_lowercase();
    if let Some(rest) = lower.strip_prefix(r"\\?\unc\") {
        let mut parts = rest.split('\\').filter(|p| !p.is_empty());
        return parts.next().is_some() && parts.next().is_some();
    }
    if lower.starts_with(r"\\?\") || lower.starts_with(r"\\.\") {
        // verbatim 로컬 경로는 드라이브 절대 형태일 때만
        let rest = &raw[4..];
        let b = rest.as_bytes();
        return b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && b[2] == b'\\';
    }
    if raw.starts_with(r"\\") {
        let mut parts = raw[2..].split('\\').filter(|p| !p.is_empty());
        return parts.next().is_some() && parts.next().is_some();
    }
    let b = raw.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// 존재하는 로컬 경로를 canonicalize해 비교용 문자열로 만든다.
/// UNC/장치 경로와 없는 경로는 None (네트워크 접근/추측 방지).
fn canonical_compare_string(path: &Path) -> Option<String> {
    if is_unc_path(path) || is_device_path(path) {
        return None;
    }
    if !is_absolute_windows_path(path) {
        return None;
    }
    let canonical = std::fs::canonicalize(path).ok()?;
    if is_unc_path(&canonical) {
        return None;
    }
    Some(normalize_path_for_compare(&canonical))
}

fn compare_strings_within(child_norm: &str, parent_norm: &str) -> bool {
    if child_norm.is_empty() || parent_norm.is_empty() {
        return false;
    }
    if child_norm == parent_norm {
        return true;
    }
    // 드라이브 루트(c:\)나 UNC 공유 루트 아래는 구분자 없이 이어진다.
    let parent_trimmed = parent_norm.trim_end_matches('\\');
    child_norm
        .strip_prefix(parent_trimmed)
        .map(|rest| rest.starts_with('\\'))
        .unwrap_or(false)
}

/// child가 parent와 같거나 parent 아래인지 경계까지 검사한다.
/// 대소문자와 슬래시 방향은 무시하고 `./..`를 해소한다. 둘 다 존재하는
/// 로컬 경로면 canonicalize 결과로 비교해 정션/심볼릭 링크가 밖을
/// 가리키는 경우를 걸러낸다. (`C:\App2`는 `C:\App` 아래가 아니다)
#[allow(dead_code)]
fn path_is_within(child: &Path, parent: &Path) -> bool {
    if let (Some(child_canonical), Some(parent_canonical)) = (
        canonical_compare_string(child),
        canonical_compare_string(parent),
    ) {
        return compare_strings_within(&child_canonical, &parent_canonical);
    }
    compare_strings_within(
        &normalize_path_for_compare(child),
        &normalize_path_for_compare(parent),
    )
}

/// 두 경로가 같은 위치인지 비교한다 (canonicalize 가능하면 그 결과로).
#[allow(dead_code)]
fn paths_equal_for_compare(a: &Path, b: &Path) -> bool {
    if let (Some(a_canonical), Some(b_canonical)) = (
        canonical_compare_string(a),
        canonical_compare_string(b),
    ) {
        return a_canonical == b_canonical;
    }
    normalize_path_for_compare(a) == normalize_path_for_compare(b)
}

/// UNC 경로(`\\서버\공유`, `//서버/공유`, `\\?\UNC\...`)인지 검사한다.
/// `\\?\C:\...` 같은 로컬 verbatim 경로는 UNC가 아니다.
#[allow(dead_code)]
fn is_unc_path(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('/', "\\").to_lowercase();
    if raw.starts_with(r"\\?\unc\") {
        return true;
    }
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return false;
    }
    raw.starts_with(r"\\")
}

/// 장치/verbatim 경로(`\\.\...`, `\\?\...`, `\??\...`)인지 검사한다.
#[allow(dead_code)]
fn is_device_path(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('/', "\\").to_lowercase();
    raw.starts_with(r"\\.\") || raw.starts_with(r"\\?\") || raw.starts_with(r"\??\")
}

/// 파일/폴더 이름 한 조각으로 안전한지 검사한다.
/// 구분자, `..`, 드라이브 콜론, 제어문자, Windows 금지 문자와 예약 이름을 거부한다.
#[allow(dead_code)]
fn validate_single_path_component(name: &str) -> Result<(), String> {
    let invalid = || format!("허용되지 않은 파일 이름이에요: {name}");
    if name.is_empty() || name == "." || name == ".." {
        return Err(invalid());
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(invalid());
    }
    if name.chars().any(|c| {
        c.is_control() || matches!(c, '\\' | '/' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
    }) {
        return Err(invalid());
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_uppercase();
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5",
        "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4",
        "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        return Err(invalid());
    }
    Ok(())
}

/// 네트워크 드라이브(원격 드라이브 문자) 경로인지 검사한다. UNC도 원격으로 본다.
/// 아이콘 추출처럼 네트워크 접근을 피해야 할 때 쓴다.
#[allow(dead_code)]
fn path_is_remote_drive(path: &Path) -> bool {
    if is_unc_path(path) {
        return true;
    }
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        let bytes = raw.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            #[link(name = "kernel32")]
            extern "system" {
                fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
            }
            const DRIVE_REMOTE: u32 = 4;
            let root = format!("{}:\\", bytes[0] as char);
            let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
            return unsafe { GetDriveTypeW(wide.as_ptr()) } == DRIVE_REMOTE;
        }
        false
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 설치된 프로그램 하나.
#[derive(Serialize, Clone)]
struct Program {
    /// "HKLM|SOFTWARE\...\Uninstall\<키>" 형태의 식별자. 삭제 시 백엔드가 다시 조회한다.
    id: String,
    name: String,
    publisher: String,
    version: String,
    /// YYYY-MM-DD (해석할 수 없으면 원본 문자열, 없으면 빈 문자열)
    install_date: String,
    size_kb: Option<u64>,
    install_location: String,
    icon_path: String,
    /// 실제 프로그램 아이콘 PNG data URL. 추출 실패 시 None (프론트는 글자 타일 표시)
    icon: Option<String>,
    /// DisplayIcon 원본 값 (아이콘 추출용, 프론트로 보내지 않음)
    #[serde(skip)]
    display_icon: String,
    /// UninstallString 원본 값 (아이콘 추출용, 프론트로 보내지 않음)
    #[serde(skip)]
    uninstall_string: String,
    /// SystemComponent=1 인 Windows 시스템 구성요소 (기본 숨김)
    system: bool,
    /// NoRemove=1 이면 false
    uninstallable: bool,
    /// QuietUninstallString이 있어 창 없이 삭제할 수 있는지 (병렬 삭제 판단용)
    has_quiet_uninstall: bool,
    /// MsiExec 삭제인지 (Windows Installer 충돌 방지를 위해 한 번에 1개만 실행)
    is_msi: bool,
}

#[derive(Serialize, Default)]
struct UninstallResult {
    success: bool,
    exit_code: Option<i32>,
    reboot_required: bool,
    /// 제거 프로그램 종료 후에도 Uninstall 키가 남아 있는지
    still_registered: bool,
    /// 제거가 아직 진행 중일 수 있음 (NSIS 자식 프로세스 등)
    #[serde(default)]
    in_progress: bool,
    /// 종료는 했지만 삭제 완료를 확인하지 못함
    #[serde(default)]
    unconfirmed: bool,
    message: String,
}

/// 잔여 항목 검사 요청 (삭제한 프로그램 정보).
#[derive(Deserialize, Clone)]
struct LeftoverQuery {
    id: Option<String>,
    name: String,
    publisher: String,
    install_location: String,
    /// 레지스트리 재조회로 채우는 내부 근거 (프론트는 보내지 않아도 됨)
    #[serde(default)]
    uninstall_string: String,
    #[serde(default)]
    display_icon: String,
}

#[derive(Serialize, Clone, Default)]
struct Leftover {
    /// folder | file | shortcut | registry | regvalue | startup | service |
    /// task | firewall | envpath | driver
    kind: String,
    /// 파일 경로 또는 "HKLM|SOFTWARE\..." 레지스트리 경로.
    /// startup/regvalue는 "HKCU|...\Run::값이름",
    /// envpath는 "HKLM|...\Environment::Path::구간" 형태.
    path: String,
    label: String,
    /// high(확실) | medium(보통) | low(주의)
    confidence: String,
    reason: String,
    size_kb: Option<u64>,
    /// 삭제 시점 소유권 재검증용 프로그램 근거. 프론트는 삭제 요청에
    /// 이 필드들을 그대로 실어 보내야 한다(DeleteItem과 같은 이름).
    #[serde(default)]
    program_id: Option<String>,
    #[serde(default)]
    program_name: Option<String>,
    #[serde(default)]
    publisher: Option<String>,
    #[serde(default)]
    install_location: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
struct DeleteItem {
    kind: String,
    path: String,
    /// 소유권 재검증 근거 (옛 프론트 호환을 위해 전부 선택 필드).
    /// 방화벽/드라이버/서비스/작업 삭제는 이 근거가 없으면 거부될 수 있다.
    #[serde(default)]
    program_id: Option<String>,
    #[serde(default)]
    program_name: Option<String>,
    #[serde(default)]
    publisher: Option<String>,
    #[serde(default)]
    install_location: Option<String>,
    #[serde(default)]
    confidence: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
struct DeleteFailure {
    path: String,
    error: String,
    /// 실패한 항목 종류 (같은 경로가 종류만 다르게 있을 때 짝짓기용).
    /// 옛 헬퍼 결과에는 없을 수 있어 기본값은 빈 문자열이다.
    #[serde(default)]
    kind: String,
}

#[derive(Serialize, Deserialize)]
struct DeleteResult {
    deleted: Vec<String>,
    failed: Vec<DeleteFailure>,
    /// 지금은 잠겨 있어 재부팅 시 삭제를 예약한 항목 (삭제 완료가 아님)
    #[serde(default)]
    scheduled: Vec<String>,
    backup_dir: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct RestorePointResult {
    success: bool,
    message: String,
    /// created | skipped | needs_admin | disabled | failed | unsupported
    #[serde(default)]
    status: String,
    /// 관리자 권한이 없어 실패했는지 (승격 재시도 판단용)
    #[serde(default)]
    needs_admin: bool,
    /// 최근 복원 지점이 있어 건너뛰었는지
    #[serde(default)]
    skipped: bool,
}

#[derive(Serialize, Deserialize, Clone)]
struct HistoryEntry {
    /// Unix epoch 초
    timestamp: u64,
    /// uninstall | leftovers | restore_point
    action: String,
    target: String,
    result: String,
    detail: String,
    backup_dir: Option<String>,
}

#[derive(Deserialize)]
struct NewHistoryEntry {
    action: String,
    target: String,
    result: String,
    detail: String,
    backup_dir: Option<String>,
}

#[derive(Serialize)]
struct UpdateInfo {
    current_version: String,
    latest_version: String,
    update_available: bool,
    download_url: Option<String>,
    release_url: Option<String>,
    /// SHA256SUMS.txt 자산 주소 (설치 파일 검증용, 프론트로 보내지 않음)
    #[serde(skip)]
    sha256sums_url: Option<String>,
    /// 설치 파일 자산 이름 (해시 대조용, 프론트로 보내지 않음)
    #[serde(skip)]
    setup_file_name: Option<String>,
    /// 설치 파일 자산 크기 (다운로드 상한 대조용, 프론트로 보내지 않음)
    #[serde(skip)]
    setup_size: Option<u64>,
    /// 포터블 자산 주소/이름/크기 (포터블 실행 시 자기 교체용, 프론트 미전송)
    #[serde(skip)]
    portable_url: Option<String>,
    #[serde(skip)]
    portable_file_name: Option<String>,
    #[serde(skip)]
    portable_size: Option<u64>,
    /// 지난 업데이트 설치 실패 고지 (없으면 None). 프론트는 이 값을
    /// 사용자에게 보여줘야 한다. 옛 프론트는 모르는 필드를 무시한다.
    #[serde(default)]
    failure_notice: Option<String>,
}

#[tauri::command]
fn app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 업데이트 확인 (도화가 NOTE 앱 방식 재사용)
// ---------------------------------------------------------------------------

/// 이 빌드가 만들어진 시각 (UTC epoch 초, build.rs가 주입).
/// 버전이 v0.1.0으로 고정이라 업데이트 감지는 빌드 시각으로 비교한다.
fn build_epoch() -> u64 {
    env!("DOHWA_BUILD_EPOCH").parse().unwrap_or(0)
}

/// 이 빌드의 숫자 ID (워크플로가 DOHWA_BUILD_ID로 주입, 없으면 0).
/// 릴리스 자산 build-id.txt의 숫자와 비교해 업데이트를 감지한다.
fn build_id() -> u64 {
    env!("DOHWA_BUILD_ID").parse().unwrap_or(0)
}

/// 업데이트 설치 파일 자산 이름인지 검사한다.
/// `-setup.exe` 외에도 setup/installer가 들어간 exe를 허용하되
/// 포터블/제거 프로그램은 제외한다.
fn is_setup_asset_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.ends_with(".exe")
        && !lower.contains("portable")
        && !lower.contains("uninstall")
        && !lower.contains("unins")
        && (lower.contains("setup")
            || lower.contains("installer")
            || lower.starts_with("dohwa-cleaner"))
        && validate_single_path_component(name).is_ok()
}

/// 포터블 자산 이름인지 검사한다 (`...-portable.exe`).
fn is_portable_asset_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.ends_with("-portable.exe")
        && lower.starts_with("dohwa-cleaner")
        && validate_single_path_component(name).is_ok()
}

/// 업데이트 다운로드 크기 상한 (설치 파일 100MB, 검증 파일 1MB).
const MAX_UPDATE_INSTALLER_BYTES: u64 = 100 * 1024 * 1024;
const MAX_UPDATE_META_BYTES: u64 = 1024 * 1024;

/// 그레고리력 날짜를 1970-01-01 기준 일수로 바꾼다 (Howard Hinnant 알고리즘).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((month + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// ISO8601 문자열("2026-12-25T20:10:54Z")을 UTC epoch 초로 파싱한다.
fn parse_iso8601_epoch(s: &str) -> Option<u64> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<i64> { s.get(from..to)?.parse().ok() };
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let year = num(0, 4)?;
    let month = num(5, 7)? as u32;
    let day = num(8, 10)? as u32;
    let hour = num(11, 13)?;
    let minute = num(14, 16)?;
    let second = num(17, 19)?;
    if !valid_calendar_date(year, month, day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // 숫자 자리에는 숫자만 있어야 한다 (parse가 부호를 허용하는 것 차단).
    if ![0usize, 5, 8, 11, 14, 17]
        .iter()
        .all(|&i| bytes[i].is_ascii_digit() && bytes[i + 1].is_ascii_digit())
        || !bytes[..4].iter().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let mut epoch =
        days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;

    // 소수 초(.123)는 건너뛰고, 시간대는 Z 또는 ±HH:MM/±HHMM만 허용한다.
    // 그 외 꼬리가 붙으면 해석하지 않는다.
    let mut rest = &s[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest = &frac[digits..];
    }
    if rest.is_empty() || rest == "Z" || rest == "z" {
        return u64::try_from(epoch).ok();
    }
    let sign: i64 = match rest.as_bytes().first() {
        Some(b'+') => 1,
        Some(b'-') => -1,
        _ => return None,
    };
    let offset = &rest[1..];
    if !offset.is_ascii() {
        return None;
    }
    let digits: String = if offset.len() == 5 && offset.as_bytes()[2] == b':' {
        format!("{}{}", &offset[..2], &offset[3..])
    } else if offset.len() == 4 {
        offset.to_string()
    } else if offset.len() == 2 {
        format!("{offset}00")
    } else {
        return None;
    };
    if !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let oh: i64 = digits[0..2].parse().ok()?;
    let om: i64 = digits[2..4].parse().ok()?;
    if oh > 14 || om > 59 || (oh == 14 && om != 0) {
        return None;
    }
    epoch -= sign * (oh * 3600 + om * 60);
    u64::try_from(epoch).ok()
}

/// PowerShell로 HTTPS 요청을 보내 본문을 문자열로 받는다 (Windows 전용 앱).
/// 절대 경로 PowerShell, 요청 25초/프로세스 30초 타임아웃, stderr는 본문과 분리한다.
fn http_get(url: &str) -> Result<String, String> {
    if !url.starts_with("https://") {
        return Err("허용되지 않은 주소예요.".into());
    }
    #[cfg(windows)]
    {
        // 주소는 환경변수로 넘겨 스크립트 문자열에 끼워 넣지 않는다.
        let script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; \
             try { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 25 -Uri $env:DOHWA_HTTP_URL \
             -Headers @{'User-Agent'='dohwa-cleaner';'Accept'='application/vnd.github+json'}).Content } \
             catch { $status = 0; try { $status = [int]$_.Exception.Response.StatusCode } catch {}; \
             $remaining = ''; try { $remaining = [string]$_.Exception.Response.Headers['X-RateLimit-Remaining'] } catch {}; \
             Write-Output ('DOHWA_HTTP_ERROR:' + $status + ':' + $remaining + ':' + $_.Exception.Message); exit 1 }";
        let mut cmd = std::process::Command::new(powershell_exe());
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("DOHWA_HTTP_URL", url);
        let (success, _code, stdout, stderr) = run_command_timeout(&mut cmd, 30)
            .map_err(|e| format!("업데이트 확인 실패: {e}"))?;
        if !success {
            // GitHub rate limit(403/429 + remaining 0)은 "최신"과 구분해 알린다.
            if let Some(marker) = stdout
                .lines()
                .find_map(|line| line.trim().strip_prefix("DOHWA_HTTP_ERROR:"))
            {
                let mut parts = marker.splitn(3, ':');
                let status: i32 = parts.next().unwrap_or_default().trim().parse().unwrap_or(0);
                let remaining = parts.next().unwrap_or_default().trim();
                let message = parts.next().unwrap_or_default().trim();
                if status == 429 || (status == 403 && (remaining == "0" || message.to_lowercase().contains("rate limit"))) {
                    return Err(
                        "GitHub 요청 한도에 걸려 최신 버전을 확인하지 못했어요. 잠시 후 다시 시도해주세요. (최신이라는 뜻이 아니에요)"
                            .into(),
                    );
                }
                if status > 0 {
                    let detail: String = message.chars().take(200).collect();
                    return Err(format!(
                        "최신 버전을 확인하지 못했어요. (HTTP {status} {detail})"
                    ));
                }
            }
            let detail: String = stderr.trim().chars().take(300).collect();
            return Err(if detail.is_empty() {
                "최신 버전을 확인하지 못했어요. 인터넷 연결을 확인해주세요.".into()
            } else {
                format!("최신 버전을 확인하지 못했어요. 인터넷 연결을 확인해주세요. ({detail})")
            });
        }
        Ok(stdout)
    }
    #[cfg(not(windows))]
    {
        Err("업데이트 확인은 Windows 프로그램에서만 가능해요.".into())
    }
}

/// 지난 업데이트 설치 실패 로그 고지를 읽는다. 포인터 파일이 가리키는
/// 로그가 우리 업데이트 임시 폴더 안의 파일일 때만 인정한다.
/// 고지를 읽어도 포인터는 지우지 않는다(프론트 표시 전 유실 방지).
/// 다음 업데이트 시도 시작/성공 시 헬퍼가 정리한다.
fn update_failure_notice() -> Option<String> {
    let pointer = std::env::temp_dir().join("dohwa-cleaner-update-last-failure.txt");
    let log_path_text = std::fs::read_to_string(&pointer).ok()?;
    let log_path = PathBuf::from(log_path_text.trim().trim_start_matches('\u{feff}').trim());
    let parent = log_path.parent()?;
    let parent_name = parent.file_name()?.to_string_lossy().to_string();
    if !parent_name.starts_with("dohwa-cleaner-update-")
        || log_path.file_name()?.to_string_lossy() != "update-failure.log"
        || std::fs::symlink_metadata(&log_path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
    {
        return None;
    }
    let log = std::fs::read_to_string(&log_path).ok()?;
    let first: String = log.lines().next().unwrap_or_default().chars().take(300).collect();
    if first.trim().is_empty() {
        return None;
    }
    Some(format!(
        "지난 업데이트 설치가 실패했어요. {first} (로그: {})",
        log_path.display()
    ))
}

/// 오래된(7일 초과) 업데이트 임시 폴더를 정리한다. 실패 로그가 있는
/// 폴더는 고지용으로 남긴다. 링크는 따라가지 않는다.
fn cleanup_stale_update_dirs() {
    let temp = std::env::temp_dir();
    let Ok(entries) = std::fs::read_dir(&temp) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.filter_map(|e| e.ok()) {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("dohwa-cleaner-update-") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if path.join("update-failure.log").is_file() {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .map(|age| age.as_secs() > 7 * 24 * 3600)
            .unwrap_or(false);
        if stale {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

fn fetch_update_info() -> Result<UpdateInfo, String> {
    cleanup_stale_update_dirs();
    let body = http_get(RELEASES_API)?;
    let json: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("버전 정보 해석 실패: {e}"))?;
    let tag = json["tag_name"]
        .as_str()
        .ok_or("최신 버전 정보를 찾지 못했어요.")?;
    let latest = tag.trim_start_matches('v').to_string();
    let current = env!("CARGO_PKG_VERSION").to_string();
    let assets = json["assets"].as_array();
    let setup_asset = assets.and_then(|assets| {
        assets.iter().find(|a| {
            let name = a["name"].as_str().unwrap_or_default();
            let url = a["browser_download_url"].as_str().unwrap_or_default();
            is_setup_asset_name(name) && validate_download_url(url).is_ok()
        })
    });
    let download_url = setup_asset
        .and_then(|a| a["browser_download_url"].as_str())
        .map(|u| u.to_string());
    let setup_file_name = setup_asset
        .and_then(|a| a["name"].as_str())
        .map(|n| n.to_string());
    let setup_size = setup_asset.and_then(|a| a["size"].as_u64());
    // 포터블 실행이면 설치 파일 대신 포터블 자산을 받아 자기 자신을 교체한다.
    let portable_asset = assets.and_then(|assets| {
        assets.iter().find(|a| {
            let name = a["name"].as_str().unwrap_or_default();
            let url = a["browser_download_url"].as_str().unwrap_or_default();
            is_portable_asset_name(name) && validate_portable_url(url).is_ok()
        })
    });
    let portable_url = portable_asset
        .and_then(|a| a["browser_download_url"].as_str())
        .map(|u| u.to_string());
    let portable_file_name = portable_asset
        .and_then(|a| a["name"].as_str())
        .map(|n| n.to_string());
    let portable_size = portable_asset.and_then(|a| a["size"].as_u64());
    let portable_run = is_portable_run();
    // 설치 파일 무결성 검증용 SHA256SUMS.txt 자산도 함께 보관한다(프론트 미전송).
    let sha256sums_url = assets.and_then(|assets| {
        assets.iter().find_map(|a| {
            let name = a["name"].as_str().unwrap_or_default();
            let url = a["browser_download_url"].as_str().unwrap_or_default();
            if name.eq_ignore_ascii_case("SHA256SUMS.txt")
                && validate_sha256sums_url(url).is_ok()
            {
                Some(url.to_string())
            } else {
                None
            }
        })
    });
    // 빌드 ID 자산(build-id.txt, 숫자 한 줄)이 있으면 숫자 비교를 우선한다.
    let build_id_url = assets.and_then(|assets| {
        assets.iter().find_map(|a| {
            let name = a["name"].as_str().unwrap_or_default();
            let url = a["browser_download_url"].as_str().unwrap_or_default();
            if name.eq_ignore_ascii_case("build-id.txt")
                && validate_build_id_url(url).is_ok()
            {
                Some(url.to_string())
            } else {
                None
            }
        })
    });
    // build-id 자산이 있는데 조회에 실패하면(rate limit 등) "최신"으로
    // 오인하지 않게 오류로 구분한다. 자산 자체가 없을 때만 시각 비교로 간다.
    let remote_build_id = match &build_id_url {
        Some(url) => {
            let text = http_get(url).map_err(|e| {
                format!("업데이트 빌드 정보를 확인하지 못했어요. {e}")
            })?;
            // 자산이 있는데 숫자로 읽히지 않으면 시각 비교로 조용히
            // 폴백하지 않고 오류로 구분한다 (위 주석과 같은 원칙).
            let parsed = text
                .lines()
                .map(|line| line.trim())
                .find(|line| !line.is_empty())
                .and_then(|line| line.parse::<u64>().ok())
                .filter(|id| *id > 0);
            match parsed {
                Some(id) => Some(id),
                None => {
                    return Err(
                        "업데이트 빌드 정보를 확인하지 못했어요. 잠시 후 다시 시도해주세요."
                            .into(),
                    )
                }
            }
        }
        None => None,
    };
    // 설치 파일 자산이 없으면 업데이트 없음으로 본다.
    // 크기 상한을 넘는 자산도 업데이트로 보지 않는다.
    // 설치 자산이 없거나 상한을 넘으면 릴리스가 불완전한 것이므로
    // "최신"으로 표시하지 않고 오류로 구분한다.
    // 실행 형태에 맞는 자산이 없으면 "최신"으로 표시하지 않고 오류로 구분한다.
    let (needed_asset, needed_size, needed_label) = if portable_run {
        (portable_asset, portable_size, "포터블 파일")
    } else {
        (setup_asset, setup_size, "설치 파일")
    };
    if needed_asset.is_none() {
        return Err(format!(
            "최신 릴리스에 {needed_label}이 없어 업데이트를 확인할 수 없어요. 잠시 후 다시 시도해주세요."
        ));
    }
    if needed_size
        .map(|size| size == 0 || size > MAX_UPDATE_INSTALLER_BYTES)
        .unwrap_or(false)
    {
        return Err(
            "업데이트 파일 크기가 허용 범위를 벗어나 설치를 중단했어요.".into(),
        );
    }
    // 내 빌드 ID가 0(로컬/미주입 빌드)이면 숫자 비교를 할 수 없으므로
    // 시각 비교로 폴백한다. 그렇지 않으면 그런 빌드는 업데이트를
    // 영원히 감지하지 못한다.
    let local_build_id = build_id();
    let update_available = match (local_build_id, remote_build_id) {
        (local, Some(remote)) if local > 0 => remote > local,
        _ => {
            // 메타(build-id)가 없거나 내 ID가 0이면 기존 방식: 설치
            // 파일이 올라온 시각과 내 빌드 시각 비교. 내 빌드의 자산은
            // 빌드 시작 몇 분 뒤에 올라오므로 10분 여유를 둔다.
            let asset_epoch = needed_asset
                .and_then(|a| a["updated_at"].as_str())
                .or_else(|| json["published_at"].as_str())
                .and_then(parse_iso8601_epoch);
            asset_epoch
                .map(|t| t > build_epoch() + 600)
                .unwrap_or(false)
        }
    };
    let release_url = json["html_url"]
        .as_str()
        .filter(|u| u.starts_with(RELEASE_PAGE_PREFIX))
        .map(|u| u.to_string());
    Ok(UpdateInfo {
        update_available,
        current_version: current,
        latest_version: latest,
        download_url,
        release_url,
        sha256sums_url,
        setup_file_name,
        setup_size,
        portable_url,
        portable_file_name,
        portable_size,
        failure_notice: update_failure_notice(),
    })
}

#[tauri::command]
async fn check_update() -> Result<UpdateInfo, String> {
    tauri::async_runtime::spawn_blocking(fetch_update_info)
        .await
        .map_err(|e| e.to_string())?
}

/// 릴리스 자산 주소 공통 검증: 우리 저장소 다운로드 접두사 + `<태그>/<파일명>`
/// 두 조각만 허용하고, `..`/`?`/`#`/`%` 인코딩 우회와 허용 외 문자를 거부한다.
fn validate_release_asset_url(url: &str) -> Result<(&str, &str), String> {
    let err = || "업데이트 파일 주소를 확인하지 못했어요.".to_string();
    let rest = url.strip_prefix(DOWNLOAD_PREFIX).ok_or_else(err)?;
    if rest.is_empty()
        || rest.contains(['?', '#', '%', '\\'])
        || rest.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(err());
    }
    let mut parts = rest.split('/');
    let tag = parts.next().ok_or_else(err)?;
    let file_name = parts.next().ok_or_else(err)?;
    if parts.next().is_some() || tag.is_empty() || file_name.is_empty() {
        return Err(err());
    }
    let tag_ok = tag != "." && tag != ".."
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    let file_ok = validate_single_path_component(file_name).is_ok()
        && file_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if tag_ok && file_ok {
        Ok((tag, file_name))
    } else {
        Err(err())
    }
}

/// 업데이트 설치 파일 주소가 우리 저장소의 릴리스 다운로드인지 엄격히 검증한다.
/// 프론트가 준 주소는 쓰지 않고, 백엔드가 GitHub API에서 다시 조회한 값만 넘긴다.
fn validate_download_url(url: &str) -> Result<(), String> {
    let (_tag, file_name) = validate_release_asset_url(url)?;
    if is_setup_asset_name(file_name) {
        Ok(())
    } else {
        Err("업데이트 파일 주소를 확인하지 못했어요.".into())
    }
}

/// 포터블 자산 주소 검증.
fn validate_portable_url(url: &str) -> Result<(), String> {
    let (_tag, file_name) = validate_release_asset_url(url)?;
    if is_portable_asset_name(file_name) {
        Ok(())
    } else {
        Err("업데이트 파일 주소를 확인하지 못했어요.".into())
    }
}

/// build-id.txt 자산 주소 검증.
fn validate_build_id_url(url: &str) -> Result<(), String> {
    let (_tag, file_name) = validate_release_asset_url(url)?;
    if file_name.eq_ignore_ascii_case("build-id.txt") {
        Ok(())
    } else {
        Err("업데이트 빌드 정보 주소를 확인하지 못했어요.".into())
    }
}

/// SHA256SUMS.txt 자산 주소 검증.
fn validate_sha256sums_url(url: &str) -> Result<(), String> {
    let (_tag, file_name) = validate_release_asset_url(url)?;
    if file_name.eq_ignore_ascii_case("SHA256SUMS.txt") {
        Ok(())
    } else {
        Err("업데이트 검증 파일 주소를 확인하지 못했어요.".into())
    }
}

/// 실행 형태 판정 결과.
#[cfg(windows)]
enum RunMode {
    /// 설치본: 업데이트는 NSIS 설치 후 이 exe를 다시 실행한다.
    Installed(PathBuf),
    /// 포터블: 업데이트는 포터블 exe를 받아 이 파일을 교체하고 다시 실행한다.
    Portable(PathBuf),
}

/// 현재 exe가 설치본인지 포터블인지 판정한다.
///
/// 판정 근거 (하나라도 맞으면 설치본):
/// 1. 부모 폴더가 NSIS currentUser 기본 설치 위치
///    `%LOCALAPPDATA%\도화가 CLEANER`와 정확히 같다.
/// 2. Uninstall 레지스트리(HKCU/HKLM x 64/32비트)에 우리 프로그램
///    (DisplayName에 CLEANER 포함) 항목이 있고 그 InstallLocation이
///    부모 폴더와 같다. 사용자가 설치 위치를 바꾼 경우를 잡는다.
/// 3. exe 이름이 dohwa-cleaner.exe이고 같은 폴더에 uninstall.exe가 있다
///    (NSIS 설치 폴더의 특징).
/// 그 외(다운로드 폴더, 바탕화면, USB 등에서 실행)는 포터블로 본다.
/// 설치본을 포터블로 오인하면 설치 폴더의 exe만 교체돼 제거 프로그램과
/// 어긋날 수 있어, 위 근거가 있으면 설치본 쪽으로 기운다.
#[cfg(windows)]
fn current_run_mode() -> RunMode {
    let current = match std::env::current_exe() {
        Ok(path) => path,
        Err(_) => {
            // 현재 exe를 모르면 기존 방식(설치 후 기본 위치 재실행)으로 간다.
            let fallback = env_path("LOCALAPPDATA")
                .map(|p| p.join("도화가 CLEANER").join("dohwa-cleaner.exe"))
                .unwrap_or_default();
            return RunMode::Installed(fallback);
        }
    };
    let Some(parent) = current.parent().map(|p| p.to_path_buf()) else {
        return RunMode::Portable(current);
    };
    // 근거 1: 기본 설치 위치
    if let Some(local) = env_path("LOCALAPPDATA") {
        let default_dir = local.join("도화가 CLEANER");
        if paths_equal_for_compare(&parent, &default_dir) {
            return RunMode::Installed(current);
        }
    }
    // 근거 2: Uninstall 레지스트리 InstallLocation 일치
    for (hive_name, root_path) in UNINSTALL_ROOTS {
        for program in read_uninstall_root(hive_name, root_path) {
            let ours = program.name.to_lowercase().contains("cleaner")
                || program
                    .uninstall_string
                    .to_lowercase()
                    .contains("dohwa-cleaner");
            if !ours || program.install_location.trim().is_empty() {
                continue;
            }
            let location = PathBuf::from(program.install_location.trim().trim_matches('"'));
            if paths_equal_for_compare(&parent, &location) {
                return RunMode::Installed(current);
            }
        }
    }
    // 근거 3: NSIS 설치 폴더 특징
    let name_ok = current
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase() == "dohwa-cleaner.exe")
        .unwrap_or(false);
    if name_ok && parent.join("uninstall.exe").is_file() {
        return RunMode::Installed(current);
    }
    RunMode::Portable(current)
}

/// 포터블 실행 중인지 (업데이트 자산 선택용).
#[cfg(windows)]
fn is_portable_run() -> bool {
    matches!(current_run_mode(), RunMode::Portable(_))
}

#[cfg(not(windows))]
fn is_portable_run() -> bool {
    false
}

/// curl(System32 절대 경로, https 강제)로 파일을 내려받는다.
/// 다운로드 크기는 max_bytes 상한을 curl과 사후 검사로 모두 강제한다.
#[cfg(windows)]
fn curl_download(
    url: &str,
    dest: &Path,
    max_time_secs: u64,
    max_bytes: u64,
) -> Result<(), String> {
    let mut cmd = std::process::Command::new(curl_exe());
    cmd.args([
        "-L",
        "--fail",
        "--silent",
        "--show-error",
        "--retry",
        "2",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "15",
        "--max-time",
    ])
    .arg(max_time_secs.to_string())
    .arg("--max-filesize")
    .arg(max_bytes.to_string())
    .arg("-o")
    .arg(dest)
    .arg(url);
    let (success, _code, _stdout, stderr) =
        run_command_timeout(&mut cmd, max_time_secs + 30)
            .map_err(|e| format!("업데이트 다운로드 실패: {e}"))?;
    if !success {
        let detail: String = stderr.trim().chars().take(300).collect();
        return Err(if detail.is_empty() {
            "업데이트 다운로드에 실패했어요. 인터넷 연결을 확인해주세요.".into()
        } else {
            format!("업데이트 다운로드에 실패했어요. ({detail})")
        });
    }
    let size = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
    if size > max_bytes {
        let _ = std::fs::remove_file(dest);
        return Err("업데이트 파일이 너무 커서 설치를 중단했어요.".into());
    }
    Ok(())
}

/// 업데이트 자산을 임시 폴더에 내려받아 SHA256SUMS.txt 해시와 대조한다.
/// 성공하면 (파일 경로, 기대 해시, 기대 크기)를 반환한다.
/// 해시가 없거나 다르면 오류를 반환하고 호출자가 임시 폴더를 지운다.
#[cfg(windows)]
fn download_verified_update_asset(
    dir: &Path,
    sums_url: &str,
    url: &str,
    file_name: &str,
    declared_size: Option<u64>,
) -> Result<(PathBuf, String, u64), String> {
    if declared_size
        .map(|size| size == 0 || size > MAX_UPDATE_INSTALLER_BYTES)
        .unwrap_or(false)
    {
        return Err("업데이트 파일 크기를 확인할 수 없어 설치를 중단했어요.".into());
    }
    let dest = dir.join(file_name);
    let sums_path = dir.join("SHA256SUMS.txt");
    curl_download(sums_url, &sums_path, 60, MAX_UPDATE_META_BYTES)?;
    curl_download(url, &dest, 300, MAX_UPDATE_INSTALLER_BYTES)?;
    let size = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
    if size < 100_000 || size > MAX_UPDATE_INSTALLER_BYTES {
        return Err("업데이트 파일이 올바르지 않아 설치를 중단했어요.".into());
    }
    if declared_size.map(|declared| declared != size).unwrap_or(false) {
        return Err("업데이트 파일 크기가 릴리스 정보와 달라 설치를 중단했어요.".into());
    }
    let sums_text = std::fs::read_to_string(&sums_path)
        .map_err(|e| format!("업데이트 검증 파일을 읽지 못했어요: {e}"))?;
    let expected = sums_text.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        let base_name = name.rsplit(['/', '\\']).next().unwrap_or(name);
        if base_name == file_name
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            Some(hash.to_lowercase())
        } else {
            None
        }
    });
    let expected =
        expected.ok_or("업데이트 검증 파일에 파일 해시가 없어 설치를 중단했어요.")?;
    let bytes =
        std::fs::read(&dest).map_err(|e| format!("업데이트 파일을 읽지 못했어요: {e}"))?;
    if sha256_hex(&bytes) != expected {
        return Err("업데이트 파일 해시가 일치하지 않아 설치를 중단했어요.".into());
    }
    Ok((dest, expected, size))
}

/// 헬퍼 실행 직전 재검증: 폴더/자산/스크립트가 링크로 바뀌지 않았고
/// 자산 해시가 검증 때와 같은지 확인한다.
#[cfg(windows)]
fn revalidate_update_asset(
    dir: &Path,
    asset: &Path,
    script_path: &Path,
    expected_hash: &str,
    expected_size: u64,
) -> Result<(), String> {
    for path in [dir, asset, script_path] {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("업데이트 파일 확인 실패: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("업데이트 파일이 링크로 바뀌어 설치를 중단했어요.".into());
        }
    }
    let parent = asset
        .parent()
        .ok_or_else(|| "업데이트 파일 위치를 확인할 수 없어요.".to_string())?;
    if normalize_path_for_compare(parent) != normalize_path_for_compare(dir) {
        return Err("업데이트 파일 위치가 올바르지 않아 설치를 중단했어요.".into());
    }
    let bytes =
        std::fs::read(asset).map_err(|e| format!("업데이트 파일을 읽지 못했어요: {e}"))?;
    if bytes.len() as u64 != expected_size || sha256_hex(&bytes) != expected_hash {
        return Err("업데이트 파일이 검증 뒤 바뀌어 설치를 중단했어요.".into());
    }
    Ok(())
}

/// 업데이트 헬퍼(PowerShell 스크립트)를 숨김 창으로 띄운다.
/// 경로는 스크립트 문자열에 끼워 넣지 않고 환경변수로만 넘긴다(주입 차단).
#[cfg(windows)]
fn spawn_update_helper(
    script_path: &Path,
    envs: &[(&str, String)],
) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new(powershell_exe());
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-WindowStyle",
        "Hidden",
        "-File",
    ])
    .arg(script_path)
    .creation_flags(CREATE_NO_WINDOW);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("업데이트 설치 시작 실패: {e}"))
}

/// 난수 이름 업데이트 임시 폴더를 신규 생성으로 강제한다.
#[cfg(windows)]
fn create_update_temp_dir() -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!(
        "dohwa-cleaner-update-{}",
        random_token()
    ));
    std::fs::create_dir(&dir).map_err(|e| format!("임시 폴더 생성 실패: {e}"))?;
    Ok(dir)
}

/// 설치본 업데이트: setup.exe를 내려받아 검증한 뒤 무인 설치(/S)하고
/// 설치본을 다시 실행한다. 기존 방식 그대로다.
#[cfg(windows)]
fn installed_update_impl(
    app: AppHandle,
    info: &UpdateInfo,
    relaunch: &Path,
) -> Result<(), String> {
    let url = info
        .download_url
        .clone()
        .ok_or("업데이트 설치 파일을 찾지 못했어요.")?;
    validate_download_url(&url)?;
    let sums_url = info
        .sha256sums_url
        .clone()
        .ok_or("업데이트 검증 파일(SHA256SUMS.txt)이 없어 설치를 중단했어요.")?;
    validate_sha256sums_url(&sums_url)?;
    let setup_file_name = info
        .setup_file_name
        .clone()
        .filter(|name| is_setup_asset_name(name))
        .ok_or("업데이트 설치 파일 이름을 확인하지 못했어요.")?;

    let dir = create_update_temp_dir()?;
    let (installer, expected_hash, expected_size) = match download_verified_update_asset(
        &dir,
        &sums_url,
        &url,
        &setup_file_name,
        info.setup_size,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    };

    // 앱이 종료된 뒤 무인 설치(/S)를 실행하고, 종료 코드가 0/3010일 때만
    // 앱을 다시 켜는 헬퍼를 띄운다. 헬퍼는 실행 직전에 설치 파일
    // 크기/해시를 다시 검증하고, 성공하면 임시 폴더와 지난 실패 포인터를
    // 정리하며, 실패하면 로그만 남기고 포인터를 기록한다
    // (다음 업데이트 확인 때 failure_notice로 고지).
    let log_path = dir.join("update-failure.log");
    let log_pointer = std::env::temp_dir().join("dohwa-cleaner-update-last-failure.txt");
    let script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $OutputEncoding=[Text.Encoding]::UTF8; \
         $installer = $env:DOHWA_UPDATE_INSTALLER; $logPath = $env:DOHWA_UPDATE_LOG; \
         $pointerPath = $env:DOHWA_UPDATE_POINTER; $relaunch = $env:DOHWA_UPDATE_RELAUNCH; \
         $expectedHash = $env:DOHWA_UPDATE_SHA256; $expectedSize = [int64]$env:DOHWA_UPDATE_SIZE; \
         $dir = Split-Path -Parent $installer; \
         function Write-Failure($message) { \
           try { \"$(Get-Date -Format o) $message\" | Out-File -LiteralPath $logPath -Encoding utf8; \
                 $logPath | Out-File -LiteralPath $pointerPath -Encoding utf8 } catch {} \
         }; \
         try { \
           Start-Sleep -Milliseconds 800; \
           $item = Get-Item -LiteralPath $installer -ErrorAction Stop; \
           if ($item.Length -ne $expectedSize) { throw \"installer size mismatch: $($item.Length) != $expectedSize\" }; \
           $hash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant(); \
           if ($hash -ne $expectedHash.ToLowerInvariant()) { throw 'installer hash mismatch before install' }; \
           $p = Start-Process -FilePath $installer -ArgumentList '/S' -Wait -PassThru; \
           $p.WaitForExit(); \
           if ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010) { \
             try { Remove-Item -LiteralPath $pointerPath -Force -ErrorAction SilentlyContinue } catch {}; \
             if ($relaunch -and (Test-Path -LiteralPath $relaunch)) { Start-Process -FilePath $relaunch }; \
             try { if ((Split-Path -Leaf $dir) -like 'dohwa-cleaner-update-*') { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue } } catch {} \
           } else { \
             Write-Failure \"update install failed, exit code: $($p.ExitCode), installer: $installer\"; \
             try { Remove-Item -LiteralPath $installer -Force -ErrorAction SilentlyContinue; \
                   Remove-Item -LiteralPath (Join-Path $dir 'SHA256SUMS.txt') -Force -ErrorAction SilentlyContinue; \
                   Remove-Item -LiteralPath (Join-Path $dir 'update-helper.ps1') -Force -ErrorAction SilentlyContinue } catch {} \
           } \
         } catch { \
           Write-Failure \"update install error: $_\"; \
           try { Remove-Item -LiteralPath $installer -Force -ErrorAction SilentlyContinue; \
                 Remove-Item -LiteralPath (Join-Path $dir 'SHA256SUMS.txt') -Force -ErrorAction SilentlyContinue; \
                 Remove-Item -LiteralPath (Join-Path $dir 'update-helper.ps1') -Force -ErrorAction SilentlyContinue } catch {} \
         }";
    let script_path = dir.join("update-helper.ps1");
    if let Err(e) = atomic_write(&script_path, script.as_bytes()) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!("업데이트 준비 실패: {e}"));
    }
    if let Err(e) =
        revalidate_update_asset(&dir, &installer, &script_path, &expected_hash, expected_size)
    {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    let envs: Vec<(&str, String)> = vec![
        ("DOHWA_UPDATE_INSTALLER", installer.to_string_lossy().to_string()),
        ("DOHWA_UPDATE_LOG", log_path.to_string_lossy().to_string()),
        (
            "DOHWA_UPDATE_POINTER",
            log_pointer.to_string_lossy().to_string(),
        ),
        (
            "DOHWA_UPDATE_RELAUNCH",
            relaunch.to_string_lossy().to_string(),
        ),
        ("DOHWA_UPDATE_SHA256", expected_hash),
        ("DOHWA_UPDATE_SIZE", expected_size.to_string()),
    ];
    if let Err(e) = spawn_update_helper(&script_path, &envs) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }

    // 설치 프로그램이 파일을 덮어쓸 수 있게 앱을 종료한다.
    app.exit(0);
    Ok(())
}

/// 포터블 업데이트: 포터블 exe를 내려받아 검증한 뒤, 앱 종료를 기다리는
/// 헬퍼가 현재 exe를 백업으로 옮기고 새 exe로 교체한 뒤 다시 실행한다.
/// 설치 버전으로 전환되지 않는다. 교체 실패 시 백업을 복원하고 옛 exe를
/// 다시 실행하며, failure_notice용 로그를 남긴다.
#[cfg(windows)]
fn portable_update_impl(
    app: AppHandle,
    info: &UpdateInfo,
    current_exe: &Path,
) -> Result<(), String> {
    let url = info
        .portable_url
        .clone()
        .ok_or("업데이트 포터블 파일을 찾지 못했어요. 릴리스 페이지에서 직접 받아주세요.")?;
    validate_portable_url(&url)?;
    let sums_url = info
        .sha256sums_url
        .clone()
        .ok_or("업데이트 검증 파일(SHA256SUMS.txt)이 없어 설치를 중단했어요.")?;
    validate_sha256sums_url(&sums_url)?;
    let portable_file_name = info
        .portable_file_name
        .clone()
        .filter(|name| is_portable_asset_name(name))
        .ok_or("업데이트 포터블 파일 이름을 확인하지 못했어요.")?;

    // 현재 exe가 링크면 교체 대상이 모호하므로 수동 업데이트로 안내한다.
    let exe_meta = std::fs::symlink_metadata(current_exe)
        .map_err(|e| format!("현재 프로그램 위치를 확인하지 못했어요: {e}"))?;
    if exe_meta.file_type().is_symlink() || !exe_meta.is_file() {
        return Err(
            "현재 프로그램이 링크로 실행 중이라 자동 업데이트를 할 수 없어요. 릴리스 페이지에서 포터블 파일을 직접 받아 교체해주세요."
                .into(),
        );
    }
    let parent = current_exe
        .parent()
        .ok_or("현재 프로그램 폴더를 확인하지 못했어요.")?;
    // 쓰기 권한 없는 위치(Program Files 등)면 교체가 불가능하므로
    // 다운로드 전에 명확히 알리고 수동 다운로드를 안내한다.
    let probe = parent.join(format!(".dohwa-cleaner-update-probe-{}", random_token()));
    let writable = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map(|_| {
            let _ = std::fs::remove_file(&probe);
        })
        .is_ok();
    if !writable {
        return Err(format!(
            "지금 위치({})에는 쓰기 권한이 없어 자동 업데이트를 할 수 없어요. 릴리스 페이지에서 포터블 파일을 직접 받아 교체하거나, 쓰기 가능한 폴더로 옮긴 뒤 다시 시도해주세요.",
            parent.display()
        ));
    }

    let dir = create_update_temp_dir()?;
    let (new_exe, expected_hash, expected_size) = match download_verified_update_asset(
        &dir,
        &sums_url,
        &url,
        &portable_file_name,
        info.portable_size,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    };

    // 백업은 현재 exe와 같은 폴더에 난수 이름으로 둔다(같은 볼륨이라
    // 이동이 빠르고, 교체 실패 시 복원이 단순하다).
    let backup = parent.join(format!(
        ".dohwa-cleaner-update-backup-{}.exe",
        random_token()
    ));
    let log_path = dir.join("update-failure.log");
    let log_pointer = std::env::temp_dir().join("dohwa-cleaner-update-last-failure.txt");
    // 헬퍼: 앱 프로세스 종료 대기(최대 120초) → 새 exe 재검증 →
    // 현재 exe를 백업으로 이동 → 새 exe를 현재 위치로 이동 →
    // 새 exe 실행. 어느 단계든 실패하면 백업을 복원하고 옛 exe를
    // 다시 실행한 뒤 failure_notice 로그를 남긴다.
    // 경로는 전부 환경변수로만 넘긴다(공백/한글 경로와 주입 모두 안전).
    let script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $OutputEncoding=[Text.Encoding]::UTF8; \
         $newExe = $env:DOHWA_UPDATE_NEW_EXE; $target = $env:DOHWA_UPDATE_TARGET; \
         $backup = $env:DOHWA_UPDATE_BACKUP; $logPath = $env:DOHWA_UPDATE_LOG; \
         $pointerPath = $env:DOHWA_UPDATE_POINTER; $appPid = [int]$env:DOHWA_UPDATE_PID; \
         $expectedHash = $env:DOHWA_UPDATE_SHA256; $expectedSize = [int64]$env:DOHWA_UPDATE_SIZE; \
         $dir = Split-Path -Parent $newExe; $movedToBackup = $false; $replaced = $false; \
         function Write-Failure($message) { \
           try { \"$(Get-Date -Format o) $message\" | Out-File -LiteralPath $logPath -Encoding utf8; \
                 $logPath | Out-File -LiteralPath $pointerPath -Encoding utf8 } catch {} \
         }; \
         function Cleanup-Temp { \
           try { Remove-Item -LiteralPath $newExe -Force -ErrorAction SilentlyContinue; \
                 Remove-Item -LiteralPath (Join-Path $dir 'SHA256SUMS.txt') -Force -ErrorAction SilentlyContinue; \
                 Remove-Item -LiteralPath (Join-Path $dir 'update-helper.ps1') -Force -ErrorAction SilentlyContinue } catch {} \
         }; \
         try { \
           $deadline = (Get-Date).AddSeconds(120); \
           while ((Get-Date) -lt $deadline) { \
             $proc = Get-Process -Id $appPid -ErrorAction SilentlyContinue; \
             if (-not $proc) { break }; \
             Start-Sleep -Milliseconds 300 \
           }; \
           if (Get-Process -Id $appPid -ErrorAction SilentlyContinue) { throw 'app did not exit in time' }; \
           Start-Sleep -Milliseconds 500; \
           $item = Get-Item -LiteralPath $newExe -ErrorAction Stop; \
           if ($item.Length -ne $expectedSize) { throw \"portable size mismatch: $($item.Length) != $expectedSize\" }; \
           $hash = (Get-FileHash -LiteralPath $newExe -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant(); \
           if ($hash -ne $expectedHash.ToLowerInvariant()) { throw 'portable hash mismatch before replace' }; \
           Move-Item -LiteralPath $target -Destination $backup -ErrorAction Stop; \
           $movedToBackup = $true; \
           Move-Item -LiteralPath $newExe -Destination $target -ErrorAction Stop; \
           $replaced = $true; \
           try { Remove-Item -LiteralPath $pointerPath -Force -ErrorAction SilentlyContinue } catch {}; \
           Start-Process -FilePath $target -ErrorAction Stop; \
           try { Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue } catch {}; \
           try { if ((Split-Path -Leaf $dir) -like 'dohwa-cleaner-update-*') { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue } } catch {} \
         } catch { \
           Write-Failure \"portable update failed: $_\"; \
           try { \
             if ($replaced -and (Test-Path -LiteralPath $backup)) { \
               Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue; \
               Move-Item -LiteralPath $backup -Destination $target -ErrorAction SilentlyContinue \
             } elseif ($movedToBackup -and (Test-Path -LiteralPath $backup) -and -not (Test-Path -LiteralPath $target)) { \
               Move-Item -LiteralPath $backup -Destination $target -ErrorAction SilentlyContinue \
             } \
           } catch {}; \
           Cleanup-Temp; \
           try { if (Test-Path -LiteralPath $target) { Start-Process -FilePath $target } } catch {} \
         }";
    let script_path = dir.join("update-helper.ps1");
    if let Err(e) = atomic_write(&script_path, script.as_bytes()) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!("업데이트 준비 실패: {e}"));
    }
    if let Err(e) =
        revalidate_update_asset(&dir, &new_exe, &script_path, &expected_hash, expected_size)
    {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    let envs: Vec<(&str, String)> = vec![
        ("DOHWA_UPDATE_NEW_EXE", new_exe.to_string_lossy().to_string()),
        (
            "DOHWA_UPDATE_TARGET",
            current_exe.to_string_lossy().to_string(),
        ),
        ("DOHWA_UPDATE_BACKUP", backup.to_string_lossy().to_string()),
        ("DOHWA_UPDATE_LOG", log_path.to_string_lossy().to_string()),
        (
            "DOHWA_UPDATE_POINTER",
            log_pointer.to_string_lossy().to_string(),
        ),
        ("DOHWA_UPDATE_PID", std::process::id().to_string()),
        ("DOHWA_UPDATE_SHA256", expected_hash),
        ("DOHWA_UPDATE_SIZE", expected_size.to_string()),
    ];
    if let Err(e) = spawn_update_helper(&script_path, &envs) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }

    // 헬퍼가 현재 exe를 교체할 수 있게 앱을 종료한다.
    app.exit(0);
    Ok(())
}

/// 최신 빌드를 내려받아 SHA256SUMS.txt 해시와 대조한 뒤 업데이트를
/// 시작하고 앱을 종료한다. 설치본은 무인 설치, 포터블은 자기 교체로
/// 진행하며 끝나면 헬퍼가 앱을 다시 실행한다.
#[cfg(windows)]
fn download_and_install_update_impl(app: AppHandle) -> Result<(), String> {
    // 프론트 값을 믿지 않고 GitHub API에서 최신 릴리스를 다시 조회한다.
    let info = fetch_update_info()?;
    if !info.update_available {
        return Err("이미 최신 버전이에요.".into());
    }
    match current_run_mode() {
        RunMode::Installed(relaunch) => installed_update_impl(app, &info, &relaunch),
        RunMode::Portable(current_exe) => portable_update_impl(app, &info, &current_exe),
    }
}

#[cfg(not(windows))]
fn download_and_install_update_impl(_app: AppHandle) -> Result<(), String> {
    Err("업데이트 설치는 Windows 프로그램에서만 가능해요.".into())
}

#[tauri::command]
async fn download_and_install_update(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || download_and_install_update_impl(app))
        .await
        .map_err(|e| e.to_string())?
}

/// GitHub 릴리스 주소만 기본 브라우저로 연다.
/// cmd /C start를 쓰지 않고 ShellExecuteW로 직접 연다(셸을 거치지 않아
/// 쿼리의 &도 주입이 되지 않는다). 저장소 주소 대소문자는 무시하고,
/// %, ^, | 같은 문자와 공백/제어문자, .. 구간은 거부한다.
#[tauri::command]
async fn open_url(url: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || open_url_impl(&url))
        .await
        .map_err(|e| e.to_string())?
}

fn open_url_impl(url: &str) -> Result<(), String> {
    let url = url.to_string();
    let prefix_ok = url
        .get(..RELEASE_PAGE_PREFIX.len())
        .map(|prefix| prefix.eq_ignore_ascii_case(RELEASE_PAGE_PREFIX))
        .unwrap_or(false);
    let allowed = prefix_ok
        && !url.contains("/../")
        && !url.ends_with("/..")
        && !url.contains("..")
        && url.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    ':' | '/' | '.' | '_' | '-' | '~' | '?' | '=' | '#' | '+' | '&'
                )
        });
    if !allowed {
        return Err("허용되지 않은 주소예요.".into());
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> *mut c_void;
        }
        const SW_SHOWNORMAL: i32 = 1;
        let wide = |s: &str| -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        };
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                wide("open").as_ptr(),
                wide(&url).as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        // ShellExecuteW는 성공 시 32보다 큰 값을 반환한다.
        if (result as usize) > 32 {
            Ok(())
        } else {
            Err("브라우저 열기 실패".into())
        }
    }
    #[cfg(not(windows))]
    {
        Err("Windows 프로그램에서만 가능해요.".into())
    }
}

/// 백업/설치 폴더 등을 탐색기로 연다. 로컬 드라이브(C:뿐 아니라 D: 등)의
/// 폴더는 허용하되 UNC/장치/원격 드라이브와 자격증명 폴더(.ssh/.gnupg/.aws,
/// 그 하위 포함)는 거부한다. canonicalize 후 판정하므로 정션으로 자격증명
/// 폴더를 가리켜도 걸린다. 긴 경로는 verbatim(\\?\) 형태로 탐색기에 넘긴다.
#[tauri::command]
async fn open_folder(path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || open_folder_impl(&path))
        .await
        .map_err(|e| e.to_string())?
}

fn open_folder_impl(path: &str) -> Result<(), String> {
    let raw = PathBuf::from(path.trim().trim_matches('"').trim());
    if raw.as_os_str().is_empty()
        || !is_absolute_windows_path(&raw)
        || is_unc_path(&raw)
        || is_device_path(&raw)
        || path_is_remote_drive(&raw)
    {
        return Err("허용되지 않은 폴더 경로예요.".into());
    }
    let canonical = std::fs::canonicalize(&raw)
        .map_err(|_| "폴더를 찾지 못했어요.".to_string())?;
    if is_unc_path(&canonical) || path_is_remote_drive(&canonical) {
        return Err("허용되지 않은 폴더 경로예요.".into());
    }
    if !canonical.is_dir() {
        return Err("폴더를 찾지 못했어요.".into());
    }
    // 자격증명 폴더 자체와 그 하위는 열지 않는다 (어느 드라이브/프로필이든).
    let components = path_components_lower(&canonical);
    if components
        .iter()
        .any(|c| matches!(c.as_str(), ".ssh" | ".gnupg" | ".aws"))
    {
        return Err("허용되지 않은 폴더 경로예요.".into());
    }
    // 짧은 경로는 verbatim 접두사를 떼고, 긴 경로(248자 이상)는
    // MAX_PATH 제한을 피하려 verbatim 형태 그대로 넘긴다.
    let canonical_text = canonical.to_string_lossy().to_string();
    let target = if canonical_text.chars().count() >= 248 {
        if canonical_text.starts_with(r"\\?\") {
            canonical.clone()
        } else {
            PathBuf::from(format!(r"\\?\{canonical_text}"))
        }
    } else if let Some(rest) = canonical_text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        canonical
    };

    #[cfg(windows)]
    {
        std::process::Command::new(explorer_exe())
            .arg(&target)
            .spawn()
            .map_err(|e| format!("탐색기 열기 실패: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Err("Windows 프로그램에서만 가능해요.".into())
    }
}

// ---------------------------------------------------------------------------
// 설치된 프로그램 목록 / 삭제
// ---------------------------------------------------------------------------

/// (하이브, Uninstall 루트 키) — 64비트와 WOW6432Node(32비트) 모두 읽는다.
const UNINSTALL_ROOTS: [(&str, &str); 4] = [
    (
        "HKLM",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "HKLM",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "HKCU",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "HKCU",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
];

/// "HKLM|경로" 식별자를 검증하고 나눈다. Uninstall 루트 아래 한 단계 키만 허용한다.
fn parse_program_id(id: &str) -> Result<(&'static str, &str), String> {
    if id.chars().count() > 4096 || id.chars().any(|c| c.is_control()) {
        return Err("잘못된 프로그램 식별자예요.".into());
    }
    let (hive, path) = id
        .split_once('|')
        .ok_or_else(|| "잘못된 프로그램 식별자예요.".to_string())?;
    let lower = path.to_lowercase();
    for (root_hive, root) in UNINSTALL_ROOTS {
        if !hive.eq_ignore_ascii_case(root_hive) {
            continue;
        }
        let prefix = format!("{}\\", root.to_lowercase());
        if let Some(rest) = lower.strip_prefix(&prefix) {
            // 키 이름 한 조각만: 구분자/./.. /앞뒤 공백은 거부한다.
            if !rest.is_empty()
                && !rest.contains('\\')
                && rest != "."
                && rest != ".."
                && rest.trim() == rest
            {
                return Ok((root_hive, path));
            }
        }
    }
    Err("허용되지 않은 프로그램 식별자예요.".into())
}

fn format_install_date(raw: &str) -> String {
    let s = raw.trim();
    if s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()) {
        let year: i64 = s[0..4].parse().unwrap_or(0);
        let month: u32 = s[4..6].parse().unwrap_or(0);
        let day: u32 = s[6..8].parse().unwrap_or(0);
        if valid_calendar_date(year, month, day) {
            return format!("{}-{}-{}", &s[0..4], &s[4..6], &s[6..8]);
        }
        // 20261340 같은 비정상 날짜는 날짜처럼 표시하지 않는다.
        return String::new();
    }
    // 이미 YYYY-MM-DD 형태면 검증해 통과한 것만, 그 외 원본은 길이만 제한한다.
    let bytes = s.as_bytes();
    if bytes.len() == 10 && bytes[4] == b'-' && bytes[7] == b'-' {
        let parsed = (
            s[0..4].parse::<i64>(),
            s[5..7].parse::<u32>(),
            s[8..10].parse::<u32>(),
        );
        if let (Ok(year), Ok(month), Ok(day)) = parsed {
            return if valid_calendar_date(year, month, day) {
                s.to_string()
            } else {
                String::new()
            };
        }
        return String::new();
    }
    s.chars().take(64).collect()
}

/// 실제 달력 날짜인지 검사한다 (윤년 포함).
fn valid_calendar_date(year: i64, month: u32, day: u32) -> bool {
    if !(1970..=2100).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= days_in_month
}

/// DisplayIcon 값("C:\...\app.exe,0", `"C:\...\app.exe",-101`)을
/// (아이콘 파일 경로, 아이콘 인덱스)로 나눈다. 인덱스가 음수면 리소스 ID다.
fn parse_display_icon(raw: &str) -> Option<(String, i32)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    // 간접 문자열(@경로,인덱스) 표시는 @를 떼고 같은 방식으로 읽는다.
    let s = s.strip_prefix('@').unwrap_or(s).trim();
    let (path, index) = if let Some(stripped) = s.strip_prefix('"') {
        match stripped.find('"') {
            Some(end) => {
                let rest = stripped[end + 1..].trim().trim_start_matches(',');
                let index = rest.trim().parse::<i32>().unwrap_or(0);
                (stripped[..end].to_string(), index)
            }
            None => (stripped.to_string(), 0),
        }
    } else {
        match s.rsplit_once(',') {
            Some((path, idx)) => match idx.trim().parse::<i32>() {
                Ok(index) => (path.trim().trim_matches('"').to_string(), index),
                // 경로 자체에 쉼표가 있는 경우: 전체를 경로로 본다.
                Err(_) => (s.trim_matches('"').to_string(), 0),
            },
            None => (s.trim_matches('"').to_string(), 0),
        }
    };
    let path = expand_env(path.trim());
    if path.is_empty() {
        None
    } else {
        Some((path, index))
    }
}

/// DisplayIcon 값에서 아이콘 파일 경로만 뽑는다.
fn clean_icon_path(raw: &str) -> String {
    parse_display_icon(raw).map(|(path, _)| path).unwrap_or_default()
}

/// 레지스트리 값을 문자열로 읽는다. REG_SZ/REG_EXPAND_SZ가 아니어도
/// 숫자 타입(DWORD/QWORD)이면 숫자 문자열로 바꾸고, 그 외는 빈 문자열이다
/// (DisplayName이 비문자열이라 프로그램이 목록에서 사라지는 것 방지).
#[cfg(windows)]
fn reg_value_to_string(key: &winreg::RegKey, name: &str) -> String {
    if let Ok(value) = key.get_value::<String, _>(name) {
        return value;
    }
    let Ok(raw) = key.get_raw_value(name) else {
        return String::new();
    };
    match raw.vtype {
        winreg::enums::RegType::REG_SZ | winreg::enums::RegType::REG_EXPAND_SZ => {
            reg_string_from_bytes(&raw.bytes)
        }
        winreg::enums::RegType::REG_DWORD => {
            if raw.bytes.len() >= 4 {
                u32::from_le_bytes([raw.bytes[0], raw.bytes[1], raw.bytes[2], raw.bytes[3]])
                    .to_string()
            } else {
                String::new()
            }
        }
        winreg::enums::RegType::REG_QWORD => {
            if raw.bytes.len() >= 8 {
                u64::from_le_bytes([
                    raw.bytes[0], raw.bytes[1], raw.bytes[2], raw.bytes[3],
                    raw.bytes[4], raw.bytes[5], raw.bytes[6], raw.bytes[7],
                ])
                .to_string()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

/// DWORD/QWORD/숫자 문자열을 u64로 읽는다 (EstimatedSize QWORD 등).
#[cfg(windows)]
fn reg_value_to_u64(key: &winreg::RegKey, name: &str) -> Option<u64> {
    if let Ok(value) = key.get_value::<u64, _>(name) {
        return Some(value);
    }
    if let Ok(value) = key.get_value::<u32, _>(name) {
        return Some(value as u64);
    }
    let text = reg_value_to_string(key, name);
    text.trim().parse::<u64>().ok()
}

#[cfg(windows)]
fn read_uninstall_root(hive_name: &str, root_path: &str) -> Vec<Program> {
    read_uninstall_root_checked(hive_name, root_path).unwrap_or_default()
}

/// Uninstall 루트 읽기. 루트 자체가 없는 것(NotFound)은 빈 목록이고,
/// 권한 거부 등 다른 오류는 Err로 구분한다 (known 기준점 보호용).
#[cfg(windows)]
fn read_uninstall_root_checked(
    hive_name: &str,
    root_path: &str,
) -> Result<Vec<Program>, String> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let hive = if hive_name == "HKLM" {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else {
        RegKey::predef(HKEY_CURRENT_USER)
    };
    let root = match hive.open_subkey(root_path) {
        Ok(root) => root,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(2) => {
            return Ok(Vec::new());
        }
        Err(e) => {
            return Err(format!(
                "프로그램 목록을 읽지 못했어요 ({hive_name} {root_path}): {e}"
            ));
        }
    };
    let mut programs = Vec::new();
    for sub_name in root.enum_keys().filter_map(|r| r.ok()) {
        let Ok(key) = root.open_subkey(&sub_name) else {
            continue;
        };
        let get_str = |name: &str| -> String { reg_value_to_string(&key, name) };
        let get_u64 = |name: &str| -> Option<u64> { reg_value_to_u64(&key, name) };

        let name = get_str("DisplayName").trim().to_string();
        if name.is_empty() {
            continue;
        }
        let uninstall_string = get_str("UninstallString");
        let display_icon = get_str("DisplayIcon");
        programs.push(Program {
            id: format!("{}|{}\\{}", hive_name, root_path, sub_name),
            name,
            publisher: get_str("Publisher").trim().to_string(),
            version: get_str("DisplayVersion").trim().to_string(),
            install_date: format_install_date(&get_str("InstallDate")),
            size_kb: get_u64("EstimatedSize"),
            install_location: get_str("InstallLocation").trim().to_string(),
            icon_path: clean_icon_path(&display_icon),
            icon: None,
            display_icon,
            uninstall_string: uninstall_string.clone(),
            system: get_u64("SystemComponent").map(|v| v != 0).unwrap_or(false),
            uninstallable: get_u64("NoRemove").map(|v| v == 0).unwrap_or(true),
            has_quiet_uninstall: !get_str("QuietUninstallString").trim().is_empty(),
            // 조용한 삭제만 MSI인 경우도 병렬 실행(1618) 방지를 위해 MSI로 본다.
            is_msi: is_msiexec_command(&uninstall_string)
                || is_msiexec_command(&get_str("QuietUninstallString")),
        });
    }
    Ok(programs)
}

#[cfg(windows)]
fn list_programs_impl() -> Result<Vec<Program>, String> {
    // 레지스트리 4개 경로(HKLM/HKCU x 64/32비트)를 병렬로 읽는다.
    // 어느 루트든 권한 거부 등으로 못 읽으면 부분 목록을 전체로 오인해
    // known 기준점이 덮이지 않게 오류로 구분한다(루트 없음은 빈 목록).
    let per_root: Vec<Vec<Program>> = std::thread::scope(|scope| {
        let handles: Vec<_> = UNINSTALL_ROOTS
            .iter()
            .map(|(hive, root)| {
                scope.spawn(move || read_uninstall_root_checked(hive, root))
            })
            .collect();
        let mut out: Vec<Vec<Program>> = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(Ok(programs)) => out.push(programs),
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return Err("프로그램 목록 읽기가 중단됐어요.".to_string());
                }
            }
        }
        Ok(out)
    })?;

    let mut programs: Vec<Program> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for root_programs in per_root {
        for program in root_programs {
            // 같은 루트 안의 중복만 합친다. 32/64비트나 HKLM/HKCU에 동시
            // 설치된 항목은 id 루트까지 키에 넣어 따로 보여준다.
            let id_root = program
                .id
                .rsplit_once('\\')
                .map(|(root, _)| root.to_lowercase())
                .unwrap_or_default();
            // 같은 이름/게시자/버전이라도 설치 위치가 다르면 다른 설치다.
            let location_key = install_location_for_matching(&program.install_location)
                .map(|p| normalize_path_for_compare(&p))
                .unwrap_or_else(|| program.install_location.trim().to_lowercase());
            let dedupe_key = format!(
                "{}|{}|{}|{}|{}|{}",
                id_root,
                program.name.to_lowercase(),
                program.publisher.to_lowercase(),
                program.version.to_lowercase(),
                program.system,
                location_key
            );
            if seen.insert(dedupe_key) {
                programs.push(program);
            }
        }
    }
    programs.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    // 실제 프로그램 아이콘을 병렬로 추출해 붙인다. 실패한 항목은 None으로 남고
    // 목록 로딩 자체는 아이콘 때문에 실패하지 않는다.
    attach_icons(&mut programs);
    Ok(programs)
}

#[cfg(not(windows))]
fn list_programs_impl() -> Result<Vec<Program>, String> {
    Err("프로그램 목록은 Windows에서만 불러올 수 있어요.".into())
}

#[tauri::command]
async fn list_programs(app: AppHandle) -> Result<Vec<Program>, String> {
    let programs = tauri::async_runtime::spawn_blocking(list_programs_impl)
        .await
        .map_err(|e| e.to_string())??;
    // 새로 설치된 프로그램이 있으면 기록에 남긴다. 실패해도 목록은 그대로 반환.
    let _ = record_new_installs(&app, &programs);
    Ok(programs)
}

// ---------------------------------------------------------------------------
// 프로그램 아이콘 추출 (Win32 FFI 직접 선언, 새 크레이트 없음)
// ---------------------------------------------------------------------------

/// 아이콘을 뽑을 후보 파일들을 우선순위대로 반환한다.
/// 1) DisplayIcon 2) 제거 프로그램 exe 3) 설치 폴더 안의 exe
/// 아이콘 경로가 링크/정션을 따라가도 네트워크에 닿지 않는지 확인한다.
/// 존재하지 않는 경로는 false(후보 제외)가 아니라 canonicalize 실패로
/// 보아 호출 쪽이 원래 경로 기준으로 판단하게 한다.
fn icon_path_is_network(path: &Path) -> bool {
    if is_unc_path(path) || is_device_path(path) || path_is_remote_drive(path) {
        return true;
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return is_unc_path(&canonical)
            || is_device_path(&canonical)
            || path_is_remote_drive(&canonical);
    }
    false
}

#[cfg(windows)]
fn icon_candidates(program: &Program) -> Vec<(String, i32)> {
    let mut candidates: Vec<(String, i32)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |path: String, index: i32, candidates: &mut Vec<(String, i32)>| {
        // UNC/장치/네트워크 드라이브 경로는 네트워크 접근을 유발하므로 건너뛴다.
        let candidate_path = Path::new(&path);
        if icon_path_is_network(candidate_path) {
            return;
        }
        let key = format!("{}|{}", path.to_lowercase(), index);
        if seen.insert(key) {
            candidates.push((path, index));
        }
    };

    if let Some((path, index)) = parse_display_icon(&program.display_icon) {
        push(path, index, &mut candidates);
    }

    let (exe, _) = parse_command(&program.uninstall_string);
    let exe_lower = exe.to_lowercase();
    let stem = Path::new(&exe)
        .file_stem()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    // msiexec 등 시스템 실행 파일 아이콘은 프로그램 아이콘이 아니므로 제외한다.
    const SYSTEM_EXES: [&str; 7] = [
        "msiexec",
        "rundll32",
        "regsvr32",
        "wscript",
        "cscript",
        "cmd",
        "powershell",
    ];
    if exe_lower.ends_with(".exe") && !SYSTEM_EXES.contains(&stem.as_str()) {
        push(exe, 0, &mut candidates);
    }

    if let Some(path) = find_install_exe(program) {
        push(path, 0, &mut candidates);
    }
    candidates
}

/// 설치 폴더(한 단계 하위 폴더까지)에서 프로그램명과 가장 비슷한 exe를 찾는다.
#[cfg(windows)]
fn find_install_exe(program: &Program) -> Option<String> {
    let raw = program.install_location.trim().trim_matches('"');
    if raw.is_empty() {
        return None;
    }
    let dir = PathBuf::from(expand_env(raw));
    if icon_path_is_network(&dir) {
        return None;
    }
    if !dir.is_dir() {
        return None;
    }
    // Program Files 루트처럼 여러 프로그램이 공유하는 폴더는 건너뛴다.
    let dir_lower = dir.to_string_lossy().to_lowercase();
    let dir_lower = dir_lower.trim_end_matches('\\');
    if dir_lower.ends_with(r"\program files")
        || dir_lower.ends_with(r"\program files (x86)")
        || dir.parent().is_none()
    {
        return None;
    }

    let name_norm = normalize(&program.name);
    let publisher_norm = normalize(&program.publisher);
    let name_tokens = significant_name_tokens(&program.name);
    // (점수, 파일 크기, 경로)
    let mut candidates: Vec<(i32, u64, String)> = Vec::new();
    let mut scanned = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir, 0)];
    while let Some((current, depth)) = stack.pop() {
        if icon_path_is_network(&current) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            scanned += 1;
            if scanned > 400 {
                break;
            }
            let path = entry.path();
            let is_link = entry
                .file_type()
                .map(|t| t.is_symlink())
                .unwrap_or(false);
            if path.is_dir() {
                // 정션/링크 폴더는 따라가지 않는다(네트워크 도달 방지).
                if depth == 0 && !is_link {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if is_link || icon_path_is_network(&path) {
                continue;
            }
            let is_exe = path
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase() == "exe")
                .unwrap_or(false);
            if !is_exe {
                continue;
            }
            let stem = path
                .file_stem()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let stem_lower = stem.to_lowercase();
            // 제거/설치/업데이트/보조 실행 파일 아이콘은 프로그램 아이콘이 아니다.
            if [
                "unins", "uninstall", "setup", "install", "update", "crash",
                "helper", "report", "dump", "elevate", "launcher",
            ]
            .iter()
            .any(|prefix| stem_lower.starts_with(prefix))
            {
                continue;
            }
            let stem_norm = normalize(&stem);
            let mut score = if !name_norm.is_empty() && stem_norm == name_norm {
                100
            } else if stem_norm.chars().count() >= 3
                && !name_norm.is_empty()
                && (stem_norm.contains(&name_norm) || name_norm.contains(&stem_norm))
            {
                70
            } else if name_token_match(&stem, &name_tokens) {
                60
            } else if !publisher_norm.is_empty() && stem_norm == publisher_norm {
                40
            } else {
                10
            };
            if is_generic_name(&stem) {
                score -= 20;
            }
            if depth == 0 {
                score += 5;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            candidates.push((score, size, path.to_string_lossy().to_string()));
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let (best_score, _, best_path) = candidates.first()?;
    // 근거가 약한데 후보가 여럿이면 엉뚱한 아이콘을 붙이지 않는다.
    // 후보가 하나뿐이면 그 실행 파일이 본체일 가능성이 높아 쓴다.
    if *best_score >= 40 || candidates.len() == 1 {
        Some(best_path.clone())
    } else {
        None
    }
}

/// 프로그램 하나의 아이콘 data URL을 구한다. 같은 파일은 캐시를 재사용한다.
#[cfg(windows)]
fn program_icon(program: &Program) -> Option<String> {
    // 목록을 다시 불러도 재추출하지 않게 프로세스 메모리 캐시를 쓴다.
    // 키에 파일 크기/수정 시각을 넣어 바뀐 파일은 다시 뽑는다.
    // 디스크 캐시는 오래된 아이콘/개인 경로 잔존 문제로 쓰지 않는다.
    static ICON_CACHE: std::sync::LazyLock<
        std::sync::Mutex<HashMap<String, Option<String>>>,
    > = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));
    for (path, index) in icon_candidates(program) {
        let candidate_path = Path::new(&path);
        if icon_path_is_network(candidate_path) {
            continue;
        }
        let stamp = std::fs::metadata(candidate_path)
            .map(|m| {
                let modified = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                format!("{}|{}", m.len(), modified)
            })
            .unwrap_or_default();
        let key = format!("{}|{}|{}", path.to_lowercase(), index, stamp);
        let cached = {
            let guard = ICON_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&key).cloned()
        };
        let icon = match cached {
            Some(icon) => icon,
            None => {
                let icon = win_icon::extract_icon_data_url(&path, index);
                let mut guard = ICON_CACHE.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() >= 512 {
                    guard.clear();
                }
                guard.insert(key, icon.clone());
                icon
            }
        };
        if icon.is_some() {
            return icon;
        }
    }
    None
}

/// 전체 프로그램 아이콘을 최대 8개 스레드로 병렬 추출한다.
#[cfg(windows)]
fn attach_icons(programs: &mut [Program]) {
    if programs.is_empty() {
        return;
    }
    // 아이콘 추출이 목록 로딩을 무한히 붙잡지 않게 전체 20초 상한을 둔다.
    // 시간 안에 못 끝낸 항목은 아이콘 없이(글자 타일) 반환하고,
    // 남은 스레드는 버려진다(캐시에만 결과를 남길 수 있다).
    let (tx, rx) = std::sync::mpsc::channel::<(usize, Option<String>)>();
    let chunk = programs.len().div_ceil(8).max(1);
    let mut offset = 0usize;
    for part in programs.chunks(chunk) {
        let owned: Vec<(usize, Program)> = part
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, program)| (offset + i, program))
            .collect();
        offset += part.len();
        let tx = tx.clone();
        std::thread::spawn(move || {
            for (index, program) in &owned {
                let icon = program_icon(program);
                if tx.send((*index, icon)).is_err() {
                    return;
                }
            }
        });
    }
    drop(tx);
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(20);
    let mut remaining = programs.len();
    while remaining > 0 {
        let wait = deadline.saturating_duration_since(std::time::Instant::now());
        if wait.is_zero() {
            break;
        }
        match rx.recv_timeout(wait) {
            Ok((index, icon)) => {
                if let Some(program) = programs.get_mut(index) {
                    program.icon = icon;
                }
                remaining -= 1;
            }
            Err(_) => break,
        }
    }
}

#[cfg(not(windows))]
fn attach_icons(_programs: &mut [Program]) {}

/// PNG 인코딩 (zlib stored block 방식, 외부 크레이트 없이 직접 구현).
#[allow(dead_code)]
fn encode_png_rgba(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    fn adler32(data: &[u8]) -> u32 {
        let (mut a, mut b): (u32, u32) = (1, 0);
        for &byte in data {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc_data = Vec::with_capacity(4 + data.len());
        crc_data.extend_from_slice(kind);
        crc_data.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
    }

    // 스캔라인마다 필터 바이트(0)를 붙인 원본 데이터
    let row = (width * 4) as usize;
    let mut raw = Vec::with_capacity((row + 1) * height as usize);
    for y in 0..height as usize {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * row..(y + 1) * row]);
    }

    // zlib 스트림: 헤더 + stored block(최대 65535바이트씩) + Adler32
    let mut zlib = vec![0x78, 0x01];
    let mut blocks = raw.chunks(65535).peekable();
    if blocks.peek().is_none() {
        zlib.extend_from_slice(&[1, 0, 0, 0xFF, 0xFF]);
    }
    while let Some(block) = blocks.next() {
        let len = block.len() as u16;
        zlib.push(if blocks.peek().is_none() { 1 } else { 0 });
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(block);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8비트 RGBA
    chunk(&mut png, b"IHDR", &ihdr);
    chunk(&mut png, b"IDAT", &zlib);
    chunk(&mut png, b"IEND", &[]);
    png
}

/// base64 인코딩 (표준 알파벳, 패딩 포함).
#[allow(dead_code)]
fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for group in data.chunks(3) {
        let b = [
            group[0] as u32,
            *group.get(1).unwrap_or(&0) as u32,
            *group.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if group.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if group.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Win32 아이콘 추출 FFI. 구조체 레이아웃은 Win32 정의와 동일하게 맞췄다.
#[cfg(windows)]
mod win_icon {
    use super::{base64_encode, encode_png_rgba};
    use std::ffi::c_void;
    use std::path::Path;

    type Handle = *mut c_void;
    type Hicon = Handle;
    type Hbitmap = Handle;
    type Hdc = Handle;
    type Bool = i32;
    type Dword = u32;
    type Word = u16;
    type Long = i32;
    type Uint = u32;
    type Lpcwstr = *const u16;

    const SHGFI_ICON: Uint = 0x0000_0100;
    const SHGFI_LARGEICON: Uint = 0x0000_0000;
    const DIB_RGB_COLORS: Uint = 0;
    const BI_RGB: Dword = 0;

    #[repr(C)]
    struct IconInfo {
        f_icon: Bool,
        x_hotspot: Dword,
        y_hotspot: Dword,
        hbm_mask: Hbitmap,
        hbm_color: Hbitmap,
    }

    #[repr(C)]
    struct Bitmap {
        bm_type: Long,
        bm_width: Long,
        bm_height: Long,
        bm_width_bytes: Long,
        bm_planes: Word,
        bm_bits_pixel: Word,
        bm_bits: *mut c_void,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: Dword,
        bi_width: Long,
        bi_height: Long,
        bi_planes: Word,
        bi_bit_count: Word,
        bi_compression: Dword,
        bi_size_image: Dword,
        bi_x_pels_per_meter: Long,
        bi_y_pels_per_meter: Long,
        bi_clr_used: Dword,
        bi_clr_important: Dword,
    }

    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1], // RGBQUAD 1개 자리
    }

    #[repr(C)]
    struct ShFileInfoW {
        h_icon: Hicon,
        i_icon: i32,
        dw_attributes: Dword,
        sz_display_name: [u16; 260], // MAX_PATH
        sz_type_name: [u16; 80],
    }

    #[link(name = "shell32")]
    extern "system" {
        fn PrivateExtractIconsW(
            sz_file_name: Lpcwstr,
            n_icon_index: i32,
            cx_icon: i32,
            cy_icon: i32,
            phicon: *mut Hicon,
            piconid: *mut Uint,
            n_icons: Uint,
            flags: Uint,
        ) -> Uint;
        fn ExtractIconExW(
            lpsz_file: Lpcwstr,
            n_icon_index: i32,
            phicon_large: *mut Hicon,
            phicon_small: *mut Hicon,
            n_icons: Uint,
        ) -> Uint;
        fn SHGetFileInfoW(
            psz_path: Lpcwstr,
            dw_file_attributes: Dword,
            psfi: *mut ShFileInfoW,
            cb_file_info: Uint,
            u_flags: Uint,
        ) -> usize; // DWORD_PTR
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetIconInfo(h_icon: Hicon, piconinfo: *mut IconInfo) -> Bool;
        fn DestroyIcon(h_icon: Hicon) -> Bool;
        fn GetDC(h_wnd: Handle) -> Hdc;
        fn ReleaseDC(h_wnd: Handle, h_dc: Hdc) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn GetObjectW(h: Handle, c: i32, pv: *mut c_void) -> i32;
        fn GetDIBits(
            hdc: Hdc,
            hbm: Hbitmap,
            start: Uint,
            c_lines: Uint,
            lpv_bits: *mut c_void,
            lpbmi: *mut BitmapInfo,
            usage: Uint,
        ) -> i32;
        fn DeleteObject(ho: Handle) -> Bool;
    }

    /// HICON 소유권 래퍼 (Drop에서 DestroyIcon).
    struct IconHandle(Hicon);
    impl Drop for IconHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { DestroyIcon(self.0) };
            }
        }
    }

    /// HBITMAP 소유권 래퍼 (Drop에서 DeleteObject).
    struct BitmapHandle(Hbitmap);
    impl Drop for BitmapHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { DeleteObject(self.0) };
            }
        }
    }

    /// 화면 DC 래퍼 (Drop에서 ReleaseDC).
    struct ScreenDc(Hdc);
    impl ScreenDc {
        fn new() -> Option<Self> {
            let dc = unsafe { GetDC(std::ptr::null_mut()) };
            if dc.is_null() {
                None
            } else {
                Some(Self(dc))
            }
        }
    }
    impl Drop for ScreenDc {
        fn drop(&mut self) {
            unsafe { ReleaseDC(std::ptr::null_mut(), self.0) };
        }
    }

    /// 파일에서 HICON 하나를 추출한다. 선명하게 보이도록 큰 크기부터 시도한다.
    unsafe fn extract_hicon(wide_path: &[u16], index: i32, is_ico: bool) -> Option<Hicon> {
        // 1) 128x128부터 큰 크기 순으로 추출 (고해상도 화면에서도 선명하게)
        for size in [128, 96, 64, 48, 32] {
            let mut hicon: Hicon = std::ptr::null_mut();
            let mut icon_id: Uint = 0;
            let count = PrivateExtractIconsW(
                wide_path.as_ptr(),
                index,
                size,
                size,
                &mut hicon,
                &mut icon_id,
                1,
                0,
            );
            if count >= 1 && !hicon.is_null() {
                return Some(hicon);
            }
            if !hicon.is_null() {
                DestroyIcon(hicon);
            }
        }

        // 2) 기본 큰 아이콘(보통 32x32) 추출
        let mut large: Hicon = std::ptr::null_mut();
        let mut small: Hicon = std::ptr::null_mut();
        let count = ExtractIconExW(wide_path.as_ptr(), index, &mut large, &mut small, 1);
        if count >= 1 && (!large.is_null() || !small.is_null()) {
            if !large.is_null() {
                if !small.is_null() {
                    DestroyIcon(small);
                }
                return Some(large);
            }
            return Some(small);
        }
        // 실패했어도 핸들이 채워졌으면 누수 없이 정리한다.
        if !large.is_null() {
            DestroyIcon(large);
        }
        if !small.is_null() {
            DestroyIcon(small);
        }

        // 3) .ico 파일 자체는 셸이 아이콘으로 돌려준다.
        //    exe/dll에 쓰면 아이콘이 없을 때 기본 아이콘이 나와 글자 타일보다
        //    오히려 헷갈리므로 .ico에만 쓴다.
        if is_ico && index == 0 {
            let mut info: ShFileInfoW = std::mem::zeroed();
            let result = SHGetFileInfoW(
                wide_path.as_ptr(),
                0,
                &mut info,
                std::mem::size_of::<ShFileInfoW>() as Uint,
                SHGFI_ICON | SHGFI_LARGEICON,
            );
            if result != 0 && !info.h_icon.is_null() {
                return Some(info.h_icon);
            }
        }
        None
    }

    /// 비트맵을 32bpp BGRA 픽셀로 읽는다 (위에서 아래 순서).
    unsafe fn read_bitmap_bgra(dc: Hdc, bitmap: Hbitmap, width: i32, height: i32) -> Option<Vec<u8>> {
        let mut info: BitmapInfo = std::mem::zeroed();
        info.bmi_header.bi_size = std::mem::size_of::<BitmapInfoHeader>() as Dword;
        info.bmi_header.bi_width = width;
        info.bmi_header.bi_height = -height; // 음수 = top-down
        info.bmi_header.bi_planes = 1;
        info.bmi_header.bi_bit_count = 32;
        info.bmi_header.bi_compression = BI_RGB;
        let mut pixels = vec![0u8; (width * height * 4) as usize];
        let lines = GetDIBits(
            dc,
            bitmap,
            0,
            height as Uint,
            pixels.as_mut_ptr() as *mut c_void,
            &mut info,
            DIB_RGB_COLORS,
        );
        if lines == height {
            Some(pixels)
        } else {
            None
        }
    }

    /// HICON을 RGBA 픽셀로 변환한다.
    unsafe fn icon_pixels(hicon: Hicon) -> Option<(u32, u32, Vec<u8>)> {
        let mut info: IconInfo = std::mem::zeroed();
        if GetIconInfo(hicon, &mut info) == 0 {
            return None;
        }
        // GetIconInfo가 만든 비트맵은 호출자가 해제해야 한다.
        let _mask = BitmapHandle(info.hbm_mask);
        let _color = BitmapHandle(info.hbm_color);
        if info.hbm_color.is_null() {
            return None; // 단색 아이콘은 글자 타일로 대체한다.
        }

        let mut bitmap: Bitmap = std::mem::zeroed();
        let written = GetObjectW(
            info.hbm_color,
            std::mem::size_of::<Bitmap>() as i32,
            &mut bitmap as *mut Bitmap as *mut c_void,
        );
        if written == 0 {
            return None;
        }
        let (width, height) = (bitmap.bm_width, bitmap.bm_height);
        if !(1..=256).contains(&width) || !(1..=256).contains(&height) {
            return None;
        }

        let dc = ScreenDc::new()?;
        let mut pixels = read_bitmap_bgra(dc.0, info.hbm_color, width, height)?;

        // 알파가 전부 0인 구형 아이콘은 마스크(흰색=투명)로 투명도를 보정한다.
        if pixels.chunks_exact(4).all(|px| px[3] == 0) {
            match read_bitmap_bgra(dc.0, info.hbm_mask, width, height) {
                Some(mask) => {
                    for (px, mask_px) in pixels
                        .chunks_exact_mut(4)
                        .zip(mask.chunks_exact(4))
                    {
                        let transparent =
                            mask_px[0] != 0 || mask_px[1] != 0 || mask_px[2] != 0;
                        px[3] = if transparent { 0 } else { 255 };
                    }
                }
                // 마스크를 못 읽으면 불투명하게라도 보여준다 (검은 배경 방지).
                None => {
                    for px in pixels.chunks_exact_mut(4) {
                        px[3] = 255;
                    }
                }
            }
        }

        // BGRA -> RGBA
        for px in pixels.chunks_exact_mut(4) {
            px.swap(0, 2);
        }
        Some((width as u32, height as u32, pixels))
    }

    /// RGBA 이미지를 최대 변 max 이하로 줄인다 (알파 가중 평균).
    fn downscale_rgba(
        width: u32,
        height: u32,
        rgba: &[u8],
        max: u32,
    ) -> (u32, u32, Vec<u8>) {
        if width <= max && height <= max {
            return (width, height, rgba.to_vec());
        }
        let scale = max as f64 / width.max(height) as f64;
        let new_w = ((width as f64 * scale).round() as u32).max(1);
        let new_h = ((height as f64 * scale).round() as u32).max(1);
        let mut out = vec![0u8; (new_w * new_h * 4) as usize];
        for y in 0..new_h {
            let y0 = (y as f64 / scale) as u32;
            let y1 = (((y + 1) as f64 / scale).ceil() as u32).min(height).max(y0 + 1);
            for x in 0..new_w {
                let x0 = (x as f64 / scale) as u32;
                let x1 = (((x + 1) as f64 / scale).ceil() as u32).min(width).max(x0 + 1);
                let (mut r, mut g, mut b, mut a, mut n) = (0u64, 0u64, 0u64, 0u64, 0u64);
                for sy in y0..y1 {
                    for sx in x0..x1 {
                        let i = ((sy * width + sx) * 4) as usize;
                        let alpha = rgba[i + 3] as u64;
                        r += rgba[i] as u64 * alpha;
                        g += rgba[i + 1] as u64 * alpha;
                        b += rgba[i + 2] as u64 * alpha;
                        a += alpha;
                        n += 1;
                    }
                }
                let o = ((y * new_w + x) * 4) as usize;
                if a > 0 {
                    out[o] = (r / a) as u8;
                    out[o + 1] = (g / a) as u8;
                    out[o + 2] = (b / a) as u8;
                    out[o + 3] = (a / n.max(1)) as u8;
                }
            }
        }
        (new_w, new_h, out)
    }

    /// 아이콘 파일에서 PNG data URL을 만든다. 실패하면 None.
    pub fn extract_icon_data_url(path: &str, index: i32) -> Option<String> {
        if !Path::new(path).is_file() {
            return None;
        }
        let is_ico = Path::new(path)
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase() == "ico")
            .unwrap_or(false);
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let hicon = unsafe { extract_hicon(&wide, index, is_ico)? };
        let icon = IconHandle(hicon);
        let (width, height, rgba) = unsafe { icon_pixels(icon.0)? };
        // 표시 크기에 비해 큰 PNG(무압축 저장)가 목록을 부풀리지 않게
        // 64px 초과분은 알파 가중 박스 평균으로 줄인다.
        let (width, height, rgba) = downscale_rgba(width, height, &rgba, 64);
        let png = encode_png_rgba(width, height, &rgba);
        Some(format!("data:image/png;base64,{}", base64_encode(&png)))
    }
}

/// 시스템 환경변수 이름인지 검사한다. 이런 변수는 실제 환경변수 값을
/// 믿지 않고 알려진 폴더 API 결과로만 펼친다.
fn is_system_env_var(var: &str) -> bool {
    matches!(
        var.to_lowercase().as_str(),
        "systemroot" | "windir" | "systemdrive" | "programfiles"
            | "programfiles(x86)" | "programw6432" | "commonprogramfiles"
            | "commonprogramfiles(x86)" | "commonprogramw6432" | "programdata"
            | "allusersprofile" | "userprofile" | "public" | "localappdata"
            | "appdata" | "temp" | "tmp" | "homedrive" | "homepath" | "path"
            | "comspec" | "pathext" | "os" | "processor_architecture"
            | "number_of_processors" | "driverdata" | "psmodulepath"
    )
}

/// %ProgramFiles% 같은 환경 변수를 펼친다.
/// 시스템 변수는 알려진 폴더 API(GetWindowsDirectoryW/
/// SHGetKnownFolderPath/GetTempPathW)로만 펼치고, 실제 환경변수 값은
/// 쓰지 않는다. 모르는 시스템 변수는 펼치지 않아 호출 쪽이
/// "읽을 수 없음"으로 처리하게 한다. 사용자 정의 변수만 환경에서 읽는다.
fn expand_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let var = &after[..end];
                let lower = var.to_lowercase();
                let resolved: Option<String> = match lower.as_str() {
                    "systemroot" | "windir" => {
                        Some(windows_root().to_string_lossy().to_string())
                    }
                    "systemdrive" => {
                        let root = windows_root().to_string_lossy().to_string();
                        root.get(..2).map(|drive| drive.to_string())
                    }
                    "commonprogramfiles" => known_folder_for_env("ProgramFiles")
                        .map(|p| p.join("Common Files").to_string_lossy().to_string()),
                    "commonprogramfiles(x86)" => {
                        known_folder_for_env("ProgramFiles(x86)")
                            .map(|p| p.join("Common Files").to_string_lossy().to_string())
                    }
                    "commonprogramw6432" => known_folder_for_env("ProgramW6432")
                        .map(|p| p.join("Common Files").to_string_lossy().to_string()),
                    "temp" | "tmp" => {
                        env_path("TEMP").map(|p| p.to_string_lossy().to_string())
                    }
                    "homedrive" => known_folder_for_env("USERPROFILE").and_then(|p| {
                        p.to_string_lossy().get(..2).map(|d| d.to_string())
                    }),
                    "homepath" => known_folder_for_env("USERPROFILE").and_then(|p| {
                        p.to_string_lossy().get(2..).map(|d| d.to_string())
                    }),
                    _ if known_folder_for_env(var).is_some() => known_folder_for_env(var)
                        .map(|p| p.to_string_lossy().to_string()),
                    _ if is_system_env_var(var) => None,
                    _ => std::env::var(var).ok(),
                };
                match resolved {
                    Some(val) => out.push_str(&val),
                    None => {
                        out.push('%');
                        out.push_str(var);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Windows 명령줄 규칙에 가깝게 인자 문자열을 나눈다.
/// - 따옴표 안 공백은 인자 내부로 유지, 따옴표 자체는 제거
/// - 따옴표 앞 백슬래시: 2n개 → n개 + 따옴표 구분자, 2n+1개 → n개 + 리터럴 따옴표
/// - 따옴표 앞이 아닌 백슬래시는 그대로 유지
/// - 빈 따옴표 인자("")도 빈 인자로 보존
fn split_args(s: &str) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut started = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let mut count = 1usize;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    count += 1;
                }
                if chars.peek() == Some(&'"') {
                    chars.next();
                    for _ in 0..count / 2 {
                        cur.push('\\');
                    }
                    if count % 2 == 1 {
                        cur.push('"');
                    } else {
                        in_quotes = !in_quotes;
                    }
                } else {
                    for _ in 0..count {
                        cur.push('\\');
                    }
                }
                started = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                started = true;
            }
            c if (c == ' ' || c == '\t') && !in_quotes => {
                if started {
                    args.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            c => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        args.push(cur);
    }
    args
}

/// ASCII 대소문자 무시로 ".exe" 등장 위치들을 찾는다 (바이트 인덱스).
#[allow(dead_code)]
fn find_exe_positions(s: &str) -> Vec<usize> {
    let bytes = s.as_bytes();
    let mut positions = Vec::new();
    if bytes.len() >= 4 {
        for i in 0..=bytes.len() - 4 {
            if bytes[i..i + 4].eq_ignore_ascii_case(b".exe") {
                positions.push(i);
            }
        }
    }
    positions
}

/// UninstallString을 실행 파일과 인자로 나눈다. %VAR% 환경 변수를 확장한다.
/// 예: `"C:\Program Files\App\unins000.exe" /S`, `MsiExec.exe /I{GUID}`
/// 따옴표 없는 경로는 `.exe` 접두사 중 실제로 존재하는 파일을 경계로 삼아
/// 폴더명에 `.exe`가 들어 있어도(`C:\app.exe\unins.exe`) 올바르게 나눈다.
fn parse_command(cmd: &str) -> (String, Vec<String>) {
    let s = cmd.trim();
    if let Some(stripped) = s.strip_prefix('"') {
        return match stripped.find('"') {
            Some(end) => {
                let exe = expand_env(stripped[..end].trim());
                let args = split_args(&stripped[end + 1..])
                    .into_iter()
                    .map(|a| expand_env(&a))
                    .collect();
                (exe, args)
            }
            None => (expand_env(stripped.trim()), Vec::new()),
        };
    }

    // 따옴표 없는 형태: 먼저 원본에서 .exe 경계를 찾고, 인자는 분리한
    // 뒤에 %VAR%를 확장한다. 먼저 확장하면 변수 값의 공백 때문에
    // 인자가 쪼개지거나 경계가 어긋난다.
    // 경계 후보 우선순위:
    //  1) 확장한 후보가 실제로 존재하는 파일
    //  2) 뒤가 비었거나 플래그(/, -)로 시작하는 경계 (폴더명의 .exe 제외)
    //  3) 공백 경계 중 첫 번째
    let positions = find_exe_positions(s);
    let boundary_kind = |text: &str, end: usize| -> Option<u8> {
        match text[end..].chars().next() {
            None => Some(0),
            Some(c) if c == '/' || c == '-' => Some(1),
            Some(c) if c.is_whitespace() => {
                // 공백 뒤가 플래그/따옴표/끝이면 인자 시작일 가능성이 높다.
                let rest = text[end..].trim_start();
                if rest.is_empty()
                    || rest.starts_with('/')
                    || rest.starts_with('-')
                    || rest.starts_with('"')
                {
                    Some(1)
                } else {
                    Some(2)
                }
            }
            _ => None,
        }
    };
    let finish = |exe_raw: &str, rest: &str| -> (String, Vec<String>) {
        (
            expand_env(exe_raw.trim()),
            split_args(rest)
                .into_iter()
                .map(|a| expand_env(&a))
                .collect(),
        )
    };
    for &pos in &positions {
        let end = pos + 4;
        if boundary_kind(s, end).is_none() {
            continue;
        }
        let candidate = expand_env(s[..end].trim());
        if Path::new(&candidate).is_file() {
            return finish(&s[..end], &s[end..]);
        }
    }
    for wanted in [0u8, 1, 2] {
        for &pos in &positions {
            let end = pos + 4;
            if boundary_kind(s, end) == Some(wanted) {
                return finish(&s[..end], &s[end..]);
            }
        }
    }
    // 원본에 .exe가 없으면(%VAR% 자체가 실행 파일 등) 확장 후 다시 본다.
    let expanded = expand_env(s);
    if expanded != s {
        let positions = find_exe_positions(&expanded);
        for wanted in [0u8, 1, 2] {
            for &pos in &positions {
                let end = pos + 4;
                if boundary_kind(&expanded, end) == Some(wanted) {
                    return (
                        expanded[..end].trim().to_string(),
                        split_args(&expanded[end..]),
                    );
                }
            }
        }
    }
    match s.split_once(char::is_whitespace) {
        Some((exe, rest)) => finish(exe, rest),
        None => (expand_env(s), Vec::new()),
    }
}
/// 제품 코드 GUID(`{8-4-4-4-12}` hex) 형태인지 검사한다.
#[allow(dead_code)]
fn is_product_code_guid(s: &str) -> bool {
    let inner = match s.strip_prefix('{').and_then(|v| v.strip_suffix('}')) {
        Some(inner) => inner,
        None => return false,
    };
    let groups: Vec<&str> = inner.split('-').collect();
    groups.len() == 5
        && [8usize, 4, 4, 4, 12]
            .iter()
            .zip(groups.iter())
            .all(|(len, group)| {
                group.len() == *len && group.chars().all(|c| c.is_ascii_hexdigit())
            })
}

/// 실행 파일명이 정확히 msiexec.exe인지 검사한다 (경로에 msiexec가
/// 들어 있는 다른 프로그램과 구분).
#[allow(dead_code)]
fn is_msiexec_command(command: &str) -> bool {
    let (exe, _args) = parse_command(command);
    Path::new(&exe)
        .file_stem()
        .map(|n| n.to_string_lossy().eq_ignore_ascii_case("msiexec"))
        .unwrap_or(false)
}

/// MSI 삭제 명령이면 제품 코드 GUID를 반환한다. msiexec.exe이면서
/// `/X{GUID}`/`/X {GUID}`/`/uninstall {GUID}` 형태일 때만 MSI 삭제로 판정한다.
/// `/package`, `/f`, `/I` 등은 MSI 삭제로 구성하지 않는다(일반 실행).
#[allow(dead_code)]
fn msi_uninstall_guid(exe: &str, args: &[String]) -> Option<String> {
    let exe_name_ok = Path::new(exe)
        .file_stem()
        .map(|n| n.to_string_lossy().eq_ignore_ascii_case("msiexec"))
        .unwrap_or(false);
    if !exe_name_ok {
        return None;
    }
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let lower = arg.to_lowercase();
        for prefix in ["/x", "-x", "/uninstall", "-uninstall"] {
            if lower == prefix {
                if let Some(next) = args.get(i + 1) {
                    if is_product_code_guid(next) {
                        return Some(next.clone());
                    }
                }
            } else if let Some(rest) = lower.strip_prefix(prefix) {
                // /x{GUID}, /x={GUID} 형태. 원본에서 GUID 부분만 잘라
                // 대소문자를 보존한다.
                let guid_offset = if rest.starts_with('=') {
                    prefix.len() + 1
                } else {
                    prefix.len()
                };
                if rest.trim_start_matches('=').starts_with('{') {
                    let guid = &arg[guid_offset..];
                    if is_product_code_guid(guid) {
                        return Some(guid.to_string());
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// MSI 삭제 인자를 구성한다. /X{GUID}로 바꾸되 원래 인자 중
/// 로그(/L...), 변환(TRANSFORMS=), 속성(KEY=VALUE) 등은 보존한다.
/// 조용한 삭제면 UI 수준 인자를 /quiet로 교체한다.
#[allow(dead_code)]
fn msi_uninstall_args(args: &[String], guid: &str, quiet: bool) -> Vec<String> {
    let mut out: Vec<String> = vec![format!("/X{guid}")];
    let mut has_norestart = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let lower = arg.to_lowercase();
        // 삭제/설치 지정과 GUID 인자는 건너뛴다.
        if matches!(
            lower.as_str(),
            "/x" | "-x" | "/uninstall" | "-uninstall" | "/i" | "-i"
                | "/package" | "-package" | "/a" | "/j" | "/f"
        ) {
            if args.get(i + 1).map(|v| is_product_code_guid(v)).unwrap_or(false) {
                i += 1;
            }
            i += 1;
            continue;
        }
        if is_product_code_guid(arg)
            || ["/x", "-x", "/uninstall", "-uninstall", "/i", "-i", "/package"]
                .iter()
                .any(|prefix| {
                    lower
                        .strip_prefix(prefix)
                        .map(|rest| {
                            rest.trim_start_matches('=').starts_with('{')
                        })
                        .unwrap_or(false)
                })
        {
            i += 1;
            continue;
        }
        // UI 수준 인자: 조용한 삭제면 /quiet 하나로 교체한다.
        if lower == "/quiet"
            || lower == "/passive"
            || lower.starts_with("/q")
            || lower.starts_with("-q")
        {
            i += 1;
            continue;
        }
        if lower == "/norestart" || lower == "/forcerestart" {
            has_norestart = true;
            if lower == "/forcerestart" {
                i += 1;
                continue;
            }
        }
        out.push(arg.clone());
        i += 1;
    }
    if quiet {
        out.push("/quiet".to_string());
    }
    if !has_norestart {
        out.push("/norestart".to_string());
    }
    out
}

/// 삭제 명령 실행 실패 구분. 조용한 삭제 폴백은 실행 자체 실패(Spawn)일 때만
/// 하고, 종료 코드 실패나 타임아웃에서는 일반 삭제를 다시 실행하지 않는다.
#[cfg(windows)]
enum UninstallRunError {
    /// spawn 자체가 실패 (파일 없음, 승격 시작 실패 등)
    Spawn(String),
    /// 사용자가 UAC 승인을 취소함 (일반 삭제로 다시 시도하지 않는다)
    ElevationCancelled(String),
    /// 30분 타임아웃으로 중단
    Timeout(String),
}

#[cfg(windows)]
impl UninstallRunError {
    fn message(&self) -> &str {
        match self {
            UninstallRunError::Spawn(message) => message,
            UninstallRunError::ElevationCancelled(message) => message,
            UninstallRunError::Timeout(message) => message,
        }
    }
}

/// 자식 프로세스가 끝날 때까지 기다린다. 타임아웃이면 프로세스
/// 트리 전체를 종료한다.
#[cfg(windows)]
fn wait_child_timeout(
    child: &mut std::process::Child,
    timeout_secs: u64,
) -> Result<Option<i32>, UninstallRunError> {
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.code()),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    kill_process_tree(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(UninstallRunError::Timeout(format!(
                        "삭제 프로그램이 {}분 안에 끝나지 않아 중단했어요. \
                         자식 프로세스가 남아 있을 수 있으니 확인해주세요.",
                        timeout_secs / 60
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Err(e) => {
                return Err(UninstallRunError::Spawn(format!(
                    "삭제 프로그램 상태 확인 실패: {e}"
                )))
            }
        }
    }
}

/// Windows 명령줄 규칙으로 인자 하나를 인용한다 (승격 실행 인자 전달용).
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg.chars().any(|c| {
            c == ' '
                || c == '\t'
                || c == '\n'
                || c == '\r'
                || c == '\u{000b}'
                || c == '\u{000c}'
                || c == '"'
        })
    {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..backslashes * 2 + 1 {
                    out.push('\\');
                }
                backslashes = 0;
                out.push('"');
            }
            c => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

/// NSIS 제거 프로그램인지 판정한다. 실행 파일 안의 Nullsoft 서명을
/// 우선 보고, 없으면 Uninstall.exe + /S 조합으로 본다.
/// Inno Setup(unins000.exe /SILENT)과 혼동하지 않는다.
#[cfg(windows)]
fn is_nsis_uninstaller(exe_path: &str, args: &[String]) -> bool {
    if args.iter().any(|a| a.to_lowercase().starts_with("_?=")) {
        return true;
    }
    let path = Path::new(exe_path);
    if path.is_file() && !is_unc_path(path) {
        if let Ok(bytes) = std::fs::read(path) {
            let head = &bytes[..bytes.len().min(8 * 1024 * 1024)];
            let contains = |needle: &[u8]| {
                head.windows(needle.len()).any(|w| w == needle)
            };
            if contains(b"Nullsoft Install System") || contains(b"NullsoftInst") {
                return true;
            }
        }
    }
    let stem = path
        .file_stem()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    stem == "uninstall" && args.iter().any(|a| a.eq_ignore_ascii_case("/S"))
}

/// 삭제 명령 하나를 실행하고 종료 코드를 돌려준다.
/// - MSI 삭제(/X{GUID}, /uninstall {GUID})만 `/X{GUID}`(+조용하면
///   `/quiet /norestart`)로 구성한다. /package, /f, /I 등은 일반 실행.
/// - 관리자 권한이 필요해 실행 자체가 막히면(740) 권한 상승으로 한 번 더 시도한다.
/// - 창이 보여야 하므로 CREATE_NO_WINDOW를 쓰지 않는다. 30분 타임아웃 적용.
#[cfg(windows)]
fn run_uninstall_command(
    command: &str,
    quiet: bool,
    install_location: &str,
) -> Result<Option<i32>, UninstallRunError> {
    const UNINSTALL_TIMEOUT_SECS: u64 = 30 * 60;
    let (exe, args) = parse_command(command);
    // 맨 이름/상대 경로 실행 파일은 PATH/현재 폴더 탐색에 맡기지 않는다.
    // System32에 있거나 설치 폴더 안에서 찾을 수 있을 때만 실행한다.
    let exe_path = if !exe.contains('\\') && !exe.contains('/') {
        let lower = exe.to_lowercase();
        let system_candidate = system32_exe(&lower);
        if system_candidate.is_file() {
            system_candidate.to_string_lossy().to_string()
        } else if let Some(install) = sanitized_install_location(install_location) {
            let candidate = install.join(&exe);
            if candidate.is_file() && !icon_path_is_network(&candidate) {
                candidate.to_string_lossy().to_string()
            } else {
                return Err(UninstallRunError::Spawn(format!(
                    "삭제 프로그램 위치를 확인할 수 없어 실행하지 않았어요: {exe}"
                )));
            }
        } else {
            return Err(UninstallRunError::Spawn(format!(
                "삭제 프로그램 위치를 확인할 수 없어 실행하지 않았어요: {exe}"
            )));
        }
    } else if !is_absolute_windows_path(Path::new(&exe)) && !is_unc_path(Path::new(&exe)) {
        // 상대 경로는 설치 폴더 기준으로만 해석한다.
        match sanitized_install_location(install_location) {
            Some(install) => {
                let candidate = install.join(&exe);
                if candidate.is_file() && !icon_path_is_network(&candidate) {
                    candidate.to_string_lossy().to_string()
                } else {
                    return Err(UninstallRunError::Spawn(format!(
                        "삭제 프로그램 위치를 확인할 수 없어 실행하지 않았어요: {exe}"
                    )));
                }
            }
            None => {
                return Err(UninstallRunError::Spawn(format!(
                    "삭제 프로그램 위치를 확인할 수 없어 실행하지 않았어요: {exe}"
                )));
            }
        }
    } else {
        exe.clone()
    };
    let mut args: Vec<String> = match msi_uninstall_guid(&exe, &args) {
        Some(guid) => msi_uninstall_args(&args, &guid, quiet),
        None => args,
    };
    // NSIS 제거 프로그램은 기본적으로 임시 폴더로 복사돼 자식 프로세스로
    // 넘어가므로, _?=<설치 폴더>를 마지막 인자로 붙여 동기 실행한다.
    if is_nsis_uninstaller(&exe_path, &args)
        && !args.iter().any(|a| a.to_lowercase().starts_with("_?="))
    {
        let exe_parent = Path::new(&exe_path)
            .parent()
            .map(|p| p.to_path_buf());
        let install = sanitized_install_location(install_location)
            .filter(|dir| {
                exe_parent
                    .as_ref()
                    .map(|parent| path_is_within(parent, dir))
                    .unwrap_or(false)
            })
            .or_else(|| {
                exe_parent.filter(|parent| {
                    is_absolute_windows_path(parent)
                        && !is_unc_path(parent)
                        && !shared_parent_paths()
                            .iter()
                            .any(|shared| paths_equal_for_compare(parent, shared))
                })
            });
        if let Some(install) = install {
            args.push(format!("_?={}", install.to_string_lossy()));
        }
    }

    match std::process::Command::new(&exe_path).args(&args).spawn() {
        Ok(mut child) => wait_child_timeout(&mut child, UNINSTALL_TIMEOUT_SECS),
        Err(e) if e.raw_os_error() == Some(740) => {
            // 관리자 권한 필요: 권한 상승(UAC)으로 다시 실행한다.
            // 경로는 환경변수로, 인자는 Windows 규칙으로 인용한 문자열로
            // 넘긴다. UAC 취소와 그 외 승격 실패를 마커로 구분한다.
            let arg_string = args
                .iter()
                .map(|a| quote_windows_arg(a))
                .collect::<Vec<_>>()
                .join(" ");
            let script = if arg_string.is_empty() {
                format!(
                    "try {{ $p = Start-Process -FilePath $env:DOHWA_ELEV_EXE -Verb RunAs -Wait -PassThru; \
                     $p.WaitForExit(); exit $p.ExitCode }} {PS_ELEVATION_CATCH}"
                )
            } else {
                format!(
                    "try {{ $p = Start-Process -FilePath $env:DOHWA_ELEV_EXE -ArgumentList $env:DOHWA_ELEV_ARGS -Verb RunAs -Wait -PassThru; \
                     $p.WaitForExit(); exit $p.ExitCode }} {PS_ELEVATION_CATCH}"
                )
            };
            match run_powershell_timeout_code(
                &script,
                UNINSTALL_TIMEOUT_SECS,
                &[
                    ("DOHWA_ELEV_EXE", exe_path.as_str()),
                    ("DOHWA_ELEV_ARGS", arg_string.as_str()),
                ],
            ) {
                Ok((_ok, code, stdout, _stderr)) => {
                    if is_uac_cancelled(&stdout) {
                        Err(UninstallRunError::ElevationCancelled(
                            "관리자 권한 승인이 취소돼 삭제를 중단했어요.".into(),
                        ))
                    } else if let Some(message) = elevation_failure_message(&stdout) {
                        Err(UninstallRunError::Spawn(message))
                    } else {
                        Ok(code)
                    }
                }
                Err(e) if e.contains("초 안에 끝나지 않아") => {
                    Err(UninstallRunError::Timeout(format!(
                        "삭제 프로그램이 {}분 안에 끝나지 않아 중단했어요. \
                         자식 프로세스가 남아 있을 수 있으니 확인해주세요.",
                        UNINSTALL_TIMEOUT_SECS / 60
                    )))
                }
                Err(e) => Err(UninstallRunError::Spawn(format!(
                    "삭제 프로그램 실행 실패: {e}"
                ))),
            }
        }
        Err(e) => Err(UninstallRunError::Spawn(format!(
            "삭제 프로그램 실행 실패: {e}"
        ))),
    }
}

#[cfg(windows)]
fn uninstall_program_impl(id: &str, quiet: bool) -> Result<UninstallResult, String> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    // 프론트가 준 명령을 믿지 않고 레지스트리에서 다시 조회한다.
    let (hive_name, path) = parse_program_id(id)?;
    let hive = if hive_name == "HKLM" {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else {
        RegKey::predef(HKEY_CURRENT_USER)
    };
    let key = hive
        .open_subkey(path)
        .map_err(|_| "이미 삭제됐거나 찾을 수 없는 프로그램이에요.".to_string())?;
    let get_u64 = |name: &str| -> Option<u64> { reg_value_to_u64(&key, name) };
    // 시스템 구성요소이거나 제거 불가로 표시된 항목은 삭제하지 않는다.
    if get_u64("SystemComponent").map(|v| v != 0).unwrap_or(false) {
        return Err("Windows 시스템 구성요소라 삭제할 수 없어요.".into());
    }
    if get_u64("NoRemove").map(|v| v != 0).unwrap_or(false) {
        return Err("제거할 수 없는 프로그램으로 표시돼 있어요.".into());
    }
    let uninstall_string: String = key
        .get_value::<String, _>("UninstallString")
        .unwrap_or_default();
    let quiet_string: String = key
        .get_value::<String, _>("QuietUninstallString")
        .unwrap_or_default();
    let install_location: String = key
        .get_value::<String, _>("InstallLocation")
        .unwrap_or_default();
    drop(key);

    let mut note = String::new();
    let use_quiet = quiet && !quiet_string.trim().is_empty();
    let mut command = if use_quiet {
        quiet_string.trim().to_string()
    } else {
        if quiet {
            note = "조용한 삭제를 지원하지 않아 일반 삭제로 실행했어요. ".to_string();
        }
        uninstall_string.trim().to_string()
    };
    if command.is_empty() {
        return Err("삭제 명령이 등록되지 않은 프로그램이에요.".into());
    }

    let mut exit_code = match run_uninstall_command(&command, quiet, &install_location) {
        Ok(code) => code,
        Err(UninstallRunError::Spawn(message)) => {
            // 조용한 삭제 명령 자체가 실행되지 않으면 일반 삭제로 다시 시도한다.
            // 종료 코드 실패는 아래에서 등록 잔존을 확인한 뒤 검토한다.
            if use_quiet
                && !uninstall_string.trim().is_empty()
                && uninstall_string.trim() != command
            {
                note = "조용한 삭제가 안 돼서 일반 삭제로 다시 실행했어요. ".to_string();
                run_uninstall_command(uninstall_string.trim(), false, &install_location)
                    .map_err(|e| e.message().to_string())?
            } else {
                return Err(message);
            }
        }
        // UAC 취소는 사용자 결정이라 일반 삭제로 다시 시도하지 않는다.
        Err(UninstallRunError::ElevationCancelled(_)) => Some(1223),
        Err(UninstallRunError::Timeout(message)) => return Err(message),
    };

    // 조용한 삭제가 종료 코드 실패로 끝났고(승격 재시도 포함) 등록이
    // 그대로 남아 있으면, 취소/진행 중 충돌이 아닌 경우에 한해 일반
    // 삭제로 한 번 더 검토한다. 이미 지워졌으면 재실행하지 않는다.
    if use_quiet
        && matches!(exit_code, Some(code) if !matches!(code, 0 | 3010 | 1641 | 1223 | 1602 | 1605 | 1618))
        && !uninstall_string.trim().is_empty()
        && uninstall_string.trim() != command
        && hive.open_subkey(path).is_ok()
    {
        note = format!(
            "조용한 삭제가 실패해서(종료 코드 {}) 일반 삭제로 다시 실행했어요. ",
            exit_code.unwrap_or(-1)
        );
        command = uninstall_string.trim().to_string();
        exit_code = match run_uninstall_command(&command, false, &install_location) {
            Ok(code) => code,
            Err(UninstallRunError::ElevationCancelled(_)) => Some(1223),
            Err(e) => return Err(e.message().to_string()),
        };
    }

    // 자식 프로세스로 위임하는 제거 프로그램은 종료 직후에도 키가 남아 있을 수
    // 있어, 성공 종료 시 키가 사라지는지 재확인한다. NSIS는 동기 실행
    // (_?=)을 붙였어도 최대 60초까지 키 소멸을 기다린다.
    let (command_exe, command_args) = parse_command(&command);
    let nsis = is_nsis_uninstaller(&command_exe, &command_args);
    let mut still_registered = hive.open_subkey(path).is_ok();
    if still_registered && matches!(exit_code, Some(0) | Some(3010) | Some(1641)) {
        let wait_rounds = if nsis { 120 } else { 20 };
        for _ in 0..wait_rounds {
            std::thread::sleep(std::time::Duration::from_millis(500));
            still_registered = hive.open_subkey(path).is_ok();
            if !still_registered {
                break;
            }
        }
    }

    let (success, reboot_required, message) = match exit_code {
        Some(0) => (true, false, "삭제가 끝났어요.".to_string()),
        // 3010: 재부팅 필요, 1641: 재부팅이 이미 시작됨 (둘 다 성공)
        Some(3010) => (
            true,
            true,
            "삭제가 끝났어요. 재부팅이 필요해요.".to_string(),
        ),
        Some(1641) => (
            true,
            true,
            "삭제가 끝났고 재부팅이 시작됐어요.".to_string(),
        ),
        // 1605: 이미 없는 제품 (MSI) — 이미 삭제된 것으로 본다.
        Some(1605) => (
            true,
            false,
            "이미 삭제됐거나 등록되지 않은 프로그램이에요.".to_string(),
        ),
        Some(1223) => (
            false,
            false,
            "관리자 권한 승인이 취소돼 삭제를 중단했어요.".to_string(),
        ),
        Some(1602) => (false, false, "사용자가 삭제를 취소했어요.".to_string()),
        Some(1618) => (
            false,
            false,
            "다른 설치/삭제가 진행 중이라 실패했어요. 잠시 후 다시 시도해주세요.".to_string(),
        ),
        Some(code) => (
            false,
            false,
            format!("삭제가 실패했어요. (종료 코드 {code})"),
        ),
        None => (false, false, "삭제 결과를 확인하지 못했어요.".to_string()),
    };
    // NSIS가 성공 종료했는데도 키가 남아 있으면 완료로 보지 않고
    // 진행 중/미확인으로 반환한다 (자식 프로세스가 아직 지우는 중일 수 있음).
    let (success, in_progress, unconfirmed, message) =
        if success && still_registered && nsis {
            (
                false,
                true,
                true,
                "삭제가 진행 중이거나 결과를 확인하지 못했어요. \
                 잠시 후 목록을 새로고침해 확인해주세요."
                    .to_string(),
            )
        } else if success && still_registered {
            (
                success,
                false,
                true,
                format!("{message} 다만 레지스트리 항목이 아직 남아 있어요."),
            )
        } else {
            (success, false, false, message)
        };

    Ok(UninstallResult {
        success,
        exit_code,
        reboot_required,
        still_registered,
        in_progress,
        unconfirmed,
        message: format!("{note}{message}"),
    })
}

#[cfg(not(windows))]
fn uninstall_program_impl(_id: &str, _quiet: bool) -> Result<UninstallResult, String> {
    Err("프로그램 삭제는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn uninstall_program(id: String, quiet: bool) -> Result<UninstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || uninstall_program_impl(&id, quiet))
        .await
        .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// 잔여 항목 검사
// ---------------------------------------------------------------------------

/// 비교용으로 소문자화한다. '+'/'#'는 이름 구분자로 유지하고
/// (Notepad++ != Notepad, C# != C), 공백/밑줄/하이픈은 구분자 '_'로
/// 남겨 "My App"과 "MyApp"을 같은 이름으로 오인하지 않는다.
fn normalize(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_alphanumeric() || c == '+' || c == '#' {
            out.extend(c.to_lowercase());
        } else if (c.is_whitespace() || c == '_' || c == '-')
            && !out.is_empty()
            && !out.ends_with('_')
        {
            out.push('_');
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// 구분자를 모두 제거한 형태 (붙여 쓴 이름과의 경계 매칭용).
fn normalize_compact(s: &str) -> String {
    normalize(s).replace('_', "")
}

/// 이름/게시자를 토큰으로 나눈다. '+'/'#'는 토큰 안에 남긴다.
fn name_tokens_raw(s: &str) -> Vec<String> {
    s.split(|c: char| !(c.is_alphanumeric() || c == '+' || c == '#'))
        .map(normalize)
        .filter(|t| !t.is_empty())
        .collect()
}

fn alnum_count(s: &str) -> usize {
    s.chars().filter(|c| c.is_alphanumeric()).count()
}

/// 너무 흔한 이름이면 다른 프로그램 폴더와 헷갈릴 수 있어 신뢰도를 낮춘다.
fn is_generic_name(s: &str) -> bool {
    const GENERIC: [&str; 164] = [
        "addon",
        "advanced",
        "agent",
        "antivirus",
        "app",
        "application",
        "assistant",
        "audio",
        "backup",
        "basic",
        "booster",
        "box",
        "browser",
        "calendar",
        "capture",
        "care",
        "center",
        "centre",
        "chat",
        "chrome",
        "cleaner",
        "client",
        "cloud",
        "common",
        "connect",
        "console",
        "control",
        "converter",
        "core",
        "data",
        "desktop",
        "downloader",
        "drive",
        "driver",
        "drivers",
        "easy",
        "edge",
        "editor",
        "engine",
        "express",
        "extension",
        "fast",
        "file",
        "files",
        "framework",
        "free",
        "gadget",
        "game",
        "games",
        "google",
        "guard",
        "helper",
        "home",
        "hub",
        "image",
        "install",
        "installer",
        "kit",
        "launcher",
        "library",
        "link",
        "lite",
        "live",
        "mail",
        "manager",
        "max",
        "media",
        "mega",
        "messenger",
        "micro",
        "microsoft",
        "mini",
        "monitor",
        "network",
        "note",
        "notes",
        "office",
        "optimizer",
        "pack",
        "panel",
        "photo",
        "player",
        "plugin",
        "plus",
        "power",
        "premium",
        "pro",
        "professional",
        "program",
        "programs",
        "protect",
        "protection",
        "quick",
        "reader",
        "recorder",
        "remote",
        "repair",
        "restore",
        "runtime",
        "security",
        "server",
        "service",
        "services",
        "setup",
        "shared",
        "shield",
        "smart",
        "software",
        "standard",
        "storage",
        "stream",
        "streaming",
        "studio",
        "suite",
        "super",
        "sync",
        "system",
        "tool",
        "tools",
        "ultimate",
        "ultra",
        "uninstaller",
        "update",
        "updater",
        "utilities",
        "utility",
        "video",
        "viewer",
        "virtual",
        "widget",
        "windows",
        "writer",
        // 법인 접미사/흔한 조직 단어: 단독 토큰 매칭 금지
        "inc",
        "ltd",
        "llc",
        "corp",
        "corporation",
        "company",
        "co",
        "gmbh",
        "sarl",
        "bv",
        "nv",
        "pty",
        "plc",
        "srl",
        "spa",
        "ag",
        "sa",
        "oy",
        "ab",
        "holdings",
        "group",
        "technologies",
        "technology",
        "systems",
        "solutions",
        "labs",
        "the",
        "and",
        "for",
        "international",
        "global",
        "digital",
    ];
    let n = normalize(s);
    // C++/F#처럼 +/#가 붙은 짧은 이름은 그 자체로 구분되는 이름이다.
    if n.contains(['+', '#']) && alnum_count(&n) >= 1 {
        return false;
    }
    // OBS처럼 3자 이름은 정확 일치만 허용한다(name_boundary_match가 토큰
    // 정확 일치를 요구). 2자 이하만 일반명으로 본다.
    alnum_count(&n) < 3 || GENERIC.contains(&n.trim_matches(|c| c == '+' || c == '#'))
}

fn downgrade(confidence: &str) -> &'static str {
    match confidence {
        "high" => "medium",
        _ => "low",
    }
}

/// 시스템 폴더 경로를 알려진 폴더 API로 얻는다.
/// TEMP/TMP는 GetTempPathW, OneDrive류만 사용자 설정이라 환경변수를
/// 쓰되 절대 로컬 경로일 때만 인정한다. 그 외 환경변수 폴백은 없다.
fn env_path(var: &str) -> Option<PathBuf> {
    match var.to_lowercase().as_str() {
        "temp" | "tmp" => {
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStringExt;
                #[link(name = "kernel32")]
                extern "system" {
                    fn GetTempPathW(buffer_length: u32, buffer: *mut u16) -> u32;
                }
                let mut buffer = vec![0u16; 32768];
                let len = unsafe {
                    GetTempPathW(buffer.len() as u32, buffer.as_mut_ptr())
                } as usize;
                if len == 0 || len >= buffer.len() {
                    return None;
                }
                buffer.truncate(len);
                let path = PathBuf::from(std::ffi::OsString::from_wide(&buffer));
                if is_absolute_windows_path(&path) && !is_unc_path(&path) {
                    Some(path)
                } else {
                    None
                }
            }
            #[cfg(not(windows))]
            {
                Some(std::env::temp_dir())
            }
        }
        "onedrive" | "onedriveconsumer" | "onedrivecommercial" => {
            let path = PathBuf::from(std::env::var_os(var)?);
            if is_absolute_windows_path(&path)
                && !is_unc_path(&path)
                && !is_device_path(&path)
            {
                Some(path)
            } else {
                None
            }
        }
        _ => known_folder_for_env(var),
    }
}

/// 폴더 크기를 KB로 잰다. 링크(심볼릭/정션)는 따라가지 않아 순환을 막고,
/// 네트워크 경로는 재지 않는다. 항목 상한에 닿으면 그때까지의 부분합을
/// 반환한다(실제보다 작을 수 있음).
fn dir_size_kb(path: &Path) -> Option<u64> {
    if is_unc_path(path) || path_is_remote_drive(path) {
        return None;
    }
    let mut total: u64 = 0;
    let mut count: usize = 0;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            count += 1;
            if count > 20_000 {
                return Some(total / 1024);
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Some(total / 1024)
}

fn leftover_size_kb(path: &Path) -> Option<u64> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return Some(0);
    }
    if meta.is_dir() {
        dir_size_kb(path)
    } else {
        Some(meta.len() / 1024)
    }
}

fn confidence_rank(confidence: &str) -> u8 {
    match confidence {
        "high" => 3,
        "medium" => 2,
        _ => 1,
    }
}

thread_local! {
    /// 검사 카테고리별 실패/상한 경고. 카테고리 스레드 안에서 모으고
    /// scan_leftovers_impl이 회수해 scan-warning 항목으로 표시한다.
    /// 빈 결과와 검사 실패를 구분하기 위한 것이다.
    static SCAN_WARNINGS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn note_scan_warning(message: impl Into<String>) {
    let message = message.into();
    SCAN_WARNINGS.with(|warnings| {
        let mut warnings = warnings.borrow_mut();
        if !warnings.contains(&message) && warnings.len() < 20 {
            warnings.push(message);
        }
    });
}

fn take_scan_warnings() -> Vec<String> {
    SCAN_WARNINGS.with(|warnings| std::mem::take(&mut *warnings.borrow_mut()))
}

/// 카테고리당 잔여 항목 상한. 넘으면 조용히 자르지 않고 경고를 남긴다.
const SCAN_CATEGORY_CAP: usize = 500;

fn push_leftover(
    list: &mut Vec<Leftover>,
    seen: &mut HashMap<String, usize>,
    item: Leftover,
) {
    let key = format!("{}|{}", item.kind, item.path.to_lowercase());
    if let Some(&index) = seen.get(&key) {
        // 병합 시 같은 항목은 높은 신뢰도 쪽을 유지한다.
        if confidence_rank(&item.confidence)
            > confidence_rank(&list[index].confidence)
        {
            list[index] = item;
        }
        return;
    }
    if list.len() >= SCAN_CATEGORY_CAP {
        note_scan_warning(format!(
            "검사 항목이 카테고리 상한({SCAN_CATEGORY_CAP}개)을 넘어 일부를 표시하지 않았어요."
        ));
        return;
    }
    seen.insert(key, list.len());
    list.push(item);
}

/// 레지스트리 값 이름을 경로 문자열에 넣을 때 쓰는 인코딩.
/// 형식: "HKCU|<키 경로>::<인코딩된 값 이름>"
/// 인코딩은 '%' ':' '|' '\\' '/'와 제어문자를 %XX(대문자 hex, UTF-8 바이트)로
/// 바꾸고 나머지는 그대로 둔다. 따라서 인코딩 결과에는 "::"가 절대 나타나지
/// 않으며, 삭제 쪽은 첫 "::" 뒤 전체를 percent-decode 하면 원래 값 이름이 된다.
/// (envpath의 마지막 구간도 같은 인코딩을 쓴다: "HKCU|Environment::Path::<구간>")
fn encode_reg_value_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if matches!(c, '%' | ':' | '|' | '\\' | '/') || c.is_control() {
            out.push_str(&format!("%{:02X}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// 공유/루트 폴더라 설치 폴더로 취급하면 안 되는 경로들.
fn shared_parent_paths() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: Option<PathBuf>| {
        if let Some(p) = p {
            out.push(p);
        }
    };
    for var in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "USERPROFILE",
        "PUBLIC",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
    ] {
        add(env_path(var));
    }
    if let Some(profile) = env_path("USERPROFILE") {
        for sub in [
            "Desktop",
            "Documents",
            "Downloads",
            "Pictures",
            "Music",
            "Videos",
            "AppData",
            r"AppData\Local",
            r"AppData\Roaming",
            r"AppData\LocalLow",
        ] {
            out.push(profile.join(sub));
        }
        if let Some(parent) = profile.parent() {
            out.push(parent.to_path_buf()); // C:\Users
        }
    }
    if let Some(public) = env_path("PUBLIC") {
        for sub in ["Desktop", "Documents", "Downloads"] {
            out.push(public.join(sub));
        }
    }
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Some(p) = env_path(var) {
            out.push(p.join("Common Files"));
        }
    }
    if let Some(pd) = env_path("ProgramData") {
        out.push(pd.join("Microsoft"));
    }
    for var in ["LOCALAPPDATA", "APPDATA"] {
        if let Some(p) = env_path(var) {
            out.push(p.join("Microsoft"));
            out.push(p.join("Programs"));
        }
    }
    let root = windows_root();
    out.push(root.join("System32"));
    out.push(root.join("SysWOW64"));
    out.push(root);
    out
}

/// 설치 위치 문자열을 경로 매칭용으로 검증한다.
/// 절대 경로(드라이브 절대 또는 UNC)만 허용하고 상대/드라이브 상대/
/// 루트 상대/장치 경로와 공유 부모 자체, 드라이브/공유 루트는 거부한다.
/// UNC 설치 경로는 매칭 전용이며 삭제 후보 폴더로는 쓰지 않는다.
fn install_location_for_matching(raw: &str) -> Option<PathBuf> {
    let cleaned = raw.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }
    let expanded = expand_env(cleaned);
    if expanded.contains('%') {
        return None; // 펼치지 못한 변수가 남으면 확인할 수 없음
    }
    let path = PathBuf::from(&expanded);
    if is_device_path(&path) || !is_absolute_windows_path(&path) {
        return None;
    }
    let norm = normalize_path_for_compare(&path);
    // 드라이브 루트(c:\)나 UNC 공유 루트(\\서버\공유)는 설치 폴더가 아니다.
    let components: Vec<&str> = norm.split('\\').filter(|c| !c.is_empty()).collect();
    if is_unc_path(&path) {
        if components.len() < 3 {
            return None;
        }
    } else if components.len() < 2 {
        return None;
    }
    // 공유 부모 자체는 거부한다 (canonicalize 비교 포함).
    for shared in shared_parent_paths() {
        if paths_equal_for_compare(&path, &shared) {
            return None;
        }
    }
    // 정규화된 경로로 돌려준다 (./.. 해소).
    Some(PathBuf::from(norm))
}

/// 삭제 후보/프로세스 종료 대상으로 쓸 수 있는 로컬 설치 폴더만 돌려준다.
/// UNC 설치 경로는 매칭 전용이라 여기서 제외한다.
fn sanitized_install_location(raw: &str) -> Option<PathBuf> {
    let path = install_location_for_matching(raw)?;
    if is_unc_path(&path) {
        return None;
    }
    Some(path)
}

fn install_dir(query: &LeftoverQuery) -> Option<PathBuf> {
    sanitized_install_location(&query.install_location)
}

/// 경로 매칭용 설치 폴더 (UNC 포함).
fn install_dir_for_matching(query: &LeftoverQuery) -> Option<PathBuf> {
    install_location_for_matching(&query.install_location)
}

/// 다른 프로그램들의 설치 위치 목록 (공유 부모 판정용, 한 번만 읽어 캐시).
/// (프로그램 id 소문자, 정규화 이름, 정규화 게시자, 설치 위치)
#[cfg(windows)]
fn other_install_locations() -> Vec<(String, String, String, PathBuf)> {
    static CACHE: std::sync::Mutex<Option<Vec<(String, String, String, PathBuf)>>> =
        std::sync::Mutex::new(None);
    {
        let guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.as_ref() {
            return cached.clone();
        }
    }
    let mut out = Vec::new();
    let mut read_failed = false;
    for (hive, root) in UNINSTALL_ROOTS {
        match read_uninstall_root_checked(hive, root) {
            Ok(programs) => {
                for program in programs {
                    if let Some(location) =
                        install_location_for_matching(&program.install_location)
                    {
                        out.push((
                            program.id.to_lowercase(),
                            normalize(&program.name),
                            normalize(&program.publisher),
                            location,
                        ));
                    }
                }
            }
            // 읽기 실패 결과를 캐시하면 공유 폴더 판정이 계속 비게 된다.
            Err(_) => read_failed = true,
        }
    }
    if !read_failed {
        let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(out.clone());
    }
    out
}

#[cfg(not(windows))]
fn other_install_locations() -> Vec<(String, String, String, PathBuf)> {
    Vec::new()
}

/// 설치 폴더가 다른 프로그램의 설치 위치를 포함하거나(같거나 상위)
/// 다른 프로그램과 공유되는지 검사한다. 그런 폴더는 통째로 지우거나
/// 그 아래 프로세스를 일괄 종료하면 안 된다.
fn install_contains_other_program(
    install: &Path,
    query: Option<&LeftoverQuery>,
) -> bool {
    let query_id = query
        .and_then(|q| q.id.as_deref())
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let query_name = query.map(|q| normalize(&q.name)).unwrap_or_default();
    let query_publisher = query
        .map(|q| normalize(&q.publisher))
        .unwrap_or_default();
    other_install_locations().iter().any(|(id, name, publisher, location)| {
        if !query_id.is_empty() && *id == query_id {
            return false;
        }
        // 같은 프로그램의 중복 등록(32/64비트 등)은 다른 프로그램이 아니다.
        if !query_name.is_empty()
            && *name == query_name
            && *publisher == query_publisher
            && paths_equal_for_compare(location, install)
        {
            return false;
        }
        path_is_within(location, install)
    })
}

/// 설치 폴더 자체를 프로그램 폴더로 볼 근거가 있는지 검사한다.
/// 폴더 이름 일치(프로그램/게시자/핵심 토큰), 제거 프로그램/아이콘
/// 경로가 폴더 안, 또는 폴더 바로 아래 실행 파일 존재 중 하나가 필요하다.
fn install_folder_has_evidence(query: &LeftoverQuery, install: &Path) -> bool {
    let folder_name = install
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let folder_norm = normalize(&folder_name);
    let name_norm = normalize(&query.name);
    let publisher_norm = normalize(&query.publisher);
    if !folder_norm.is_empty()
        && (folder_norm == name_norm
            || folder_norm == publisher_norm
            || name_boundary_match(&folder_name, &name_norm)
            || name_token_match(&folder_name, &significant_name_tokens(&query.name)))
    {
        return true;
    }
    for command in [&query.uninstall_string, &query.display_icon] {
        if !command.trim().is_empty() && command_exe_in_install(command, install) {
            return true;
        }
    }
    // 폴더 바로 아래 실행 파일이 있으면 프로그램 폴더로 본다.
    // (공유 게시자 폴더는 보통 바로 아래에 exe가 없고 하위 폴더만 있다)
    if !is_unc_path(install) {
        if let Ok(entries) = std::fs::read_dir(install) {
            for entry in entries.filter_map(|e| e.ok()).take(200) {
                let path = entry.path();
                if path.is_file()
                    && path
                        .extension()
                        .map(|e| e.to_string_lossy().eq_ignore_ascii_case("exe"))
                        .unwrap_or(false)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// 명령/경로 문자열에서 실제 대상 경로를 뽑아 정규화한다.
/// `\SystemRoot\...`, `\??\C:\...`, `System32\...`, 맨 파일명
/// (시스템 실행 파일), 환경변수 형태를 절대 경로로 바꾸고,
/// 상대/드라이브 상대/펼치지 못한 변수는 None(확인 불가)으로 둔다.
fn normalize_command_target_path(raw: &str) -> Option<PathBuf> {
    let cleaned = raw.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }
    let cleaned = cleaned
        .strip_prefix(r"\??\")
        .or_else(|| cleaned.strip_prefix(r"\\?\"))
        .unwrap_or(cleaned);
    let expanded = expand_env(cleaned);
    if expanded.contains('%') {
        return None;
    }
    let lower = expanded.to_lowercase().replace('/', "\\");
    if let Some(rest) = lower
        .strip_prefix(r"\systemroot\")
        .or_else(|| lower.strip_prefix(r"systemroot\"))
    {
        // 비교 전용 경로라 소문자 나머지를 그대로 붙인다.
        return Some(windows_root().join(rest));
    }
    if lower == r"\systemroot" || lower == "systemroot" {
        return Some(windows_root());
    }
    if let Some(rest) = lower
        .strip_prefix(r"system32\")
        .or_else(|| lower.strip_prefix(r"syswow64\"))
    {
        let base = if lower.starts_with("syswow64") {
            windows_root().join("SysWOW64")
        } else {
            system_dir()
        };
        return Some(base.join(rest));
    }
    if let Some(rest) = lower.strip_prefix(r"\windows\") {
        // 루트 상대 \Windows\...는 시스템 드라이브의 Windows로 본다.
        return Some(windows_root().join(rest));
    }
    let path = PathBuf::from(&expanded);
    if is_absolute_windows_path(&path) && !is_device_path(&path) {
        return Some(PathBuf::from(normalize_path_for_compare(&path)));
    }
    // 구분자 없는 맨 파일명은 시스템 실행 파일로 본다 (svchost.exe 등).
    if !expanded.contains('\\') && !expanded.contains('/') {
        if expanded.to_lowercase().ends_with(".exe")
            || expanded.to_lowercase().ends_with(".dll")
        {
            return Some(system_dir().join(&expanded));
        }
    }
    None
}

/// 명령 문자열에서 실제 실행 대상 경로를 뽑는다.
/// rundll32/regsvr32처럼 호스트가 DLL을 여는 경우 첫 경로 인자가 대상이다.
/// 인자에 설치 경로가 언급만 된 경우는 대상이 아니다.
fn command_target_path(data: &str) -> Option<PathBuf> {
    let cleaned = data.trim();
    if cleaned.is_empty() {
        return None;
    }
    let (exe, args) = parse_command(cleaned);
    let exe_name = Path::new(exe.trim().trim_matches('"'))
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    // 경로 인자 하나를 대상 경로로 바꾼다. 따옴표/쉼표 꼬리를 정리한다.
    let arg_target = |arg: &str| -> Option<PathBuf> {
        let candidate = arg
            .trim()
            .trim_matches('"')
            .split(',')
            .next()
            .unwrap_or(arg)
            .trim()
            .trim_matches('"');
        if candidate.is_empty() {
            return None;
        }
        normalize_command_target_path(candidate).or_else(|| {
            // 확장자가 있는 상대/맨 파일명은 설치 폴더 대조가 불가능하므로
            // 확인 불가로 둔다. 경로 구분자가 있는 값만 절대화 시도한다.
            if candidate.contains('\\') || candidate.contains('/') {
                let expanded = expand_env(candidate);
                let path = PathBuf::from(&expanded);
                if is_absolute_windows_path(&path) && !expanded.contains('%') {
                    return Some(PathBuf::from(normalize_path_for_compare(&path)));
                }
            }
            None
        })
    };
    // 공백 포함 DLL 경로: 원본 문자열에서 .dll 경계까지를 후보로 본다.
    let dll_target_from_raw = |raw: &str| -> Option<PathBuf> {
        let lower = raw.to_lowercase();
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(".dll") {
            let dll_end = search_from + rel + 4;
            // 소문자 변환으로 바이트 길이가 달라진 문자가 있으면
            // 원본 슬라이싱이 깨질 수 있어 경계를 확인한다.
            if !raw.is_char_boundary(dll_end) {
                search_from = dll_end;
                continue;
            }
            let boundary_ok = raw[dll_end..]
                .chars()
                .next()
                .map(|c| c == ',' || c.is_whitespace() || c == '"')
                .unwrap_or(true);
            if boundary_ok {
                // 실행 파일 토큰 뒤부터 DLL 끝까지가 경로 후보이다.
                // 플래그(/s 등)와 따옴표를 앞에서 걷어낸다.
                let head = &raw[..dll_end];
                let mut candidate = head.trim().trim_start_matches('"');
                // 첫 공백 앞이 호스트 실행 파일이면 그 뒤만 남긴다.
                if let Some((first, rest)) = candidate.split_once(char::is_whitespace) {
                    let first_lower = first.trim_matches('"').to_lowercase();
                    if first_lower.ends_with(".exe")
                        || first_lower.ends_with("rundll32")
                        || first_lower.ends_with("regsvr32")
                    {
                        candidate = rest.trim().trim_start_matches('"');
                    }
                }
                for flag in ["/s ", "-s ", "/u ", "/i ", "/n "] {
                    if candidate.to_lowercase().starts_with(flag) {
                        candidate = candidate[flag.len()..].trim().trim_start_matches('"');
                    }
                }
                if let Some(target) = arg_target(candidate) {
                    return Some(target);
                }
            }
            search_from = dll_end;
        }
        None
    };

    match exe_name.as_str() {
        "rundll32.exe" | "regsvr32.exe" | "rundll32" | "regsvr32" => {
            if let Some(target) = dll_target_from_raw(cleaned) {
                return Some(target);
            }
            for arg in &args {
                if arg.starts_with('/') || arg.starts_with('-') {
                    continue;
                }
                if let Some(target) = arg_target(arg) {
                    return Some(target);
                }
            }
            None
        }
        // 스크립트 호스트: 첫 스크립트 파일 인자가 대상이다.
        "wscript.exe" | "cscript.exe" | "wscript" | "cscript" => {
            for arg in &args {
                if arg.starts_with('/') || arg.starts_with('-') {
                    continue;
                }
                let lower = arg.to_lowercase();
                if [".vbs", ".js", ".jse", ".wsf", ".wsh"]
                    .iter()
                    .any(|ext| lower.trim_matches('"').ends_with(ext))
                {
                    return arg_target(arg);
                }
            }
            None
        }
        // PowerShell: -File/-f 뒤 경로만 대상이다. -Command 문자열 속
        // 언급은 근거로 쓰지 않는다.
        "powershell.exe" | "pwsh.exe" | "powershell" | "pwsh" => {
            let mut i = 0;
            while i < args.len() {
                let lower = args[i].to_lowercase();
                if matches!(lower.as_str(), "-file" | "-f" | "/file") {
                    return args.get(i + 1).and_then(|arg| arg_target(arg));
                }
                if let Some(rest) = lower.strip_prefix("-file=") {
                    let _ = rest;
                    return arg_target(&args[i][args[i].find('=').unwrap_or(0) + 1..]);
                }
                if matches!(lower.as_str(), "-command" | "-c" | "-encodedcommand" | "-e") {
                    return None;
                }
                i += 1;
            }
            None
        }
        // cmd /c <명령>: 안쪽 명령을 재귀 파싱한다.
        "cmd.exe" | "cmd" => {
            let mut i = 0;
            while i < args.len() {
                let lower = args[i].to_lowercase();
                if matches!(lower.as_str(), "/c" | "/k") {
                    let inner: Vec<String> = args[i + 1..]
                        .iter()
                        .map(|arg| quote_windows_arg(arg))
                        .collect();
                    if inner.is_empty() {
                        return None;
                    }
                    return command_target_path(&inner.join(" "));
                }
                i += 1;
            }
            None
        }
        // Java: -jar 뒤 경로가 대상이다.
        "java.exe" | "javaw.exe" | "java" | "javaw" => {
            let mut i = 0;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case("-jar") {
                    return args.get(i + 1).and_then(|arg| arg_target(arg));
                }
                i += 1;
            }
            None
        }
        // dllhost: /Processid:{GUID}만으로는 경로를 알 수 없다.
        // DLL 경로 인자가 직접 있을 때만 대상이다.
        "dllhost.exe" | "dllhost" => dll_target_from_raw(cleaned),
        // msiexec: 패키지 파일 경로 인자가 있을 때만 대상이다(GUID 제외).
        "msiexec.exe" | "msiexec" => {
            for arg in &args {
                let lower = arg.to_lowercase();
                let candidate = ["/i", "/x", "/package", "-i", "-x"]
                    .iter()
                    .find_map(|prefix| {
                        lower.strip_prefix(prefix).and_then(|rest| {
                            if rest.is_empty() {
                                None
                            } else {
                                Some(arg[prefix.len()..].trim_start_matches('='))
                            }
                        })
                    })
                    .unwrap_or(arg.as_str());
                if candidate.to_lowercase().trim_matches('"').ends_with(".msi")
                    || candidate.to_lowercase().trim_matches('"').ends_with(".msp")
                {
                    return arg_target(candidate);
                }
            }
            None
        }
        _ => normalize_command_target_path(exe.trim().trim_matches('"')),
    }
}
/// 경로 값(명령이 아닌 파일/폴더 경로)에서 대상 경로를 뽑는다.
fn data_target_path(data: &str) -> Option<PathBuf> {
    let cleaned = data.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }
    // "C:\App\app.exe,0" 아이콘 인덱스 꼬리 제거
    let without_index = match cleaned.rsplit_once(',') {
        Some((head, tail)) if tail.trim().parse::<i32>().is_ok() => head.trim(),
        _ => cleaned,
    };
    if let Some(target) = normalize_command_target_path(without_index) {
        return Some(target);
    }
    // 공백 포함 명령 형태면 실행 파일만 본다.
    if without_index.contains(char::is_whitespace) {
        return command_target_path(without_index);
    }
    None
}

/// 명령의 실행 대상이 설치 폴더 안인지 본다.
fn command_exe_in_install(data: &str, install: &Path) -> bool {
    command_target_path(data)
        .map(|target| path_is_within(&target, install))
        .unwrap_or(false)
}

/// 대상 경로를 읽을 수 있는데 설치 폴더 밖인지 검사한다.
/// 약한 근거(이름/게시자/토큰만) 후보를 제외할 때 쓴다.
/// 대상을 못 읽거나 설치 폴더를 모르면 false (low 표시 전용).
fn target_readable_outside_install(
    target: Option<&Path>,
    install: Option<&Path>,
) -> bool {
    match (target, install) {
        (Some(target), Some(install)) => !path_is_within(target, install),
        _ => false,
    }
}

/// 후보 이름 안에 프로그램명이 구분자 경계로 들어 있는지 본다.
/// "Photocraft.Document"는 매칭, "AccountsControl"은 매칭 아님.
/// 여러 단어 이름은 연속 단어열이 이어 붙어 전체 이름과 같을 때도 매칭한다
/// (예: "MSI Afterburner Service" 안의 "MSI Afterburner").
/// 3자 이름(OBS)은 토큰 정확 일치일 때만 매칭한다.
fn name_boundary_match(candidate: &str, norm: &str) -> bool {
    // C++/F# 같은 짧은 이름은 토큰 정확 일치일 때만 매칭한다.
    let short_symbol_name = norm.contains(['+', '#']) && alnum_count(norm) >= 1;
    if alnum_count(norm) < 3 && !short_symbol_name {
        return false;
    }
    if normalize(candidate) == norm {
        return true;
    }
    let tokens = name_tokens_raw(candidate);
    if tokens.iter().any(|token| token == norm) {
        return true;
    }
    if short_symbol_name {
        return false;
    }
    // 연속 토큰을 이어 붙인 값이 전체 이름과 같은지 (다단어 이름).
    // "MSIAfterburner"처럼 붙여 쓴 후보도 "MSI Afterburner"와 맞춘다.
    let compact_norm = norm.replace('_', "");
    for start in 0..tokens.len() {
        let mut joined = String::new();
        for token in &tokens[start..] {
            joined.push_str(token);
            if joined.len() > compact_norm.len() {
                break;
            }
            if joined == compact_norm {
                return true;
            }
        }
    }
    false
}

/// 프로그램 이름만으로 본 신뢰도. 이름만으로는 약한 근거라 low까지만
/// 올린다(프론트 기본 제외). 게시자 폴더 아래처럼 추가 근거가 있는
/// 호출 쪽에서만 medium으로 올린다.
fn name_match_confidence(
    candidate: &str,
    name_norm: &str,
    name_generic: bool,
) -> Option<&'static str> {
    let cand = normalize(candidate);
    if cand.is_empty() || name_norm.is_empty() {
        return None;
    }
    // HP/LG처럼 짧은 이름과 일반명도 전체가 정확히 같으면 low로 올린다
    // (표시 전용, 기본 제외). 부분 일치로는 올리지 않는다.
    if cand == name_norm {
        return Some("low");
    }
    if alnum_count(name_norm) < 3 && !name_norm.contains(['+', '#']) {
        return None;
    }
    if name_generic {
        return None;
    }
    if name_boundary_match(candidate, name_norm) {
        return Some("low");
    }
    None
}

/// 후보 이름이 프로그램명/게시자와 일치하면 신뢰도를 반환한다.
/// 게시자만 일치하면 low, 일반명은 매칭에서 제외한다.
fn match_confidence(
    candidate: &str,
    name_norm: &str,
    publisher_norm: &str,
    name_generic: bool,
    publisher_generic: bool,
) -> Option<&'static str> {
    if let Some(conf) = name_match_confidence(candidate, name_norm, name_generic) {
        return Some(conf);
    }
    let cand = normalize(candidate);
    if alnum_count(publisher_norm) == 2 && cand == publisher_norm {
        return Some("low");
    }
    if !publisher_generic
        && !publisher_norm.is_empty()
        && (cand == publisher_norm || name_boundary_match(candidate, publisher_norm))
    {
        return Some("low");
    }
    None
}

/// 버전이 붙은 표시 이름("MSI Afterburner 4.6.6")에서도 핵심 단어만 뽑는다.
/// 흔한 단어/법인 접미사와 짧은 단어는 제외해 무관한 항목을 지우지 않는다.
fn significant_name_tokens(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for norm in name_tokens_raw(raw) {
        if alnum_count(&norm) >= 5
            && !norm.chars().all(|c| c.is_ascii_digit())
            && !is_generic_name(&norm)
            && !out.contains(&norm)
        {
            out.push(norm);
        }
    }
    out
}

/// 후보 이름에 핵심 단어가 몇 개(서로 다른 토큰) 들어 있는지 센다.
fn name_token_match_count(candidate: &str, tokens: &[String]) -> usize {
    if tokens.is_empty() {
        return 0;
    }
    let cand_tokens = name_tokens_raw(candidate);
    tokens
        .iter()
        .filter(|t| cand_tokens.contains(t))
        .count()
}

/// 후보 이름의 단어 중 하나가 핵심 단어와 정확히 일치하는지 본다.
fn name_token_match(candidate: &str, tokens: &[String]) -> bool {
    name_token_match_count(candidate, tokens) > 0
}

/// 토큰 매칭 신뢰도: 토큰만으로는 약한 근거라 low까지만 올린다.
/// 서로 다른 핵심 토큰 2개 이상에 추가 근거(게시자 부모 등)까지
/// 있을 때만 medium이다.
fn token_match_confidence(
    candidate: &str,
    tokens: &[String],
    extra_evidence: bool,
) -> Option<&'static str> {
    match name_token_match_count(candidate, tokens) {
        0 => None,
        count if count >= 2 && extra_evidence => Some("medium"),
        _ => Some("low"),
    }
}

/// 게시자 폴더 아래 프로그램 이름 정확 일치처럼 이름+게시자 근거가
/// 겹칠 때만 medium으로 올리는 헬퍼.
fn name_match_with_publisher_context(
    candidate: &str,
    name_norm: &str,
    name_generic: bool,
    publisher_context: bool,
) -> Option<&'static str> {
    let conf = name_match_confidence(candidate, name_norm, name_generic)?;
    if publisher_context
        && !name_norm.is_empty()
        && normalize(candidate) == name_norm
    {
        Some("medium")
    } else {
        Some(conf)
    }
}

/// 두 신뢰도 중 높은 쪽.
fn higher_confidence(
    a: Option<&'static str>,
    b: Option<&'static str>,
) -> Option<&'static str> {
    match (a, b) {
        (Some(x), Some(y)) => {
            if confidence_rank(x) >= confidence_rank(y) {
                Some(x)
            } else {
                Some(y)
            }
        }
        (Some(x), None) => Some(x),
        (None, other) => other,
    }
}

/// 게시자 이름의 단어들 (MSI처럼 짧은 게시자도 부모 폴더 판단에만 쓴다).
/// 법인 접미사(Inc/Ltd/Co 등)와 일반 단어는 단독 매칭에서 제외한다.
fn publisher_tokens(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for norm in name_tokens_raw(raw) {
        if alnum_count(&norm) >= 3 && !is_generic_name(&norm) && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

/// 후보가 게시자 이름/토큰과 일치하는지 (부모 폴더 판단용).
fn publisher_match(candidate: &str, publisher_norm: &str, pub_tokens: &[String]) -> bool {
    (!publisher_norm.is_empty()
        && (normalize(candidate) == publisher_norm
            || normalize_compact(candidate) == publisher_norm.replace('_', "")))
        || name_token_match(candidate, pub_tokens)
}

/// 설치 폴더 + AppData/ProgramData 폴더 검사.
fn scan_folders(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashMap::new();
    let name_generic = is_generic_name(&query.name);
    let publisher_generic = is_generic_name(&query.publisher);
    let name_norm = normalize(&query.name);
    let publisher_norm = normalize(&query.publisher);
    let pub_tokens = publisher_tokens(&query.publisher);
    let name_tokens = significant_name_tokens(&query.name);
    // 이름/게시자를 경로 조각으로 쓸 때는 단일 조각 검증을 통과한 것만 결합한다.
    let name_component = query.name.trim();
    let publisher_component = query.publisher.trim();
    let name_ok = validate_single_path_component(name_component).is_ok();
    let publisher_ok = validate_single_path_component(publisher_component).is_ok();

    // 1) 설치 폴더가 남아 있는지 (공유 부모/루트/UNC는 삭제 후보 아님)
    if let Some(path) = install_dir(query) {
        // 다른 프로그램 설치 위치를 포함하는 폴더는 통째 삭제 후보에서 제외.
        if path.is_dir() && !install_contains_other_program(&path, Some(query)) {
            let folder_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let folder_norm = normalize(&folder_name);
            let has_evidence = install_folder_has_evidence(query, &path);
            let mut confidence = if folder_norm == name_norm
                && !name_norm.is_empty()
                && has_evidence
            {
                "high"
            } else if folder_norm == publisher_norm && !publisher_norm.is_empty() {
                // 게시자 폴더 자체일 수 있어 다른 제품과 공유될 수 있다.
                "low"
            } else if has_evidence {
                // 이름은 달라도 실행 파일/제거 프로그램 근거가 있다.
                "medium"
            } else {
                // 이름 일치도 실행 파일 근거도 없으면 low 표시 전용.
                "low"
            };
            if name_generic && publisher_generic {
                confidence = downgrade(confidence);
            }
            push_leftover(
                &mut out,
                &mut seen,
                Leftover {
                    kind: "folder".into(),
                    label: folder_name,
                    size_kb: leftover_size_kb(&path),
                    path: path.to_string_lossy().to_string(),
                    confidence: confidence.into(),
                    reason: "설치 폴더가 그대로 남아 있어요".into(),
                    ..Default::default()
                },
            );
        }
    }

    // 2) AppData Local/Roaming/LocalLow, ProgramData 아래 이름 폴더
    let mut bases: Vec<(PathBuf, &str)> = [
        (env_path("LOCALAPPDATA"), "AppData Local"),
        (env_path("APPDATA"), "AppData Roaming"),
        (env_path("ProgramData"), "ProgramData"),
    ]
    .into_iter()
    .filter_map(|(p, label)| p.map(|p| (p, label)))
    .collect();
    if let Some(profile) = env_path("USERPROFILE") {
        bases.push((profile.join(r"AppData\LocalLow"), "AppData LocalLow"));
    }

    for (base, base_label) in &bases {
        // 정확한 이름/게시자\이름 경로 (게시자 폴더 자체는 후보로 올리지 않음)
        let mut candidates: Vec<(PathBuf, &str, String)> = Vec::new();
        if name_ok {
            candidates.push((
                base.join(name_component),
                if name_generic { "low" } else { "medium" },
                format!("{base_label}에 프로그램 이름과 같은 폴더가 있어요"),
            ));
        }
        if publisher_ok && name_ok {
            candidates.push((
                base.join(publisher_component).join(name_component),
                if name_generic || publisher_generic {
                    "low"
                } else {
                    "medium"
                },
                format!(r"{base_label}에 게시자\프로그램 폴더가 있어요"),
            ));
        }
        for (path, confidence, reason) in candidates {
            if path.is_dir() {
                push_leftover(
                    &mut out,
                    &mut seen,
                    Leftover {
                        kind: "folder".into(),
                        label: path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default(),
                        size_kb: leftover_size_kb(&path),
                        path: path.to_string_lossy().to_string(),
                        confidence: confidence.into(),
                        reason,
                    ..Default::default()
                },
                );
            }
        }
        // 한 단계 아래 폴더 중 이름이 정규화 기준으로 같은 것 (공백/기호 차이 흡수).
        // 게시자 폴더 자체는 올리지 않고 그 아래 프로그램 폴더만 본다.
        if let Ok(entries) = std::fs::read_dir(base) {
            for entry in entries.filter_map(|e| e.ok()) {
                let entry_name = entry.file_name().to_string_lossy().to_string();
                let entry_norm = normalize(&entry_name);
                if entry_norm.is_empty() || !entry.path().is_dir() {
                    continue;
                }
                if !name_norm.is_empty()
                    && (entry_norm == name_norm
                        || name_boundary_match(&entry_name, &name_norm))
                {
                    push_leftover(
                        &mut out,
                        &mut seen,
                        Leftover {
                            kind: "folder".into(),
                            label: entry_name,
                            size_kb: leftover_size_kb(&entry.path()),
                            path: entry.path().to_string_lossy().to_string(),
                            confidence: if name_generic || entry_norm != name_norm {
                                "low"
                            } else {
                                "medium"
                            }
                            .into(),
                            reason: format!("{base_label} 폴더 이름이 일치해요"),
                    ..Default::default()
                },
                    );
                    continue;
                }
                if publisher_match(&entry_name, &publisher_norm, &pub_tokens) {
                    // 게시자 폴더 아래 프로그램 폴더 (토큰+게시자 근거면 medium)
                    if let Ok(children) = std::fs::read_dir(entry.path()) {
                        for child in children.filter_map(|e| e.ok()) {
                            if !child.path().is_dir() {
                                continue;
                            }
                            let child_name =
                                child.file_name().to_string_lossy().to_string();
                            let conf = higher_confidence(
                                name_match_with_publisher_context(
                                    &child_name,
                                    &name_norm,
                                    name_generic,
                                    true,
                                ),
                                token_match_confidence(&child_name, &name_tokens, true),
                            );
                            if let Some(conf) = conf {
                                push_leftover(
                                    &mut out,
                                    &mut seen,
                                    Leftover {
                                        kind: "folder".into(),
                                        label: child_name,
                                        size_kb: leftover_size_kb(&child.path()),
                                        path: child.path().to_string_lossy().to_string(),
                                        confidence: conf.into(),
                                        reason: format!(
                                            "{base_label} 게시자 폴더 아래 프로그램 폴더가 있어요"
                                        ),
                    ..Default::default()
                },
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    out
}


/// User Shell Folders에서 실제 바탕화면/문서/다운로드 경로를 읽는다 (OneDrive 이동 포함).
#[cfg(windows)]
fn user_shell_folders() -> Vec<(String, PathBuf)> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let mut out = Vec::new();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
    ) {
        for (value, label) in [
            ("Desktop", "바탕화면"),
            ("Personal", "문서"),
            ("{374DE290-123F-4565-9164-39C4925E467B}", "다운로드"),
        ] {
            if let Ok(raw) = key.get_value::<String, _>(value) {
                let path = PathBuf::from(expand_env(raw.trim()));
                if path.is_dir() {
                    out.push((label.to_string(), path));
                }
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn user_shell_folders() -> Vec<(String, PathBuf)> {
    Vec::new()
}

/// .lnk 파일의 LinkInfo에서 대상 경로만 파싱한다.
/// 작업 폴더/아이콘 경로/인자/설명 문자열은 대상 근거로 쓰지 않는다.
/// 파싱할 수 없으면 None(확인 불가).
fn shortcut_linkinfo_target(lnk_path: &Path) -> Option<PathBuf> {
    let bytes = std::fs::read(lnk_path).ok()?;
    let bytes = &bytes[..bytes.len().min(1024 * 1024)];
    let u32_at = |offset: usize| -> Option<u32> {
        bytes
            .get(offset..offset + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let u16_at = |offset: usize| -> Option<u16> {
        bytes
            .get(offset..offset + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    // Shell Link Header: 76바이트, LinkFlags는 오프셋 20.
    if bytes.len() < 76 {
        return None;
    }
    let link_flags = u32_at(20)?;
    const HAS_LINK_TARGET_ID_LIST: u32 = 0x0000_0001;
    const HAS_LINK_INFO: u32 = 0x0000_0002;
    if link_flags & HAS_LINK_INFO == 0 {
        return None;
    }
    let mut offset = 76usize;
    if link_flags & HAS_LINK_TARGET_ID_LIST != 0 {
        let id_list_size = u16_at(offset)? as usize;
        offset += 2 + id_list_size;
    }
    // LinkInfo 구조
    let link_info_start = offset;
    let link_info_size = u32_at(offset)? as usize;
    let link_info_header_size = u32_at(offset + 4)? as usize;
    if link_info_size < 28 || link_info_header_size < 28 {
        return None;
    }
    let link_info_end = link_info_start
        .checked_add(link_info_size)?
        .min(bytes.len());
    let link_info_flags = u32_at(offset + 8)?;
    const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 0x0000_0001;
    const COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX: u32 = 0x0000_0002;
    let local_base_path_offset = u32_at(offset + 16)? as usize;
    let common_network_offset = u32_at(offset + 20)? as usize;
    let common_path_suffix_offset = u32_at(offset + 24)? as usize;
    let (local_base_path_unicode_offset, common_path_suffix_unicode_offset) =
        if link_info_header_size >= 36 {
            (
                u32_at(offset + 28).unwrap_or(0) as usize,
                u32_at(offset + 32).unwrap_or(0) as usize,
            )
        } else {
            (0, 0)
        };

    let ansi_string_at = |relative: usize| -> Option<String> {
        if relative == 0 {
            return None;
        }
        let start = link_info_start.checked_add(relative)?;
        if start >= link_info_end {
            return None;
        }
        let slice = &bytes[start..link_info_end];
        let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
        if end == 0 {
            return None;
        }
        Some(decode_console_output(&slice[..end]))
    };
    let unicode_string_at = |relative: usize| -> Option<String> {
        if relative == 0 {
            return None;
        }
        let start = link_info_start.checked_add(relative)?;
        if start >= link_info_end {
            return None;
        }
        let mut units: Vec<u16> = Vec::new();
        let mut pos = start;
        while pos + 1 < link_info_end {
            let unit = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            if unit == 0 {
                break;
            }
            units.push(unit);
            pos += 2;
        }
        if units.is_empty() {
            None
        } else {
            Some(String::from_utf16_lossy(&units))
        }
    };
    let join_suffix = |base: String, suffix: Option<String>| -> String {
        match suffix {
            Some(suffix) if !suffix.trim().is_empty() => {
                let suffix = suffix.trim().trim_start_matches('\\');
                if base.to_lowercase().ends_with(&suffix.to_lowercase()) {
                    base
                } else if base.ends_with('\\') {
                    format!("{base}{suffix}")
                } else {
                    format!("{base}\\{suffix}")
                }
            }
            _ => base,
        }
    };

    // 로컬 대상: LocalBasePath(+CommonPathSuffix)
    if link_info_flags & VOLUME_ID_AND_LOCAL_BASE_PATH != 0 {
        let base = unicode_string_at(local_base_path_unicode_offset)
            .or_else(|| ansi_string_at(local_base_path_offset));
        if let Some(base) = base {
            let suffix = unicode_string_at(common_path_suffix_unicode_offset)
                .or_else(|| ansi_string_at(common_path_suffix_offset));
            let target = join_suffix(base, suffix);
            return normalize_command_target_path(&target)
                .or_else(|| {
                    let path = PathBuf::from(expand_env(target.trim()));
                    if is_absolute_windows_path(&path) {
                        Some(path)
                    } else {
                        None
                    }
                });
        }
    }
    // 네트워크 대상: CommonNetworkRelativeLink의 NetName(+suffix)
    if link_info_flags & COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX != 0
        && common_network_offset != 0
    {
        let network_start = link_info_start.checked_add(common_network_offset)?;
        if network_start + 20 <= link_info_end {
            let network_size = u32_at(network_start)? as usize;
            let net_name_offset = u32_at(network_start + 8)? as usize;
            let net_name_unicode_offset = if network_size >= 28 {
                u32_at(network_start + 20).unwrap_or(0) as usize
            } else {
                0
            };
            let net_name = if net_name_unicode_offset != 0 {
                let start = network_start.checked_add(net_name_unicode_offset)?;
                let mut units: Vec<u16> = Vec::new();
                let mut pos = start;
                while pos + 1 < link_info_end {
                    let unit = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
                    if unit == 0 {
                        break;
                    }
                    units.push(unit);
                    pos += 2;
                }
                if units.is_empty() {
                    None
                } else {
                    Some(String::from_utf16_lossy(&units))
                }
            } else if net_name_offset != 0 {
                let start = network_start.checked_add(net_name_offset)?;
                if start < link_info_end {
                    let slice = &bytes[start..link_info_end];
                    let end =
                        slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
                    if end == 0 {
                        None
                    } else {
                        Some(decode_console_output(&slice[..end]))
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(net_name) = net_name {
                let suffix = unicode_string_at(common_path_suffix_unicode_offset)
                    .or_else(|| ansi_string_at(common_path_suffix_offset));
                let target = join_suffix(net_name, suffix);
                let path = PathBuf::from(expand_env(target.trim()));
                if is_absolute_windows_path(&path) {
                    return Some(path);
                }
            }
        }
    }
    None
}

/// 바탕화면/시작 메뉴 바로가기 검사 (깊이 제한 재귀).
/// 토큰만 일치하는 바로가기는 대상 경로가 설치 폴더일 때만 올린다.
fn scan_shortcuts(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashMap::new();
    let name_norm = normalize(&query.name);
    if name_norm.is_empty() {
        return out;
    }
    let name_generic = is_generic_name(&query.name);
    let install = install_dir_for_matching(query);
    let name_tokens = significant_name_tokens(&query.name);

    // (루트, 최대 깊이, OneDrive 루트처럼 첫 단계만 바탕화면류로 제한할지)
    let mut roots: Vec<(PathBuf, usize, bool)> = Vec::new();
    if let Some(profile) = env_path("USERPROFILE") {
        roots.push((profile.join("Desktop"), 5, false));
    }
    if let Some(public) = env_path("PUBLIC") {
        roots.push((public.join("Desktop"), 5, false));
    }
    if let Some(appdata) = env_path("APPDATA") {
        roots.push((appdata.join(r"Microsoft\Windows\Start Menu\Programs"), 5, false));
        // 작업 표시줄 고정 바로가기
        roots.push((
            appdata.join(r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"),
            2,
            false,
        ));
        roots.push((
            appdata.join(r"Microsoft\Internet Explorer\Quick Launch"),
            2,
            false,
        ));
    }
    if let Some(program_data) = env_path("ProgramData") {
        roots.push((program_data.join(r"Microsoft\Windows\Start Menu\Programs"), 5, false));
    }
    for (label, path) in user_shell_folders() {
        if label == "바탕화면" {
            roots.push((path, 5, false));
        }
    }
    for var in ["OneDrive", "OneDriveConsumer"] {
        if let Some(p) = env_path(var) {
            roots.push((p, 5, true));
        }
    }
    // 중복 루트 제거
    let mut root_seen: HashSet<String> = HashSet::new();
    roots.retain(|(root, _, _)| root_seen.insert(normalize_path_for_compare(root)));

    for (root, max_depth, restrict_first) in roots {
        let mut stack: Vec<(PathBuf, usize)> = vec![(root, 0)];
        while let Some((dir, depth)) = stack.pop() {
            if out.len() >= 300 {
                note_scan_warning(
                    "바로가기 검사가 상한(300개)에 닿아 나머지를 표시하지 않았어요.",
                );
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.filter_map(|e| e.ok()) {
                let path = entry.path();
                let is_symlink = entry
                    .file_type()
                    .map(|t| t.is_symlink())
                    .unwrap_or(false);
                if path.is_dir() && !is_symlink {
                    // 시작 메뉴 등에 남은 빈 프로그램 폴더
                    if depth > 0 {
                        let dir_name = entry.file_name().to_string_lossy().to_string();
                        let conf = higher_confidence(
                            name_match_confidence(&dir_name, &name_norm, name_generic),
                            token_match_confidence(&dir_name, &name_tokens, false),
                        );
                        if let Some(conf) = conf {
                            let empty = std::fs::read_dir(&path)
                                .map(|mut it| it.next().is_none())
                                .unwrap_or(false);
                            if empty {
                                push_leftover(
                                    &mut out,
                                    &mut seen,
                                    Leftover {
                                        kind: "folder".into(),
                                        label: dir_name,
                                        size_kb: Some(0),
                                        path: path.to_string_lossy().to_string(),
                                        confidence: conf.into(),
                                        reason: "빈 프로그램 폴더가 남아 있어요".into(),
                    ..Default::default()
                },
                                );
                                continue;
                            }
                        }
                    }
                    if depth < max_depth {
                        if restrict_first && depth == 0 {
                            let dir_name = entry.file_name().to_string_lossy().to_lowercase();
                            if !matches!(
                                dir_name.as_str(),
                                "바탕 화면" | "바탕화면" | "desktop" | "문서" | "documents"
                            ) {
                                continue;
                            }
                        }
                        stack.push((path, depth + 1));
                    }
                    continue;
                }
                let is_lnk = path
                    .extension()
                    .map(|e| e.to_string_lossy().to_lowercase() == "lnk")
                    .unwrap_or(false);
                if !is_lnk {
                    continue;
                }
                let stem = path
                    .file_stem()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let stem_norm = normalize(&stem);
                let exact_name = stem_norm == name_norm && !name_generic;
                let boundary = !name_generic && name_boundary_match(&stem, &name_norm);
                let token_conf = token_match_confidence(&stem, &name_tokens, false);
                // LinkInfo 대상만 근거로 쓴다 (작업 폴더/아이콘 경로 제외).
                let link_target = shortcut_linkinfo_target(&path);
                let target_match = match (&link_target, &install) {
                    (Some(target), Some(dir)) => path_is_within(target, dir),
                    _ => false,
                };
                let target_outside = target_readable_outside_install(
                    link_target.as_deref(),
                    install.as_deref(),
                );
                if !exact_name && !boundary && token_conf.is_none() {
                    // 이름이 전혀 안 맞아도 대상이 설치 폴더면 후보로 올린다.
                    if !target_match {
                        continue;
                    }
                    push_leftover(
                        &mut out,
                        &mut seen,
                        Leftover {
                            kind: "shortcut".into(),
                            label: stem,
                            size_kb: leftover_size_kb(&path),
                            path: path.to_string_lossy().to_string(),
                            confidence: "high".into(),
                            reason: "바로가기 대상이 설치 폴더를 가리켜요".into(),
                    ..Default::default()
                },
                    );
                    continue;
                }
                // 약한 근거(이름/토큰만)는 대상을 읽을 수 있고 설치 폴더
                // 밖이면 제외하고, 못 읽으면 low 표시 전용으로 올린다.
                if target_outside {
                    continue;
                }
                let confidence = if target_match {
                    "high"
                } else if exact_name || boundary || token_conf.is_some() {
                    "low"
                } else {
                    continue;
                };
                push_leftover(
                    &mut out,
                    &mut seen,
                    Leftover {
                        kind: "shortcut".into(),
                        label: stem,
                        size_kb: leftover_size_kb(&path),
                        path: path.to_string_lossy().to_string(),
                        confidence: confidence.into(),
                        reason: if target_match {
                            "바로가기 대상이 설치 폴더를 가리켜요".into()
                        } else {
                            "바로가기 이름이 프로그램 이름과 일치해요".into()
                        },
                    ..Default::default()
                },
                );
            }
        }
    }
    // 시작 프로그램 폴더의 실행/스크립트 파일(.lnk는 위에서 검사).
    // 이름 일치나 스크립트 내용 언급은 약한 근거라 low 표시 전용이다.
    let mut startup_dirs: Vec<PathBuf> = Vec::new();
    if let Some(appdata) = env_path("APPDATA") {
        startup_dirs.push(
            appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        );
    }
    if let Some(program_data) = env_path("ProgramData") {
        startup_dirs.push(
            program_data.join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        );
    }
    for dir in startup_dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if !path.is_file()
                || entry.file_type().map(|t| t.is_symlink()).unwrap_or(false)
            {
                continue;
            }
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if !matches!(ext.as_str(), "exe" | "bat" | "cmd" | "ps1") {
                continue;
            }
            let stem = path
                .file_stem()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let name_hit = !name_generic
                && (normalize(&stem) == name_norm
                    || name_boundary_match(&stem, &name_norm)
                    || token_match_confidence(&stem, &name_tokens, false).is_some());
            let content_hit = if ext != "exe" {
                match (&install, std::fs::metadata(&path)) {
                    (Some(install_dir), Ok(meta)) if meta.len() <= 256 * 1024 => {
                        std::fs::read_to_string(&path)
                            .map(|text| {
                                text.to_lowercase().contains(
                                    &install_dir
                                        .to_string_lossy()
                                        .to_lowercase()
                                        .replace('/', "\\"),
                                )
                            })
                            .unwrap_or(false)
                    }
                    _ => false,
                }
            } else {
                false
            };
            if name_hit || content_hit {
                push_leftover(
                    &mut out,
                    &mut seen,
                    Leftover {
                        kind: "file".into(),
                        label: format!("시작 프로그램 {stem}"),
                        size_kb: leftover_size_kb(&path),
                        path: path.to_string_lossy().to_string(),
                        confidence: "low".into(),
                        reason: if content_hit {
                            "시작 스크립트 내용에 설치 폴더가 언급돼 있어요".into()
                        } else {
                            "시작 프로그램 파일 이름이 프로그램 이름과 일치해요".into()
                        },
                        ..Default::default()
                    },
                );
            }
        }
    }
    out
}

/// 레지스트리 키 한 조각으로 쓸 수 있는지 검사한다. 파일명 규칙과 달리
/// ':', '?', '*', 끝 점/공백, CON 같은 예약 이름도 키 이름으로는 허용하고
/// 구분자(\\)와 제어문자, '.'/'..'만 거부한다.
#[allow(dead_code)]
fn validate_registry_key_component(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.chars().count() > 255
        || name.chars().any(|c| c == '\\' || c.is_control())
    {
        return Err(format!("허용되지 않은 레지스트리 키 이름이에요: {name}"));
    }
    Ok(())
}

/// 남은 Uninstall 키, Software 레지스트리 키, 시작 프로그램(Run) 검사.
#[cfg(windows)]
fn scan_registry(query: &LeftoverQuery) -> Vec<Leftover> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let mut out = Vec::new();
    let mut seen = HashMap::new();
    let name = query.name.trim();
    let publisher = query.publisher.trim();
    let name_generic = is_generic_name(name);
    let publisher_generic = is_generic_name(publisher);
    let name_norm = normalize(name);
    let publisher_norm = normalize(publisher);
    let name_tokens = significant_name_tokens(name);
    let install = install_dir_for_matching(query);
    // 이름/게시자를 레지스트리 키 조각으로 쓸 때는 키 이름 규칙으로 본다.
    let name_ok = validate_registry_key_component(name).is_ok();
    let publisher_ok = validate_registry_key_component(publisher).is_ok();

    let hives: [(&str, RegKey); 2] = [
        ("HKLM", RegKey::predef(HKEY_LOCAL_MACHINE)),
        ("HKCU", RegKey::predef(HKEY_CURRENT_USER)),
    ];

    // 1) 삭제 후에도 남은 Uninstall 키
    if let Some(id) = &query.id {
        if let Ok((hive_name, path)) = parse_program_id(id) {
            let hive = if hive_name == "HKLM" {
                RegKey::predef(HKEY_LOCAL_MACHINE)
            } else {
                RegKey::predef(HKEY_CURRENT_USER)
            };
            if hive.open_subkey(path).is_ok() {
                push_leftover(
                    &mut out,
                    &mut seen,
                    Leftover {
                        kind: "registry".into(),
                        label: format!("{name} 삭제 등록 정보"),
                        size_kb: None,
                        path: format!("{hive_name}|{path}"),
                        confidence: "medium".into(),
                        reason: "삭제 후에도 프로그램 등록 정보가 남아 있어요".into(),
                    ..Default::default()
                },
                );
            }
        }
    }

    // 2) SOFTWARE\<게시자>\<이름>, SOFTWARE\<이름> 키 (WOW6432Node 포함)
    //    게시자 키 자체(SOFTWARE\<게시자>)는 후보로 올리지 않는다.
    let mut key_candidates: Vec<(String, &str, String)> = Vec::new();
    for prefix in [r"SOFTWARE", r"SOFTWARE\WOW6432Node"] {
        if publisher_ok && name_ok {
            key_candidates.push((
                format!(r"{prefix}\{publisher}\{name}"),
                if name_generic || publisher_generic {
                    "low"
                } else {
                    "medium"
                },
                r"게시자\프로그램 레지스트리 키가 남아 있어요".into(),
            ));
        }
        if name_ok {
            key_candidates.push((
                format!(r"{prefix}\{name}"),
                // 이름만으로는 약한 근거라 low 표시 전용.
                "low",
                "프로그램 이름과 같은 레지스트리 키가 남아 있어요".into(),
            ));
        }
    }
    for (hive_name, hive) in &hives {
        for (path, confidence, reason) in &key_candidates {
            if hive.open_subkey(path).is_ok() {
                push_leftover(
                    &mut out,
                    &mut seen,
                    Leftover {
                        kind: "registry".into(),
                        label: path.rsplit('\\').next().unwrap_or(path).to_string(),
                        size_kb: None,
                        path: format!("{hive_name}|{path}"),
                        confidence: confidence.to_string(),
                        reason: reason.clone(),
                    ..Default::default()
                },
                );
            }
        }
    }

    // 3) 시작 프로그램 Run / RunOnce 값 (WOW6432Node 포함)
    //    데이터는 실행 파일 경로만 파싱해 설치 폴더와 경계 검사한다.
    //    게시자 이름만 일치하면 low, 설치 폴더 실행 파일이면 high.
    let run_roots = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    ];
    for (hive_name, hive) in &hives {
        for root in run_roots {
            let Ok(key) = hive.open_subkey(root) else {
                continue;
            };
            for (value_name, _) in key.enum_values().filter_map(|r| r.ok()) {
                // 기본값(빈 이름)은 삭제할 수 없어 올리지 않는다.
                if value_name.trim().is_empty() {
                    continue;
                }
                let data: String = key
                    .get_value::<String, _>(&value_name)
                    .unwrap_or_default();
                let exe_in_install = install
                    .as_ref()
                    .map(|dir| command_exe_in_install(&data, dir))
                    .unwrap_or(false);
                // 대상을 읽을 수 있고 설치 폴더 밖이면 약한 근거 후보 제외.
                if !exe_in_install
                    && target_readable_outside_install(
                        command_target_path(&data).as_deref(),
                        install.as_deref(),
                    )
                {
                    continue;
                }
                let name_conf = higher_confidence(
                    name_match_confidence(&value_name, &name_norm, name_generic),
                    token_match_confidence(&value_name, &name_tokens, exe_in_install),
                );
                let publisher_only = name_conf.is_none()
                    && !publisher_generic
                    && name_boundary_match(&value_name, &publisher_norm);
                if !exe_in_install && name_conf.is_none() && !publisher_only {
                    continue;
                }
                let confidence = if exe_in_install {
                    "high"
                } else if publisher_only {
                    "low"
                } else {
                    name_conf.unwrap_or("low")
                };
                push_leftover(
                    &mut out,
                    &mut seen,
                    Leftover {
                        kind: "startup".into(),
                        label: value_name.clone(),
                        size_kb: None,
                        path: format!(
                            "{hive_name}|{root}::{}",
                            encode_reg_value_name(&value_name)
                        ),
                        confidence: confidence.into(),
                        reason: "시작 프로그램 등록이 남아 있어요".into(),
                    ..Default::default()
                },
                );
            }
        }
    }
    out
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn scan_registry(_query: &LeftoverQuery) -> Vec<Leftover> {
    Vec::new()
}


/// Windows 시스템 이벤트 채널인지 검사한다. 이런 채널은 공급자가
/// 일치해도 삭제 후보로 올리지 않고 삭제도 거부한다.
fn is_system_winevt_channel(channel: &str) -> bool {
    let lower = channel.trim().to_lowercase();
    const SYSTEM_CHANNELS: [&str; 12] = [
        "application",
        "system",
        "security",
        "setup",
        "forwardedevents",
        "hardwareevents",
        "internet explorer",
        "key management service",
        "windows powershell",
        "microsoft-windows-powershell/operational",
        "microsoft-windows-powershell/admin",
        "microsoft-windows-powershell/analytic",
    ];
    SYSTEM_CHANNELS.contains(&lower.as_str())
        || lower.starts_with("microsoft-windows-")
        || lower.starts_with("microsoft-ie-")
        || lower.starts_with("microsoft-windows/")
}

/// 레지스트리 심층 검사: SOFTWARE 1~2단계 이름 매칭, Classes/CLSID,
/// App Paths, SharedDLLs, Shell Extensions, ContextMenuHandlers, MuiCache.
#[cfg(windows)]
fn scan_registry_deep(query: &LeftoverQuery) -> Vec<Leftover> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let mut out = Vec::new();
    let mut seen = HashMap::new();
    let name_generic = is_generic_name(&query.name);
    let publisher_generic = is_generic_name(&query.publisher);
    let name_norm = normalize(&query.name);
    let publisher_norm = normalize(&query.publisher);
    // 경로 포함 매칭은 부분 문자열이 아니라 경계 검사로 한다.
    // 명령 값은 실행 파일 경로만, 경로 값은 그 경로 자체만 본다.
    // COM/성능 카운터/이벤트 공급자 등은 대상이 Windows 폴더 밖일 때만
    // 후보로 올린다 (시스템 등록 보호).
    let install = install_dir_for_matching(query);
    let command_match = |data: &str| {
        match (command_target_path(data), &install) {
            (Some(target), Some(dir)) => {
                path_is_within(&target, dir)
                    && !path_is_within(&target, &windows_root())
            }
            _ => false,
        }
    };
    let path_match = |data: &str| {
        match (data_target_path(data), &install) {
            (Some(target), Some(dir)) => {
                path_is_within(&target, dir)
                    && !path_is_within(&target, &windows_root())
            }
            _ => false,
        }
    };
    // "MSI Afterburner 4.6.6"처럼 버전이 붙으면 전체 이름으로는 키와 안 맞는다.
    // 핵심 단어(afterburner)로도 찾되, 게시자 폴더 자체는 통째로 지우지 않는다.
    let name_tokens = significant_name_tokens(&query.name);
    let pub_tokens = publisher_tokens(&query.publisher);
    let hives: [(&str, RegKey); 2] = [
        ("HKLM", RegKey::predef(HKEY_LOCAL_MACHINE)),
        ("HKCU", RegKey::predef(HKEY_CURRENT_USER)),
    ];
    // 1단계에서 이름 매칭을 하지 않는 보호/공용 키
    const PROTECTED_FIRST: [&str; 8] = [
        "classes",
        "microsoft",
        "policies",
        "windows",
        "wow6432node",
        "clients",
        "registeredapplications",
        "odbc",
    ];

    for (hive_name, hive) in &hives {
        // 1) SOFTWARE 및 WOW6432Node 1~2단계 하위 키 이름 매칭
        for prefix in [r"SOFTWARE", r"SOFTWARE\WOW6432Node"] {
            let Ok(root) = hive.open_subkey(prefix) else {
                continue;
            };
            let category_start = out.len();
            for first in root.enum_keys().filter_map(|r| r.ok()) {
                // 카테고리별 상한: 이 카테고리가 차도 다른 카테고리는 계속 본다.
                if out.len() - category_start >= 200 {
                    note_scan_warning(
                        "일부 검사 카테고리가 상한(200개)에 닿아 나머지를 표시하지 않았어요.",
                    );
                    break;
                }
                let first_lower = first.to_lowercase();
                if PROTECTED_FIRST.contains(&first_lower.as_str()) {
                    // Microsoft 등 보호/공용 키 아래는 이름 매칭으로 삭제하지 않는다.
                    // (경로 기반 매칭은 App Paths 등 별도 검사가 담당)
                    continue;
                }
                // 게시자 폴더(WOW6432Node\MSI 등)는 다른 제품이 있을 수 있어
                // 이름이 게시자와 같아도 통째로 지우지 않고 하위만 본다.
                let first_is_publisher =
                    publisher_match(&first, &publisher_norm, &pub_tokens);
                // 게시자 이름만으로는 후보로 올리지 않는다(이름/토큰 근거 필요).
                // 단일 토큰 일치는 low.
                let first_conf = higher_confidence(
                    name_match_confidence(&first, &name_norm, name_generic),
                    token_match_confidence(&first, &name_tokens, false),
                );
                if let Some(conf) = first_conf {
                    // 게시자 폴더 자체는 통째로 올리지 않고 하위만 본다.
                    // 단, 이름과 정확히 같으면 low로 올린다.
                    let exact_name = normalize(&first) == name_norm && !name_norm.is_empty();
                    if !first_is_publisher || exact_name {
                        let conf = if first_is_publisher { "low" } else { conf };
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "registry".into(),
                            label: first.clone(),
                            size_kb: None,
                            path: format!(r"{hive_name}|{prefix}\{first}"),
                            confidence: conf.into(),
                            reason: "프로그램/게시자 이름과 일치하는 레지스트리 키예요".into(),
                    ..Default::default()
                });
                        continue; // 1단계가 통째로 지워지면 2단계는 중복
                    }
                }
                // 2단계 (게시자 폴더 아래 프로그램 키 포함)
                if let Ok(first_key) = hive.open_subkey(format!(r"{prefix}\{first}")) {
                    for second in first_key.enum_keys().filter_map(|r| r.ok()) {
                        // 게시자 폴더 아래면 토큰+게시자 근거로 medium 가능.
                        let second_conf = higher_confidence(
                            name_match_with_publisher_context(
                                &second,
                                &name_norm,
                                name_generic,
                                first_is_publisher,
                            ),
                            token_match_confidence(&second, &name_tokens, first_is_publisher),
                        );
                        if let Some(conf) = second_conf {
                            push_leftover(&mut out, &mut seen, Leftover {
                                kind: "registry".into(),
                                label: second.clone(),
                                size_kb: None,
                                path: format!(r"{hive_name}|{prefix}\{first}\{second}"),
                                confidence: conf.into(),
                                reason: "프로그램/게시자 이름과 일치하는 레지스트리 키예요".into(),
                    ..Default::default()
                });
                            continue;
                        }
                        // 게시자 폴더 아래 한 단계 더 (예: MSI\Gaming\Afterburner)
                        if first_is_publisher {
                            if let Ok(second_key) =
                                hive.open_subkey(format!(r"{prefix}\{first}\{second}"))
                            {
                                for third in second_key.enum_keys().filter_map(|r| r.ok()) {
                                    let third_conf = higher_confidence(
                                        name_match_with_publisher_context(
                                            &third,
                                            &name_norm,
                                            name_generic,
                                            true,
                                        ),
                                        token_match_confidence(&third, &name_tokens, true),
                                    );
                                    if let Some(third_conf) = third_conf {
                                        push_leftover(&mut out, &mut seen, Leftover {
                                            kind: "registry".into(),
                                            label: third.clone(),
                                            size_kb: None,
                                            path: format!(
                                                r"{hive_name}|{prefix}\{first}\{second}\{third}"
                                            ),
                                            confidence: third_conf.into(),
                                            reason: "게시자 폴더 아래 프로그램 이름과 일치하는 레지스트리 키예요".into(),
                    ..Default::default()
                });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2) Classes 하위 키 이름 매칭 (CLSID 등 공용 루트 제외)
        const PROTECTED_CLASSES: [&str; 12] = [
            "clsid", "interface", "typelib", "appid", "component categories",
            "*", "directory", "drive", "folder", "allfilesystemobjects",
            "desktopbackground", "lnkfile",
        ];
        for prefix in [r"SOFTWARE\Classes", r"SOFTWARE\WOW6432Node\Classes"] {
            let Ok(root) = hive.open_subkey(prefix) else {
                continue;
            };
            for sub in root.enum_keys().filter_map(|r| r.ok()) {
                if PROTECTED_CLASSES.contains(&sub.to_lowercase().as_str()) {
                    continue;
                }
                // 실행 명령이 있는 ProgID/프로토콜은 10번 검사가 명령 경로
                // 근거로 판단한다. 여기서는 이름만으로 올리지 않는다.
                if hive
                    .open_subkey(format!(r"{prefix}\{sub}\shell\open\command"))
                    .is_ok()
                {
                    continue;
                }
                let class_conf = higher_confidence(
                    name_match_confidence(&sub, &name_norm, name_generic),
                    token_match_confidence(&sub, &name_tokens, false),
                );
                if let Some(conf) = class_conf {
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "registry".into(),
                        label: sub.clone(),
                        size_kb: None,
                        path: format!(r"{hive_name}|{prefix}\{sub}"),
                        confidence: conf.into(),
                        reason: "파일 연결/클래스 등록 이름이 일치해요".into(),
                    ..Default::default()
                });
                }
            }
        }

        // 3) Classes\CLSID: 서버 경로가 설치 폴더를 가리키는 COM 등록
        for prefix in [
            r"SOFTWARE\Classes\CLSID",
            r"SOFTWARE\WOW6432Node\Classes\CLSID",
        ] {
            let Ok(root) = hive.open_subkey(prefix) else {
                continue;
            };
            let category_start = out.len();
            for clsid in root.enum_keys().filter_map(|r| r.ok()) {
                if out.len() - category_start >= 200 {
                    note_scan_warning(
                        "일부 검사 카테고리가 상한(200개)에 닿아 나머지를 표시하지 않았어요.",
                    );
                    break;
                }
                let mut matched = false;
                for server in ["InprocServer32", "LocalServer32"] {
                    if let Ok(key) = hive.open_subkey(format!(r"{prefix}\{clsid}\{server}")) {
                        let data: String = key.get_value::<String, _>("").unwrap_or_default();
                        if command_match(&data) {
                            matched = true;
                            break;
                        }
                    }
                }
                if matched {
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "registry".into(),
                        label: format!("COM 등록 {clsid}"),
                        size_kb: None,
                        path: format!(r"{hive_name}|{prefix}\{clsid}"),
                        confidence: "high".into(),
                        reason: "COM 서버 경로가 설치 폴더를 가리켜요".into(),
                    ..Default::default()
                });
                }
            }
        }

        // 4) App Paths: 기본값 경로가 설치 폴더 포함 또는 이름 매칭
        for prefix in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths",
        ] {
            let Ok(root) = hive.open_subkey(prefix) else {
                continue;
            };
            for sub in root.enum_keys().filter_map(|r| r.ok()) {
                let data = hive
                    .open_subkey(format!(r"{prefix}\{sub}"))
                    .and_then(|k| k.get_value::<String, _>(""))
                    .unwrap_or_default();
                let stem = sub.trim_end_matches(".exe").trim_end_matches(".EXE");
                // 대상을 읽을 수 있고 설치 폴더 밖이면 약한 근거 후보 제외.
                if !path_match(&data)
                    && target_readable_outside_install(
                        data_target_path(&data).as_deref(),
                        install.as_deref(),
                    )
                {
                    continue;
                }
                // 데이터 경로가 설치 폴더일 때만 high, 이름/게시자만이면 low.
                let conf = if path_match(&data) {
                    Some("high")
                } else {
                    higher_confidence(
                        match_confidence(stem, &name_norm, &publisher_norm, name_generic, publisher_generic),
                        token_match_confidence(stem, &name_tokens, false),
                    )
                };
                if let Some(conf) = conf {
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "registry".into(),
                        label: sub.clone(),
                        size_kb: None,
                        path: format!(r"{hive_name}|{prefix}\{sub}"),
                        confidence: conf.into(),
                        reason: "App Paths 등록이 설치 폴더를 가리켜요".into(),
                    ..Default::default()
                });
                }
            }
        }

        // 5) SharedDLLs 값: 값 이름(경로)이 설치 폴더 안이고 참조 횟수가
        //    1 이하일 때만 후보로 올린다 (다른 프로그램이 공유 중이면 제외).
        for prefix in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\SharedDLLs",
        ] {
            if let Ok(key) = hive.open_subkey(prefix) {
                for (value_name, _) in key.enum_values().filter_map(|r| r.ok()) {
                    if !path_match(&value_name) {
                        continue;
                    }
                    let ref_count: Option<u32> = key
                        .get_value::<u32, _>(&value_name)
                        .ok()
                        .or_else(|| {
                            key.get_value::<String, _>(&value_name)
                                .ok()
                                .and_then(|v| v.trim().parse::<u32>().ok())
                        });
                    let Some(ref_count) = ref_count else {
                        continue;
                    };
                    if ref_count > 1 {
                        continue;
                    }
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "regvalue".into(),
                        label: value_name.clone(),
                        size_kb: None,
                        path: format!(
                            r"{hive_name}|{prefix}::{}",
                            encode_reg_value_name(&value_name)
                        ),
                        confidence: "high".into(),
                        reason: format!(
                            "SharedDLLs 등록 경로가 설치 폴더예요 (참조 횟수 {ref_count})"
                        ),
                    ..Default::default()
                });
                }
            }
        }

        // 6) Shell Extensions Approved 값: 값 이름 CLSID의 서버 경로가
        //    설치 폴더면 high, 이름만 일치하면 그 신뢰도(게시자만이면 low).
        for prefix in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Extensions\Approved",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Shell Extensions\Approved",
        ] {
            if let Ok(key) = hive.open_subkey(prefix) {
                for (value_name, _) in key.enum_values().filter_map(|r| r.ok()) {
                    let data: String = key.get_value::<String, _>(&value_name).unwrap_or_default();
                    let mut conf = higher_confidence(
                        match_confidence(&data, &name_norm, &publisher_norm, name_generic, publisher_generic),
                        token_match_confidence(&data, &name_tokens, false),
                    );
                    if value_name.trim().starts_with('{') {
                        let mut server_readable_outside = false;
                        for server in ["InprocServer32", "LocalServer32"] {
                            if let Ok(server_key) = hive.open_subkey(format!(
                                r"SOFTWARE\Classes\CLSID\{}\{server}",
                                value_name.trim()
                            )) {
                                let server_data: String =
                                    server_key.get_value::<String, _>("").unwrap_or_default();
                                if command_match(&server_data) {
                                    conf = Some("high");
                                    server_readable_outside = false;
                                    break;
                                }
                                if target_readable_outside_install(
                                    command_target_path(&server_data).as_deref(),
                                    install.as_deref(),
                                ) {
                                    server_readable_outside = true;
                                }
                            }
                        }
                        // COM 서버가 설치 폴더 밖으로 확인되면 약한 근거 제외.
                        if server_readable_outside && conf != Some("high") {
                            conf = None;
                        }
                    }
                    if let Some(conf) = conf {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "regvalue".into(),
                            label: if data.trim().is_empty() {
                                value_name.clone()
                            } else {
                                data.clone()
                            },
                            size_kb: None,
                            path: format!(
                                r"{hive_name}|{prefix}::{}",
                                encode_reg_value_name(&value_name)
                            ),
                            confidence: conf.into(),
                            reason: "탐색기 확장 승인 목록에 등록이 남아 있어요".into(),
                    ..Default::default()
                });
                    }
                }
            }
        }

        // 7) ContextMenuHandlers 하위 키 이름 매칭 / CLSID 서버 경로 매칭
        for base in ["*", "Directory", "Directory\\Background", "Drive", "Folder", "AllFilesystemObjects"] {
            for prefix in [
                format!(r"SOFTWARE\Classes\{base}\shellex\ContextMenuHandlers"),
                format!(r"SOFTWARE\WOW6432Node\Classes\{base}\shellex\ContextMenuHandlers"),
            ] {
                let Ok(root) = hive.open_subkey(&prefix) else {
                    continue;
                };
                for sub in root.enum_keys().filter_map(|r| r.ok()) {
                    // 게시자 이름만 일치하면 low, CLSID 서버가 설치 폴더면 high.
                    let mut conf = higher_confidence(
                        match_confidence(
                            &sub,
                            &name_norm,
                            &publisher_norm,
                            name_generic,
                            publisher_generic,
                        ),
                        token_match_confidence(&sub, &name_tokens, false),
                    );
                    {

                        // 기본값이 CLSID면 그 서버 경로가 설치 폴더인지 확인
                        let clsid = hive
                            .open_subkey(format!(r"{prefix}\{sub}"))
                            .and_then(|k| k.get_value::<String, _>(""))
                            .unwrap_or_default();
                        if clsid.starts_with('{') {
                            let mut server_readable_outside = false;
                            for server in ["InprocServer32", "LocalServer32"] {
                                if let Ok(key) = hive.open_subkey(format!(
                                    r"SOFTWARE\Classes\CLSID\{clsid}\{server}"
                                )) {
                                    let data: String =
                                        key.get_value::<String, _>("").unwrap_or_default();
                                    if command_match(&data) {
                                        conf = Some("high");
                                        server_readable_outside = false;
                                        break;
                                    }
                                    if target_readable_outside_install(
                                        command_target_path(&data).as_deref(),
                                        install.as_deref(),
                                    ) {
                                        server_readable_outside = true;
                                    }
                                }
                            }
                            if server_readable_outside && conf != Some("high") {
                                conf = None;
                            }
                        }
                    }
                    if let Some(conf) = conf {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "registry".into(),
                            label: sub.clone(),
                            size_kb: None,
                            path: format!(r"{hive_name}|{prefix}\{sub}"),
                            confidence: conf.into(),
                            reason: "우클릭 메뉴 확장 등록이 남아 있어요".into(),
                    ..Default::default()
                });
                    }
                }
            }
        }

        // 8) MuiCache 값: 값 이름 경로가 설치 폴더 포함
        for prefix in [
            r"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            r"SOFTWARE\Microsoft\Windows\ShellNoRoam\MUICache",
        ] {
            if let Ok(key) = hive.open_subkey(prefix) {
                for (value_name, _) in key.enum_values().filter_map(|r| r.ok()) {
                    if path_match(&value_name) {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "regvalue".into(),
                            label: value_name.clone(),
                            size_kb: None,
                            path: format!(
                                r"{hive_name}|{prefix}::{}",
                                encode_reg_value_name(&value_name)
                            ),
                            confidence: "medium".into(),
                            reason: "실행 기록(MuiCache)에 설치 폴더 경로가 남아 있어요".into(),
                    ..Default::default()
                });
                    }
                }
            }
        }

        // 9) COM 심층: TypeLib / Interface / AppID (경로가 설치 폴더일 때만)
        for prefix in [r"SOFTWARE\Classes", r"SOFTWARE\WOW6432Node\Classes"] {
            // TypeLib: 버전 하위 0\win32|win64 경로 또는 HELPDIR가 설치 폴더인지 본다.
            // 모든 버전이 프로그램 것이면 GUID 키 전체, 일부만이면 그 버전 키만 지운다.
            if let Ok(root) = hive.open_subkey(format!(r"{prefix}\TypeLib")) {
                let category_start = out.len();
                for guid in root.enum_keys().filter_map(|r| r.ok()) {
                    if out.len() - category_start >= 200 {
                        note_scan_warning("일부 검사 카테고리가 상한(200개)에 닿아 나머지를 표시하지 않았어요.");
                        break;
                    }
                    let Ok(guid_key) = root.open_subkey(&guid) else {
                        continue;
                    };
                    let versions: Vec<String> =
                        guid_key.enum_keys().filter_map(|r| r.ok()).collect();
                    let mut matched_versions: Vec<String> = Vec::new();
                    for version in &versions {
                        let mut matched = false;
                        for arch in ["win32", "win64"] {
                            if let Ok(key) = hive.open_subkey(format!(
                                r"{prefix}\TypeLib\{guid}\{version}\0\{arch}"
                            )) {
                                let data: String =
                                    key.get_value::<String, _>("").unwrap_or_default();
                                if path_match(&data) {
                                    matched = true;
                                }
                            }
                        }
                        if let Ok(vkey) =
                            hive.open_subkey(format!(r"{prefix}\TypeLib\{guid}\{version}"))
                        {
                            let helpdir: String =
                                vkey.get_value::<String, _>("HELPDIR").unwrap_or_default();
                            if path_match(&helpdir) {
                                matched = true;
                            }
                        }
                        if matched {
                            matched_versions.push(version.clone());
                        }
                    }
                    if matched_versions.is_empty() {
                        continue;
                    }
                    if matched_versions.len() == versions.len() {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "registry".into(),
                            label: format!("COM TypeLib {guid}"),
                            size_kb: None,
                            path: format!(r"{hive_name}|{prefix}\TypeLib\{guid}"),
                            confidence: "high".into(),
                            reason: "COM TypeLib 경로가 설치 폴더를 가리켜요".into(),
                    ..Default::default()
                });
                    } else {
                        for version in matched_versions {
                            push_leftover(&mut out, &mut seen, Leftover {
                                kind: "registry".into(),
                                label: format!("COM TypeLib {guid} {version}"),
                                size_kb: None,
                                path: format!(
                                    r"{hive_name}|{prefix}\TypeLib\{guid}\{version}"
                                ),
                                confidence: "high".into(),
                                reason: "COM TypeLib 경로가 설치 폴더를 가리켜요".into(),
                    ..Default::default()
                });
                        }
                    }
                }
            }
            // Interface: ProxyStubClsid32가 가리키는 COM 서버 경로가
            // 설치 폴더일 때만 후보로 올린다.
            if let Ok(root) = hive.open_subkey(format!(r"{prefix}\Interface")) {
                let category_start = out.len();
                for iid in root.enum_keys().filter_map(|r| r.ok()) {
                    if out.len() - category_start >= 200 {
                        note_scan_warning("일부 검사 카테고리가 상한(200개)에 닿아 나머지를 표시하지 않았어요.");
                        break;
                    }
                    let mut matched = false;
                    let proxy = hive
                        .open_subkey(format!(r"{prefix}\Interface\{iid}\ProxyStubClsid32"))
                        .and_then(|k| k.get_value::<String, _>(""))
                        .unwrap_or_default();
                    if proxy.starts_with('{') {
                        for server in ["InprocServer32", "LocalServer32"] {
                            if let Ok(key) = hive
                                .open_subkey(format!(r"{prefix}\CLSID\{proxy}\{server}"))
                            {
                                let data: String =
                                    key.get_value::<String, _>("").unwrap_or_default();
                                if command_match(&data) {
                                    matched = true;
                                }
                            }
                        }
                    }
                    if matched {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "registry".into(),
                            label: format!("COM Interface {iid}"),
                            size_kb: None,
                            path: format!(r"{hive_name}|{prefix}\Interface\{iid}"),
                            confidence: "high".into(),
                            reason: "COM 인터페이스 등록이 설치 폴더를 가리켜요".into(),
                    ..Default::default()
                });
                    }
                }
            }
            // AppID: 알려진 값(DllSurrogate/LocalService/ServiceParameters)의
            // 경로가 설치 폴더일 때만 지운다. 그 외 값은 근거로 쓰지 않는다.
            if let Ok(root) = hive.open_subkey(format!(r"{prefix}\AppID")) {
                for sub in root.enum_keys().filter_map(|r| r.ok()) {
                    if let Ok(key) = root.open_subkey(&sub) {
                        let matched = key.enum_values().filter_map(|r| r.ok()).any(
                            |(value_name, _)| {
                                if !matches!(
                                    value_name.to_lowercase().as_str(),
                                    "dllsurrogate" | "localservice" | "serviceparameters"
                                ) {
                                    return false;
                                }
                                let data: String =
                                    key.get_value::<String, _>(&value_name).unwrap_or_default();
                                path_match(&data) || command_match(&data)
                            },
                        );
                        if matched {
                            push_leftover(&mut out, &mut seen, Leftover {
                                kind: "registry".into(),
                                label: format!("COM AppID {sub}"),
                                size_kb: None,
                                path: format!(r"{hive_name}|{prefix}\AppID\{sub}"),
                                confidence: "high".into(),
                                reason: "COM AppID 등록이 설치 폴더를 가리켜요".into(),
                    ..Default::default()
                });
                        }
                    }
                }
            }
        }

        // 10) 파일 연결·URL 프로토콜: ProgID 실행 명령의 실행 파일이
        // 설치 폴더 안일 때만 high. 이름만 일치하면 low로만 올리고,
        // 확장자 연결도 그 신뢰도를 따른다.
        for prefix in [r"SOFTWARE\Classes", r"SOFTWARE\WOW6432Node\Classes"] {
            let Ok(root) = hive.open_subkey(prefix) else {
                continue;
            };
            let subs: Vec<String> = root.enum_keys().filter_map(|r| r.ok()).collect();
            // 소문자 ProgID -> 신뢰도
            let mut progids: HashMap<String, &'static str> = HashMap::new();
            for sub in &subs {
                if sub.starts_with('.')
                    || PROTECTED_CLASSES.contains(&sub.to_lowercase().as_str())
                {
                    continue;
                }
                let command = hive
                    .open_subkey(format!(r"{prefix}\{sub}\shell\open\command"))
                    .and_then(|k| k.get_value::<String, _>(""))
                    .unwrap_or_default();
                if command.trim().is_empty() {
                    continue;
                }
                let command_in_install = command_match(&command);
                // 실행 파일을 읽을 수 있고 설치 폴더 밖이면 이름만으로
                // 후보에 올리지 않는다.
                if !command_in_install
                    && target_readable_outside_install(
                        command_target_path(&command).as_deref(),
                        install.as_deref(),
                    )
                {
                    continue;
                }
                let name_conf = higher_confidence(
                    name_match_confidence(sub, &name_norm, name_generic),
                    token_match_confidence(sub, &name_tokens, false),
                );
                if !command_in_install && name_conf.is_none() {
                    continue;
                }
                let conf = if command_in_install { "high" } else { "low" };
                progids.insert(sub.to_lowercase(), conf);
                let is_protocol = hive
                    .open_subkey(format!(r"{prefix}\{sub}"))
                    .map(|k| {
                        k.enum_values()
                            .filter_map(|r| r.ok())
                            .any(|(n, _)| n.eq_ignore_ascii_case("URL Protocol"))
                    })
                    .unwrap_or(false);
                push_leftover(&mut out, &mut seen, Leftover {
                    kind: "registry".into(),
                    label: sub.clone(),
                    size_kb: None,
                    path: format!(r"{hive_name}|{prefix}\{sub}"),
                    confidence: conf.into(),
                    reason: if command_in_install {
                        if is_protocol {
                            "URL 프로토콜 핸들러가 설치 폴더를 가리켜요".into()
                        } else {
                            "파일 연결 ProgID 실행 명령이 설치 폴더를 가리켜요".into()
                        }
                    } else {
                        "파일 연결 ProgID 이름이 일치해요 (실행 명령은 설치 폴더가 아니에요)".into()
                    },
                    ..Default::default()
                });
            }
            if progids.is_empty() {
                continue;
            }
            for sub in &subs {
                if !sub.starts_with('.') {
                    continue;
                }
                // 보호 확장자(.exe 등)는 삭제 검증에서 거부되므로 올리지 않는다.
                if is_protected_classes_name(&sub.to_lowercase()) {
                    continue;
                }
                let default_progid = hive
                    .open_subkey(format!(r"{prefix}\{sub}"))
                    .and_then(|k| k.get_value::<String, _>(""))
                    .unwrap_or_default()
                    .to_lowercase();
                let open_with: Vec<String> = hive
                    .open_subkey(format!(r"{prefix}\{sub}\OpenWithProgids"))
                    .map(|k| {
                        k.enum_values()
                            .filter_map(|r| r.ok())
                            .map(|(n, _)| n)
                            .collect()
                    })
                    .unwrap_or_default();
                let ours: Vec<&String> = open_with
                    .iter()
                    .filter(|n| progids.contains_key(&n.to_lowercase()))
                    .collect();
                let only_ours = open_with
                    .iter()
                    .all(|n| progids.contains_key(&n.to_lowercase()));
                if let Some(&conf) = progids.get(&default_progid) {
                    // 확장자 키 통째 삭제는 실행 파일이 설치 폴더일 때
                    // (high)만 허용한다. 약한 근거면 아래 값 항목만 본다.
                    if only_ours && conf == "high" {
                        // 이 확장자 연결이 프로그램 전용일 때만 키 전체를 지운다.
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "registry".into(),
                            label: sub.clone(),
                            size_kb: None,
                            path: format!(r"{hive_name}|{prefix}\{sub}"),
                            confidence: conf.into(),
                            reason: "확장자 연결이 삭제한 프로그램만 가리켜요".into(),
                    ..Default::default()
                });
                        continue;
                    }
                }
                // 다른 프로그램도 쓰는 연결은 기본값을 건드리지 않고
                // 프로그램의 OpenWithProgids 항목만 뺀다.
                for value_name in ours {
                    let conf = progids
                        .get(&value_name.to_lowercase())
                        .copied()
                        .unwrap_or("low");
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "regvalue".into(),
                        label: format!("{sub} 연결 목록의 {value_name}"),
                        size_kb: None,
                        path: format!(
                            r"{hive_name}|{prefix}\{sub}\OpenWithProgids::{}",
                            encode_reg_value_name(value_name)
                        ),
                        confidence: conf.into(),
                        reason: "확장자 연결 목록에 프로그램 항목이 남아 있어요".into(),
                    ..Default::default()
                });
                }
            }
        }

        // 11) 브라우저 네이티브 메시징 호스트: manifest 경로가 설치 폴더일 때만
        for prefix in [
            r"SOFTWARE\Google\Chrome\NativeMessagingHosts",
            r"SOFTWARE\WOW6432Node\Google\Chrome\NativeMessagingHosts",
            r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts",
            r"SOFTWARE\WOW6432Node\Microsoft\Edge\NativeMessagingHosts",
            r"SOFTWARE\Mozilla\NativeMessagingHosts",
            r"SOFTWARE\WOW6432Node\Mozilla\NativeMessagingHosts",
            r"SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts",
            r"SOFTWARE\WOW6432Node\BraveSoftware\Brave-Browser\NativeMessagingHosts",
            r"SOFTWARE\Vivaldi\NativeMessagingHosts",
            r"SOFTWARE\WOW6432Node\Vivaldi\NativeMessagingHosts",
            r"SOFTWARE\Chromium\NativeMessagingHosts",
            r"SOFTWARE\WOW6432Node\Chromium\NativeMessagingHosts",
        ] {
            let Ok(root) = hive.open_subkey(prefix) else {
                continue;
            };
            for sub in root.enum_keys().filter_map(|r| r.ok()) {
                let manifest = hive
                    .open_subkey(format!(r"{prefix}\{sub}"))
                    .and_then(|k| k.get_value::<String, _>(""))
                    .unwrap_or_default();
                if path_match(&manifest) {
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "registry".into(),
                        label: sub.clone(),
                        size_kb: None,
                        path: format!(r"{hive_name}|{prefix}\{sub}"),
                        confidence: "high".into(),
                        reason: "브라우저 네이티브 호스트 manifest가 설치 폴더예요".into(),
                    ..Default::default()
                });
                }
            }
        }

        // 12) 성능 카운터·이벤트 공급자 (HKLM만, 경로가 설치 폴더일 때만)
        if *hive_name == "HKLM" {
            if let Ok(root) = hive.open_subkey(r"SYSTEM\CurrentControlSet\Services") {
                for service_name in root.enum_keys().filter_map(|r| r.ok()) {
                    let library = hive
                        .open_subkey(format!(
                            r"SYSTEM\CurrentControlSet\Services\{service_name}\Performance"
                        ))
                        .and_then(|k| k.get_value::<String, _>("Library"))
                        .unwrap_or_default();
                    if path_match(&library) {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "registry".into(),
                            label: format!("{service_name} 성능 카운터"),
                            size_kb: None,
                            path: format!(
                                r"HKLM|SYSTEM\CurrentControlSet\Services\{service_name}\Performance"
                            ),
                            confidence: "high".into(),
                            reason: "성능 카운터 DLL이 설치 폴더를 가리켜요".into(),
                    ..Default::default()
                });
                    }
                }
            }
            let mut publisher_guids: HashSet<String> = HashSet::new();
            if let Ok(root) = hive
                .open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers")
            {
                for guid in root.enum_keys().filter_map(|r| r.ok()) {
                    let Ok(key) = root.open_subkey(&guid) else {
                        continue;
                    };
                    let matched = [
                        "ResourceFileName",
                        "MessageFileName",
                        "ParameterFileName",
                    ]
                    .iter()
                    .any(|value_name| {
                        let data: String =
                            key.get_value::<String, _>(value_name).unwrap_or_default();
                        path_match(&data)
                    });
                    if matched {
                        publisher_guids.insert(guid.to_lowercase());
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "registry".into(),
                            label: format!("이벤트 공급자 {guid}"),
                            size_kb: None,
                            path: format!(
                                r"HKLM|SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{guid}"
                            ),
                            confidence: "high".into(),
                            reason: "이벤트 공급자 파일이 설치 폴더를 가리켜요".into(),
                    ..Default::default()
                });
                    }
                }
            }
            if !publisher_guids.is_empty() {
                if let Ok(root) = hive
                    .open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels")
                {
                    for channel in root.enum_keys().filter_map(|r| r.ok()) {
                        // 시스템 채널은 공급자가 일치해도 후보로 올리지 않는다.
                        if is_system_winevt_channel(&channel) {
                            continue;
                        }
                        let owner = hive
                            .open_subkey(format!(
                                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\{channel}"
                            ))
                            .and_then(|k| k.get_value::<String, _>("OwningPublisher"))
                            .unwrap_or_default();
                        if publisher_guids.contains(&owner.to_lowercase()) {
                            push_leftover(&mut out, &mut seen, Leftover {
                                kind: "registry".into(),
                                label: format!("이벤트 채널 {channel}"),
                                size_kb: None,
                                path: format!(
                                    r"HKLM|SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\{channel}"
                                ),
                                confidence: "high".into(),
                                reason: "이벤트 채널이 삭제한 프로그램 공급자 소유예요".into(),
                    ..Default::default()
                });
                        }
                    }
                }
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn scan_registry_deep(_query: &LeftoverQuery) -> Vec<Leftover> {
    Vec::new()
}

/// 환경 변수 PATH에 설치 폴더 구간이 남아 있는지 검사.
/// 구간이 설치 폴더와 같거나 그 아래일 때만 경계 검사로 매칭한다.
#[cfg(windows)]
fn scan_env_path(query: &LeftoverQuery) -> Vec<Leftover> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let mut out = Vec::new();
    let mut seen = HashMap::new();
    let Some(install) = install_dir_for_matching(query) else {
        return out;
    };
    let targets: [(&str, RegKey, &str); 2] = [
        (
            "HKLM",
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ),
        ("HKCU", RegKey::predef(HKEY_CURRENT_USER), "Environment"),
    ];
    for (hive_name, hive, key_path) in &targets {
        let Ok(key) = hive.open_subkey(key_path) else {
            continue;
        };
        let data: String = key.get_value::<String, _>("Path").unwrap_or_default();
        for segment in data.split(';') {
            let seg = segment.trim().trim_matches('"');
            if seg.is_empty() {
                continue;
            }
            let seg_path = PathBuf::from(expand_env(seg));
            if path_is_within(&seg_path, &install) {
                push_leftover(&mut out, &mut seen, Leftover {
                    kind: "envpath".into(),
                    label: format!("PATH: {seg}"),
                    size_kb: None,
                    path: format!(
                        r"{hive_name}|{key_path}::Path::{}",
                        encode_reg_value_name(seg)
                    ),
                    confidence: "high".into(),
                    reason: "환경 변수 PATH에 설치 폴더가 남아 있어요".into(),
                    ..Default::default()
                });
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn scan_env_path(_query: &LeftoverQuery) -> Vec<Leftover> {
    Vec::new()
}

/// 파일시스템 확장 검사: 주요 폴더 1단계 이름 매칭, Prefetch, Recent.
/// 문서/다운로드/바탕화면 같은 사용자 파일은 토큰만으로 올리지 않는다.
/// 게시자 폴더 자체는 올리지 않고 그 아래 프로그램 폴더만 본다.
fn scan_filesystem_deep(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashMap::new();
    let name_generic = is_generic_name(&query.name);
    let name_norm = normalize(&query.name);
    let publisher_norm = normalize(&query.publisher);
    let pub_tokens = publisher_tokens(&query.publisher);
    let install = install_dir_for_matching(query);
    let name_tokens = significant_name_tokens(&query.name);

    // (경로, 표시 이름, 사용자 파일 폴더인지)
    let mut bases: Vec<(PathBuf, &str, bool)> = Vec::new();
    for (var, label) in [
        ("ProgramFiles", "Program Files"),
        ("ProgramFiles(x86)", "Program Files (x86)"),
        ("ProgramData", "ProgramData"),
        ("LOCALAPPDATA", "AppData Local"),
        ("APPDATA", "AppData Roaming"),
        ("TEMP", "Temp"),
    ] {
        if let Some(p) = env_path(var) {
            bases.push((p, label, false));
        }
    }
    if let Some(public) = env_path("PUBLIC") {
        bases.push((public, "Public", true));
    }
    if let Some(profile) = env_path("USERPROFILE") {
        bases.push((profile.join(r"AppData\LocalLow"), "AppData LocalLow", false));
        bases.push((profile.join("Documents"), "문서", true));
        bases.push((profile.join("Downloads"), "다운로드", true));
        bases.push((profile.join("Desktop"), "바탕화면", true));
    }
    for (label, path) in user_shell_folders() {
        let label: &'static str = match label.as_str() {
            "문서" => "문서",
            "다운로드" => "다운로드",
            _ => "바탕화면",
        };
        bases.push((path, label, true));
    }
    for var in ["OneDrive", "OneDriveConsumer"] {
        if let Some(p) = env_path(var) {
            bases.push((p, "OneDrive", true));
        }
    }
    let mut base_seen: HashSet<String> = HashSet::new();
    bases.retain(|(base, _, _)| base_seen.insert(normalize_path_for_compare(base)));

    for (base, base_label, user_content) in &bases {
        // TEMP가 Windows\Temp를 가리키는 등 Windows 폴더 아래 베이스는
        // 삭제 검증에서 거부되므로 검사하지 않는다.
        if path_is_within(base, &windows_root()) {
            continue;
        }
        let category_start = out.len();
        let Ok(entries) = std::fs::read_dir(base) else {
            if base.is_dir() {
                note_scan_warning(format!("{base_label} 폴더를 읽지 못해 검사를 건너뛰었어요."));
            }
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            if out.len() - category_start >= 200 {
                note_scan_warning("일부 검사 카테고리가 상한(200개)에 닿아 나머지를 표시하지 않았어요.");
                break;
            }
            let path = entry.path();
            if let Some(dir) = &install {
                if normalize_path_for_compare(&path) == normalize_path_for_compare(dir) {
                    continue; // 설치 폴더는 scan_folders가 담당
                }
            }
            let entry_name = entry.file_name().to_string_lossy().to_string();
            let stem = path
                .file_stem()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| entry_name.clone());
            let is_dir = path.is_dir();

            // 게시자 폴더 자체는 후보 금지, 아래 프로그램 폴더만 본다.
            if is_dir
                && !*user_content
                && publisher_match(&entry_name, &publisher_norm, &pub_tokens)
                && normalize(&entry_name) != name_norm
            {
                if let Ok(children) = std::fs::read_dir(&path) {
                    for child in children.filter_map(|e| e.ok()) {
                        let child_path = child.path();
                        if let Some(dir) = &install {
                            if normalize_path_for_compare(&child_path)
                                == normalize_path_for_compare(dir)
                            {
                                continue;
                            }
                        }
                        let child_name = child.file_name().to_string_lossy().to_string();
                        let child_stem = child_path
                            .file_stem()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| child_name.clone());
                        let conf = higher_confidence(
                            higher_confidence(
                                name_match_with_publisher_context(
                                    &child_name,
                                    &name_norm,
                                    name_generic,
                                    true,
                                ),
                                name_match_with_publisher_context(
                                    &child_stem,
                                    &name_norm,
                                    name_generic,
                                    true,
                                ),
                            ),
                            higher_confidence(
                                token_match_confidence(&child_name, &name_tokens, true),
                                token_match_confidence(&child_stem, &name_tokens, true),
                            ),
                        );
                        if let Some(conf) = conf {
                            push_leftover(&mut out, &mut seen, Leftover {
                                kind: if child_path.is_dir() { "folder" } else { "file" }.into(),
                                label: child_name,
                                size_kb: leftover_size_kb(&child_path),
                                path: child_path.to_string_lossy().to_string(),
                                confidence: conf.into(),
                                reason: format!(
                                    "{base_label} 게시자 폴더 아래 이름이 일치하는 항목이 있어요"
                                ),
                    ..Default::default()
                });
                        }
                    }
                }
                continue;
            }

            let conf = if *user_content {
                // 사용자 파일은 전체 이름 정확 일치일 때만 low로 올린다.
                // 바로가기(.lnk)는 scan_shortcuts가 대상 경로로 판단한다.
                let is_lnk = path
                    .extension()
                    .map(|e| e.to_string_lossy().to_lowercase() == "lnk")
                    .unwrap_or(false);
                if !is_lnk
                    && (normalize(&entry_name) == name_norm
                        || normalize(&stem) == name_norm)
                {
                    // 일반명/짧은 이름도 전체 정확 일치면 low 표시 전용이다.
                    Some("low")
                } else {
                    None
                }
            } else {
                higher_confidence(
                    higher_confidence(
                        name_match_confidence(&entry_name, &name_norm, name_generic),
                        name_match_confidence(&stem, &name_norm, name_generic),
                    ),
                    higher_confidence(
                        token_match_confidence(&entry_name, &name_tokens, false),
                        token_match_confidence(&stem, &name_tokens, false),
                    ),
                )
            };
            if let Some(conf) = conf {
                push_leftover(&mut out, &mut seen, Leftover {
                    kind: if is_dir { "folder" } else { "file" }.into(),
                    label: entry_name,
                    size_kb: leftover_size_kb(&path),
                    path: path.to_string_lossy().to_string(),
                    confidence: conf.into(),
                    reason: format!("{base_label}에 이름이 일치하는 항목이 있어요"),
                    ..Default::default()
                });
            }
        }
    }

    // Prefetch: 설치 폴더 실행 파일명 또는 프로그램명 매칭 (.pf)
    // setup/update/app/install 같은 일반 exe명은 이름 근거가 없으면 제외한다.
    const GENERIC_EXE_STEMS: [&str; 16] = [
        "setup", "update", "updater", "app", "install", "installer", "uninstall",
        "uninstaller", "launcher", "helper", "service", "agent", "main", "start",
        "run", "client",
    ];
    let mut exe_stems: Vec<String> = Vec::new();
    if let Some(install_dir_path) = &install {
        // UNC 설치 폴더는 네트워크 접근을 피하려 읽지 않는다.
        if !is_unc_path(install_dir_path) {
            if let Ok(entries) = std::fs::read_dir(install_dir_path) {
            for entry in entries.filter_map(|e| e.ok()) {
                let path = entry.path();
                if path.extension().map(|e| e.to_string_lossy().to_lowercase() == "exe").unwrap_or(false) {
                    if let Some(stem) = path.file_stem() {
                        exe_stems.push(normalize(&stem.to_string_lossy()));
                    }
                }
            }
            }
        }
    }
    let prefetch = windows_root().join("Prefetch");
    if let Ok(entries) = std::fs::read_dir(&prefetch) {
        let category_start = out.len();
        for entry in entries.filter_map(|e| e.ok()) {
            if out.len() - category_start >= 200 {
                note_scan_warning("일부 검사 카테고리가 상한(200개)에 닿아 나머지를 표시하지 않았어요.");
                break;
            }
            let path = entry.path();
            if !path.extension().map(|e| e.to_string_lossy().to_lowercase() == "pf").unwrap_or(false) {
                continue;
            }
            let stem = path.file_stem().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            // "APP.EXE-1234ABCD"에서 실행 파일 이름 부분만 취한다.
            let exe_part = stem
                .to_uppercase()
                .split(".EXE-")
                .next()
                .unwrap_or_default()
                .to_string();
            let exe_norm = normalize(&exe_part);
            if exe_norm.is_empty() {
                continue;
            }
            let generic_exe = GENERIC_EXE_STEMS.contains(&exe_norm.as_str())
                || is_generic_name(&exe_part);
            let name_match = !name_generic
                && (exe_norm == name_norm || name_boundary_match(&exe_part, &name_norm));
            let token_conf = token_match_confidence(&exe_part, &name_tokens, false);
            let install_exe_match = exe_stems.iter().any(|e| e == &exe_norm);
            let conf = if install_exe_match && !generic_exe && name_match {
                Some("medium")
            } else if name_match {
                // 이름만으로는 약한 근거라 low.
                Some("low")
            } else if install_exe_match && !generic_exe {
                Some("medium")
            } else if token_conf.is_some() && !generic_exe {
                token_conf
            } else {
                None
            };
            if let Some(conf) = conf {
                push_leftover(&mut out, &mut seen, Leftover {
                    kind: "file".into(),
                    label: entry.file_name().to_string_lossy().to_string(),
                    size_kb: leftover_size_kb(&path),
                    path: path.to_string_lossy().to_string(),
                    confidence: conf.into(),
                    reason: "Prefetch 실행 기록이 남아 있어요".into(),
                    ..Default::default()
                });
            }
        }
    }

    // Recent 바로가기: 대상이 설치 폴더이거나 전체 이름 정확 일치일 때만
    if let Some(appdata) = env_path("APPDATA") {
        let recent = appdata.join(r"Microsoft\Windows\Recent");
        if let Ok(entries) = std::fs::read_dir(&recent) {
            for entry in entries.filter_map(|e| e.ok()) {
                let path = entry.path();
                if !path.extension().map(|e| e.to_string_lossy().to_lowercase() == "lnk").unwrap_or(false) {
                    continue;
                }
                let stem = path.file_stem().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                let link_target = shortcut_linkinfo_target(&path);
                let target_match = match (&link_target, &install) {
                    (Some(target), Some(dir)) => path_is_within(target, dir),
                    _ => false,
                };
                let target_outside = target_readable_outside_install(
                    link_target.as_deref(),
                    install.as_deref(),
                );
                let exact_name = !name_generic && normalize(&stem) == name_norm;
                if target_match || (exact_name && !target_outside) {
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "shortcut".into(),
                        label: stem,
                        size_kb: leftover_size_kb(&path),
                        path: path.to_string_lossy().to_string(),
                        confidence: if target_match { "high" } else { "low" }.into(),
                        reason: "최근 항목 바로가기가 남아 있어요".into(),
                    ..Default::default()
                });
                }
            }
        }
    }

    // MSI 캐시: Windows\Installer\{GUID} 폴더 (GUID는 Uninstall 키와 동일)
    let installer = windows_root().join("Installer");
    let guid = query.id.as_deref().and_then(|id| {
        let start = id.find('{')?;
        let end = id.find('}')?;
        if end > start {
            let candidate = &id[start..=end];
            if is_product_code_guid(candidate)
                && validate_single_path_component(candidate).is_ok()
            {
                return Some(candidate.to_string());
            }
        }
        None
    });
    if let Some(guid) = &guid {
        let path = installer.join(guid);
        if path.is_dir() {
            push_leftover(&mut out, &mut seen, Leftover {
                kind: "folder".into(),
                label: format!("MSI 캐시 {guid}"),
                size_kb: leftover_size_kb(&path),
                path: path.to_string_lossy().to_string(),
                confidence: "high".into(),
                reason: "Windows Installer 캐시 폴더가 남아 있어요".into(),
                    ..Default::default()
                });
        }
    }
    // 이름이 일치하는 Installer 하위 폴더 (토큰만이면 low)
    if !name_generic || !name_tokens.is_empty() {
        if let Ok(entries) = std::fs::read_dir(&installer) {
            for entry in entries.filter_map(|e| e.ok()) {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let entry_name = entry.file_name().to_string_lossy().to_string();
                // GUID 폴더만 삭제 검증이 허용하므로 그 외는 올리지 않는다.
                if !is_guid_segment(&entry_name) {
                    continue;
                }
                let conf = higher_confidence(
                    name_match_confidence(&entry_name, &name_norm, name_generic),
                    token_match_confidence(&entry_name, &name_tokens, false),
                );
                // 이름/토큰만으로는 약한 근거라 low를 유지한다.
                if let Some(conf) = conf {
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "folder".into(),
                        label: entry_name,
                        size_kb: leftover_size_kb(&path),
                        path: path.to_string_lossy().to_string(),
                        confidence: conf.into(),
                        reason: "Windows Installer 폴더에 이름이 일치하는 항목이 있어요".into(),
                    ..Default::default()
                });
                }
            }
        }
    }

    // AppData Local/Roaming/LocalLow 2~3단계: 이름에 프로그램명이 포함된 파일/폴더
    // 단일 토큰 일치는 low, 게시자 부모 폴더 아래 토큰 일치는 medium.
    if (!name_generic && alnum_count(&name_norm) >= 3) || !name_tokens.is_empty() {
        let mut appdata_bases: Vec<PathBuf> = Vec::new();
        for var in ["LOCALAPPDATA", "APPDATA"] {
            if let Some(base) = env_path(var) {
                appdata_bases.push(base);
            }
        }
        if let Some(profile) = env_path("USERPROFILE") {
            appdata_bases.push(profile.join(r"AppData\LocalLow"));
        }
        for base in appdata_bases {
            let category_start = out.len();
            let mut stack: Vec<(PathBuf, usize)> = vec![(base, 0)];
            while let Some((dir, depth)) = stack.pop() {
                if out.len() - category_start >= 200 {
                    note_scan_warning(
                        "일부 검사 카테고리가 상한(200개)에 닿아 나머지를 표시하지 않았어요.",
                    );
                    break;
                }
                let parent_is_publisher = dir
                    .file_name()
                    .map(|n| {
                        publisher_match(
                            &n.to_string_lossy(),
                            &publisher_norm,
                            &pub_tokens,
                        )
                    })
                    .unwrap_or(false);
                let Ok(entries) = std::fs::read_dir(&dir) else { continue };
                for entry in entries.filter_map(|e| e.ok()) {
                    let path = entry.path();
                    let entry_name = entry.file_name().to_string_lossy().to_string();
                    if entry_name == "io.github.leeyuj1n.dohwa-cleaner" {
                        continue;
                    }
                    let is_symlink = entry
                        .file_type()
                        .map(|t| t.is_symlink())
                        .unwrap_or(false);
                    let conf = if depth >= 1 {
                        higher_confidence(
                            name_match_with_publisher_context(
                                &entry_name,
                                &name_norm,
                                name_generic,
                                parent_is_publisher,
                            ),
                            token_match_confidence(
                                &entry_name,
                                &name_tokens,
                                parent_is_publisher,
                            ),
                        )
                    } else {
                        None
                    };
                    if let Some(conf) = conf {
                        let is_dir = path.is_dir() && !is_symlink;
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: if is_dir { "folder" } else { "file" }.into(),
                            label: entry_name,
                            size_kb: leftover_size_kb(&path),
                            path: path.to_string_lossy().to_string(),
                            confidence: conf.into(),
                            reason: "AppData 하위에 프로그램 이름이 포함된 항목이 있어요".into(),
                    ..Default::default()
                });
                        continue;
                    }
                    if depth < 2 && path.is_dir() && !is_symlink {
                        stack.push((path, depth + 1));
                    }
                }
            }
        }
    }
    out
}

/// 프론트가 준 검사 입력을 재검증한다.
/// id가 있으면 Uninstall 키를 다시 조회해 이름/게시자/설치 위치를
/// 레지스트리 값으로 우선 사용하고, 조회에 실패할 때만 프론트 값을 쓴다.
/// 공유 부모/루트 설치 위치는 비워서 설치 폴더로 취급하지 않는다.
#[cfg(windows)]
fn revalidate_leftover_query(mut query: LeftoverQuery) -> LeftoverQuery {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    if let Some(id) = query.id.clone() {
        if let Ok((hive_name, path)) = parse_program_id(&id) {
            let hive = if hive_name == "HKLM" {
                RegKey::predef(HKEY_LOCAL_MACHINE)
            } else {
                RegKey::predef(HKEY_CURRENT_USER)
            };
            if let Ok(key) = hive.open_subkey(path) {
                let get = |name: &str| {
                    key.get_value::<String, _>(name)
                        .unwrap_or_default()
                        .trim()
                        .to_string()
                };
                let registry_name = get("DisplayName");
                if !registry_name.is_empty() {
                    query.name = registry_name;
                }
                // 게시자/설치 위치는 레지스트리에 없으면 프론트 값을 믿지 않는다.
                query.publisher = get("Publisher");
                query.install_location = get("InstallLocation");
                query.uninstall_string = get("UninstallString");
                query.display_icon = get("DisplayIcon");
            }
        }
    }
    // UNC 설치 위치는 경로 매칭용으로 유지하고, 상대/공유 부모 등
    // 매칭조차 못 하는 값만 비운다.
    if install_location_for_matching(&query.install_location).is_none() {
        query.install_location = String::new();
    }
    query
}

/// 검사 취소 세대. cancel_scan_leftovers가 올리면 진행 중인 검사가
/// 부분 결과를 버리고 취소 오류로 끝난다(카테고리 스레드는 버려짐).
static SCAN_CANCEL_GEN: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// 스캔 항목이 삭제 검증(형식/보호 대상)에서 거부될 항목인지 검사한다.
/// 근거 재검증(설치 폴더 대조)은 삭제 시점에 따로 하며, 여기서는
/// "올려도 삭제가 거부되는" 항목을 스캔에서 제외하기 위한 것이다.
#[cfg(windows)]
fn leftover_passes_delete_validation(item: &Leftover) -> bool {
    match item.kind.as_str() {
        "folder" | "file" | "shortcut" => {
            let raw = PathBuf::from(item.path.trim().trim_matches('"'));
            match std::fs::symlink_metadata(&raw) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    validate_link_delete(&raw).is_ok()
                }
                Ok(_) => validate_fs_delete(&item.path).is_ok(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
            }
        }
        "registry" => match item.path.split_once('|') {
            Some((hive, path)) => validate_registry_delete(hive, path).is_ok(),
            None => false,
        },
        "startup" => match split_reg_value_item(&item.path) {
            Some((hive, key_path, value_name)) => {
                !value_name.trim().is_empty() && is_startup_run_key(hive, key_path)
            }
            None => false,
        },
        "regvalue" => match split_reg_value_item(&item.path) {
            Some((hive, key_path, value_name)) => {
                !value_name.trim().is_empty()
                    && validate_registry_value_delete(hive, key_path).is_ok()
            }
            None => false,
        },
        "envpath" => {
            // HKLM|...Environment::Path::<구간> 형식만 허용한다.
            let Some((hive, rest)) = item.path.split_once('|') else {
                return false;
            };
            let Some((key_and_value, segment)) = rest.rsplit_once("::") else {
                return false;
            };
            let Some((key_path, value_name)) = key_and_value.rsplit_once("::") else {
                return false;
            };
            value_name == "Path"
                && !segment.trim().is_empty()
                && ((hive == "HKLM"
                    && key_path
                        == r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
                    || (hive == "HKCU" && key_path == "Environment"))
        }
        "service" => validate_delete_external_name(&item.path, false)
            .map(|name| !is_core_service(&name))
            .unwrap_or(false),
        "task" => validate_delete_external_name(&item.path, true)
            .map(|name| {
                let lower = format!("\\{}", name.trim_start_matches('\\').to_lowercase());
                lower != "\\microsoft"
                    && !lower.starts_with(r"\microsoft\")
                    && !name.contains("..")
                    && !name.contains(['*', '?'])
            })
            .unwrap_or(false),
        "firewall" => validate_delete_external_name(&item.path, false)
            .map(|name| {
                !name.eq_ignore_ascii_case("all") && name != "*" && !name.contains('=')
            })
            .unwrap_or(false),
        "driver" => is_published_driver_name(&item.path),
        _ => false,
    }
}

#[cfg(windows)]
fn scan_leftovers_impl(
    query: LeftoverQuery,
    monitors: Vec<MonitorRecord>,
) -> Result<Vec<Leftover>, String> {
    let query = revalidate_leftover_query(query);
    let cancel_gen = SCAN_CANCEL_GEN.load(std::sync::atomic::Ordering::SeqCst);
    // 카테고리를 병렬로 돌리되 전체 타임아웃(120초)과 취소를 지원한다.
    // 시간 안에 못 끝낸 카테고리는 경고와 함께 부분 결과로 반환한다.
    type CategoryResult = (&'static str, Vec<Leftover>, Vec<String>);
    let (tx, rx) = std::sync::mpsc::channel::<CategoryResult>();
    let categories: Vec<(&'static str, fn(&LeftoverQuery) -> Vec<Leftover>)> = vec![
        ("폴더", scan_folders),
        ("바로가기", scan_shortcuts),
        ("레지스트리", scan_registry),
        ("서비스", scan_services),
        ("예약 작업", scan_tasks),
        ("방화벽", scan_firewall),
        ("레지스트리 심층", scan_registry_deep),
        ("파일시스템 심층", scan_filesystem_deep),
        ("PATH", scan_env_path),
        ("드라이버", scan_drivers),
    ];
    let total_categories = categories.len();
    for (name, scan_fn) in categories {
        let tx = tx.clone();
        let query = query.clone();
        std::thread::spawn(move || {
            let _ = take_scan_warnings();
            let items = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                scan_fn(&query)
            }));
            let (items, mut warnings) = match items {
                Ok(items) => (items, take_scan_warnings()),
                Err(_) => (
                    Vec::new(),
                    vec![format!("{name} 검사가 중단됐어요.")],
                ),
            };
            warnings.dedup();
            let _ = tx.send((name, items, warnings));
        });
    }
    drop(tx);
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(120);
    let mut category_items: Vec<Vec<Leftover>> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut received = 0usize;
    while received < total_categories {
        if SCAN_CANCEL_GEN.load(std::sync::atomic::Ordering::SeqCst) != cancel_gen {
            return Err("잔여 항목 검사가 취소됐어요.".into());
        }
        let wait = deadline
            .saturating_duration_since(std::time::Instant::now())
            .min(std::time::Duration::from_millis(500));
        if wait.is_zero() {
            warnings.push(format!(
                "검사가 제한 시간(120초)을 넘어 {}개 카테고리 결과를 표시하지 않았어요.",
                total_categories - received
            ));
            break;
        }
        match rx.recv_timeout(wait) {
            Ok((_name, items, category_warnings)) => {
                received += 1;
                category_items.push(items);
                for warning in category_warnings {
                    if !warnings.contains(&warning) {
                        warnings.push(warning);
                    }
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    // 설치 모니터링 기록을 먼저 넣어 확실한 항목으로 표시한다.
    // 병합 단계의 카테고리 상한(push_leftover)이 전체를 자르지 않게
    // 상한을 넘는 병합은 아래 전체 상한에서 경고와 함께 처리한다.
    let monitor_items = monitor_leftovers(&query, &monitors);
    for warning in take_scan_warnings() {
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    let mut out: Vec<Leftover> = Vec::new();
    let mut index_by_key: HashMap<String, usize> = HashMap::new();
    for item in monitor_items
        .into_iter()
        .chain(category_items.into_iter().flatten())
    {
        let key = format!("{}|{}", item.kind, item.path.to_lowercase());
        if let Some(&index) = index_by_key.get(&key) {
            if confidence_rank(&item.confidence)
                > confidence_rank(&out[index].confidence)
            {
                out[index] = item;
            }
        } else {
            index_by_key.insert(key, out.len());
            out.push(item);
        }
    }
    // 상위 폴더가 목록에 있으면 그 아래 하위 항목은 중복이라 제거하되,
    // 부모 신뢰도가 자식 이상일 때만 제거한다 (확실한 자식을 낮은 부모에
    // 묻히게 하지 않기 위함).
    let folders: Vec<(PathBuf, u8)> = out
        .iter()
        .filter(|i| i.kind == "folder")
        .map(|i| {
            (
                PathBuf::from(i.path.trim().trim_matches('"')),
                confidence_rank(&i.confidence),
            )
        })
        .collect();
    out.retain(|item| {
        if !matches!(item.kind.as_str(), "folder" | "file" | "shortcut") {
            return true;
        }
        let item_path = PathBuf::from(item.path.trim().trim_matches('"'));
        let item_rank = confidence_rank(&item.confidence);
        !folders.iter().any(|(folder, folder_rank)| {
            *folder_rank >= item_rank
                && normalize_path_for_compare(&item_path)
                    != normalize_path_for_compare(folder)
                && path_is_within(&item_path, folder)
        })
    });
    // 삭제 검증에서 거부될 항목은 올리지 않는다(개수는 경고로 고지).
    let before_filter = out.len();
    out.retain(|item| leftover_passes_delete_validation(item));
    let dropped = before_filter - out.len();
    if dropped > 0 {
        warnings.push(format!(
            "삭제할 수 없는 보호 항목 {dropped}개는 목록에서 제외했어요."
        ));
    }
    let rank = |c: &str| match c {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    };
    out.sort_by(|a, b| {
        rank(&a.confidence)
            .cmp(&rank(&b.confidence))
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
    });
    // 전체 상한: 확실한 항목부터 남기고 잘린 개수를 경고한다.
    const SCAN_TOTAL_CAP: usize = 2000;
    if out.len() > SCAN_TOTAL_CAP {
        let excess = out.len() - SCAN_TOTAL_CAP;
        out.truncate(SCAN_TOTAL_CAP);
        warnings.push(format!(
            "검사 항목이 전체 상한({SCAN_TOTAL_CAP}개)을 넘어 {excess}개를 표시하지 않았어요."
        ));
    }
    // 삭제 시점 재검증 근거를 각 항목에 실어 프론트가 그대로 돌려보낸다.
    for item in &mut out {
        item.program_id = query.id.clone();
        item.program_name = Some(query.name.clone());
        item.publisher = Some(query.publisher.clone());
        item.install_location = Some(query.install_location.clone());
    }
    // 검사 실패/상한 경고는 빈 결과와 구분되게 low 항목으로 표시한다.
    // kind가 scan-warning이라 삭제 요청에 섞여도 삭제 검증에서 거부된다.
    for (index, warning) in warnings.into_iter().enumerate() {
        out.push(Leftover {
            kind: "scan-warning".into(),
            path: format!("scan-warning:{index}"),
            label: "검사 경고".into(),
            confidence: "low".into(),
            reason: warning,
            size_kb: None,
            program_id: query.id.clone(),
            program_name: Some(query.name.clone()),
            publisher: Some(query.publisher.clone()),
            install_location: Some(query.install_location.clone()),
        });
    }
    Ok(out)
}

#[cfg(not(windows))]
fn scan_leftovers_impl(
    _query: LeftoverQuery,
    _monitors: Vec<MonitorRecord>,
) -> Result<Vec<Leftover>, String> {
    Err("잔여 항목 검사는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn scan_leftovers(
    app: AppHandle,
    query: LeftoverQuery,
) -> Result<Vec<Leftover>, String> {
    let monitors = read_monitors(&app).unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || scan_leftovers_impl(query, monitors))
        .await
        .map_err(|e| e.to_string())?
}

/// 진행 중인 잔여 항목 검사를 취소한다 (전부 취소된다).
#[tauri::command]
fn cancel_scan_leftovers() -> bool {
    SCAN_CANCEL_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    true
}

// ---------------------------------------------------------------------------
// 잔여 항목 삭제 (경로 검증 + 백업 + 병렬 처리)
// ---------------------------------------------------------------------------

fn path_components_lower(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect()
}

/// 검증 거부 오류 접두사. 관리자 재시도/프로세스 종료 재시도는 이 접두사가
/// 붙은 실패를 다시 시도하지 않는다 (권한으로 해결될 문제가 아니기 때문).
const VALIDATION_ERROR_PREFIX: &str = "삭제 거부(검증): ";

fn validation_error(message: &str) -> String {
    format!("{VALIDATION_ERROR_PREFIX}{message}")
}

fn is_validation_error(error: &str) -> bool {
    error.starts_with(VALIDATION_ERROR_PREFIX)
}

/// PowerShell 작은따옴표 문자열 이스케이프 (삭제 구간 전용).
fn delete_ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

/// System32 절대경로로 외부 명령을 실행한다 (PATH/현재 폴더 탐색 금지).
/// 반환: (성공 여부, stdout, stderr). stderr는 stdout과 분리해 돌려준다.
fn run_system_command(
    exe_name: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Result<(bool, String, String), String> {
    let mut cmd = std::process::Command::new(system32_exe(exe_name));
    cmd.args(args);
    let (ok, _code, stdout, stderr) = run_command_timeout(&mut cmd, timeout_secs)?;
    Ok((ok, stdout, stderr))
}

/// PowerShell 절대경로로 스크립트를 실행한다.
fn run_powershell_timeout(
    script: &str,
    timeout_secs: u64,
) -> Result<(bool, String, String), String> {
    let script = wrap_powershell_script(script);
    let mut cmd = std::process::Command::new(powershell_exe());
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    let (ok, _code, stdout, stderr) = run_command_timeout(&mut cmd, timeout_secs)?;
    Ok((ok, stdout, stderr))
}

/// Start-Process -Verb RunAs 실패를 UAC 취소(1223)와 그 외 오류로
/// 구분하는 PowerShell catch 조각. 마커를 stdout에 남긴다.
const PS_ELEVATION_CATCH: &str = "catch { $code = 0; \
     try { $code = [int]$_.Exception.NativeErrorCode } catch {}; \
     if ($code -eq 0) { try { $code = [int]$_.Exception.InnerException.NativeErrorCode } catch {} }; \
     if ($code -eq 1223) { Write-Output 'DOHWA_UAC_CANCELLED'; exit 1223 }; \
     Write-Output ('DOHWA_ELEVATION_FAILED:' + $code + ':' + $_.Exception.Message); exit 1 }";

/// 승격 스크립트 출력에서 UAC 취소/승격 실패를 구분한다.
/// 반환: Some(오류 메시지)면 승격 자체 실패, None이면 자식 종료 코드로 판단.
fn elevation_failure_message(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let line = line.trim();
        if line == "DOHWA_UAC_CANCELLED" {
            return Some("관리자 권한 승인이 취소됐어요.".into());
        }
        if let Some(rest) = line.strip_prefix("DOHWA_ELEVATION_FAILED:") {
            let mut parts = rest.splitn(2, ':');
            let code = parts.next().unwrap_or_default().trim();
            let message: String = parts
                .next()
                .unwrap_or_default()
                .trim()
                .chars()
                .take(200)
                .collect();
            return Some(if code.is_empty() || code == "0" {
                format!("관리자 권한으로 실행하지 못했어요. {message}")
            } else {
                format!("관리자 권한으로 실행하지 못했어요. (오류 {code} {message})")
            });
        }
    }
    None
}

fn is_uac_cancelled(stdout: &str) -> bool {
    stdout.lines().any(|line| line.trim() == "DOHWA_UAC_CANCELLED")
}

/// PowerShell 스크립트를 실행하고 종료 코드까지 반환한다.
/// 환경변수는 (이름, 값) 목록으로 넘겨 스크립트 주입을 막는다.
fn run_powershell_timeout_code(
    script: &str,
    timeout_secs: u64,
    envs: &[(&str, &str)],
) -> Result<(bool, Option<i32>, String, String), String> {
    let script = wrap_powershell_script(script);
    let mut cmd = std::process::Command::new(powershell_exe());
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    for (name, value) in envs {
        cmd.env(name, value);
    }
    run_command_timeout(&mut cmd, timeout_secs)
}

/// 명령 실패 메시지로 쓸 짧은 요약 (stderr 우선).
fn command_error_summary(stdout: &str, stderr: &str, limit: usize) -> String {
    let source = if stderr.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    source
        .trim()
        .chars()
        .take(limit)
        .collect::<String>()
        .replace(['\r', '\n'], " ")
}

/// 스캔 구간 인코딩(% : | \ / 제어문자만 %XX)의 역변환.
/// %XX가 없으면 원본 그대로다 (옛 시작 프로그램 토글 형식 하위호환).
/// 인코딩 대상이 아닌 %XX(예: %20)는 옛 형식의 리터럴로 보고 그대로 둔다.
fn percent_decode_reg_name(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out = String::with_capacity(encoded.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hex = &encoded[i + 1..i + 3];
            if let Ok(value) = u8::from_str_radix(hex, 16) {
                let decoded = value as char;
                if matches!(decoded, '%' | ':' | '|' | '\\' | '/') || decoded.is_control() {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
        }
        // UTF-8 문자 경계를 깨지 않게 한 문자씩 복사한다.
        let ch_len = encoded[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&encoded[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// "HKCU|<키 경로>::<인코딩된 값 이름>"을 나눈다.
/// 인코딩 결과에는 ':'가 없으므로 마지막 "::" 뒤 전체가 값 이름이다.
fn split_reg_value_item(path: &str) -> Option<(&str, &str, String)> {
    let (hive_name, rest) = path.split_once('|')?;
    let (key_path, encoded_name) = rest.rsplit_once("::")?;
    Some((hive_name, key_path, percent_decode_reg_name(encoded_name)))
}

/// "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" GUID 형식인지 검사한다.
fn is_guid_segment(segment: &str) -> bool {
    let inner = segment
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(segment);
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let lengths = [8usize, 4, 4, 4, 12];
    parts.iter().zip(lengths.iter()).all(|(part, len)| {
        part.len() == *len && part.chars().all(|c| c.is_ascii_hexdigit())
    })
}

/// 삭제하면 Windows가 망가지는 핵심 서비스 목록 (소문자).
fn is_core_service(name: &str) -> bool {
    const CORE_SERVICES: &[&str] = &[
        "rpcss", "rpceptmapper", "dcomlaunch", "lsm", "winmgmt", "eventlog",
        "schedule", "profsvc", "sens", "cryptsvc", "dhcp", "dnscache",
        "lanmanworkstation", "lanmanserver", "plugplay", "power",
        "usermanager", "bfe", "mpssvc", "windefend", "wuauserv", "samss",
        "netlogon", "securityhealthservice", "trustedinstaller", "msiserver",
        "bits", "dosvc", "usosvc", "waasmedicsvc", "spooler", "themes",
        "audiosrv", "audioendpointbuilder", "fontcache", "netprofm",
        "nlasvc", "iphlpsvc", "lmhosts", "tcpip", "netbt", "afd", "nsiproxy",
        "ksecpkg", "cng", "wersvc", "wercplsupport", "diagtrack", "sense",
        "wdiservicehost", "wdisystemhost", "sppsvc", "sppnotification",
        "gpsvc", "seclogon", "winhttpautoproxysvc", "w32time", "eventsystem",
        "comsysapp", "msdtc", "vss", "swprv", "wbengine", "defragsvc",
        "searchindexer", "wsearch", "sysmain", "appinfo", "appidsvc",
        "applockerfltr", "cdpusersvc", "onesyncsvc", "pimindexmaintenancesvc",
        "unistacksvcgroup", "wlansvc", "wwansvc", "dot3svc", "eaphost",
        "ikeext", "policyagent", "remoteregistry", "termservice",
        "umrdpservice", "sessionenv", "rdpdr", "termsrvlicensing",
        "lanmanserver", "browser", "server", "workstation", "alerter",
        "acpi", "disk", "partmgr", "volmgr", "volsnap", "mountmgr",
        "fvevol", "rdyboost", "pdc", "intelppm", "amdppm", "ksecdd",
        "clfs", "cdfs", "dfsrs", "dfsr", "ntfrs", "kdc", "ntds", "ismserv",
        "dns", "dhcpserver", "iisadmin", "w3svc", "was", "smtpsvc",
    ];
    let lower = name.trim().to_lowercase();
    if CORE_SERVICES.contains(&lower.as_str()) {
        return true;
    }
    // 사용자별 서비스 인스턴스(CDPUserSvc_1a2b3 등)는 접두사로 판단한다.
    if let Some((base, suffix)) = lower.rsplit_once('_') {
        if !suffix.is_empty()
            && suffix.chars().all(|c| c.is_ascii_hexdigit())
            && CORE_SERVICES.contains(&base)
        {
            return true;
        }
    }
    false
}

/// 서비스/작업/방화벽 이름 검증 (삭제 구간 전용, 인젝션 방지).
fn validate_delete_external_name(name: &str, allow_backslash: bool) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 512 {
        return Err(validation_error("잘못된 이름이에요."));
    }
    if name.chars().any(|c| {
        c == '"' || c.is_control() || (!allow_backslash && (c == '\\' || c == '/'))
    }) {
        return Err(validation_error("허용되지 않은 문자가 들어 있어요."));
    }
    if name.starts_with('-') {
        return Err(validation_error("허용되지 않은 이름이에요."));
    }
    Ok(name.to_string())
}

/// pnputil 게시 이름(oem<숫자>.inf) 형식인지 검증한다 (삭제 구간 전용).
fn is_published_driver_name_delete(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    let Some(rest) = lower.strip_prefix("oem") else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(".inf") else {
        return false;
    };
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

/// ProfileList에 등록된 다른 사용자 프로필 경로들 (본인 프로필 제외).
/// 비표준 프로필 위치(D:\Profiles 등) 보호용이며 한 번만 읽어 캐시한다.
fn other_user_profiles() -> Vec<PathBuf> {
    static CACHE: std::sync::OnceLock<Vec<PathBuf>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            #[allow(unused_mut)] // 비Windows에서는 채우지 않는다
            let mut profiles = Vec::new();
            #[cfg(windows)]
            {
                use winreg::enums::HKEY_LOCAL_MACHINE;
                use winreg::RegKey;
                let own = env_path("USERPROFILE").map(|p| {
                    normalize_path_for_compare(
                        &std::fs::canonicalize(&p).unwrap_or(p),
                    )
                });
                let hive = RegKey::predef(HKEY_LOCAL_MACHINE);
                if let Ok(root) = hive.open_subkey(
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
                ) {
                    for sid in root.enum_keys().filter_map(|r| r.ok()) {
                        let Ok(key) = root.open_subkey(&sid) else {
                            continue;
                        };
                        let Ok(raw) =
                            key.get_value::<String, _>("ProfileImagePath")
                        else {
                            continue;
                        };
                        let path = PathBuf::from(expand_env(raw.trim()));
                        if !is_absolute_windows_path(&path)
                            || is_unc_path(&path)
                        {
                            continue;
                        }
                        let canonical_path =
                            std::fs::canonicalize(&path).unwrap_or(path);
                        if own.as_deref()
                            == Some(
                                normalize_path_for_compare(&canonical_path)
                                    .as_str(),
                            )
                        {
                            continue;
                        }
                        // 시스템 프로필(systemprofile 등)은 Windows 루트
                        // 보호가 이미 담당한다.
                        profiles.push(canonical_path);
                    }
                }
            }
            profiles
        })
        .clone()
}

/// canonicalize된(또는 링크 위치로 확정한) 경로가 삭제 보호 대상인지 검사한다.
/// 링크 자체 삭제에서는 링크가 놓인 위치를 넘겨 대상 경로와 혼동하지 않는다.
fn validate_canonical_fs_path(canonical: &Path) -> Result<(), String> {
    let components = path_components_lower(canonical);
    if components.is_empty() {
        return Err(validation_error("드라이브 루트는 삭제할 수 없어요."));
    }
    // 어느 드라이브에서든 전체를 보호하는 시스템 폴더
    const ROOT_PROTECTED_ALL: [&str; 5] = [
        "$recycle.bin",
        "recovery",
        "efi",
        "system volume information",
        "$winreagent",
    ];
    if ROOT_PROTECTED_ALL.contains(&components[0].as_str()) {
        return Err(validation_error("시스템 폴더는 삭제할 수 없어요."));
    }
    if components.iter().any(|c| c == "$recycle.bin") {
        return Err(validation_error("휴지통 폴더는 삭제할 수 없어요."));
    }
    // 드라이브 루트 바로 아래 시스템 폴더 자체는 거부
    const ROOT_DENY_SELF: [&str; 11] = [
        "windows",
        "users",
        "program files",
        "program files (x86)",
        "programdata",
        "boot",
        "perflogs",
        "windows.old",
        "$windows.~ws",
        "$windows.~bt",
        "documents and settings",
    ];
    if components.len() == 1 && ROOT_DENY_SELF.contains(&components[0].as_str()) {
        return Err(validation_error("시스템 폴더는 삭제할 수 없어요."));
    }
    // 자격증명 폴더는 어느 위치에 있든 전체 보호한다.
    if components
        .iter()
        .any(|c| matches!(c.as_str(), ".ssh" | ".gnupg" | ".aws"))
    {
        return Err(validation_error(
            "자격증명 폴더(.ssh/.gnupg/.aws)는 삭제할 수 없어요.",
        ));
    }
    // 실제 Windows 루트(GetWindowsDirectoryW, 비표준 위치 포함) 아래는
    // 전부 거부한다. Prefetch .pf와 Installer {GUID} 캐시만 예외이며,
    // 다른 드라이브의 Windows\Installer는 예외가 아니다.
    let win_root = windows_root();
    let win_root_canonical =
        std::fs::canonicalize(&win_root).unwrap_or_else(|_| win_root.clone());
    if path_is_within(canonical, &win_root_canonical) {
        let relative: Vec<String> = canonical
            .strip_prefix(&win_root_canonical)
            .map(|rel| {
                rel.components()
                    .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        let is_prefetch = relative.len() == 2
            && relative[0] == "prefetch"
            && relative[1].ends_with(".pf");
        let is_msi_cache = relative.len() >= 2
            && relative[0] == "installer"
            && is_guid_segment(&relative[1]);
        if !is_prefetch && !is_msi_cache {
            return Err(validation_error(
                "Windows 폴더 안의 항목은 삭제할 수 없어요.",
            ));
        }
        return Ok(());
    }
    // 루트 바로 아래 Windows 폴더 자체/하위도 거부한다 (다른 드라이브 포함).
    if components.first().map(|c| c.as_str()) == Some("windows") {
        return Err(validation_error(
            "Windows 폴더 안의 항목은 삭제할 수 없어요.",
        ));
    }
    // 비표준 위치의 다른 사용자 프로필(ProfileList 기준)도 전체 보호한다.
    for profile in other_user_profiles() {
        if path_is_within(canonical, &profile) {
            return Err(validation_error(
                "다른 사용자 프로필은 삭제할 수 없어요.",
            ));
        }
    }
    // WindowsApps(스토어 앱 저장소)는 전체 보호
    if components[0] == "windowsapps"
        || components.windows(2).any(|w| {
            (w[0] == "program files" || w[0] == "program files (x86)")
                && w[1] == "windowsapps"
        })
    {
        return Err(validation_error(
            "WindowsApps 폴더는 삭제할 수 없어요.",
        ));
    }
    // 다른 사용자 프로필은 전체 보호, Public은 셸 폴더 자체만 보호
    if components[0] == "users" && components.len() >= 2 {
        let own_profile = env_path("USERPROFILE")
            .map(|p| std::fs::canonicalize(&p).unwrap_or(p));
        let within_own = own_profile
            .as_ref()
            .map(|profile| path_is_within(canonical, profile))
            .unwrap_or(false);
        if !within_own {
            if components[1] == "public" {
                const PUBLIC_SHELL: [&str; 6] = [
                    "desktop", "documents", "downloads", "pictures", "music", "videos",
                ];
                if components.len() <= 2
                    || (components.len() == 3
                        && PUBLIC_SHELL.contains(&components[2].as_str()))
                {
                    return Err(validation_error("보호된 폴더는 삭제할 수 없어요."));
                }
            } else {
                return Err(validation_error(
                    "다른 사용자 프로필은 삭제할 수 없어요.",
                ));
            }
        }
    }

    // 보호 폴더 자체이거나 그 상위 폴더이면 거부
    let mut protected: Vec<PathBuf> = Vec::new();
    protected.push(windows_root());
    for var in [
        "USERPROFILE",
        "PUBLIC",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
    ] {
        if let Some(p) = env_path(var) {
            protected.push(p);
        }
    }
    if let Some(profile) = env_path("USERPROFILE") {
        if let Some(parent) = profile.parent() {
            protected.push(parent.to_path_buf()); // C:\Users
        }
        // 본인 셸 폴더 자체는 보호한다. 그 안의 프로그램 폴더/바로가기는
        // 잔여 항목으로 선택될 수 있어 허용한다 (.ssh만 전체 보호, 아래).
        for sub in [
            "Desktop",
            "Documents",
            "Downloads",
            "Pictures",
            "Videos",
            "Music",
            "OneDrive",
            "AppData",
            r"AppData\Local",
            r"AppData\Roaming",
            r"AppData\LocalLow",
            "Saved Games",
            "Contacts",
            "Links",
            "Searches",
            "Favorites",
            "3D Objects",
        ] {
            protected.push(profile.join(sub));
        }
        // .ssh는 키가 들어 있어 전체 보호
        let ssh_dir = profile.join(".ssh");
        let ssh_canonical = std::fs::canonicalize(&ssh_dir).unwrap_or(ssh_dir);
        if path_is_within(canonical, &ssh_canonical) {
            return Err(validation_error(".ssh 폴더는 삭제할 수 없어요."));
        }
    }
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Some(p) = env_path(var) {
            // Common Files 자체는 보호, 그 아래 프로그램 폴더는 허용
            protected.push(p.join("Common Files"));
            protected.push(p.join(r"Common Files\Microsoft Shared"));
            protected.push(p.join(r"Common Files\System"));
        }
    }
    if let Some(pd) = env_path("ProgramData") {
        // ProgramData\Microsoft 자체는 보호, 시작 메뉴 바로가기 등
        // 그 아래 항목은 잔여 항목일 수 있어 허용한다.
        protected.push(pd.join("Microsoft"));
        protected.push(pd.join(r"Microsoft\Windows"));
        protected.push(pd.join(r"Microsoft\Windows\Start Menu"));
        protected.push(pd.join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    for var in ["LOCALAPPDATA", "APPDATA"] {
        if let Some(p) = env_path(var) {
            protected.push(p.join("Microsoft"));
            protected.push(p.join("Programs"));
        }
    }
    for p in &protected {
        let p_canonical = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        if normalize_path_for_compare(canonical) == normalize_path_for_compare(&p_canonical) {
            return Err(validation_error("보호된 폴더는 삭제할 수 없어요."));
        }
        // 보호 폴더의 상위 폴더를 지우려는 경우
        if path_is_within(&p_canonical, canonical) {
            return Err(validation_error(
                "보호된 폴더를 포함하는 경로는 삭제할 수 없어요.",
            ));
        }
    }
    Ok(())
}

/// 삭제해도 되는 파일/폴더 경로인지 검증하고 정규화된 경로를 반환한다.
/// 링크(심볼릭링크/정션)는 대상을 따라가지 않기 위해 여기서 거부한다.
/// 링크 자체 삭제는 delete_one_item이 위치 기준으로 따로 처리한다.
/// 이미 없는 항목은 호출 쪽에서 먼저 성공 처리하므로, 여기서
/// canonicalize가 실패하면 fail-closed로 거부한다.
fn validate_fs_delete(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return Err(validation_error("빈 경로는 삭제할 수 없어요."));
    }
    let path = PathBuf::from(trimmed);
    if is_unc_path(&path) || is_device_path(&path) {
        return Err(validation_error(
            "네트워크/장치 경로는 삭제할 수 없어요.",
        ));
    }
    if !is_absolute_windows_path(&path) {
        return Err(validation_error(
            "절대 경로만 삭제할 수 있어요. (상대/드라이브 상대 경로 거부)",
        ));
    }
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(validation_error(
                "링크 경로는 대상을 따라가지 않기 위해 여기서 삭제하지 않아요.",
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("이미 없거나 접근할 수 없는 항목이에요.".into());
        }
        Err(_) => {
            return Err(validation_error(
                "경로를 확인할 수 없어 삭제하지 않았어요.",
            ));
        }
    }
    let canonical = std::fs::canonicalize(&path).map_err(|_| {
        validation_error("경로를 확인할 수 없어 삭제하지 않았어요.")
    })?;
    if is_unc_path(&canonical) {
        return Err(validation_error(
            "네트워크 경로를 가리키는 항목은 삭제할 수 없어요.",
        ));
    }
    validate_canonical_fs_path(&canonical)?;
    Ok(canonical)
}

/// 링크 자체를 지워도 되는지 링크가 놓인 위치 기준으로 검증한다.
/// 반환값은 부모 폴더를 확정한 링크 경로이며, 대상은 건드리지 않는다.
fn validate_link_delete(raw: &Path) -> Result<PathBuf, String> {
    if is_unc_path(raw) || is_device_path(raw) {
        return Err(validation_error(
            "네트워크/장치 경로는 삭제할 수 없어요.",
        ));
    }
    if !is_absolute_windows_path(raw) {
        return Err(validation_error(
            "절대 경로만 삭제할 수 있어요. (상대/드라이브 상대 경로 거부)",
        ));
    }
    let file_name = raw
        .file_name()
        .ok_or_else(|| validation_error("링크 이름을 확인할 수 없어요."))?;
    let parent = raw
        .parent()
        .ok_or_else(|| validation_error("링크 위치를 확인할 수 없어요."))?;
    let parent_canonical = std::fs::canonicalize(parent).map_err(|_| {
        validation_error("링크 위치를 확인할 수 없어 삭제하지 않았어요.")
    })?;
    if is_unc_path(&parent_canonical) {
        return Err(validation_error(
            "네트워크 경로의 링크는 삭제할 수 없어요.",
        ));
    }
    let link_path = parent_canonical.join(file_name);
    validate_canonical_fs_path(&link_path)?;
    Ok(link_path)
}

/// 레지스트리 경로를 조각으로 나누고 형식을 검증한다.
fn registry_segments(path: &str) -> Result<Vec<String>, String> {
    if path.is_empty()
        || path.starts_with('\\')
        || path.ends_with('\\')
        || path.chars().any(|c| c.is_control())
    {
        return Err(validation_error("잘못된 레지스트리 경로예요."));
    }
    let segments: Vec<String> = path.split('\\').map(|s| s.to_string()).collect();
    if segments
        .iter()
        .any(|s| s.trim().is_empty() || s == "." || s == "..")
    {
        return Err(validation_error("잘못된 레지스트리 경로예요."));
    }
    Ok(segments)
}

fn registry_segments_lower(path: &str) -> Result<Vec<String>, String> {
    Ok(registry_segments(path)?
        .iter()
        .map(|s| s.to_lowercase())
        .collect())
}

/// SOFTWARE 뒤 WOW6432Node를 건너뛴 조각들을 반환한다.
fn software_rest_segments(segments: &[String]) -> Option<&[String]> {
    if segments.first().map(|s| s.as_str()) != Some("software") {
        return None;
    }
    if segments.get(1).map(|s| s.as_str()) == Some("wow6432node") {
        segments.get(2..)
    } else {
        segments.get(1..)
    }
}

/// Classes 아래 공용 등록이라 전체/하위를 지우면 안 되는 이름인지 검사한다.
/// 확장자 키 중 시스템 실행과 직결되는 것만 막고, 프로그램 전용
/// 확장자(.xyz 등)는 허용한다.
fn is_protected_classes_name(name: &str) -> bool {
    const PROTECTED: &[&str] = &[
        "*", "directory", "drive", "folder", "unknown", "allfilesystemobjects",
        "desktopbackground", "lnkfile", "exefile", "comfile", "batfile",
        "cmdfile", "scrfile", "piffile", "htafile", "mscfile", "cplfile",
        "dllfile", "sysfile", "inffile", "regfile", "urlfile", "jarfile",
        "application", "appref-ms", "gadget", "vbsfile", "jsfile",
        "wsffile", "ps1file", "chmfile", "ocxfile",
    ];
    if PROTECTED.contains(&name) {
        return true;
    }
    const PROTECTED_EXTENSIONS: &[&str] = &[
        ".exe", ".com", ".bat", ".cmd", ".scr", ".pif", ".msi", ".msp",
        ".hta", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".ps1",
        ".reg", ".lnk", ".url", ".cpl", ".dll", ".sys", ".ocx", ".inf",
        ".chm", ".jar", ".application", ".appref-ms", ".gadget", ".msc",
    ];
    PROTECTED_EXTENSIONS.contains(&name)
}

/// SOFTWARE\<벤더> 루트 자체로 알려진 이름인지 검사한다.
/// 프로그램 이름과 같은 단일 키는 아래 구조 검사로 따로 판단한다.
fn is_known_vendor_root(name: &str) -> bool {
    const VENDORS: &[&str] = &[
        "microsoft", "adobe", "google", "mozilla", "oracle", "intel", "amd",
        "nvidia", "apple", "samsung", "lg", "logitech", "razer", "corsair",
        "msi", "asus", "gigabyte", "dell", "hp", "lenovo", "valve",
        "epic games", "riot games", "blizzard entertainment",
        "electronic arts", "ubisoft", "autodesk", "vmware", "citrix", "ibm",
        "sap", "cisco", "broadcom", "realtek", "qualcomm", "mediatek",
        "toshiba", "sony", "panasonic", "canon", "epson", "brother",
        "xerox", "konica minolta", "ricoh", "sharp", "fujitsu", "nec",
        "acer", "huawei", "xiaomi", "google llc", "meta", "facebook",
        "amazon", "netflix", "spotify", "discord", "slack", "zoom",
        "teamviewer", "anydesk", "dropbox", "box", "evernote", "notion",
        "jetbrains", "unity", "unreal engine", "epicgames", "steam",
        "origin", "battle.net", "gog.com", "rockstar games", "take-two",
        "square enix", "bandai namco", "nexon", "ncsoft", "netmarble",
        "kakao", "naver", "line", "ahnlab", "estsoft", "hauri",
    ];
    VENDORS.contains(&name)
}

/// 삭제해도 되는 레지스트리 키인지 검증한다.
fn validate_registry_delete(hive: &str, path: &str) -> Result<(), String> {
    if !hive.eq_ignore_ascii_case("HKLM") && !hive.eq_ignore_ascii_case("HKCU") {
        return Err(validation_error("허용되지 않은 레지스트리 하이브예요."));
    }
    let segments = registry_segments_lower(path)?;
    // 남은 Uninstall 키는 허용
    let id = format!("{hive}|{path}");
    if parse_program_id(&id).is_ok() {
        return Ok(());
    }
    // 성능 카운터 키만 정확히 허용: SYSTEM\CurrentControlSet\Services\<서비스>\Performance
    if hive == "HKLM"
        && segments.len() == 5
        && segments[0] == "system"
        && segments[1] == "currentcontrolset"
        && segments[2] == "services"
        && segments[4] == "performance"
    {
        let service_name = &segments[3];
        if is_core_service(service_name) {
            return Err(validation_error(
                "핵심 서비스의 성능 카운터는 삭제할 수 없어요.",
            ));
        }
        // 서비스가 삭제 대상 근거가 있을 때만: 성능 카운터 DLL 경로가
        // Windows 폴더 밖을 가리켜야 한다. 근거를 확인할 수 없으면 거부.
        #[cfg(windows)]
        {
            use winreg::enums::HKEY_LOCAL_MACHINE;
            use winreg::RegKey;
            let hive_key = RegKey::predef(HKEY_LOCAL_MACHINE);
            let library = hive_key
                .open_subkey(path)
                .and_then(|key| key.get_value::<String, _>("Library"))
                .unwrap_or_default();
            let library = expand_env(library.trim().trim_matches('"'));
            if library.trim().is_empty() {
                return Err(validation_error(
                    "성능 카운터 경로를 확인할 수 없어 삭제하지 않았어요.",
                ));
            }
            if path_is_within(Path::new(&library), &windows_root()) {
                return Err(validation_error(
                    "Windows 성능 카운터는 삭제할 수 없어요.",
                ));
            }
        }
        return Ok(());
    }
    let Some(rest) = software_rest_segments(&segments) else {
        return Err(validation_error("허용되지 않은 레지스트리 경로예요."));
    };
    if rest.is_empty() {
        return Err(validation_error("허용되지 않은 레지스트리 경로예요."));
    }
    // 어디에 있어도 막는 시스템 등록
    if rest.iter().any(|s| s == "windows nt" || s == "systemcertificates") {
        return Err(validation_error("보호된 레지스트리 키는 삭제할 수 없어요."));
    }
    if rest
        .windows(2)
        .any(|w| w[0] == "microsoft" && w[1] == "cryptography")
    {
        return Err(validation_error("보호된 레지스트리 키는 삭제할 수 없어요."));
    }
    match rest[0].as_str() {
        "policies" | "windows" => {
            Err(validation_error("보호된 레지스트리 키는 삭제할 수 없어요."))
        }
        "classes" => validate_classes_delete(rest),
        "microsoft" => validate_microsoft_delete(rest),
        "clients" | "registeredapplications" | "odbc" => {
            // 공용 등록 루트와 그 직속 분류는 보호, 특정 프로그램 키만 허용
            if rest.len() < 3 {
                Err(validation_error("보호된 레지스트리 키는 삭제할 수 없어요."))
            } else {
                Ok(())
            }
        }
        _ => {
            if rest.len() >= 2 {
                // SOFTWARE\<벤더>\<프로그램> 이하
                return Ok(());
            }
            // SOFTWARE\<이름> 단일 키: 알려진 벤더 루트는 거부하고,
            // 그 외에는 키 구조로 프로그램 키인지 확인한다.
            if is_known_vendor_root(&rest[0]) {
                return Err(validation_error(
                    "벤더 루트 키는 통째로 삭제할 수 없어요. 하위 프로그램 키를 선택해 주세요.",
                ));
            }
            #[cfg(windows)]
            {
                use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
                use winreg::RegKey;
                let hive_key = if hive == "HKLM" {
                    RegKey::predef(HKEY_LOCAL_MACHINE)
                } else {
                    RegKey::predef(HKEY_CURRENT_USER)
                };
                if let Ok(key) = hive_key.open_subkey(path) {
                    let subkey_count = key.enum_keys().filter_map(|r| r.ok()).count();
                    let value_count = key.enum_values().filter_map(|r| r.ok()).count();
                    // 값이 없고 하위 키만 많은 키는 여러 제품을 담는
                    // 벤더 컨테이너로 보고 통째 삭제를 거부한다.
                    if value_count == 0 && subkey_count >= 4 {
                        return Err(validation_error(
                            "여러 프로그램이 들어 있는 벤더 키로 보여 통째로 삭제하지 않았어요. 하위 프로그램 키를 선택해 주세요.",
                        ));
                    }
                }
            }
            Ok(())
        }
    }
}

/// SOFTWARE\Classes 아래 키 삭제 검증.
fn validate_classes_delete(rest: &[String]) -> Result<(), String> {
    // rest[0] == "classes"
    if rest.len() < 2 {
        return Err(validation_error("보호된 레지스트리 키는 삭제할 수 없어요."));
    }
    let sub = rest[1].as_str();
    match sub {
        "clsid" | "interface" | "typelib" | "appid" | "component categories" => {
            if rest.len() < 3 {
                return Err(validation_error(
                    "보호된 레지스트리 키는 삭제할 수 없어요.",
                ));
            }
            // AppID는 GUID 외에 실행 파일 이름 키도 공식 형식이라 허용한다.
            let appid_exe = sub == "appid"
                && rest[2].ends_with(".exe")
                && !rest[2].contains(['\\', '/']);
            if !is_guid_segment(&rest[2]) && !appid_exe {
                return Err(validation_error(
                    "GUID 형식이 아닌 COM 등록 키는 삭제할 수 없어요.",
                ));
            }
            Ok(())
        }
        "local settings" => Err(validation_error(
            "보호된 레지스트리 키는 삭제할 수 없어요.",
        )),
        _ if is_protected_classes_name(sub) => {
            // 공용 등록 자체는 거부하되, 우클릭 메뉴 핸들러처럼
            // 프로그램 전용 하위 키만 정확히 허용한다.
            // Classes\<공용>\shellex\ContextMenuHandlers\<핸들러>
            // Classes\Directory\Background\shellex\ContextMenuHandlers\<핸들러>
            let handler_pattern = (rest.len() == 5
                && rest[2] == "shellex"
                && rest[3] == "contextmenuhandlers")
                || (rest.len() == 6
                    && sub == "directory"
                    && rest[2] == "background"
                    && rest[3] == "shellex"
                    && rest[4] == "contextmenuhandlers");
            if handler_pattern {
                Ok(())
            } else {
                Err(validation_error("공용 파일 연결 등록은 삭제할 수 없어요."))
            }
        }
        _ => Ok(()),
    }
}

/// SOFTWARE\Microsoft 아래 키 삭제 검증.
fn validate_microsoft_delete(rest: &[String]) -> Result<(), String> {
    // rest[0] == "microsoft"
    if rest.len() < 2 {
        return Err(validation_error(
            "벤더 루트 키는 통째로 삭제할 수 없어요.",
        ));
    }
    if rest[1] != "windows" {
        // Microsoft\<제품 컨테이너> 자체는 보호, 그 아래 특정 등록만 허용.
        // 예: Microsoft\Edge\NativeMessagingHosts\<호스트>
        const PRODUCT_CONTAINERS: &[&str] = &[
            "office", "edge", "internet explorer", "visualstudio",
            ".netframework", "asp.net", "directx", "media player",
            "windows defender", "windows mail", "windows media player",
            "onedrive", "teams", "skype", "outlook", "word", "excel",
            "powerpoint", "access", "publisher", "visio", "project",
            "sharepoint", "exchange", "sql server", "azure", "powershell",
            "nuget", "visual studio", "windows kits", "windows phone",
            "xbox", "gamingservices", "clipchamp", "copilot",
        ];
        if rest.len() == 2 && PRODUCT_CONTAINERS.contains(&rest[1].as_str()) {
            return Err(validation_error("보호된 레지스트리 키는 삭제할 수 없어요."));
        }
        return Ok(());
    }
    // Microsoft\Windows 아래는 알려진 특정 등록만 허용
    // rest: microsoft, windows, currentversion, ...
    if rest.len() >= 5 && rest[2] == "currentversion" {
        match rest[3].as_str() {
            "app paths" | "uninstall" if rest.len() == 5 => return Ok(()),
            "winevt" if rest.len() == 6 && rest[4] == "publishers" => {
                if is_guid_segment(&rest[5]) {
                    return Ok(());
                }
                return Err(validation_error(
                    "GUID 형식이 아닌 이벤트 공급자 키는 삭제할 수 없어요.",
                ));
            }
            "winevt" if rest.len() == 6 && rest[4] == "channels" => {
                if is_system_winevt_channel(&rest[5]) {
                    return Err(validation_error(
                        "시스템 이벤트 채널은 삭제할 수 없어요.",
                    ));
                }
                return Ok(());
            }
            _ => {}
        }
    }
    Err(validation_error("보호된 레지스트리 키는 삭제할 수 없어요."))
}

/// 레지스트리 "값" 삭제가 허용되는 키인지 전체 경로 허용 목록으로 검증한다.
fn validate_registry_value_delete(hive: &str, key_path: &str) -> Result<(), String> {
    if !hive.eq_ignore_ascii_case("HKLM") && !hive.eq_ignore_ascii_case("HKCU") {
        return Err(validation_error("허용되지 않은 레지스트리 하이브예요."));
    }
    let segments = registry_segments_lower(key_path)?;
    // 환경 변수 키
    if (hive == "HKCU" && segments == ["environment"])
        || (hive == "HKLM"
            && segments
                == [
                    "system",
                    "currentcontrolset",
                    "control",
                    "session manager",
                    "environment",
                ])
    {
        return Ok(());
    }
    let Some(rest) = software_rest_segments(&segments) else {
        return Err(validation_error("허용되지 않은 레지스트리 값 경로예요."));
    };
    let rest: Vec<&str> = rest.iter().map(|s| s.as_str()).collect();
    const ALLOWED: &[&[&str]] = &[
        &["microsoft", "windows", "currentversion", "run"],
        &["microsoft", "windows", "currentversion", "runonce"],
        &["microsoft", "windows", "currentversion", "shareddlls"],
        &[
            "microsoft",
            "windows",
            "currentversion",
            "explorer",
            "shell extensions",
            "approved",
        ],
        &[
            "classes",
            "local settings",
            "software",
            "microsoft",
            "windows",
            "shell",
            "muicache",
        ],
        &["microsoft", "windows", "shellnoroam", "muicache"],
        &["microsoft", "windows", "shell", "muicache"],
    ];
    if ALLOWED.contains(&rest.as_slice()) {
        return Ok(());
    }
    // App Paths\<프로그램> 값
    if rest.len() == 5
        && rest[0..4] == ["microsoft", "windows", "currentversion", "app paths"]
    {
        return Ok(());
    }
    // Classes\<확장자>\OpenWithProgids 값 (시스템 확장자 제외)
    if rest.len() == 3
        && rest[0] == "classes"
        && rest[1].starts_with('.')
        && !is_protected_classes_name(rest[1])
        && rest[2] == "openwithprogids"
    {
        return Ok(());
    }
    Err(validation_error(
        "알려진 키가 아니어서 레지스트리 값을 삭제할 수 없어요.",
    ))
}

/// 환경 변수 키에서 값 전체를 지우면 안 되는 이름인지 검사한다.
/// PATH 구간 제거(envpath)는 허용하지만 값 자체 삭제는 거부한다.
fn is_protected_env_value_name(name: &str) -> bool {
    matches!(
        name.trim().to_lowercase().as_str(),
        "path" | "comspec" | "pathext" | "systemroot" | "windir"
            | "systemdrive" | "programfiles" | "programfiles(x86)"
            | "programw6432" | "commonprogramfiles"
            | "commonprogramfiles(x86)" | "programdata" | "allusersprofile"
            | "userprofile" | "public" | "localappdata" | "appdata" | "temp"
            | "tmp" | "os" | "processor_architecture" | "processor_identifier"
            | "processor_level" | "processor_revision" | "number_of_processors"
            | "driverdata" | "psmodulepath" | "homedrive" | "homepath"
            | "username" | "userdomain" | "computername" | "logonserver"
            | "sessionname" | "onedrive"
    )
}

/// 키 경로가 환경 변수 키(Environment)인지 검사한다.
fn is_environment_key(hive: &str, key_path: &str) -> bool {
    let Ok(segments) = registry_segments_lower(key_path) else {
        return false;
    };
    (hive == "HKCU" && segments == ["environment"])
        || (hive == "HKLM"
            && segments
                == [
                    "system",
                    "currentcontrolset",
                    "control",
                    "session manager",
                    "environment",
                ])
}

/// 시작 프로그램(Run/RunOnce) 키인지 정확히 검사한다.
fn is_startup_run_key(hive: &str, key_path: &str) -> bool {
    if hive != "HKLM" && hive != "HKCU" {
        return false;
    }
    let Ok(segments) = registry_segments_lower(key_path) else {
        return false;
    };
    let Some(rest) = software_rest_segments(&segments) else {
        return false;
    };
    let rest: Vec<&str> = rest.iter().map(|s| s.as_str()).collect();
    rest == ["microsoft", "windows", "currentversion", "run"]
        || rest == ["microsoft", "windows", "currentversion", "runonce"]
}

fn sanitize_file_name(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cleaned: String = cleaned.chars().take(60).collect();
    if cleaned.trim_matches('_').is_empty() {
        "item".to_string()
    } else {
        cleaned
    }
}

/// 백업 파일 이름 (인덱스 + 난수로 충돌 방지).
fn backup_file_name(index: usize, kind: &str, label: &str, extension: &str) -> String {
    format!(
        "{:03}-{}-{}-{}.{}",
        index,
        kind,
        sanitize_file_name(label),
        &random_token()[..8],
        extension
    )
}

/// .reg 백업이 잘리지 않았는지 검증한다: BOM/인코딩, 헤더, 기대 키
/// 섹션 존재, 마지막 줄 완결(개행 종료), 따옴표/대괄호 균형을 본다.
fn verify_reg_backup_file_for_key(backup_file: &Path, expected_key: Option<&str>) -> bool {
    let Ok(bytes) = std::fs::read(backup_file) else {
        return false;
    };
    if bytes.len() < 32 {
        return false;
    }
    let text = if bytes.starts_with(&[0xFF, 0xFE]) {
        // UTF-16LE BOM. 홀수 바이트면 잘린 파일이다.
        if (bytes.len() - 2) % 2 != 0 {
            return false;
        }
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if units.contains(&0) {
            return false;
        }
        String::from_utf16_lossy(&units)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        return false; // UTF-16BE는 reg export 형식이 아니다.
    } else {
        match String::from_utf8(bytes.clone()) {
            Ok(text) => text,
            Err(_) => return false,
        }
    };
    if text.contains('\0') {
        return false;
    }
    // 잘린 파일은 보통 개행으로 끝나지 않는다.
    if !text.ends_with('\n') {
        return false;
    }
    let mut lines = text.lines();
    let header = lines.next().unwrap_or_default().trim_start_matches('\u{feff}').trim();
    if header != "Windows Registry Editor Version 5.00" && header != "REGEDIT4" {
        return false;
    }
    let mut sections: Vec<String> = Vec::new();
    for line in lines {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            // 섹션 줄은 ]로 끝나야 한다(삭제 섹션 [-...] 포함).
            if !line.ends_with(']') || line.len() < 3 {
                return false;
            }
            sections.push(line[1..line.len() - 1].trim_start_matches('-').to_lowercase());
            continue;
        }
        // 값 줄: "이름"=데이터, @=데이터, 연속 줄(끝 \) 허용.
        // 이스케이프되지 않은 따옴표 수가 홀수면 잘린 줄로 본다.
        let mut quotes = 0usize;
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    let _ = chars.next();
                }
                '"' => quotes += 1,
                _ => {}
            }
        }
        if quotes % 2 != 0 && !line.ends_with('\\') {
            return false;
        }
        if !line.contains('=') && !line.ends_with('\\') && !line.starts_with('"') {
            // hex 연속 줄 등: 쉼표/16진수만 있는 줄은 허용한다.
            let hex_continuation = line
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ',' | '\\' | ' '));
            if !hex_continuation {
                return false;
            }
        }
    }
    if sections.is_empty() {
        return false;
    }
    if let Some(expected) = expected_key {
        let expected_lower = expected.to_lowercase();
        // 기대 키 자체 섹션이 있어야 한다(하위 키만 있으면 백업이 아님).
        if !sections.iter().any(|section| *section == expected_lower) {
            return false;
        }
    }
    true
}
#[cfg(windows)]
fn export_registry_key(hive: &str, path: &str, backup_file: &Path) -> Result<(), String> {
    let full_key = format!(
        "{}\\{}",
        match hive {
            "HKLM" => "HKEY_LOCAL_MACHINE",
            "HKCU" => "HKEY_CURRENT_USER",
            other => other,
        },
        path
    );
    let backup_text = backup_file.to_string_lossy().to_string();
    let run_export = |key_name: &str, extra: Option<&str>| -> Result<bool, String> {
        // 이전 시도의 불완전한 파일이 성공으로 오인되지 않게 지운다.
        let _ = std::fs::remove_file(backup_file);
        let mut args: Vec<&str> = vec!["export", key_name, &backup_text, "/y"];
        if let Some(flag) = extra {
            args.push(flag);
        }
        let (ok, _stdout, _stderr) = run_system_command("reg.exe", &args, 60)?;
        Ok(ok && verify_reg_backup_file_for_key(backup_file, Some(&full_key)))
    };
    let key_name = format!("{hive}\\{path}");
    if run_export(&key_name, None)? {
        return Ok(());
    }
    // WOW6432Node가 이미 든 경로에 /reg:32를 붙이면
    // SOFTWARE\WOW6432Node\WOW6432Node\...로 중첩돼 엉뚱한 키를 본다.
    // 그 경우 WOW6432Node를 뺀 논리 경로 + /reg:32가 같은 키를 가리킨다.
    // WOW가 없는 경로는 64비트 뷰가 삭제 대상이라 /reg:32로 다른 키를
    // 백업하면 안 되므로 재시도하지 않는다.
    let segments: Vec<&str> = path.split('\\').collect();
    if segments.len() >= 3
        && segments[0].eq_ignore_ascii_case("SOFTWARE")
        && segments[1].eq_ignore_ascii_case("WOW6432Node")
    {
        let logical = format!(
            "{hive}\\SOFTWARE\\{}",
            segments[2..].join("\\")
        );
        if run_export(&logical, Some("/reg:32"))? {
            return Ok(());
        }
    }
    let _ = std::fs::remove_file(backup_file);
    Err("레지스트리 백업에 실패해서 삭제하지 않았어요.".into())
}

#[cfg(not(windows))]
fn export_registry_key(_hive: &str, _path: &str, _backup_file: &Path) -> Result<(), String> {
    Err("레지스트리 백업은 Windows에서만 가능해요.".into())
}

/// 레지스트리 값 삭제(startup/regvalue/envpath) 직렬화 잠금.
/// 같은 키를 병렬로 고치면 백업/읽기-수정-쓰기가 경합하므로 한 번에 하나씩 한다.
static REG_VALUE_DELETE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 환경 변수 변경을 다른 프로세스에 알린다 (WM_SETTINGCHANGE, 짧은 타임아웃).
#[cfg(windows)]
fn broadcast_environment_change() {
    #[link(name = "user32")]
    extern "system" {
        fn SendMessageTimeoutW(
            hwnd: *mut std::ffi::c_void,
            msg: u32,
            w_param: usize,
            l_param: isize,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> isize;
    }
    const HWND_BROADCAST: usize = 0xFFFF;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;
    let area: Vec<u16> = "Environment"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut result: usize = 0;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST as *mut std::ffi::c_void,
            WM_SETTINGCHANGE,
            0,
            area.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            500,
            &mut result,
        );
    }
}

#[cfg(not(windows))]
fn broadcast_environment_change() {}

#[cfg(windows)]
fn reg_hive_key(hive_name: &str) -> winreg::RegKey {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    if hive_name.eq_ignore_ascii_case("HKLM") {
        winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
    } else {
        winreg::RegKey::predef(HKEY_CURRENT_USER)
    }
}

/// 레지스트리 오류가 "없음"인지 검사한다. 권한 거부 등은 없음이 아니다.
#[cfg(windows)]
fn reg_error_is_not_found(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound || error.raw_os_error() == Some(2)
}

/// 키를 연다. 없으면 Ok(None), 권한 거부 등 다른 오류는 Err.
#[cfg(windows)]
fn open_reg_key_checked(
    hive_name: &str,
    path: &str,
) -> Result<Option<winreg::RegKey>, String> {
    match reg_hive_key(hive_name).open_subkey(path) {
        Ok(key) => Ok(Some(key)),
        Err(e) if reg_error_is_not_found(&e) => Ok(None),
        Err(e) => Err(format!("레지스트리 키 열기 실패: {e}")),
    }
}

/// 명령 출력이 "대상 없음"을 뜻하는지 검사한다 (영어/한국어 Windows).
fn output_indicates_not_found(text: &str) -> bool {
    let lower = text.to_lowercase();
    [
        "cannot find",
        "can not find",
        "not found",
        "no rules match",
        "does not exist",
        "찾을 수 없",
        "존재하지 않",
        "일치하는 규칙이 없",
        "규칙이 없습니다",
        "지정된 파일을 찾을 수 없",
        "지정된 서비스를 찾을 수 없",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// 링크 자체만 제거한다. 대상은 건드리지 않는다.
fn remove_link_itself(link_path: &Path) -> Result<(), String> {
    // 대상이 폴더면 정션/폴더 링크로 보고 remove_dir, 아니면 remove_file.
    // 끊어진 링크는 둘 다 시도한다.
    let target_is_dir = std::fs::metadata(link_path)
        .map(|meta| meta.is_dir())
        .unwrap_or(false);
    let first = if target_is_dir {
        std::fs::remove_dir(link_path)
    } else {
        std::fs::remove_file(link_path)
    };
    match first {
        Ok(()) => Ok(()),
        Err(first_err) => {
            let second = if target_is_dir {
                std::fs::remove_file(link_path)
            } else {
                std::fs::remove_dir(link_path)
            };
            second.map_err(|_| format!("링크 삭제 실패: {first_err}"))
        }
    }
}

/// 읽기 전용 속성을 해제한다 (파일 또는 폴더 하위, 링크는 따라가지 않음).
/// 삭제 직전에만 호출하며 실패는 무시한다(삭제 오류로 드러난다).
#[allow(dead_code)]
fn clear_readonly_recursive(path: &Path) {
    let mut stack = vec![path.to_path_buf()];
    let mut count: usize = 0;
    while let Some(current) = stack.pop() {
        count += 1;
        if count > 100_000 {
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(&current) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.permissions().readonly() {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(&current, perms);
        }
        if meta.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&current) {
                for entry in entries.filter_map(|e| e.ok()) {
                    stack.push(entry.path());
                }
            }
        }
    }
}

/// 폴더 안의 링크들을 먼저 제거해 remove_dir_all이 링크 대상을
/// 따라가지 않게 한다. 읽기 오류는 전파한다.
fn remove_inner_links(dir: &Path) -> Result<(), String> {
    let mut stack = vec![dir.to_path_buf()];
    let mut links: Vec<PathBuf> = Vec::new();
    while let Some(current) = stack.pop() {
        let entries = std::fs::read_dir(&current)
            .map_err(|e| format!("폴더 읽기 실패 ({}): {e}", current.display()))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| format!("폴더 항목 읽기 실패: {e}"))?;
            let file_type = entry
                .file_type()
                .map_err(|e| format!("폴더 항목 확인 실패: {e}"))?;
            if file_type.is_symlink() {
                links.push(entry.path());
            } else if file_type.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    // 깊은 링크부터 제거한다.
    links.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for link in &links {
        remove_link_itself(link)?;
    }
    Ok(())
}

/// REG_SZ/REG_EXPAND_SZ 원본 바이트(UTF-16LE)를 문자열로 바꾼다.
fn reg_string_from_bytes(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}

fn reg_string_to_bytes(value: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::with_capacity((value.len() + 1) * 2);
    for unit in value.encode_utf16().chain(std::iter::once(0)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// PATH 구간이 삭제 대상 구간과 같은지 정규화해 비교한다.
/// 대상 폴더 아래 구간(예: 설치 폴더\bin)도 같은 등록으로 본다.
fn env_segment_matches(segment: &str, target_segment: &str) -> bool {
    let seg = segment.trim().trim_matches('"').trim();
    let target = target_segment.trim().trim_matches('"').trim();
    if seg.is_empty() || target.is_empty() {
        return false;
    }
    let seg_path = PathBuf::from(expand_env(seg));
    let target_path = PathBuf::from(expand_env(target));
    if normalize_path_for_compare(&seg_path) == normalize_path_for_compare(&target_path) {
        return true;
    }
    // 공유 부모 폴더를 대상으로 하위 구간까지 지우지는 않는다.
    let target_norm = normalize_path_for_compare(&target_path);
    let target_is_shared = shared_parent_paths()
        .iter()
        .any(|shared| normalize_path_for_compare(shared) == target_norm);
    // D:\App처럼 드라이브 바로 아래 한 단계 설치 폴더도 허용한다.
    // (공유 부모 자체는 위에서 걸러진다.)
    if target_is_shared || path_components_lower(&target_path).is_empty() {
        return false;
    }
    path_is_within(&seg_path, &target_path)
}

/// XML에서 특정 태그 값들을 뽑는다 (작업 XML의 Command/Arguments 확인용).
fn xml_tag_values(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut values = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else {
            break;
        };
        let raw = &after[..end];
        values.push(
            raw.replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'")
                .trim()
                .to_string(),
        );
        rest = &after[end + close.len()..];
    }
    values
}

/// 삭제 항목의 근거에서 프로그램 질의를 복원한다 (재검증용).
fn evidence_query(item: &DeleteItem) -> LeftoverQuery {
    LeftoverQuery {
        id: item.program_id.clone(),
        name: item.program_name.clone().unwrap_or_default(),
        publisher: item.publisher.clone().unwrap_or_default(),
        install_location: item.install_location.clone().unwrap_or_default(),
        uninstall_string: String::new(),
        display_icon: String::new(),
    }
}

/// 삭제 항목 근거의 설치 폴더 (매칭용, UNC 포함).
fn evidence_install(item: &DeleteItem) -> Option<PathBuf> {
    item.install_location
        .as_deref()
        .and_then(install_location_for_matching)
}

#[cfg(windows)]
fn reg_string_value(hive_name: &str, key_path: &str, value_name: &str) -> Option<String> {
    let key = open_reg_key_checked(hive_name, key_path).ok()??;
    key.get_value::<String, _>(value_name).ok()
}

/// 대상 경로 목록이 근거와 모순되는지 검사한다.
/// 설치 폴더 안 대상이 하나라도 있으면 통과, 읽을 수 있는 대상이
/// 전부 설치 폴더 밖이거나 Windows 폴더 안이면 거부한다.
fn check_targets_against_install(
    targets: &[PathBuf],
    install: Option<&Path>,
    what: &str,
) -> Result<(), String> {
    if targets.is_empty() {
        return Ok(());
    }
    let in_install = install
        .map(|dir| {
            targets.iter().any(|target| {
                path_is_within(target, dir)
                    && !path_is_within(target, &windows_root())
            })
        })
        .unwrap_or(false);
    if in_install {
        return Ok(());
    }
    if targets
        .iter()
        .all(|target| path_is_within(target, &windows_root()))
    {
        return Err(validation_error(&format!(
            "Windows 폴더를 가리키는 {what}은(는) 삭제할 수 없어요."
        )));
    }
    if install.is_some() {
        return Err(validation_error(&format!(
            "{what} 대상이 설치 폴더 밖이라 삭제하지 않았어요."
        )));
    }
    Ok(())
}

/// 삭제 시점 소유권 재검증 (파일/폴더/바로가기/레지스트리/값/PATH).
/// 검사 때 근거와 지금 상태가 모순되면 거부한다. 이미 없는 항목은
/// 호출 쪽에서 성공 처리하므로 여기서도 통과시킨다.
/// 서비스/작업/방화벽/드라이버는 각 삭제 분기에서 따로 재검증한다.
#[cfg(windows)]
fn revalidate_delete_item(item: &DeleteItem) -> Result<(), String> {
    let install = evidence_install(item);
    match item.kind.as_str() {
        "folder" | "file" | "shortcut" => {
            let raw_path = PathBuf::from(item.path.trim().trim_matches('"'));
            if item.kind == "shortcut" {
                if let Some(target) = shortcut_linkinfo_target(&raw_path) {
                    if target_readable_outside_install(
                        Some(&target),
                        install.as_deref(),
                    ) {
                        return Err(validation_error(
                            "바로가기 대상이 설치 폴더 밖이라 삭제하지 않았어요.",
                        ));
                    }
                }
            }
            if item.kind == "folder"
                && (item.program_id.is_some() || item.program_name.is_some())
                && raw_path.is_dir()
                && install_contains_other_program(
                    &raw_path,
                    Some(&evidence_query(item)),
                )
            {
                return Err(validation_error(
                    "다른 프로그램의 설치 폴더를 포함하고 있어 삭제하지 않았어요.",
                ));
            }
            Ok(())
        }
        "registry" => {
            let Some((hive_name, path)) = item.path.split_once('|') else {
                return Ok(()); // 형식 검증은 호출 쪽 담당
            };
            // 이미 없는 키는 성공 처리 대상이라 통과.
            match open_reg_key_checked(hive_name, path) {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(()),
                Err(e) => return Err(e),
            }
            let Ok(segments) = registry_segments_lower(path) else {
                return Ok(());
            };
            // 성능 카운터: 라이브러리가 설치 폴더 밖이면 거부.
            if segments.len() == 5
                && segments[0] == "system"
                && segments[4] == "performance"
            {
                if let Some(library) = reg_string_value(hive_name, path, "Library") {
                    let targets: Vec<PathBuf> =
                        data_target_path(&library).into_iter().collect();
                    return check_targets_against_install(
                        &targets,
                        install.as_deref(),
                        "성능 카운터",
                    );
                }
                return Err(validation_error(
                    "성능 카운터 경로를 확인할 수 없어 삭제하지 않았어요.",
                ));
            }
            let Some(rest) = software_rest_segments(&segments) else {
                return Ok(());
            };
            let rest: Vec<&str> = rest.iter().map(|s| s.as_str()).collect();
            if rest.len() >= 2 && rest[0] == "classes" {
                // 확장자 키 통째 삭제: 기본 ProgID 실행 파일이 설치
                // 폴더일 때만 허용한다.
                if rest.len() == 2 && rest[1].starts_with('.') {
                    let Some(install) = &install else {
                        return Err(validation_error(
                            "확장자 연결 키는 설치 폴더 근거가 있을 때만 삭제할 수 있어요.",
                        ));
                    };
                    let progid = reg_string_value(hive_name, path, "")
                        .unwrap_or_default();
                    if progid.trim().is_empty() {
                        return Err(validation_error(
                            "확장자 연결 대상을 확인할 수 없어 삭제하지 않았어요.",
                        ));
                    }
                    let mut targets: Vec<PathBuf> = Vec::new();
                    for prefix in [r"SOFTWARE\Classes", r"SOFTWARE\WOW6432Node\Classes"] {
                        if let Some(command) = reg_string_value(
                            hive_name,
                            &format!(r"{prefix}\{}\shell\open\command", progid.trim()),
                            "",
                        ) {
                            if let Some(target) = command_target_path(&command) {
                                targets.push(target);
                            }
                        }
                    }
                    if targets.is_empty() {
                        return Err(validation_error(
                            "확장자 연결 실행 파일을 확인할 수 없어 삭제하지 않았어요.",
                        ));
                    }
                    return check_targets_against_install(
                        &targets,
                        Some(install),
                        "확장자 연결",
                    );
                }
                // ProgID/프로토콜: 실행 명령 대상 재대조.
                if rest.len() == 2 {
                    let original_segments: Vec<&str> = path.split('\\').collect();
                    let progid_name = original_segments
                        .last()
                        .copied()
                        .unwrap_or_default();
                    let mut targets: Vec<PathBuf> = Vec::new();
                    for prefix in [r"SOFTWARE\Classes", r"SOFTWARE\WOW6432Node\Classes"] {
                        if let Some(command) = reg_string_value(
                            hive_name,
                            &format!(r"{prefix}\{progid_name}\shell\open\command"),
                            "",
                        ) {
                            if let Some(target) = command_target_path(&command) {
                                targets.push(target);
                            }
                        }
                    }
                    return check_targets_against_install(
                        &targets,
                        install.as_deref(),
                        "파일 연결 등록",
                    );
                }
                // COM 등록 (CLSID/Interface/AppID/TypeLib)
                if rest.len() >= 3
                    && matches!(rest[1], "clsid" | "interface" | "appid" | "typelib")
                {
                    let original_segments: Vec<&str> = path.split('\\').collect();
                    let guid = original_segments.get(2).copied().unwrap_or_default();
                    // WOW6432Node 포함 원래 접두사를 복원한다.
                    let classes_prefix = if segments.get(1).map(|s| s.as_str())
                        == Some("wow6432node")
                    {
                        r"SOFTWARE\WOW6432Node\Classes"
                    } else {
                        r"SOFTWARE\Classes"
                    };
                    let mut targets: Vec<PathBuf> = Vec::new();
                    let collect_clsid = |clsid: &str, targets: &mut Vec<PathBuf>| {
                        for server in ["InprocServer32", "LocalServer32"] {
                            if let Some(data) = reg_string_value(
                                hive_name,
                                &format!(r"{classes_prefix}\CLSID\{clsid}\{server}"),
                                "",
                            ) {
                                if let Some(target) = command_target_path(&data) {
                                    targets.push(target);
                                }
                            }
                        }
                    };
                    match rest[1] {
                        "clsid" => collect_clsid(guid, &mut targets),
                        "interface" => {
                            if let Some(proxy) = reg_string_value(
                                hive_name,
                                &format!(r"{classes_prefix}\Interface\{guid}\ProxyStubClsid32"),
                                "",
                            ) {
                                collect_clsid(proxy.trim(), &mut targets);
                            }
                        }
                        "appid" => {
                            for value in
                                ["DllSurrogate", "LocalService", "ServiceParameters"]
                            {
                                if let Some(data) =
                                    reg_string_value(hive_name, path, value)
                                {
                                    if let Some(target) = data_target_path(&data) {
                                        targets.push(target);
                                    }
                                }
                            }
                        }
                        _ => {
                            // TypeLib: 버전 하위 win32/win64와 HELPDIR
                            if let Ok(Some(guid_key)) =
                                open_reg_key_checked(hive_name, path)
                            {
                                for version in
                                    guid_key.enum_keys().filter_map(|r| r.ok())
                                {
                                    for arch in ["win32", "win64"] {
                                        if let Some(data) = reg_string_value(
                                            hive_name,
                                            &format!(r"{path}\{version}\0\{arch}"),
                                            "",
                                        ) {
                                            if let Some(target) =
                                                data_target_path(&data)
                                            {
                                                targets.push(target);
                                            }
                                        }
                                    }
                                    if let Some(helpdir) = reg_string_value(
                                        hive_name,
                                        &format!(r"{path}\{version}"),
                                        "HELPDIR",
                                    ) {
                                        if let Some(target) =
                                            data_target_path(&helpdir)
                                        {
                                            targets.push(target);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    return check_targets_against_install(
                        &targets,
                        install.as_deref(),
                        "COM 등록",
                    );
                }
                // 우클릭 메뉴 핸들러: 기본값 CLSID 서버 재대조.
                if rest.last().map(|s| *s) != Some("contextmenuhandlers")
                    && rest
                        .windows(2)
                        .any(|w| w[0] == "shellex" && w[1] == "contextmenuhandlers")
                {
                    if let Some(clsid) = reg_string_value(hive_name, path, "") {
                        let mut targets: Vec<PathBuf> = Vec::new();
                        for prefix in
                            [r"SOFTWARE\Classes", r"SOFTWARE\WOW6432Node\Classes"]
                        {
                            for server in ["InprocServer32", "LocalServer32"] {
                                if let Some(data) = reg_string_value(
                                    hive_name,
                                    &format!(
                                        r"{prefix}\CLSID\{}\{server}",
                                        clsid.trim()
                                    ),
                                    "",
                                ) {
                                    if let Some(target) = command_target_path(&data) {
                                        targets.push(target);
                                    }
                                }
                            }
                        }
                        return check_targets_against_install(
                            &targets,
                            install.as_deref(),
                            "우클릭 메뉴 확장",
                        );
                    }
                }
                return Ok(());
            }
            // App Paths
            if rest.len() == 5
                && rest[0..4]
                    == ["microsoft", "windows", "currentversion", "app paths"]
            {
                if let Some(data) = reg_string_value(hive_name, path, "") {
                    let targets: Vec<PathBuf> =
                        data_target_path(&data).into_iter().collect();
                    return check_targets_against_install(
                        &targets,
                        install.as_deref(),
                        "App Paths 등록",
                    );
                }
                return Ok(());
            }
            // 브라우저 네이티브 메시징 호스트 manifest
            if rest.len() >= 2 && rest[rest.len() - 2] == "nativemessaginghosts" {
                if let Some(data) = reg_string_value(hive_name, path, "") {
                    let targets: Vec<PathBuf> =
                        data_target_path(&data).into_iter().collect();
                    return check_targets_against_install(
                        &targets,
                        install.as_deref(),
                        "네이티브 호스트 등록",
                    );
                }
                return Ok(());
            }
            // 이벤트 공급자/채널
            if rest.len() == 6
                && rest[0..4]
                    == ["microsoft", "windows", "currentversion", "winevt"]
            {
                let publisher_path = if rest[4] == "publishers" {
                    Some(path.to_string())
                } else if rest[4] == "channels" {
                    if is_system_winevt_channel(rest[5]) {
                        return Err(validation_error(
                            "시스템 이벤트 채널은 삭제할 수 없어요.",
                        ));
                    }
                    reg_string_value(hive_name, path, "OwningPublisher").map(|owner| {
                        format!(
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{}",
                            owner.trim()
                        )
                    })
                } else {
                    None
                };
                if let Some(publisher_path) = publisher_path {
                    let mut targets: Vec<PathBuf> = Vec::new();
                    for value in
                        ["ResourceFileName", "MessageFileName", "ParameterFileName"]
                    {
                        if let Some(data) =
                            reg_string_value(hive_name, &publisher_path, value)
                        {
                            if let Some(target) = data_target_path(&data) {
                                targets.push(target);
                            }
                        }
                    }
                    return check_targets_against_install(
                        &targets,
                        install.as_deref(),
                        "이벤트 공급자",
                    );
                }
            }
            Ok(())
        }
        "startup" | "regvalue" => {
            let Some((hive_name, key_path, value_name)) =
                split_reg_value_item(&item.path)
            else {
                return Ok(());
            };
            // 환경 변수 값 전체 삭제 금지 (PATH 구간 제거는 envpath 담당).
            if is_environment_key(hive_name, key_path)
                && is_protected_env_value_name(&value_name)
            {
                return Err(validation_error(
                    "시스템 환경 변수 값은 삭제할 수 없어요.",
                ));
            }
            let Some(data) = reg_string_value(hive_name, key_path, &value_name)
            else {
                return Ok(()); // 이미 없으면 성공 처리
            };
            let Ok(segments) = registry_segments_lower(key_path) else {
                return Ok(());
            };
            let rest = software_rest_segments(&segments)
                .map(|r| r.iter().map(|s| s.as_str()).collect::<Vec<_>>())
                .unwrap_or_default();
            // SharedDLLs/MuiCache: 값 이름 자체가 경로다.
            if rest.last().map(|s| *s) == Some("shareddlls")
                || rest.last().map(|s| *s) == Some("muicache")
            {
                let targets: Vec<PathBuf> =
                    data_target_path(&value_name).into_iter().collect();
                return check_targets_against_install(
                    &targets,
                    install.as_deref(),
                    "레지스트리 값",
                );
            }
            // Shell Extensions Approved: 값 이름 CLSID 서버 재대조.
            if rest.len() >= 2
                && rest[rest.len() - 2] == "shell extensions"
                && rest[rest.len() - 1] == "approved"
                && value_name.trim().starts_with('{')
            {
                let mut targets: Vec<PathBuf> = Vec::new();
                for prefix in [r"SOFTWARE\Classes", r"SOFTWARE\WOW6432Node\Classes"] {
                    for server in ["InprocServer32", "LocalServer32"] {
                        if let Some(server_data) = reg_string_value(
                            hive_name,
                            &format!(
                                r"{prefix}\CLSID\{}\{server}",
                                value_name.trim()
                            ),
                            "",
                        ) {
                            if let Some(target) = command_target_path(&server_data) {
                                targets.push(target);
                            }
                        }
                    }
                }
                return check_targets_against_install(
                    &targets,
                    install.as_deref(),
                    "탐색기 확장 승인 항목",
                );
            }
            // OpenWithProgids: 값 이름 ProgID 실행 명령 재대조.
            if rest.len() == 3 && rest[0] == "classes" && rest[2] == "openwithprogids" {
                let mut targets: Vec<PathBuf> = Vec::new();
                for prefix in [r"SOFTWARE\Classes", r"SOFTWARE\WOW6432Node\Classes"] {
                    if let Some(command) = reg_string_value(
                        hive_name,
                        &format!(r"{prefix}\{value_name}\shell\open\command"),
                        "",
                    ) {
                        if let Some(target) = command_target_path(&command) {
                            targets.push(target);
                        }
                    }
                }
                return check_targets_against_install(
                    &targets,
                    install.as_deref(),
                    "확장자 연결 항목",
                );
            }
            // 시작 프로그램/App Paths 등: 데이터 명령 대상 재대조.
            let targets: Vec<PathBuf> =
                command_target_path(&data).into_iter().collect();
            check_targets_against_install(&targets, install.as_deref(), "레지스트리 값")
        }
        "envpath" => {
            // 구간이 설치 폴더 밖이면 거부 (근거가 있을 때).
            if let Some(install) = &install {
                if let Some((_, rest)) = item.path.split_once('|') {
                    if let Some((_, encoded_segment)) = rest.rsplit_once("::") {
                        let segment = percent_decode_reg_name(encoded_segment);
                        if let Some(target) = data_target_path(&segment) {
                            if !path_is_within(&target, install) {
                                return Err(validation_error(
                                    "PATH 구간이 설치 폴더 밖이라 삭제하지 않았어요.",
                                ));
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// 항목 하나를 삭제한다. 성공하면 표시용 경로를 반환한다.
/// 이미 없는 항목은 종류와 관계없이 성공으로 통일한다.
#[cfg(windows)]
fn delete_one_item(
    index: usize,
    item: &DeleteItem,
    use_trash: bool,
    backup_dir: Option<&Path>,
) -> Result<String, DeleteFailure> {
    let fail = |error: String| DeleteFailure {
        path: item.path.clone(),
        error,
        kind: item.kind.clone(),
    };
    // 삭제 시점 소유권 재검증: 근거와 모순되면 거부한다.
    if let Err(e) = revalidate_delete_item(item) {
        return Err(fail(e));
    }

    match item.kind.as_str() {
        "folder" | "file" | "shortcut" => {
            let raw_path = PathBuf::from(item.path.trim().trim_matches('"'));
            let is_missing = |p: &Path| {
                matches!(
                    std::fs::symlink_metadata(p),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                )
            };
            // 상위 폴더가 먼저 지워졌거나 이미 없으면 완료로 본다.
            let meta = match std::fs::symlink_metadata(&raw_path) {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(item.path.clone());
                }
                Err(e) => {
                    return Err(fail(format!("항목 확인 실패: {e}")));
                }
            };
            if meta.file_type().is_symlink() {
                // 링크는 대상이 아니라 링크 자체만 제거한다.
                // 끊어진 링크도 삭제할 수 있다.
                if let Ok(target_meta) = std::fs::metadata(&raw_path) {
                    let mismatch = (item.kind == "folder" && !target_meta.is_dir())
                        || (item.kind != "folder" && target_meta.is_dir());
                    if mismatch {
                        return Err(fail(validation_error(
                            "항목 종류와 실제 링크 대상 종류가 달라 삭제하지 않았어요.",
                        )));
                    }
                }
                let link_path = validate_link_delete(&raw_path).map_err(fail)?;
                // 휴지통으로 보내면 대상까지 따라갈 수 있어 링크만 직접 제거한다.
                return match remove_link_itself(&link_path) {
                    Ok(()) => Ok(item.path.clone()),
                    Err(_) if is_missing(&link_path) => Ok(item.path.clone()),
                    Err(e) => Err(fail(e)),
                };
            }
            let mismatch = (item.kind == "folder" && !meta.is_dir())
                || (item.kind != "folder" && !meta.is_file());
            if mismatch {
                return Err(fail(validation_error(
                    "항목 종류와 실제 종류가 달라 삭제하지 않았어요.",
                )));
            }
            let path = match validate_fs_delete(&item.path) {
                Ok(p) => p,
                Err(e) => {
                    if is_missing(&raw_path) {
                        return Ok(item.path.clone());
                    }
                    return Err(fail(e));
                }
            };
            // 검증 뒤 링크로 바뀌었으면 대상을 지우지 않는다.
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(fail(validation_error(
                        "링크 경로로 바뀌어 삭제하지 않았어요.",
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(item.path.clone());
                }
                Err(e) => return Err(fail(format!("항목 확인 실패: {e}"))),
            }
            let result = if use_trash {
                trash::delete(&path).map_err(|e| format!("휴지통으로 보내기 실패: {e}"))
            } else if path.is_dir() {
                remove_inner_links(&path).and_then(|()| {
                    clear_readonly_recursive(&path);
                    std::fs::remove_dir_all(&path)
                        .map_err(|e| format!("폴더 삭제 실패: {e}"))
                })
            } else {
                clear_readonly_recursive(&path);
                std::fs::remove_file(&path).map_err(|e| format!("파일 삭제 실패: {e}"))
            };
            match result {
                Ok(()) => Ok(item.path.clone()),
                // 삭제 도중 상위 폴더와 함께 사라졌으면 완료로 본다.
                Err(_) if is_missing(&path) => Ok(item.path.clone()),
                Err(e) => Err(fail(if use_trash {
                    format!(
                        "{e} (휴지통 모드에서는 잠긴 파일을 재부팅 예약으로 처리하지 않아요.                          파일을 사용하는 프로그램을 종료하거나 즉시 삭제 모드를 사용해주세요)"
                    )
                } else {
                    e
                })),
            }
        }
        "registry" => {
            let (hive_name, path) = item
                .path
                .split_once('|')
                .ok_or_else(|| fail(validation_error("잘못된 레지스트리 경로예요.")))?;
            validate_registry_delete(hive_name, path).map_err(fail)?;
            // 이미 없는 키는 성공, 권한 거부 등은 실패로 구분한다.
            match open_reg_key_checked(hive_name, path) {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(item.path.clone()),
                Err(e) => return Err(fail(e)),
            }
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(backup_file_name(
                    index,
                    "registry",
                    path.rsplit('\\').next().unwrap_or(path),
                    "reg",
                ));
                // 백업 설정이 켜져 있으면 백업에 성공한 경우에만 삭제한다.
                if let Err(e) = export_registry_key(hive_name, path, &backup_file) {
                    match open_reg_key_checked(hive_name, path) {
                        Ok(None) => return Ok(item.path.clone()),
                        _ => return Err(fail(e)),
                    }
                }
            }
            let hive = reg_hive_key(hive_name);
            match hive.delete_subkey_all(path) {
                Ok(()) => Ok(item.path.clone()),
                Err(e) if reg_error_is_not_found(&e) => Ok(item.path.clone()),
                Err(first_err) => {
                    // WOW6432Node 등 뷰 문제로 실패하면 reg.exe로 한 번 더 시도한다.
                    let key_name = format!("{hive_name}\\{path}");
                    let (ok, stdout, stderr) =
                        run_system_command("reg.exe", &["delete", &key_name, "/f"], 60)
                            .map_err(fail)?;
                    match open_reg_key_checked(hive_name, path) {
                        Ok(None) => Ok(item.path.clone()),
                        Ok(Some(_)) => Err(fail(format!(
                            "레지스트리 키 삭제 실패: {first_err} / {}",
                            command_error_summary(&stdout, &stderr, 160)
                        ))),
                        Err(e) => {
                            if ok {
                                Ok(item.path.clone())
                            } else {
                                Err(fail(format!(
                                    "레지스트리 키 삭제 실패: {first_err} / {e}"
                                )))
                            }
                        }
                    }
                }
            }
        }
        "startup" | "regvalue" => {
            let (hive_name, key_path, value_name) = split_reg_value_item(&item.path)
                .ok_or_else(|| fail(validation_error("잘못된 레지스트리 값 경로예요.")))?;
            if value_name.is_empty() {
                return Err(fail(validation_error(
                    "기본값(빈 값 이름)은 삭제할 수 없어요.",
                )));
            }
            if item.kind == "startup" {
                if !is_startup_run_key(hive_name, key_path) {
                    return Err(fail(validation_error(
                        "허용되지 않은 시작 프로그램 경로예요.",
                    )));
                }
            } else {
                validate_registry_value_delete(hive_name, key_path).map_err(fail)?;
            }
            // 백업(reg.exe)은 잠금 밖에서 해 잠금 시간을 줄인다.
            let key = match open_reg_key_checked(hive_name, key_path) {
                Ok(Some(key)) => key,
                Ok(None) => return Ok(item.path.clone()),
                Err(e) => return Err(fail(e)),
            };
            match key.get_raw_value(&value_name) {
                Ok(_) => {}
                Err(e) if reg_error_is_not_found(&e) => {
                    return Ok(item.path.clone());
                }
                Err(e) => {
                    return Err(fail(format!("레지스트리 값 확인 실패: {e}")));
                }
            }
            drop(key);
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(backup_file_name(
                    index,
                    &item.kind,
                    &value_name,
                    "reg",
                ));
                export_registry_key(hive_name, key_path, &backup_file).map_err(fail)?;
            }
            let _guard = REG_VALUE_DELETE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let key = match reg_hive_key(hive_name)
                .open_subkey_with_flags(key_path, winreg::enums::KEY_SET_VALUE)
            {
                Ok(key) => key,
                Err(e) if reg_error_is_not_found(&e) => {
                    return Ok(item.path.clone());
                }
                Err(e) => {
                    return Err(fail(format!("레지스트리 키 열기 실패: {e}")));
                }
            };
            match key.delete_value(&value_name) {
                Ok(()) => Ok(item.path.clone()),
                Err(e) if reg_error_is_not_found(&e) => Ok(item.path.clone()),
                Err(e) => Err(fail(format!("레지스트리 값 삭제 실패: {e}"))),
            }
        }
        "envpath" => {
            // "HKCU|Environment::Path::<인코딩된 구간>"
            let (hive_name, rest) = item
                .path
                .split_once('|')
                .ok_or_else(|| fail(validation_error("잘못된 PATH 경로예요.")))?;
            let (key_and_value, encoded_segment) = rest
                .rsplit_once("::")
                .ok_or_else(|| fail(validation_error("잘못된 PATH 경로예요.")))?;
            let (key_path, value_name) = key_and_value
                .rsplit_once("::")
                .ok_or_else(|| fail(validation_error("잘못된 PATH 경로예요.")))?;
            let segment = percent_decode_reg_name(encoded_segment);
            let allowed = (hive_name == "HKLM"
                && key_path == r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
                || (hive_name == "HKCU" && key_path == "Environment");
            if !allowed || value_name != "Path" || segment.trim().is_empty() {
                return Err(fail(validation_error("허용되지 않은 PATH 경로예요.")));
            }
            // 이미 없으면 백업 없이 성공으로 본다.
            match open_reg_key_checked(hive_name, key_path) {
                Ok(Some(key)) => match key.get_raw_value("Path") {
                    Ok(_) => {}
                    Err(e) if reg_error_is_not_found(&e) => {
                        return Ok(item.path.clone());
                    }
                    Err(e) => {
                        return Err(fail(format!("PATH 값 읽기 실패: {e}")));
                    }
                },
                Ok(None) => return Ok(item.path.clone()),
                Err(e) => return Err(fail(e)),
            }
            // 백업은 잠금 밖에서 먼저 한다 (잠금 시간 축소).
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(backup_file_name(
                    index,
                    "envpath",
                    hive_name,
                    "reg",
                ));
                export_registry_key(hive_name, key_path, &backup_file).map_err(fail)?;
            }
            // 같은 PATH 키를 병렬로 고치지 않게 직렬화한다. 읽기는 잠금
            // 안에서 최신 값으로 해 외부에서 추가된 구간이 사라지지 않게 한다.
            let result = {
                let _guard = REG_VALUE_DELETE_LOCK
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let key = match open_reg_key_checked(hive_name, key_path) {
                    Ok(Some(key)) => key,
                    Ok(None) => return Ok(item.path.clone()),
                    Err(e) => return Err(fail(e)),
                };
                // 읽기 실패를 빈 값으로 오인해 PATH를 지우지 않는다.
                let raw_value = match key.get_raw_value("Path") {
                    Ok(value) => value,
                    Err(e) if reg_error_is_not_found(&e) => {
                        return Ok(item.path.clone());
                    }
                    Err(e) => {
                        return Err(fail(format!("PATH 값 읽기 실패: {e}")));
                    }
                };
                if !matches!(
                    raw_value.vtype,
                    winreg::enums::RegType::REG_EXPAND_SZ
                        | winreg::enums::RegType::REG_SZ
                ) {
                    return Err(fail(validation_error(
                        "PATH 값 형식이 예상과 달라 수정하지 않았어요.",
                    )));
                }
                let current = reg_string_from_bytes(&raw_value.bytes);
                let mut matched = false;
                let kept: Vec<&str> = current
                    .split(';')
                    .filter(|seg| {
                        if env_segment_matches(seg, &segment) {
                            matched = true;
                            false
                        } else {
                            true
                        }
                    })
                    .collect();
                if !matched {
                    return Ok(item.path.clone()); // 이미 제거됨
                }
                drop(key);
                let write_key = reg_hive_key(hive_name)
                    .open_subkey_with_flags(
                        key_path,
                        winreg::enums::KEY_SET_VALUE,
                    )
                    .map_err(|e| fail(format!("환경 변수 키 열기 실패: {e}")))?;
                // 남은 구간이 없으면 빈 Path 값을 남기지 않고 값 자체를 지운다.
                if kept.iter().all(|seg| seg.trim().is_empty()) {
                    write_key.delete_value("Path").map_err(|e| {
                        fail(format!(
                            "PATH 수정 실패(관리자 권한이 필요할 수 있어요): {e}"
                        ))
                    })?;
                } else {
                    // 원래 값 타입(REG_EXPAND_SZ/REG_SZ)을 유지해 쓴다.
                    // 외부 구간은 원본 문자열 그대로 보존한다.
                    let new_raw = winreg::RegValue {
                        bytes: reg_string_to_bytes(&kept.join(";")),
                        vtype: raw_value.vtype,
                    };
                    write_key.set_raw_value("Path", &new_raw).map_err(|e| {
                        fail(format!(
                            "PATH 수정 실패(관리자 권한이 필요할 수 있어요): {e}"
                        ))
                    })?;
                }
                Ok(item.path.clone())
            };
            if result.is_ok() {
                broadcast_environment_change();
            }
            result
        }
        "service" => {
            let name = validate_delete_external_name(&item.path, false).map_err(fail)?;
            if is_core_service(&name) {
                return Err(fail(validation_error(
                    "핵심 Windows 서비스는 삭제할 수 없어요.",
                )));
            }
            // 삭제 직전 서비스 등록을 재검증한다.
            let service_key_path = format!(r"SYSTEM\CurrentControlSet\Services\{name}");
            let service_key = match open_reg_key_checked("HKLM", &service_key_path) {
                Ok(Some(key)) => key,
                Ok(None) => return Ok(item.path.clone()), // 이미 없음
                Err(e) => return Err(fail(e)),
            };
            let image_raw: String = service_key
                .get_value::<String, _>("ImagePath")
                .unwrap_or_default();
            let service_dll: String = service_key
                .open_subkey("Parameters")
                .and_then(|key| key.get_value::<String, _>("ServiceDll"))
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| service_key.get_value::<String, _>("ServiceDll").ok())
                .unwrap_or_default();
            let display_name: String = service_key
                .get_value::<String, _>("DisplayName")
                .unwrap_or_default();
            drop(service_key);
            // 삭제 시점 재검증: svchost는 ServiceDll, 그 외는 ImagePath가
            // 기준이다. 대상을 확인할 수 없으면 fail-closed로 거부한다.
            let Some(target) = service_target_path(&image_raw, &service_dll) else {
                return Err(fail(validation_error(
                    "서비스 실행 대상을 확인할 수 없어 삭제하지 않았어요.",
                )));
            };
            if path_is_within(&target, &windows_root()) {
                return Err(fail(validation_error(
                    "Windows 폴더를 가리키는 서비스는 삭제할 수 없어요.",
                )));
            }
            match evidence_install(item) {
                Some(install) => {
                    if !path_is_within(&target, &install) {
                        return Err(fail(validation_error(
                            "서비스 대상이 설치 폴더 밖이라 삭제하지 않았어요.",
                        )));
                    }
                }
                None => {
                    // 설치 폴더 근거가 없으면 이름 근거라도 맞아야 한다.
                    let program_name =
                        item.program_name.as_deref().unwrap_or_default();
                    let name_norm = normalize(program_name);
                    let display_for_match =
                        if display_name.trim().starts_with('@') {
                            ""
                        } else {
                            display_name.trim()
                        };
                    let name_ok = !name_norm.is_empty()
                        && !is_generic_name(program_name)
                        && (name_boundary_match(&name, &name_norm)
                            || name_boundary_match(display_for_match, &name_norm)
                            || consecutive_significant_token_match(
                                &name,
                                program_name,
                            )
                            || consecutive_significant_token_match(
                                display_for_match,
                                program_name,
                            ));
                    if !name_ok {
                        return Err(fail(validation_error(
                            "서비스 소유 근거를 확인할 수 없어 삭제하지 않았어요.",
                        )));
                    }
                }
            }
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(backup_file_name(
                    index,
                    "service",
                    &name,
                    "reg",
                ));
                export_registry_key("HKLM", &service_key_path, &backup_file)
                    .map_err(fail)?;
            }
            let _ = run_system_command("sc.exe", &["stop", &name], 30);
            let (ok, stdout, stderr) =
                run_system_command("sc.exe", &["delete", &name], 30).map_err(fail)?;
            let text = format!("{stdout}\n{stderr}");
            // 1072: 이미 삭제 표시됨(재부팅 후 사라짐), 1060: 이미 없음
            if ok || text.contains("1072") || text.contains("1060")
                || output_indicates_not_found(&text)
            {
                Ok(item.path.clone())
            } else {
                Err(fail(format!(
                    "서비스 삭제 실패(관리자 권한이 필요할 수 있어요): {}",
                    command_error_summary(&stdout, &stderr, 200)
                )))
            }
        }
        "task" => {
            let name = validate_delete_external_name(&item.path, true).map_err(fail)?;
            let normalized_name = format!("\\{}", name.trim_start_matches('\\'));
            let lower_name = normalized_name.to_lowercase();
            if lower_name == "\\microsoft"
                || lower_name.starts_with(r"\microsoft\")
            {
                return Err(fail(validation_error(
                    "Microsoft 시스템 작업은 삭제할 수 없어요.",
                )));
            }
            if normalized_name == "\\"
                || normalized_name.contains("..")
                || normalized_name.contains(['*', '?'])
                || normalized_name.ends_with('\\')
            {
                return Err(fail(validation_error("잘못된 예약 작업 이름이에요.")));
            }
            // 삭제 직전 작업 XML을 조회해 실행 경로를 재검증하고 백업한다.
            let (query_ok, xml, query_stderr) = run_system_command(
                "schtasks.exe",
                &["/query", "/tn", &normalized_name, "/xml"],
                30,
            )
            .map_err(fail)?;
            if !query_ok || !xml.contains("<Task") {
                let text = format!("{xml}\n{query_stderr}");
                if output_indicates_not_found(&text) {
                    return Ok(item.path.clone()); // 이미 없음
                }
                return Err(fail(format!(
                    "예약 작업 확인에 실패해서 삭제하지 않았어요: {}",
                    command_error_summary(&xml, &query_stderr, 200)
                )));
            }
            let commands = xml_tag_values(&xml, "Command");
            let arguments = xml_tag_values(&xml, "Arguments");
            // 삭제 시점 재검증: 모든 실행 대상을 확인할 수 있어야 하고
            // (fail-closed), 설치 폴더 근거가 있으면 전부 그 안이어야 한다.
            if commands.is_empty() {
                return Err(fail(validation_error(
                    "예약 작업 실행 대상을 확인할 수 없어 삭제하지 않았어요.",
                )));
            }
            let mut targets: Vec<PathBuf> = Vec::new();
            for (index, command) in commands.iter().enumerate() {
                let combined = match arguments.get(index) {
                    Some(args) if !args.trim().is_empty() => {
                        format!("{} {}", command.trim(), args.trim())
                    }
                    _ => command.trim().to_string(),
                };
                match command_target_path(&combined) {
                    Some(target) => targets.push(target),
                    None => {
                        return Err(fail(validation_error(
                            "예약 작업 실행 대상을 확인할 수 없어 삭제하지 않았어요.",
                        )));
                    }
                }
            }
            match evidence_install(item) {
                Some(install) => {
                    if !targets.iter().all(|target| {
                        path_is_within(target, &install)
                            && !path_is_within(target, &windows_root())
                    }) {
                        return Err(fail(validation_error(
                            "예약 작업 대상이 설치 폴더 밖이라 삭제하지 않았어요.",
                        )));
                    }
                }
                None => {
                    let program_name =
                        item.program_name.as_deref().unwrap_or_default();
                    let name_norm = normalize(program_name);
                    let name_ok = !name_norm.is_empty()
                        && !is_generic_name(program_name)
                        && name_boundary_match(&normalized_name, &name_norm);
                    let all_outside_windows = targets
                        .iter()
                        .all(|target| !path_is_within(target, &windows_root()));
                    if !name_ok || !all_outside_windows {
                        return Err(fail(validation_error(
                            "예약 작업 소유 근거를 확인할 수 없어 삭제하지 않았어요.",
                        )));
                    }
                }
            }
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(backup_file_name(
                    index,
                    "task",
                    normalized_name.rsplit('\\').next().unwrap_or(&normalized_name),
                    "xml",
                ));
                // 백업에 실패하면 삭제하지 않는다.
                atomic_write(&backup_file, xml.as_bytes())
                    .map_err(|e| fail(format!("예약 작업 백업 실패: {e}")))?;
                let backed_up = std::fs::read_to_string(&backup_file)
                    .map(|text| {
                        text.contains("<Task")
                            && text.contains("</Task>")
                            && text.len() == xml.len()
                    })
                    .unwrap_or(false);
                if !backed_up {
                    return Err(fail(
                        "예약 작업 백업 확인에 실패해서 삭제하지 않았어요.".into(),
                    ));
                }
            }
            let (ok, stdout, stderr) = run_system_command(
                "schtasks.exe",
                &["/delete", "/tn", &normalized_name, "/f"],
                30,
            )
            .map_err(fail)?;
            let text = format!("{stdout}\n{stderr}");
            if ok || output_indicates_not_found(&text) {
                Ok(item.path.clone())
            } else {
                Err(fail(format!(
                    "예약 작업 삭제 실패: {}",
                    command_error_summary(&stdout, &stderr, 200)
                )))
            }
        }
        "firewall" => {
            let name = validate_delete_external_name(&item.path, false).map_err(fail)?;
            let lower_name = name.to_lowercase();
            if lower_name == "all"
                || name == "*"
                || name.contains('=')
                || name.trim().is_empty()
            {
                return Err(fail(validation_error(
                    "방화벽 규칙 이름이 올바르지 않아 삭제하지 않았어요.",
                )));
            }
            // 삭제 직전 규칙을 조회해 대상 프로그램을 재검증하고 백업한다.
            let rule_arg = format!("name={name}");
            let (query_ok, rule_text, query_stderr) = run_system_command(
                "netsh.exe",
                &["advfirewall", "firewall", "show", "rule", &rule_arg, "verbose"],
                30,
            )
            .map_err(fail)?;
            let query_all = format!("{rule_text}\n{query_stderr}");
            if output_indicates_not_found(&query_all) {
                return Ok(item.path.clone()); // 이미 없음
            }
            if !query_ok || rule_text.trim().is_empty() {
                return Err(fail(format!(
                    "방화벽 규칙 확인에 실패해서 삭제하지 않았어요: {}",
                    command_error_summary(&rule_text, &query_stderr, 200)
                )));
            }
            let mut programs: Vec<String> = Vec::new();
            for line in rule_text.lines() {
                let Some((label, value)) = line.split_once(':') else {
                    continue;
                };
                let label_lower = label.trim().to_lowercase();
                if label_lower == "program" || label.trim() == "프로그램" {
                    programs.push(value.trim().to_string());
                }
            }
            if programs.is_empty() {
                return Err(fail(validation_error(
                    "특정 프로그램을 가리키지 않는 방화벽 규칙은 삭제할 수 없어요.",
                )));
            }
            // 이름으로 지우면 동명 규칙이 전부 지워지므로, 전부 설치
            // 폴더 프로그램을 가리킬 때만 허용한다. 근거가 없으면 거부.
            let Some(install) = evidence_install(item) else {
                return Err(fail(validation_error(
                    "방화벽 규칙은 설치 폴더 근거가 있을 때만 삭제할 수 있어요.",
                )));
            };
            let all_in_install = programs.iter().all(|program| {
                match data_target_path(program) {
                    Some(target) => {
                        path_is_within(&target, &install)
                            && !path_is_within(&target, &windows_root())
                    }
                    None => false,
                }
            });
            if !all_in_install {
                return Err(fail(validation_error(
                    "같은 이름의 방화벽 규칙 중 설치 폴더 밖을 가리키는 규칙이 있어 삭제하지 않았어요.",
                )));
            }
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(backup_file_name(
                    index,
                    "firewall",
                    &name,
                    "txt",
                ));
                // 규칙 조회 결과를 백업한다. 실패하면 삭제하지 않는다.
                atomic_write(&backup_file, rule_text.as_bytes())
                    .map_err(|e| fail(format!("방화벽 규칙 백업 실패: {e}")))?;
                let backed_up = std::fs::read_to_string(&backup_file)
                    .map(|text| text.len() == rule_text.len() && text.contains(&name))
                    .unwrap_or(false);
                if !backed_up {
                    return Err(fail(
                        "방화벽 규칙 백업 확인에 실패해서 삭제하지 않았어요.".into(),
                    ));
                }
            }
            let (ok, stdout, stderr) = run_system_command(
                "netsh.exe",
                &["advfirewall", "firewall", "delete", "rule", &rule_arg],
                30,
            )
            .map_err(fail)?;
            let text = format!("{stdout}\n{stderr}");
            if ok || output_indicates_not_found(&text) {
                Ok(item.path.clone())
            } else {
                Err(fail(format!(
                    "방화벽 규칙 삭제 실패(관리자 권한이 필요할 수 있어요): {}",
                    command_error_summary(&stdout, &stderr, 200)
                )))
            }
        }
        "driver" => {
            let name = item.path.trim().to_string();
            if !is_published_driver_name_delete(&name) {
                return Err(fail(validation_error(
                    "잘못된 드라이버 패키지 이름이에요.",
                )));
            }
            // 삭제 직전 공급자를 재검증한다. Microsoft 드라이버는 거부,
            // 목록에 없으면 이미 삭제된 것으로 본다.
            let (enum_ok, enum_text, enum_stderr) =
                run_system_command("pnputil.exe", &["/enum-drivers"], 60)
                    .map_err(fail)?;
            if !enum_ok {
                return Err(fail(format!(
                    "드라이버 확인에 실패해서 삭제하지 않았어요: {}",
                    command_error_summary(&enum_text, &enum_stderr, 200)
                )));
            }
            let mut found: Option<(String, String)> = None;
            let mut fields: Vec<String> = Vec::new();
            let check_block =
                |fields: &[String], found: &mut Option<(String, String)>| {
                    if fields.len() >= 3 && fields[0].eq_ignore_ascii_case(&name) {
                        *found = Some((fields[1].clone(), fields[2].clone()));
                    }
                };
            for line in enum_text.lines() {
                let line = line.trim();
                if line.is_empty() {
                    check_block(&fields, &mut found);
                    fields.clear();
                    continue;
                }
                if let Some((_, value)) = line.split_once(':') {
                    fields.push(value.trim().to_string());
                }
            }
            check_block(&fields, &mut found);
            let Some((original_name, provider)) = found else {
                return Ok(item.path.clone()); // 이미 없음
            };
            if normalize(&provider) == "microsoft"
                || name_boundary_match(&provider, "microsoft")
            {
                return Err(fail(validation_error(
                    "Microsoft 공급 드라이버는 삭제할 수 없어요.",
                )));
            }
            // 삭제 시점 게시자+이름 재대조. 근거가 없으면 거부한다.
            let publisher = item.publisher.as_deref().unwrap_or_default();
            let program_name = item.program_name.as_deref().unwrap_or_default();
            if publisher.trim().is_empty() || program_name.trim().is_empty() {
                return Err(fail(validation_error(
                    "드라이버는 게시자/프로그램 이름 근거가 있을 때만 삭제할 수 있어요.",
                )));
            }
            if !driver_matches_program(
                &provider,
                &original_name,
                publisher,
                program_name,
            ) {
                return Err(fail(validation_error(
                    "드라이버 공급자/이름이 프로그램과 맞지 않아 삭제하지 않았어요.",
                )));
            }
            // 백업 설정이 켜져 있으면 드라이버를 내보낸 뒤에만 삭제한다.
            if let Some(backup_dir) = backup_dir {
                let export_dir = backup_dir.join(format!(
                    "driver-{}-{}",
                    sanitize_file_name(name.trim_end_matches(".inf")),
                    &random_token()[..8]
                ));
                std::fs::create_dir(&export_dir)
                    .map_err(|e| fail(format!("드라이버 백업 폴더 생성 실패: {e}")))?;
                let export_text = export_dir.to_string_lossy().to_string();
                let (ok, stdout, stderr) = run_system_command(
                    "pnputil.exe",
                    &["/export-driver", &name, &export_text],
                    120,
                )
                .map_err(fail)?;
                // pnputil은 하위 폴더에 내보낼 수 있어 재귀로 .inf를 찾는다.
                // 링크 폴더는 따라가지 않는다.
                let has_inf = {
                    let mut found = false;
                    let mut stack: Vec<(PathBuf, usize)> = vec![(export_dir.clone(), 0)];
                    while let Some((dir, depth)) = stack.pop() {
                        let Ok(entries) = std::fs::read_dir(&dir) else {
                            continue;
                        };
                        for entry in entries.filter_map(|e| e.ok()) {
                            let entry_path = entry.path();
                            let is_link = entry
                                .file_type()
                                .map(|t| t.is_symlink())
                                .unwrap_or(false);
                            if entry_path.is_dir() && !is_link && depth < 4 {
                                stack.push((entry_path, depth + 1));
                            } else if entry_path
                                .extension()
                                .map(|ext| {
                                    ext.to_string_lossy().eq_ignore_ascii_case("inf")
                                })
                                .unwrap_or(false)
                                && entry
                                    .metadata()
                                    .map(|m| m.is_file() && m.len() > 0)
                                    .unwrap_or(false)
                            {
                                found = true;
                            }
                        }
                    }
                    found
                };
                if !ok || !has_inf {
                    return Err(fail(format!(
                        "드라이버 백업에 실패해서 삭제하지 않았어요: {}",
                        command_error_summary(&stdout, &stderr, 200)
                    )));
                }
            }
            let (ok, stdout, stderr) = run_system_command(
                "pnputil.exe",
                &["/delete-driver", &name, "/uninstall"],
                120,
            )
            .map_err(fail)?;
            let text = format!("{stdout}\n{stderr}");
            if ok || output_indicates_not_found(&text) {
                Ok(item.path.clone())
            } else {
                Err(fail(format!(
                    "드라이버 삭제 실패(관리자 권한이 필요하거나 사용 중일 수 있어요): {}",
                    command_error_summary(&stdout, &stderr, 200)
                )))
            }
        }
        _ => Err(fail(validation_error("알 수 없는 항목 종류예요."))),
    }
}

#[cfg(not(windows))]
fn delete_one_item(
    _index: usize,
    item: &DeleteItem,
    _use_trash: bool,
    _backup_dir: Option<&Path>,
) -> Result<String, DeleteFailure> {
    Err(DeleteFailure {
        path: item.path.clone(),
        error: "잔여 항목 삭제는 Windows에서만 가능해요.".into(),
        kind: item.kind.clone(),
    })
}

/// 항목들을 병렬로 삭제한다 (한 번에 최대 10개 스레드).
fn delete_items_parallel(
    items: &[DeleteItem],
    use_trash: bool,
    backup_dir: Option<&Path>,
) -> (Vec<String>, Vec<DeleteFailure>) {
    let mut deleted: Vec<String> = Vec::new();
    let mut failed: Vec<DeleteFailure> = Vec::new();
    let indexed: Vec<(usize, &DeleteItem)> = items.iter().enumerate().collect();
    for chunk in indexed.chunks(10) {
        let results: Vec<Result<String, DeleteFailure>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|(index, item)| {
                    scope.spawn(move || delete_one_item(*index, item, use_trash, backup_dir))
                })
                .collect();
            handles
                .into_iter()
                .zip(chunk.iter())
                .map(|(handle, (_index, item))| {
                    handle.join().unwrap_or_else(|_| {
                        Err(DeleteFailure {
                            path: item.path.clone(),
                            error: "삭제 작업이 중단됐어요.".into(),
                            kind: item.kind.clone(),
                        })
                    })
                })
                .collect()
        });
        for result in results {
            match result {
                Ok(path) => deleted.push(path),
                Err(f) => failed.push(f),
            }
        }
    }
    (deleted, failed)
}

/// 프로세스 종료 대상: 폴더 아래 전체 또는 정확한 실행 파일 하나.
#[derive(Default)]
struct KillTargets {
    folders: Vec<PathBuf>,
    exact_files: Vec<PathBuf>,
    /// 상한을 넘어 종료 대상에서 빠진 개수 (조용히 자르지 않고 고지).
    overflow_folders: usize,
    overflow_exact_files: usize,
}

/// 종료 대상 경로를 정규화한다: 환경변수 확장, 정션/8.3 짧은 이름 해소
/// (canonicalize), verbatim 접두사 제거. 네트워크로 풀리면 None.
fn canonicalize_for_kill(path: &Path) -> Option<PathBuf> {
    let expanded = expand_env(&path.to_string_lossy());
    let expanded = PathBuf::from(expanded.trim().trim_matches('"'));
    if is_unc_path(&expanded) || is_device_path(&expanded) {
        return None;
    }
    let resolved = std::fs::canonicalize(&expanded).unwrap_or(expanded);
    let text = resolved.to_string_lossy().to_string();
    let stripped = text
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| text.strip_prefix(r"\\?\").map(|rest| rest.to_string()))
        .unwrap_or(text);
    let resolved = PathBuf::from(stripped);
    if is_unc_path(&resolved) || is_device_path(&resolved) {
        return None;
    }
    Some(resolved)
}

/// 공유 폴더라 그 아래 프로세스를 일괄 종료하면 안 되는 폴더인지 검사한다.
fn is_shared_kill_folder(folder: &Path) -> bool {
    if is_unc_path(folder) || is_device_path(folder) {
        return true;
    }
    let components = path_components_lower(folder);
    if components.is_empty() {
        return true; // 드라이브 루트
    }
    if components[0] == "windows" {
        return true;
    }
    // 루트 바로 아래 임시/공유 폴더
    if components.len() == 1
        && matches!(
            components[0].as_str(),
            "temp" | "tmp" | "users" | "program files" | "program files (x86)"
                | "programdata" | "windows" | "perflogs"
        )
    {
        return true;
    }
    let folder_norm = normalize_path_for_compare(folder);
    if shared_parent_paths()
        .iter()
        .any(|shared| normalize_path_for_compare(shared) == folder_norm)
    {
        return true;
    }
    // Common Files / Temp 루트 / 셸 폴더 자체
    if let Some(last) = components.last() {
        if matches!(
            last.as_str(),
            "common files" | "temp" | "tmp" | "desktop" | "documents"
                | "downloads" | "pictures" | "videos" | "music" | "onedrive"
        ) && components.len() <= 4
        {
            return true;
        }
    }
    // 보호 검증에 걸리는 폴더는 종료 대상에서 제외한다.
    // 이미 지워진 폴더는 경로 모양만으로 판단한다.
    if folder.exists() && validate_fs_delete(&folder.to_string_lossy()).is_err() {
        return true;
    }
    false
}

/// 삭제 항목에서 프로세스 종료 대상을 뽑는다.
/// 근거가 확실한 폴더만 대상으로 삼는다: 신뢰도 high/medium이고
/// 설치 폴더와 겹치거나 폴더 이름이 프로그램과 일치하며, 다른
/// 프로그램 설치 위치를 포함하지 않는 폴더만 허용한다.
/// 파일 항목은 그 실행 파일 자체만 대상이고 부모 폴더로 넓히지 않는다.
fn kill_targets_for_items(items: &[DeleteItem]) -> KillTargets {
    let mut targets = KillTargets::default();
    for item in items {
        let confidence = item.confidence.as_deref().unwrap_or_default();
        if !matches!(confidence, "high" | "medium") {
            continue;
        }
        let raw_path = PathBuf::from(item.path.trim().trim_matches('"'));
        if is_unc_path(&raw_path)
            || is_device_path(&raw_path)
            || !is_absolute_windows_path(&raw_path)
        {
            continue;
        }
        // 정션/8.3 표기를 실제 경로로 풀어 프로세스 경로와 맞춘다.
        let Some(path) = canonicalize_for_kill(&raw_path) else {
            continue;
        };
        let install = evidence_install(item)
            .and_then(|dir| canonicalize_for_kill(&dir).or(Some(dir)));
        let program_name = item.program_name.as_deref().unwrap_or_default();
        let name_norm = normalize(program_name);
        let folder_name_matches = path
            .file_name()
            .map(|n| {
                let folder = n.to_string_lossy().to_string();
                !name_norm.is_empty()
                    && (normalize(&folder) == name_norm
                        || name_boundary_match(&folder, &name_norm))
            })
            .unwrap_or(false);
        let overlaps_install = install
            .as_ref()
            .map(|dir| {
                path_is_within(&path, dir) || path_is_within(dir, &path)
            })
            .unwrap_or(false);
        match item.kind.as_str() {
            "folder" => {
                if !overlaps_install && !folder_name_matches {
                    continue;
                }
                if install_contains_other_program(
                    &path,
                    Some(&evidence_query(item)),
                ) {
                    continue;
                }
                if !is_shared_kill_folder(&path)
                    && !targets
                        .folders
                        .iter()
                        .any(|f| paths_equal_for_compare(f, &path))
                {
                    targets.folders.push(path);
                }
            }
            "file" => {
                let is_exe = path
                    .extension()
                    .map(|e| e.to_string_lossy().eq_ignore_ascii_case("exe"))
                    .unwrap_or(false);
                if is_exe
                    && (overlaps_install || folder_name_matches)
                    && !path_is_within(&path, &windows_root())
                    && !targets
                        .exact_files
                        .iter()
                        .any(|f| paths_equal_for_compare(f, &path))
                {
                    targets.exact_files.push(path);
                }
            }
            _ => {}
        }
    }
    if targets.folders.len() > 20 {
        targets.overflow_folders = targets.folders.len() - 20;
        targets.folders.truncate(20);
    }
    if targets.exact_files.len() > 50 {
        targets.overflow_exact_files = targets.exact_files.len() - 50;
        targets.exact_files.truncate(50);
    }
    targets
}

/// 종료 대상에 맞는 프로세스를 종료한다. 종료 직전에 경로와 시작 시각을
/// 다시 확인해 PID 재사용으로 다른 프로세스를 죽이지 않는다.
#[cfg(windows)]
fn kill_processes_for_targets(targets: &KillTargets) -> u32 {
    let prefixes: Vec<String> = targets
        .folders
        .iter()
        .filter(|folder| !is_shared_kill_folder(folder))
        .filter_map(|folder| canonicalize_for_kill(folder))
        .map(|folder| {
            format!(
                "{}\\",
                folder.to_string_lossy().trim_end_matches('\\')
            )
        })
        .collect();
    let exacts: Vec<String> = targets
        .exact_files
        .iter()
        .filter(|file| !path_is_within(file, &windows_root()))
        .filter_map(|file| canonicalize_for_kill(file))
        .map(|file| file.to_string_lossy().to_string())
        .collect();
    if prefixes.is_empty() && exacts.is_empty() {
        return 0;
    }
    // 경로는 환경변수로 넘긴다(스크립트 주입 차단). 프로세스 경로도
    // GetFullPath로 정규화해 8.3/상대 표기를 맞춘다. 시작 시각을
    // 확인하지 못하면 PID 재사용 위험 때문에 종료하지 않는다.
    let script = format!(
        "$n = 0; \
         function NormPath($p) {{ try {{ $full = [System.IO.Path]::GetFullPath($p) }} catch {{ $full = $p }}; \
         if ($full.StartsWith('\\\\?\\UNC\\')) {{ return $full }}; \
         if ($full.StartsWith('\\\\?\\')) {{ $full = $full.Substring(4) }}; return $full }}; \
         $prefixes = @($env:DOHWA_KILL_PREFIXES -split \"`n\" | Where-Object {{ $_ }} | ForEach-Object {{ NormPath $_ }}); \
         $exacts = @($env:DOHWA_KILL_EXACTS -split \"`n\" | Where-Object {{ $_ }} | ForEach-Object {{ NormPath $_ }}); \
         Get-Process | ForEach-Object {{ $proc = $_; \
         if ($proc.Id -eq {self_pid} -or $proc.Id -le 4 -or -not $proc.Path) {{ return }}; \
         $procPath = NormPath $proc.Path; \
         if ($procPath.StartsWith($env:DOHWA_KILL_WINDOWS + '\\', [System.StringComparison]::OrdinalIgnoreCase)) {{ return }}; \
         $matched = $false; \
         foreach ($exact in $exacts) {{ if ($procPath.Equals($exact, [System.StringComparison]::OrdinalIgnoreCase)) {{ $matched = $true; break }} }}; \
         if (-not $matched) {{ foreach ($pre in $prefixes) {{ if ($procPath.StartsWith($pre, [System.StringComparison]::OrdinalIgnoreCase)) {{ $matched = $true; break }} }} }}; \
         if (-not $matched) {{ return }}; \
         try {{ $startTime = $proc.StartTime }} catch {{ return }}; \
         try {{ $again = Get-Process -Id $proc.Id -ErrorAction Stop; \
         if (-not $again.Path) {{ return }}; \
         $againPath = NormPath $again.Path; \
         if (-not $againPath.Equals($procPath, [System.StringComparison]::OrdinalIgnoreCase)) {{ return }}; \
         try {{ $againStart = $again.StartTime }} catch {{ return }}; \
         if ($againStart -ne $startTime) {{ return }}; \
         Stop-Process -Id $again.Id -Force -ErrorAction Stop; $n++ }} catch {{}} }}; \
         Write-Output $n",
        self_pid = std::process::id()
    );
    let killed = match run_powershell_timeout_code(
        &script,
        30,
        &[
            ("DOHWA_KILL_PREFIXES", &prefixes.join("\n")),
            ("DOHWA_KILL_EXACTS", &exacts.join("\n")),
            (
                "DOHWA_KILL_WINDOWS",
                &windows_root()
                    .to_string_lossy()
                    .trim_end_matches('\\')
                    .to_string(),
            ),
        ],
    ) {
        Ok((_, _, stdout, _)) => stdout
            .lines()
            .last()
            .and_then(|line| line.trim().parse::<u32>().ok())
            .unwrap_or(0),
        Err(_) => 0,
    };
    if killed > 0 {
        // 파일 잠금이 풀릴 시간을 잠깐 준다.
        std::thread::sleep(std::time::Duration::from_millis(600));
    }
    killed
}

#[cfg(not(windows))]
fn kill_processes_for_targets(_targets: &KillTargets) -> u32 {
    0
}

/// 삭제 대상 폴더 아래 경로로 실행 중인 프로세스를 종료한다.
/// 시스템/공유 폴더의 프로세스와 우리 앱 자신은 건드리지 않는다.
fn kill_processes_under(folders: &[PathBuf]) -> u32 {
    let targets = KillTargets {
        folders: folders
            .iter()
            .filter(|folder| !is_shared_kill_folder(folder))
            .cloned()
            .collect(),
        exact_files: Vec::new(),
        overflow_folders: 0,
        overflow_exact_files: 0,
    };
    kill_processes_for_targets(&targets)
}

fn is_fs_kind(kind: &str) -> bool {
    matches!(kind, "folder" | "file" | "shortcut")
}

/// 실패 목록을 항목과 종류까지 맞춰 짝짓는다.
/// 같은 경로가 종류만 다르게 여러 번 있어도 순서대로 소비한다.
/// 반환: (항목 인덱스, 실패) 쌍과 짝 없는 실패.
fn pair_failures_with_items<'a>(
    items: &'a [DeleteItem],
    failed: Vec<DeleteFailure>,
) -> (Vec<(&'a DeleteItem, DeleteFailure)>, Vec<DeleteFailure>) {
    let mut remaining: Vec<Option<DeleteFailure>> =
        failed.into_iter().map(Some).collect();
    let mut pairs: Vec<(&DeleteItem, DeleteFailure)> = Vec::new();
    for item in items {
        // 종류까지 맞는 실패를 먼저 찾고, kind가 없는 옛 결과만 경로로 맞춘다.
        let found = remaining
            .iter()
            .position(|slot| {
                slot.as_ref()
                    .map(|failure| {
                        failure.path.eq_ignore_ascii_case(&item.path)
                            && failure.kind == item.kind
                    })
                    .unwrap_or(false)
            })
            .or_else(|| {
                remaining.iter().position(|slot| {
                    slot.as_ref()
                        .map(|failure| {
                            failure.path.eq_ignore_ascii_case(&item.path)
                                && failure.kind.is_empty()
                        })
                        .unwrap_or(false)
                })
            });
        if let Some(position) = found {
            if let Some(failure) = remaining[position].take() {
                pairs.push((item, failure));
            }
        }
    }
    let unpaired = remaining.into_iter().flatten().collect();
    (pairs, unpaired)
}

/// 삭제 전에 잠근 프로세스를 종료하고, 실패하면 한 번 더 종료 후 재시도한다.
/// 검증 거부 실패는 재시도하지 않는다.
fn delete_with_kill_retry(
    items: &[DeleteItem],
    use_trash: bool,
    backup_dir: Option<&Path>,
) -> (Vec<String>, Vec<DeleteFailure>) {
    let initial_targets = kill_targets_for_items(items);
    let overflow_notice =
        if initial_targets.overflow_folders > 0 || initial_targets.overflow_exact_files > 0 {
            Some(DeleteFailure {
                path: "프로세스 종료 상한".into(),
                error: format!(
                    "종료 대상 상한을 넘어 폴더 {}개/파일 {}개 아래 프로세스는 종료하지 않았어요. 잠긴 항목은 재시도나 재부팅 예약으로 처리해요.",
                    initial_targets.overflow_folders,
                    initial_targets.overflow_exact_files
                ),
                kind: "notice".into(),
            })
        } else {
            None
        };
    kill_processes_for_targets(&initial_targets);
    let (mut deleted, failed) = delete_items_parallel(items, use_trash, backup_dir);
    // 파일/폴더 실패만 프로세스 종료 후 한 번 더 시도한다.
    let (pairs, unpaired) = pair_failures_with_items(items, failed);
    let mut retry_items: Vec<DeleteItem> = Vec::new();
    let mut kept_failed: Vec<DeleteFailure> = unpaired;
    for (item, failure) in pairs {
        if is_fs_kind(&item.kind) && !is_validation_error(&failure.error) {
            retry_items.push(item.clone());
        } else {
            kept_failed.push(failure);
        }
    }
    if retry_items.is_empty() {
        if let Some(notice) = overflow_notice {
            kept_failed.push(notice);
        }
        return (deleted, kept_failed);
    }
    kill_processes_for_targets(&kill_targets_for_items(&retry_items));
    let (retry_deleted, retry_failed) =
        delete_items_parallel(&retry_items, use_trash, backup_dir);
    deleted.extend(retry_deleted);
    kept_failed.extend(retry_failed);
    if let Some(notice) = overflow_notice {
        kept_failed.push(notice);
    }
    (deleted, kept_failed)
}

/// 잠겨서 못 지운 파일/폴더를 재부팅 시 삭제로 예약한다 (MoveFileExW).
/// 반환: (이미 없어 해결된 경로, 재부팅 예약된 경로, 그래도 실패한 항목).
/// 부분 예약은 scheduled에 예약된 개수를, failed에 못 한 사유를 나눠 표시한다.
/// 폴더는 하위 파일부터 예약해야 재부팅 때 비어 있는 폴더까지 지워진다.
#[cfg(windows)]
fn schedule_reboot_delete(
    items: &[DeleteItem],
    failed: Vec<DeleteFailure>,
) -> (Vec<String>, Vec<String>, Vec<DeleteFailure>) {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            existing: *const u16,
            new_name: *const u16,
            flags: u32,
        ) -> i32;
    }
    const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x4;

    let schedule_one = |path: &Path| -> Result<(), String> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let ok = unsafe {
            MoveFileExW(
                wide.as_ptr(),
                std::ptr::null(),
                MOVEFILE_DELAY_UNTIL_REBOOT,
            ) != 0
        };
        if ok {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().to_string())
        }
    };

    let (pairs, unpaired) = pair_failures_with_items(items, failed);
    let mut resolved: Vec<String> = Vec::new();
    let mut scheduled: Vec<String> = Vec::new();
    let mut still_failed: Vec<DeleteFailure> = unpaired;
    // 부모/자식이 함께 실패해도 같은 경로를 두 번 예약/계산하지 않는다.
    let mut already_scheduled: HashSet<String> = HashSet::new();
    for (item, failure) in pairs {
        if !is_fs_kind(&item.kind) || is_validation_error(&failure.error) {
            still_failed.push(failure);
            continue;
        }
        let raw_path = PathBuf::from(item.path.trim().trim_matches('"'));
        // 이미 사라졌으면 해결된 것으로 본다.
        if matches!(
            std::fs::symlink_metadata(&raw_path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            resolved.push(failure.path);
            continue;
        }
        // 링크는 링크 자체만 예약한다.
        let is_link = std::fs::symlink_metadata(&raw_path)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false);
        let path = if is_link {
            match validate_link_delete(&raw_path) {
                Ok(path) => path,
                Err(e) => {
                    still_failed.push(DeleteFailure {
                        path: failure.path,
                        error: format!("{} ({e})", failure.error),
                        kind: failure.kind,
                    });
                    continue;
                }
            }
        } else {
            match validate_fs_delete(&item.path) {
                Ok(path) => path,
                Err(e) => {
                    still_failed.push(DeleteFailure {
                        path: failure.path,
                        error: format!("{} ({e})", failure.error),
                        kind: failure.kind,
                    });
                    continue;
                }
            }
        };
        // 하위 항목을 깊은 것부터 모은다. 읽기 오류는 숨기지 않는다.
        let mut entries: Vec<PathBuf> = Vec::new();
        let mut collect_errors: Vec<String> = Vec::new();
        if !is_link && path.is_dir() {
            let mut stack = vec![path.clone()];
            while let Some(dir) = stack.pop() {
                match std::fs::read_dir(&dir) {
                    Ok(read) => {
                        for entry in read {
                            match entry {
                                Ok(entry) => {
                                    let entry_path = entry.path();
                                    match entry.file_type() {
                                        Ok(file_type) => {
                                            if file_type.is_dir()
                                                && !file_type.is_symlink()
                                            {
                                                stack.push(entry_path.clone());
                                            }
                                        }
                                        Err(e) => collect_errors.push(format!(
                                            "{}: {e}",
                                            entry_path.display()
                                        )),
                                    }
                                    entries.push(entry_path);
                                }
                                Err(e) => {
                                    collect_errors.push(format!(
                                        "{}: {e}",
                                        dir.display()
                                    ));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        collect_errors.push(format!("{}: {e}", dir.display()));
                    }
                }
            }
            entries.sort_by_key(|e| std::cmp::Reverse(e.components().count()));
        }
        entries.push(path);
        // 같은 경로 중복 제거 (이중 계산 방지)
        let mut entry_seen: HashSet<String> = HashSet::new();
        entries.retain(|entry| {
            entry_seen.insert(normalize_path_for_compare(entry))
        });
        let total = entries.len();
        let mut scheduled_count = 0usize;
        let mut schedule_errors: Vec<String> = Vec::new();
        for entry in &entries {
            let key = normalize_path_for_compare(entry);
            if already_scheduled.contains(&key) {
                scheduled_count += 1;
                continue;
            }
            match schedule_one(entry) {
                Ok(()) => {
                    already_scheduled.insert(key);
                    scheduled_count += 1;
                }
                Err(e) => {
                    if schedule_errors.len() < 3 {
                        schedule_errors.push(format!("{}: {e}", entry.display()));
                    }
                }
            }
        }
        let unscheduled_count = total - scheduled_count;
        if unscheduled_count == 0 && collect_errors.is_empty() {
            scheduled.push(failure.path);
        } else {
            if scheduled_count > 0 {
                // 프론트 대조가 깨지지 않게 scheduled에는 원래 경로만 넣고
                // 부분 예약 개수는 실패 사유에 적는다.
                scheduled.push(failure.path.clone());
            }
            let mut reasons: Vec<String> = Vec::new();
            if scheduled_count > 0 {
                reasons.push(format!(
                    "부분 예약 {scheduled_count}/{total}개는 재부팅 시 삭제돼요"
                ));
            }
            if unscheduled_count > 0 {
                reasons.push(format!(
                    "재부팅 예약 실패 {unscheduled_count}개: {}",
                    schedule_errors.join(", ")
                ));
            }
            if !collect_errors.is_empty() {
                reasons.push(format!(
                    "하위 항목 확인 실패 {}개: {}",
                    collect_errors.len(),
                    collect_errors
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            still_failed.push(DeleteFailure {
                path: failure.path,
                error: format!(
                    "{} ({}. 관리자 권한이 필요할 수 있어요)",
                    failure.error,
                    reasons.join(" / ")
                ),
                kind: failure.kind,
            });
        }
    }
    (resolved, scheduled, still_failed)
}

#[cfg(not(windows))]
fn schedule_reboot_delete(
    _items: &[DeleteItem],
    failed: Vec<DeleteFailure>,
) -> (Vec<String>, Vec<String>, Vec<DeleteFailure>) {
    (Vec::new(), Vec::new(), failed)
}

/// 관리자 권한 헬퍼에 넘기는 삭제 요청.
#[derive(Serialize, Deserialize)]
struct ElevatedRequest {
    items: Vec<DeleteItem>,
    use_trash: bool,
    backup_dir: Option<String>,
}

/// Tauri app_data_dir 폴더 이름 (tauri.conf.json identifier와 같아야 한다).
/// 헬퍼는 이 이름으로 요청/결과 파일 위치를 검증한다.
const APP_DATA_DIR_NAME: &str = "io.github.leeyuj1n.dohwa-cleaner";

fn elevated_file_token(file_name: &str, prefix: &str) -> Option<String> {
    let token = file_name.strip_prefix(prefix)?.strip_suffix(".json")?;
    if token.len() == 32 && token.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(token.to_lowercase())
    } else {
        None
    }
}

/// 헬퍼 쪽에서 요청/결과 파일 경로를 검증하고 app_data 폴더를 반환한다.
/// 난수 파일명 패턴, app_data 하위, 링크 거부를 모두 확인한다.
fn validate_elevated_paths(request_file: &Path, result_file: &Path) -> Result<PathBuf, String> {
    for path in [request_file, result_file] {
        if !path.is_absolute() || is_unc_path(path) || is_device_path(path) {
            return Err("관리자 삭제 파일 경로가 올바르지 않아요.".into());
        }
    }
    let request_parent = request_file
        .parent()
        .ok_or_else(|| "관리자 삭제 요청 위치를 확인할 수 없어요.".to_string())?;
    let result_parent = result_file
        .parent()
        .ok_or_else(|| "관리자 삭제 결과 위치를 확인할 수 없어요.".to_string())?;
    if normalize_path_for_compare(request_parent)
        != normalize_path_for_compare(result_parent)
    {
        return Err("관리자 삭제 파일 위치가 서로 달라요.".into());
    }
    let parent_name = request_parent
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    if parent_name != APP_DATA_DIR_NAME {
        return Err("관리자 삭제 파일이 앱 데이터 폴더에 없어요.".into());
    }
    if std::fs::symlink_metadata(request_parent)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(true)
    {
        return Err("앱 데이터 폴더가 링크여서 관리자 삭제를 중단했어요.".into());
    }
    // 이름만 같은 폴더가 아니라 실제 app_data 경로인지 대조한다.
    // 단, 승격이 다른 관리자 계정으로 이뤄지면 이 프로세스의 APPDATA는
    // 관리자 프로필이라 원래 사용자 app_data와 달라진다. 그 경우에도
    // 막히지 않게, canonical 경로가 "...\AppData\Roaming\<식별자>"
    // 패턴인 경우만 함께 허용한다 (UNC/장치 경로는 거부).
    let parent_canonical = std::fs::canonicalize(request_parent)
        .map_err(|_| "앱 데이터 폴더를 확인할 수 없어요.".to_string())?;
    if is_unc_path(&parent_canonical) || is_device_path(&parent_canonical) {
        return Err("관리자 파일이 실제 앱 데이터 폴더에 없어요.".into());
    }
    let same_as_own_app_data = known_folder_for_env("APPDATA")
        .map(|roaming| roaming.join(APP_DATA_DIR_NAME))
        .and_then(|actual| std::fs::canonicalize(actual).ok())
        .map(|actual_canonical| {
            normalize_path_for_compare(&parent_canonical)
                == normalize_path_for_compare(&actual_canonical)
        })
        .unwrap_or(false);
    let components = path_components_lower(&parent_canonical);
    let roaming_pattern = components.len() >= 3
        && components[components.len() - 3] == "appdata"
        && components[components.len() - 2] == "roaming"
        && components[components.len() - 1] == APP_DATA_DIR_NAME;
    if !same_as_own_app_data && !roaming_pattern {
        return Err("관리자 파일이 실제 앱 데이터 폴더에 없어요.".into());
    }
    let request_name = request_file
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let result_name = result_file
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let request_token = elevated_file_token(&request_name, "elevated-request-")
        .or_else(|| elevated_file_token(&request_name, "elevated-restore-request-"));
    let result_token = elevated_file_token(&result_name, "elevated-result-")
        .or_else(|| elevated_file_token(&result_name, "elevated-restore-result-"));
    if request_token.is_none() || request_token != result_token {
        return Err("관리자 삭제 파일 이름이 올바르지 않아요.".into());
    }
    match std::fs::symlink_metadata(request_file) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {}
        _ => return Err("관리자 삭제 요청 파일을 확인할 수 없어요.".into()),
    }
    // 결과 파일은 헬퍼가 새로 만든다. 미리 놓인 파일/링크는 거부한다.
    if std::fs::symlink_metadata(result_file).is_ok() {
        return Err("관리자 삭제 결과 파일이 이미 있어 중단했어요.".into());
    }
    Ok(request_parent.to_path_buf())
}

/// 헬퍼 쪽에서 백업 폴더가 app_data 하위 백업 패턴인지 검증한다.
fn validate_elevated_backup_dir(backup_dir: &Path, app_data: &Path) -> Result<(), String> {
    if !backup_dir.is_absolute() || is_unc_path(backup_dir) || is_device_path(backup_dir) {
        return Err("관리자 백업 폴더 경로가 올바르지 않아요.".into());
    }
    if !path_is_within(backup_dir, app_data)
        || normalize_path_for_compare(backup_dir) == normalize_path_for_compare(app_data)
    {
        return Err("관리자 백업 폴더가 앱 데이터 폴더 밖에 있어요.".into());
    }
    // app_data\backups\backup-<...>\elevated-<...> 패턴만 허용한다.
    let backup_norm = normalize_path_for_compare(backup_dir);
    let app_data_norm = normalize_path_for_compare(app_data);
    let relative = backup_norm
        .strip_prefix(&app_data_norm)
        .map(|rest| rest.trim_start_matches('\\'))
        .unwrap_or_default();
    let parts: Vec<&str> = relative.split('\\').filter(|part| !part.is_empty()).collect();
    let pattern_ok = (parts.len() == 2 || parts.len() == 3)
        && parts[0] == "backups"
        && parts[1].starts_with("backup-")
        && validate_single_path_component(parts[1]).is_ok()
        && (parts.len() == 2
            || (parts[2].starts_with("elevated-")
                && validate_single_path_component(parts[2]).is_ok()));
    if !pattern_ok {
        return Err("관리자 백업 폴더 형식이 올바르지 않아요.".into());
    }
    // 중간 폴더가 링크면 따라가지 않는다.
    let mut current = app_data.to_path_buf();
    for part in &parts {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err("관리자 백업 폴더가 링크여서 중단했어요.".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(format!("관리자 백업 폴더 확인 실패: {e}")),
        }
    }
    Ok(())
}

/// 새 파일로만 쓴다 (이미 있으면 실패). 요청/결과 파일 교체 공격 방지.
fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("파일 생성 실패 ({}): {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("파일 쓰기 실패: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("파일 동기화 실패: {e}"))?;
    Ok(())
}

/// 자기 자신을 관리자 권한으로 재실행해 실패 항목만 다시 삭제한다.
/// UAC 승인이 필요하고, 거부하면 Err를 반환한다. 헬퍼 모드에서는 재귀하지 않는다.
/// 주의: 관리자 휴지통 삭제는 관리자 계정의 휴지통으로 들어가 원래 사용자가
/// 복원하지 못할 수 있다. 이 주의는 화면 표시로 알리는 쪽이 담당한다.
#[cfg(windows)]
fn run_elevated_delete(
    app_data: &Path,
    items: Vec<DeleteItem>,
    use_trash: bool,
    backup_dir: Option<&Path>,
) -> Result<DeleteResult, String> {
    std::fs::create_dir_all(app_data)
        .map_err(|e| format!("앱 데이터 폴더 생성 실패: {e}"))?;
    if std::fs::symlink_metadata(app_data)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(true)
    {
        return Err("앱 데이터 폴더가 링크여서 관리자 삭제를 중단했어요.".into());
    }
    // 같은 초에 겹치지 않게 난수 파일명을 쓴다.
    let token = random_token();
    let request_file = app_data.join(format!("elevated-request-{token}.json"));
    let result_file = app_data.join(format!("elevated-result-{token}.json"));
    let elevated_backup = match backup_dir {
        Some(dir) => {
            if !path_is_within(dir, app_data) {
                return Err("백업 폴더가 앱 데이터 폴더 밖에 있어요.".into());
            }
            let elevated = dir.join(format!("elevated-{}", &token[..8]));
            std::fs::create_dir(&elevated)
                .map_err(|e| format!("관리자 백업 폴더 생성 실패: {e}"))?;
            Some(elevated)
        }
        None => None,
    };
    let request = ElevatedRequest {
        items,
        use_trash,
        backup_dir: elevated_backup
            .as_ref()
            .map(|d| d.to_string_lossy().to_string()),
    };
    let text = serde_json::to_string(&request)
        .map_err(|e| format!("관리자 삭제 요청 저장 실패: {e}"))?;
    write_new_file(&request_file, text.as_bytes())
        .map_err(|e| format!("관리자 삭제 요청 저장 실패: {e}"))?;
    // 요청 해시를 인자로 넘겨 헬퍼가 파일 변조를 대조하게 한다.
    let request_hash = sha256_hex(text.as_bytes());

    let exe = std::env::current_exe()
        .map_err(|e| format!("실행 파일 경로를 찾지 못했어요: {e}"))?;
    // 경로는 스크립트 문자열이 아니라 환경변수로 넘긴다(주입 차단).
    let script = format!(
        "try {{ $p = Start-Process -FilePath $env:DOHWA_ELEV_EXE -ArgumentList '--elevated-delete',$env:DOHWA_ELEV_REQUEST,$env:DOHWA_ELEV_RESULT,$env:DOHWA_ELEV_HASH -Verb RunAs -Wait -PassThru; exit $p.ExitCode }} {}",
        PS_ELEVATION_CATCH
    );
    // UAC 승인 대기 시간을 넉넉히 준다.
    let run = run_powershell_timeout_code(
        &script,
        900,
        &[
            ("DOHWA_ELEV_EXE", &exe.to_string_lossy()),
            (
                "DOHWA_ELEV_REQUEST",
                &request_file.to_string_lossy(),
            ),
            ("DOHWA_ELEV_RESULT", &result_file.to_string_lossy()),
            ("DOHWA_ELEV_HASH", &request_hash),
        ],
    );
    // 결과 파일이 유효하면 헬퍼 종료 코드와 무관하게 그 결과를 쓴다.
    // 단 UAC 취소 마커가 있으면 취소로 처리한다.
    let read_result = |result_file: &Path| -> Result<DeleteResult, String> {
        let meta = std::fs::symlink_metadata(result_file)
            .map_err(|e| format!("관리자 삭제 결과를 읽지 못했어요: {e}"))?;
        if meta.file_type().is_symlink() || meta.len() > 4 * 1024 * 1024 {
            return Err("관리자 삭제 결과 파일을 확인할 수 없어요.".into());
        }
        let text = std::fs::read_to_string(result_file)
            .map_err(|e| format!("관리자 삭제 결과를 읽지 못했어요: {e}"))?;
        serde_json::from_str::<DeleteResult>(&text)
            .map_err(|e| format!("관리자 삭제 결과 해석 실패: {e}"))
    };
    let result = match run {
        Ok((_, _, stdout, _)) if is_uac_cancelled(&stdout) => {
            Err("관리자 권한 승인이 취소됐어요.".into())
        }
        Ok((_, Some(0), _, _)) => read_result(&result_file),
        Ok((_, code, stdout, _)) => match read_result(&result_file) {
            Ok(result) => Ok(result),
            Err(_) => Err(format!(
                "관리자 삭제 헬퍼가 실패했어요 (종료 코드 {}). {}",
                code.map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
                elevation_failure_message(&stdout)
                    .unwrap_or_else(|| "승인 거부와는 다른 오류예요.".into())
            )),
        },
        Err(e) => Err(format!(
            "관리자 삭제가 제한 시간 안에 끝나지 않았어요. 승인 창이 열려 있거나 삭제가 진행 중일 수 있어요. ({e})"
        )),
    };
    let _ = std::fs::remove_file(&request_file);
    let _ = std::fs::remove_file(&result_file);
    result
}

/// --elevated-delete <요청json> <결과json> 헬퍼 모드.
/// Tauri 없이 삭제만 수행하고 종료 코드를 반환한다. 일반 모드면 None.
#[cfg(windows)]
fn elevated_delete_main() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2
        || (args[1] != "--elevated-delete" && args[1] != "--elevated-restore-point")
    {
        return None;
    }
    if args.len() != 5 {
        return Some(1);
    }
    let mode = args[1].clone();
    let request_file = PathBuf::from(&args[2]);
    let result_file = PathBuf::from(&args[3]);
    let expected_hash = args[4].clone();
    let code = (|| -> Result<(), String> {
        let app_data = validate_elevated_paths(&request_file, &result_file)?;
        let meta = std::fs::metadata(&request_file)
            .map_err(|e| format!("요청 확인 실패: {e}"))?;
        if meta.len() > 4 * 1024 * 1024 {
            return Err("관리자 삭제 요청이 너무 커요.".into());
        }
        let bytes = std::fs::read(&request_file)
            .map_err(|e| format!("요청 읽기 실패: {e}"))?;
        // 인자로 받은 해시와 요청 파일 내용을 대조한다.
        if expected_hash.len() != 64
            || !sha256_hex(&bytes).eq_ignore_ascii_case(&expected_hash)
        {
            return Err("관리자 요청 해시가 맞지 않아 중단했어요.".into());
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| "요청 해석 실패".to_string())?;
        if mode == "--elevated-restore-point" {
            #[derive(Deserialize)]
            struct RestoreRequest {
                description: String,
            }
            let request: RestoreRequest = serde_json::from_str(&text)
                .map_err(|e| format!("요청 해석 실패: {e}"))?;
            let result = create_restore_point_local(&request.description);
            let out = serde_json::to_string(&result)
                .map_err(|e| format!("결과 저장 실패: {e}"))?;
            write_new_file(&result_file, out.as_bytes())
                .map_err(|e| format!("결과 저장 실패: {e}"))?;
            return Ok(());
        }
        let request: ElevatedRequest =
            serde_json::from_str(&text).map_err(|e| format!("요청 해석 실패: {e}"))?;
        if request.items.len() > 2000
            || request.items.iter().any(|item| {
                item.path.chars().count() > 4096
                    || item
                        .program_name
                        .as_deref()
                        .map(|v| v.chars().count() > 512)
                        .unwrap_or(false)
                    || item
                        .publisher
                        .as_deref()
                        .map(|v| v.chars().count() > 512)
                        .unwrap_or(false)
                    || item
                        .install_location
                        .as_deref()
                        .map(|v| v.chars().count() > 1024)
                        .unwrap_or(false)
                    || item
                        .program_id
                        .as_deref()
                        .map(|v| v.chars().count() > 1024)
                        .unwrap_or(false)
                    || item
                        .confidence
                        .as_deref()
                        .map(|v| !matches!(v, "high" | "medium" | "low"))
                        .unwrap_or(false)
                    || !matches!(
                        item.kind.as_str(),
                        "folder" | "file" | "shortcut" | "registry" | "regvalue"
                            | "startup" | "service" | "task" | "firewall"
                            | "envpath" | "driver"
                    )
            })
        {
            return Err("관리자 삭제 요청 내용이 올바르지 않아요.".into());
        }
        let backup_dir = request.backup_dir.as_ref().map(PathBuf::from);
        if let Some(dir) = &backup_dir {
            validate_elevated_backup_dir(dir, &app_data)?;
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("관리자 백업 폴더 생성 실패: {e}"))?;
            // 만든 뒤에도 링크가 아닌지 다시 확인한다.
            validate_elevated_backup_dir(dir, &app_data)?;
        }
        // 헬퍼 모드에서는 관리자 재시도를 하지 않는다 (무한 재귀 방지).
        // 관리자 권한이라 잠근 프로세스 종료와 재부팅 예약까지 여기서 한다.
        let (mut deleted, failed) =
            delete_with_kill_retry(&request.items, request.use_trash, backup_dir.as_deref());
        let (scheduled, failed) = if request.use_trash {
            (Vec::new(), failed)
        } else {
            let (resolved, scheduled, failed) =
                schedule_reboot_delete(&request.items, failed);
            deleted.extend(resolved);
            (scheduled, failed)
        };
        let result = DeleteResult {
            deleted,
            failed,
            scheduled,
            backup_dir: request.backup_dir.clone(),
        };
        let out = serde_json::to_string(&result)
            .map_err(|e| format!("결과 저장 실패: {e}"))?;
        write_new_file(&result_file, out.as_bytes())
            .map_err(|e| format!("결과 저장 실패: {e}"))?;
        Ok(())
    })();
    Some(if code.is_ok() { 0 } else { 1 })
}

#[cfg(not(windows))]
fn elevated_delete_main() -> Option<i32> {
    None
}

/// 오래된 백업 폴더를 정리한다. 최근 30개는 무조건 남기고, 그보다
/// 오래된 것 중 30일이 지난 폴더만 지운다. 우리 패턴(backup-*)이고
/// 링크가 아닌 폴더만 대상이다.
fn prune_old_backup_dirs(backups_root: &Path) {
    let Ok(entries) = std::fs::read_dir(backups_root) else {
        return;
    };
    let mut dirs: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for entry in entries.filter_map(|e| e.ok()) {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("backup-") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if let Ok(modified) = meta.modified() {
            dirs.push((modified, path));
        }
    }
    dirs.sort_by(|a, b| b.0.cmp(&a.0));
    let now = std::time::SystemTime::now();
    for (modified, path) in dirs.into_iter().skip(30) {
        let old = now
            .duration_since(modified)
            .map(|age| age.as_secs() > 30 * 24 * 3600)
            .unwrap_or(false);
        if old {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// 폴더 안에 파일이 하나라도 있는지 본다 (빈 백업 폴더 정리용).
fn dir_has_any_file(dir: &Path) -> bool {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if path.is_dir()
                && !entry.file_type().map(|t| t.is_symlink()).unwrap_or(false)
            {
                stack.push(path);
            } else if path.is_file() {
                return true;
            }
        }
    }
    false
}

#[cfg(windows)]
fn delete_leftovers_impl(
    app: AppHandle,
    items: Vec<DeleteItem>,
    use_trash: bool,
    registry_backup: bool,
) -> Result<DeleteResult, String> {
    // 항목 수 상한과 중복 제거. 상한 초과는 조용히 자르지 않고 거부한다.
    const MAX_DELETE_ITEMS: usize = 2000;
    if items.len() > MAX_DELETE_ITEMS {
        return Err(format!(
            "한 번에 삭제할 수 있는 항목은 {MAX_DELETE_ITEMS}개까지예요. 나눠서 삭제해주세요."
        ));
    }
    let mut seen_items: HashSet<String> = HashSet::new();
    let items: Vec<DeleteItem> = items
        .into_iter()
        .filter(|item| {
            seen_items.insert(format!(
                "{}|{}",
                item.kind.to_lowercase(),
                item.path.to_lowercase()
            ))
        })
        .collect();
    let app_data = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("앱 데이터 폴더를 찾지 못했어요: {e}"))?;
    // 백업 폴더는 한 번만 만들어 공유한다 (밀리초+난수로 충돌 방지).
    let needs_backup = registry_backup
        && items.iter().any(|i| {
            matches!(
                i.kind.as_str(),
                "registry" | "regvalue" | "startup" | "service" | "task"
                    | "firewall" | "envpath" | "driver"
            )
        });
    let backup_dir: Option<PathBuf> = if needs_backup {
        let backups_root = app_data.join("backups");
        std::fs::create_dir_all(&backups_root)
            .map_err(|e| format!("백업 폴더 생성 실패: {e}"))?;
        prune_old_backup_dirs(&backups_root);
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let mut created: Option<PathBuf> = None;
        for _ in 0..10 {
            let candidate = backups_root.join(format!(
                "backup-{}-{}",
                millis,
                &random_token()[..8]
            ));
            match std::fs::create_dir(&candidate) {
                Ok(()) => {
                    created = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("백업 폴더 생성 실패: {e}")),
            }
        }
        Some(created.ok_or_else(|| "백업 폴더를 만들지 못했어요.".to_string())?)
    } else {
        None
    };

    let (mut deleted, failed) =
        delete_with_kill_retry(&items, use_trash, backup_dir.as_deref());
    let mut scheduled: Vec<String> = Vec::new();
    let mut final_failed: Vec<DeleteFailure> = Vec::new();

    // 실패 항목 중 검증 거부가 아닌 것만 관리자 권한으로 한 번 더 시도한다.
    // 실패와 항목은 종류까지 맞춰 짝짓는다.
    if !failed.is_empty() {
        let (pairs, unpaired) = pair_failures_with_items(&items, failed);
        final_failed.extend(unpaired);
        let mut retry_items: Vec<DeleteItem> = Vec::new();
        let mut retry_failures: Vec<DeleteFailure> = Vec::new();
        for (item, failure) in pairs {
            if is_validation_error(&failure.error) {
                final_failed.push(failure);
            } else {
                retry_items.push(item.clone());
                retry_failures.push(failure);
            }
        }
        if !retry_items.is_empty() {
            match run_elevated_delete(
                &app_data,
                retry_items.clone(),
                use_trash,
                backup_dir.as_deref(),
            ) {
                Ok(result) => {
                    deleted.extend(result.deleted);
                    scheduled.extend(result.scheduled);
                    final_failed.extend(result.failed);
                }
                Err(e) => {
                    // 관리자 승인이 거부돼도 재부팅 예약은 한 번 시도한다.
                    let retry_failed: Vec<DeleteFailure> = retry_failures
                        .into_iter()
                        .map(|f| DeleteFailure {
                            path: f.path,
                            error: format!("{} (관리자 재시도 실패: {e})", f.error),
                            kind: f.kind,
                        })
                        .collect();
                    if use_trash {
                        final_failed.extend(retry_failed);
                    } else {
                        let (resolved, sched, rest) =
                            schedule_reboot_delete(&retry_items, retry_failed);
                        deleted.extend(resolved);
                        scheduled.extend(sched);
                        final_failed.extend(rest);
                    }
                }
            }
        }
    }

    // 백업 파일이 하나도 안 생겼으면 빈 백업 폴더를 지우고 경로를 비운다.
    let backup_dir = match backup_dir {
        Some(dir) if dir_has_any_file(&dir) => {
            Some(dir.to_string_lossy().to_string())
        }
        Some(dir) => {
            let _ = std::fs::remove_dir_all(&dir);
            None
        }
        None => None,
    };
    Ok(DeleteResult {
        deleted,
        failed: final_failed,
        scheduled,
        backup_dir,
    })
}

#[cfg(not(windows))]
fn delete_leftovers_impl(
    _app: AppHandle,
    _items: Vec<DeleteItem>,
    _use_trash: bool,
    _registry_backup: bool,
) -> Result<DeleteResult, String> {
    Err("잔여 항목 삭제는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn delete_leftovers(
    app: AppHandle,
    items: Vec<DeleteItem>,
    use_trash: bool,
    registry_backup: bool,
) -> Result<DeleteResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        delete_leftovers_impl(app, items, use_trash, registry_backup)
    })
        .await
        .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// 시스템 복원 지점
// ---------------------------------------------------------------------------

fn restore_point_result(
    success: bool,
    status: &str,
    message: String,
) -> RestorePointResult {
    RestorePointResult {
        success,
        message,
        status: status.to_string(),
        needs_admin: status == "needs_admin",
        skipped: status == "skipped",
    }
}

/// 현재 권한으로 복원 지점을 만든다. 실패 사유를 status로 구분한다:
/// created | skipped | needs_admin | disabled | failed | unsupported
fn create_restore_point_local(description: &str) -> RestorePointResult {
    #[cfg(windows)]
    {
        let description: String = description
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        let description = if description.trim().is_empty() {
            "도화가 CLEANER".to_string()
        } else {
            description.trim().to_string()
        };
        // 성공 마커와 복원 지점 번호 증가를 확인해야 성공으로 본다.
        // 최근 복원 지점 때문에 건너뛰면 번호가 늘지 않는다.
        let script = format!(
            "$ErrorActionPreference = 'Stop'; \
             try {{ \
             $before = $null; \
             try {{ $before = (Get-ComputerRestorePoint -ErrorAction Stop | Select-Object -Last 1).SequenceNumber }} catch {{}}; \
             Checkpoint-Computer -Description '{}' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop; \
             $after = $null; \
             try {{ $after = (Get-ComputerRestorePoint -ErrorAction Stop | Select-Object -Last 1).SequenceNumber }} catch {{}}; \
             if ($null -ne $before -and $null -ne $after -and $after -le $before) {{ Write-Output 'RESTORE_POINT_SKIPPED'; exit 2 }}; \
             Write-Output 'RESTORE_POINT_OK' \
             }} catch {{ Write-Output ('RESTORE_POINT_FAIL: ' + $_.Exception.Message); exit 1 }}",
            delete_ps_escape(&description)
        );
        match run_powershell_timeout(&script, 180) {
            Ok((true, stdout, _stderr)) if stdout.contains("RESTORE_POINT_OK") => {
                restore_point_result(true, "created", "복원 지점을 만들었어요.".into())
            }
            Ok((_ok, stdout, stderr)) => {
                let detail = stdout
                    .lines()
                    .find(|line| line.contains("RESTORE_POINT_FAIL:"))
                    .map(|line| {
                        line.split("RESTORE_POINT_FAIL:")
                            .nth(1)
                            .unwrap_or_default()
                            .trim()
                            .chars()
                            .take(200)
                            .collect::<String>()
                    })
                    .filter(|detail| !detail.is_empty())
                    .unwrap_or_else(|| command_error_summary(&stdout, &stderr, 200));
                let lower = format!("{stdout}\n{stderr}").to_lowercase();
                let (status, hint) = if stdout.contains("RESTORE_POINT_SKIPPED")
                    || lower.contains("1440")
                    || lower.contains("already")
                {
                    (
                        "skipped",
                        "최근에 만든 복원 지점이 있어 건너뛰었어요.",
                    )
                } else if lower.contains("administrator")
                    || lower.contains("관리자")
                    || lower.contains("access is denied")
                    || lower.contains("액세스가 거부")
                    || lower.contains("elevation")
                    || lower.contains("승격")
                {
                    ("needs_admin", "관리자 권한이 필요해요.")
                } else if lower.contains("system protection")
                    || lower.contains("시스템 보호")
                    || lower.contains("disabled")
                    || lower.contains("사용할 수 없")
                    || lower.contains("not enabled")
                {
                    (
                        "disabled",
                        "시스템 보호가 꺼져 있어 복원 지점을 만들 수 없어요.",
                    )
                } else {
                    (
                        "failed",
                        "시스템 보호가 꺼져 있거나 권한이 부족할 수 있어요.",
                    )
                };
                restore_point_result(
                    false,
                    status,
                    if detail.is_empty() {
                        format!("복원 지점을 만들지 못했어요. {hint}")
                    } else {
                        format!("복원 지점을 만들지 못했어요. {hint} ({detail})")
                    },
                )
            }
            Err(e) => restore_point_result(
                false,
                "failed",
                format!("복원 지점 생성 실행 실패: {e}"),
            ),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = description;
        restore_point_result(
            false,
            "unsupported",
            "복원 지점은 Windows에서만 만들 수 있어요.".into(),
        )
    }
}

/// 관리자 권한 헬퍼로 복원 지점 생성을 재시도한다.
#[cfg(windows)]
fn run_elevated_restore_point(
    app_data: &Path,
    description: &str,
) -> Result<RestorePointResult, String> {
    std::fs::create_dir_all(app_data)
        .map_err(|e| format!("앱 데이터 폴더 생성 실패: {e}"))?;
    if std::fs::symlink_metadata(app_data)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(true)
    {
        return Err("앱 데이터 폴더가 링크여서 중단했어요.".into());
    }
    let token = random_token();
    let request_file =
        app_data.join(format!("elevated-restore-request-{token}.json"));
    let result_file =
        app_data.join(format!("elevated-restore-result-{token}.json"));
    let text = serde_json::to_string(&serde_json::json!({
        "description": description.chars().take(200).collect::<String>(),
    }))
    .map_err(|e| format!("요청 저장 실패: {e}"))?;
    write_new_file(&request_file, text.as_bytes())
        .map_err(|e| format!("요청 저장 실패: {e}"))?;
    let request_hash = sha256_hex(text.as_bytes());
    let exe = std::env::current_exe()
        .map_err(|e| format!("실행 파일 경로를 찾지 못했어요: {e}"))?;
    let script = format!(
        "try {{ $p = Start-Process -FilePath $env:DOHWA_ELEV_EXE -ArgumentList '--elevated-restore-point',$env:DOHWA_ELEV_REQUEST,$env:DOHWA_ELEV_RESULT,$env:DOHWA_ELEV_HASH -Verb RunAs -Wait -PassThru; exit $p.ExitCode }} {}",
        PS_ELEVATION_CATCH
    );
    let run = run_powershell_timeout_code(
        &script,
        900,
        &[
            ("DOHWA_ELEV_EXE", &exe.to_string_lossy()),
            (
                "DOHWA_ELEV_REQUEST",
                &request_file.to_string_lossy(),
            ),
            ("DOHWA_ELEV_RESULT", &result_file.to_string_lossy()),
            ("DOHWA_ELEV_HASH", &request_hash),
        ],
    );
    let read_result = |result_file: &Path| -> Result<RestorePointResult, String> {
        let meta = std::fs::symlink_metadata(result_file)
            .map_err(|e| format!("결과를 읽지 못했어요: {e}"))?;
        if meta.file_type().is_symlink() || meta.len() > 1024 * 1024 {
            return Err("결과 파일을 확인할 수 없어요.".into());
        }
        let text = std::fs::read_to_string(result_file)
            .map_err(|e| format!("결과를 읽지 못했어요: {e}"))?;
        serde_json::from_str::<RestorePointResult>(&text)
            .map_err(|e| format!("결과 해석 실패: {e}"))
    };
    let result = match run {
        Ok((_, _, stdout, _)) if is_uac_cancelled(&stdout) => {
            Err("관리자 권한 승인이 취소됐어요.".into())
        }
        Ok((_, Some(0), _, _)) => read_result(&result_file),
        Ok((_, code, stdout, _)) => match read_result(&result_file) {
            Ok(result) => Ok(result),
            Err(_) => Err(format!(
                "관리자 헬퍼가 실패했어요 (종료 코드 {}). {}",
                code.map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
                elevation_failure_message(&stdout)
                    .unwrap_or_else(|| "승인 거부와는 다른 오류예요.".into())
            )),
        },
        Err(e) => Err(format!(
            "복원 지점 생성이 제한 시간 안에 끝나지 않았어요. 승인 창이 열려 있거나 진행 중일 수 있어요. ({e})"
        )),
    };
    let _ = std::fs::remove_file(&request_file);
    let _ = std::fs::remove_file(&result_file);
    result
}

fn create_restore_point_impl(
    app: Option<&AppHandle>,
    description: &str,
) -> RestorePointResult {
    let first = create_restore_point_local(description);
    if first.success || first.status != "needs_admin" {
        return first;
    }
    // 관리자 권한 문제일 때만 승격 헬퍼로 한 번 재시도한다.
    #[cfg(windows)]
    {
        if let Some(app) = app {
            if let Ok(app_data) = app.path().app_data_dir() {
                return match run_elevated_restore_point(&app_data, description) {
                    Ok(result) => result,
                    Err(e) => restore_point_result(
                        false,
                        "needs_admin",
                        format!(
                            "관리자 권한으로 복원 지점을 만들지 못했어요. {e}"
                        ),
                    ),
                };
            }
        }
        restore_point_result(
            false,
            "needs_admin",
            "관리자 권한이 필요해 복원 지점을 만들지 못했어요.".into(),
        )
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        first
    }
}

#[tauri::command]
async fn create_restore_point(
    app: AppHandle,
    description: String,
) -> RestorePointResult {
    tauri::async_runtime::spawn_blocking(move || {
        create_restore_point_impl(Some(&app), &description)
    })
    .await
    .unwrap_or_else(|_| {
        restore_point_result(
            false,
            "failed",
            "복원 지점 생성이 중단됐어요.".into(),
        )
    })
}

// ---------------------------------------------------------------------------
// 삭제 기록 (앱 데이터 폴더의 history.json)
// ---------------------------------------------------------------------------

/// history/monitors/known_programs/startup_disabled 등 JSON 기록 파일의
/// 읽기-수정-쓰기를 직렬화한다 (동시 호출 시 기록 유실 방지).
static RECORDS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn records_lock() -> std::sync::MutexGuard<'static, ()> {
    RECORDS_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn history_file(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("앱 데이터 폴더를 찾지 못했어요: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("앱 데이터 폴더 생성 실패: {e}"))?;
    Ok(dir.join("history.json"))
}

fn read_history(app: &AppHandle) -> Result<Vec<HistoryEntry>, String> {
    let file = history_file(app)?;
    // 손상 시 격리 후 오류를 돌려준다 (빈 기록으로 덮어쓰지 않음).
    match read_json_file_or_quarantine::<Vec<HistoryEntry>>(&file) {
        Ok(Some(mut entries)) => {
            // 내용 검증: 비정상 항목은 버리고 최근 500개만 유지한다.
            entries.retain(|e| {
                !e.action.is_empty()
                    && e.action.chars().count() <= 64
                    && e.target.chars().count() <= 8192
                    && e.detail.chars().count() <= 8192
                    && e.result.chars().count() <= 64
            });
            if entries.len() > 500 {
                let excess = entries.len() - 500;
                entries.drain(0..excess);
            }
            Ok(entries)
        }
        Ok(None) => Ok(Vec::new()),
        Err(e) => Err(format!("기록 읽기 실패: {e}")),
    }
}

fn write_history(app: &AppHandle, entries: &[HistoryEntry]) -> Result<(), String> {
    let file = history_file(app)?;
    let text = serde_json::to_string_pretty(entries)
        .map_err(|e| format!("기록 저장 실패: {e}"))?;
    atomic_write(&file, text.as_bytes()).map_err(|e| format!("기록 저장 실패: {e}"))
}

/// add_history 입력 검증: 허용된 action, 길이 상한, 제어문자 거부.
fn validate_history_entry(entry: &NewHistoryEntry) -> Result<(), String> {
    const ACTIONS: [&str; 8] = [
        "uninstall", "leftovers", "restore_point", "install",
        "store", "monitor", "shred", "force",
    ];
    if !ACTIONS.contains(&entry.action.as_str()) {
        return Err("허용되지 않은 기록 종류예요.".into());
    }
    let check = |value: &str, max_chars: usize, label: &str| -> Result<(), String> {
        if value.chars().count() > max_chars {
            return Err(format!("기록 {label}이(가) 너무 길어요."));
        }
        if value.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
            return Err(format!("기록 {label}에 허용되지 않은 문자가 있어요."));
        }
        Ok(())
    };
    if entry.target.trim().is_empty() {
        return Err("기록 대상이 비어 있어요.".into());
    }
    check(&entry.target, 8192, "대상")?;
    check(&entry.result, 64, "결과")?;
    check(&entry.detail, 8192, "상세")?;
    if let Some(dir) = &entry.backup_dir {
        check(dir, 1024, "백업 폴더")?;
    }
    Ok(())
}

#[tauri::command]
async fn add_history(app: AppHandle, entry: NewHistoryEntry) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        validate_history_entry(&entry)?;
        let _guard = records_lock();
        let mut entries = read_history(&app)?;
        // 같은 기록이 짧은 시간 안에 다시 들어오면 중복으로 보고 건너뛴다
        // (프론트 이중 호출/재시도 방지).
        let now = now_secs();
        if entries.iter().rev().take(20).any(|e| {
            e.action == entry.action
                && e.target == entry.target
                && e.result == entry.result
                && e.detail == entry.detail
                && now.saturating_sub(e.timestamp) <= 30
        }) {
            return Ok(());
        }
        entries.push(HistoryEntry {
            timestamp: now,
            action: entry.action,
            target: entry.target,
            result: entry.result,
            detail: entry.detail,
            backup_dir: entry.backup_dir,
        });
        // 최근 500개만 보관
        if entries.len() > 500 {
            let excess = entries.len() - 500;
            entries.drain(0..excess);
        }
        write_history(&app, &entries)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// 지난번 목록과 비교해 새로 설치된 프로그램을 기록에 남긴다.
/// known_programs.json이 없으면(첫 실행) 현재 목록을 기준점으로만 저장한다.
fn record_new_installs(app: &AppHandle, programs: &[Program]) -> Result<(), String> {
    let _guard = records_lock();
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("앱 데이터 폴더를 찾지 못했어요: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("앱 데이터 폴더 생성 실패: {e}"))?;
    let known_file = dir.join("known_programs.json");
    // 레지스트리 읽기 실패 등으로 목록이 비면 기준점을 덮지 않는다.
    // (다음 실행 때 전량이 새 설치로 기록되는 것 방지)
    if programs.is_empty() {
        return Ok(());
    }
    // 긴 id는 해시로 줄여 저장한다. 예전처럼 길이로 걸러내면 그 프로그램이
    // 매번 새 설치로 다시 기록된다.
    fn known_key(id: &str) -> String {
        let lower = id.trim().to_lowercase();
        if lower.chars().count() <= 512 {
            lower
        } else {
            format!("sha256:{}", sha256_hex(lower.as_bytes()))
        }
    }
    let mut current_ids: Vec<String> = Vec::new();
    let mut current_seen: HashSet<String> = HashSet::new();
    for program in programs {
        let key = known_key(&program.id);
        if current_seen.insert(key.clone()) {
            current_ids.push(key);
        }
    }
    let seed = |ids: &[String]| -> Result<(), String> {
        let text = serde_json::to_string(ids)
            .map_err(|e| format!("설치 목록 저장 실패: {e}"))?;
        atomic_write(&known_file, text.as_bytes())
            .map_err(|e| format!("설치 목록 저장 실패: {e}"))
    };

    let known: HashSet<String> =
        match read_json_file_or_quarantine::<Vec<String>>(&known_file) {
            Ok(Some(ids)) => ids
                .into_iter()
                .filter(|id| !id.trim().is_empty())
                .map(|id| {
                    if id.starts_with("sha256:") {
                        id
                    } else {
                        known_key(&id)
                    }
                })
                .collect(),
            // 첫 실행: 현재 목록을 기준점으로만 저장하고 기록하지 않는다.
            Ok(None) => return seed(&current_ids),
            // 손상: 격리됐으므로 현재 목록으로 재시드만 하고,
            // 전량을 새 설치로 기록하지 않는다.
            Err(_) => return seed(&current_ids),
        };

    let mut new_seen: HashSet<String> = HashSet::new();
    let new_programs: Vec<&Program> = programs
        .iter()
        .filter(|p| {
            !p.system
                && !known.contains(&known_key(&p.id))
                && new_seen.insert(known_key(&p.id))
        })
        .collect();
    if !new_programs.is_empty() {
        let mut entries = read_history(app)?;
        let already_recorded: HashSet<(String, String)> = entries
            .iter()
            .filter(|e| e.action == "install")
            .map(|e| (e.target.clone(), e.detail.clone()))
            .collect();
        for p in new_programs {
            let mut detail_parts: Vec<String> = Vec::new();
            if !p.publisher.trim().is_empty() {
                detail_parts.push(p.publisher.clone());
            }
            if !p.version.trim().is_empty() {
                detail_parts.push(format!("버전 {}", p.version));
            }
            if !p.install_date.trim().is_empty() {
                detail_parts.push(format!("설치일 {}", p.install_date));
            }
            let detail = detail_parts.join(" · ");
            if already_recorded.contains(&(p.name.clone(), detail.clone())) {
                continue;
            }
            entries.push(HistoryEntry {
                timestamp: now_secs(),
                action: "install".into(),
                target: p.name.clone(),
                result: "성공".into(),
                detail,
                backup_dir: None,
            });
        }
        if entries.len() > 500 {
            let excess = entries.len() - 500;
            entries.drain(0..excess);
        }
        write_history(app, &entries)?;
    }
    seed(&current_ids)
}

#[tauri::command]
async fn list_history(app: AppHandle) -> Result<Vec<HistoryEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = records_lock();
        let mut entries = read_history(&app)?;
        entries.reverse();
        Ok(entries)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn clear_history(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = records_lock();
        write_history(&app, &[])
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// 공통 실행 헬퍼 (창 없이 실행, 출력 캡처)
// ---------------------------------------------------------------------------

/// 명령을 창 없이 실행하고 (성공 여부, 출력)를 반환한다.
/// - 실행 파일은 System32 절대 경로로만 찾는다 (PATH/현재 폴더 탐색 금지).
///   winget처럼 System32에 없는 도구는 호출 쪽에서 절대 경로를 만들어
///   `run_hidden_path`를 쓴다.
/// - 타임아웃이 지나면 자식을 kill하고 Err를 반환한다.
/// - stdout/stderr는 분리 수집한다(각 4MB 상한). 성공 시 stdout만,
///   실패 시 stdout+stderr를 돌려줘 파싱 오염과 오류 상세 유실을 모두 막는다.
#[cfg(windows)]
fn run_hidden_timeout(
    program: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Result<(bool, String), String> {
    if program.trim().is_empty()
        || program.contains(['\\', '/'])
        || program.chars().any(|c| c.is_control())
    {
        return Err("허용되지 않은 명령 이름이에요.".into());
    }
    run_hidden_path(&system32_exe(program), args, timeout_secs)
}

#[cfg(windows)]
fn run_hidden_path(
    program: &Path,
    args: &[&str],
    timeout_secs: u64,
) -> Result<(bool, String), String> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    let (success, _code, stdout, stderr) = run_command_timeout(&mut cmd, timeout_secs)
        .map_err(|e| format!("{} 실행 실패: {e}", program.display()))?;
    if success {
        return Ok((true, stdout));
    }
    let mut text = stdout;
    if !stderr.trim().is_empty() {
        if !text.trim().is_empty() {
            text.push('\n');
        }
        text.push_str(&stderr);
    }
    Ok((false, text))
}

#[cfg(not(windows))]
fn run_hidden_timeout(
    _program: &str,
    _args: &[&str],
    _timeout_secs: u64,
) -> Result<(bool, String), String> {
    Err("Windows에서만 사용할 수 있어요.".into())
}

#[cfg(not(windows))]
fn run_hidden_path(
    _program: &Path,
    _args: &[&str],
    _timeout_secs: u64,
) -> Result<(bool, String), String> {
    Err("Windows에서만 사용할 수 있어요.".into())
}

/// 기본 타임아웃 60초로 창 없이 실행한다.
fn run_hidden(program: &str, args: &[&str]) -> Result<(bool, String), String> {
    run_hidden_timeout(program, args, 60)
}

/// PowerShell 스크립트를 창 없이 실행한다 (절대 경로, 기본 120초).
/// 파일 선택 대화상자는 STA가 필요하고 사용자가 고를 시간이 필요하므로
/// `run_powershell_with_timeout`으로 더 긴 타임아웃을 준다.
fn run_powershell(script: &str, sta: bool) -> Result<(bool, String), String> {
    run_powershell_with_timeout(script, sta, 120)
}

fn run_powershell_with_timeout(
    script: &str,
    sta: bool,
    timeout_secs: u64,
) -> Result<(bool, String), String> {
    // 모든 PowerShell 실행에 UTF-8 출력을 강제한다.
    let script = wrap_powershell_script(script);
    let mut args: Vec<&str> = vec!["-NoProfile", "-NonInteractive"];
    if sta {
        args.push("-STA");
    }
    args.push("-Command");
    args.push(&script);
    run_hidden_path(&powershell_exe(), &args, timeout_secs)
}

/// PowerShell 작은따옴표 문자열 안에 넣을 수 있게 이스케이프한다.
fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

/// 서비스/작업/방화벽 규칙 이름 검증 (인젝션 방지).
/// 삭제 구간 검증(validate_delete_external_name)과 같은 기준에 더해
/// 전체를 가리키는 "all"/"*"와 선행 '-'를 거부한다.
#[allow(dead_code)]
fn validate_external_name(name: &str, allow_backslash: bool) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 512 {
        return Err("잘못된 이름이에요.".into());
    }
    if name.chars().any(|c| {
        c == '"' || c.is_control() || (!allow_backslash && (c == '\\' || c == '/'))
    }) {
        return Err("허용되지 않은 문자가 들어 있어요.".into());
    }
    if name.starts_with('-') || name == "*" || name.eq_ignore_ascii_case("all") {
        return Err("허용되지 않은 이름이에요.".into());
    }
    // 작업 이름의 마지막 조각이 all/* 인 경우도 전체 지정으로 본다.
    if let Some(last) = name.rsplit('\\').next() {
        if last == "*" || last.eq_ignore_ascii_case("all") {
            return Err("허용되지 않은 이름이에요.".into());
        }
    }
    Ok(name.to_string())
}

/// CSV 한 줄을 따옴표 규칙대로 나눈다.
fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => fields.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    fields.push(cur);
    fields
}

fn app_data_file(app: &AppHandle, name: &str) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("앱 데이터 폴더를 찾지 못했어요: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("앱 데이터 폴더 생성 실패: {e}"))?;
    Ok(dir.join(name))
}

// ---------------------------------------------------------------------------
// 잔여 검사 확장: 서비스 / 예약 작업 / 방화벽 규칙
// ---------------------------------------------------------------------------

/// 일반 토큰(흔한 단어/법인 접미사)을 뺀 토큰열이 후보 안에 연속으로
/// 나타나는지 본다. 여러 단어 이름은 전부가 연속 일치해야 하고,
/// 일반 토큰 하나만으로는 절대 매칭하지 않는다.
fn consecutive_significant_token_match(candidate: &str, raw_name: &str) -> bool {
    let wanted: Vec<String> = name_tokens_raw(raw_name)
        .into_iter()
        .filter(|t| alnum_count(t) >= 3 && !is_generic_name(t))
        .collect();
    if wanted.len() < 2 {
        return false;
    }
    let cand: Vec<String> = name_tokens_raw(candidate)
        .into_iter()
        .filter(|t| !is_generic_name(t))
        .collect();
    cand.windows(wanted.len()).any(|w| w == wanted.as_slice())
}

/// 서비스의 실제 실행 대상 경로를 구한다.
/// svchost 호스트 서비스는 Parameters\ServiceDll이 기준이고,
/// 그 외에는 ImagePath 실행 파일이 기준이다. 확인할 수 없으면 None.
#[cfg(windows)]
fn service_target_path(
    image_raw: &str,
    service_dll_raw: &str,
) -> Option<PathBuf> {
    let (exe, _args) = parse_command(image_raw.trim());
    let exe_name = Path::new(exe.trim().trim_matches('"'))
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if exe_name == "svchost.exe" {
        if service_dll_raw.trim().is_empty() {
            return None;
        }
        return data_target_path(service_dll_raw);
    }
    command_target_path(image_raw)
}

/// 설치 폴더를 가리키거나 이름이 일치하는 Windows 서비스 검사.
/// 이름만 일치하고 대상을 읽을 수 있는데 설치 폴더 밖이면 제외하고,
/// 대상을 못 읽으면 low 표시 전용으로 올린다. 핵심 서비스와
/// Windows 폴더 대상은 제외한다.
#[cfg(windows)]
fn scan_services(query: &LeftoverQuery) -> Vec<Leftover> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let mut out = Vec::new();
    let mut seen = HashMap::new();
    let install = install_dir_for_matching(query);
    let name_norm = normalize(&query.name);
    let name_generic = is_generic_name(&query.name);

    let hive = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(root) = hive.open_subkey(r"SYSTEM\CurrentControlSet\Services") else {
        note_scan_warning("Windows 서비스 검사를 하지 못했어요.");
        return out;
    };
    for service_name in root.enum_keys().filter_map(|r| r.ok()) {
        if service_name.contains('"') || is_core_service(&service_name) {
            continue;
        }
        let Ok(key) = root.open_subkey(&service_name) else {
            continue;
        };
        let image_raw: String = key.get_value::<String, _>("ImagePath").unwrap_or_default();
        let service_dll: String = key
            .open_subkey("Parameters")
            .and_then(|k| k.get_value::<String, _>("ServiceDll"))
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| key.get_value::<String, _>("ServiceDll").ok())
            .unwrap_or_default();
        let display_name: String = key
            .get_value::<String, _>("DisplayName")
            .unwrap_or_default();
        if display_name.contains('"') {
            continue;
        }
        // DisplayName이 간접 문자열(@파일,-id)이면 이름 근거로 쓰지 않는다.
        let display_for_match = if display_name.trim().starts_with('@') {
            ""
        } else {
            display_name.trim()
        };
        let target = service_target_path(&image_raw, &service_dll);
        let path_match = match (&target, &install) {
            (Some(target), Some(dir)) => {
                path_is_within(target, dir)
                    && !path_is_within(target, &windows_root())
            }
            _ => false,
        };
        let name_match = !name_generic
            && (name_boundary_match(display_for_match, &name_norm)
                || name_boundary_match(&service_name, &name_norm)
                || consecutive_significant_token_match(display_for_match, &query.name)
                || consecutive_significant_token_match(&service_name, &query.name));
        if !path_match && !name_match {
            continue;
        }
        // Windows 폴더 대상은 이름이 일치해도 시스템 서비스로 본다.
        if let Some(target) = &target {
            if path_is_within(target, &windows_root()) {
                continue;
            }
        }
        // 대상을 읽을 수 있고 설치 폴더 밖이면 약한 근거 후보 제외.
        if !path_match
            && target_readable_outside_install(target.as_deref(), install.as_deref())
        {
            continue;
        }
        push_leftover(
            &mut out,
            &mut seen,
            Leftover {
                kind: "service".into(),
                label: if display_for_match.is_empty() {
                    service_name.clone()
                } else {
                    display_for_match.to_string()
                },
                size_kb: None,
                path: service_name,
                confidence: if path_match { "high" } else { "low" }.into(),
                reason: if path_match {
                    "설치 폴더를 가리키는 Windows 서비스가 남아 있어요".into()
                } else {
                    "이름이 일치하는 Windows 서비스가 남아 있어요 (대상 확인 불가)".into()
                },
                ..Default::default()
            },
        );
    }
    out
}

#[cfg(not(windows))]
fn scan_services(_query: &LeftoverQuery) -> Vec<Leftover> {
    Vec::new()
}

/// 예약 작업 검사 (schtasks CSV 출력 파싱).
/// 이름만 일치하고 실행 대상을 읽을 수 있는데 설치 폴더 밖이면
/// 제외하고, 못 읽으면 low 표시 전용으로 올린다.
#[cfg(windows)]
fn scan_tasks(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashMap::new();
    let install = install_dir_for_matching(query);
    let name_norm = normalize(&query.name);
    let name_generic = is_generic_name(&query.name);

    let text = match run_hidden("schtasks.exe", &["/query", "/fo", "CSV", "/v"]) {
        Ok((true, text)) => text,
        Ok((false, _)) | Err(_) => {
            note_scan_warning("예약 작업 검사를 하지 못했어요.");
            return out;
        }
    };
    let mut lines = text.lines();
    let Some(header_line) = lines.next() else {
        note_scan_warning("예약 작업 검사 결과를 해석하지 못했어요.");
        return out;
    };
    let headers = parse_csv_line(header_line);
    let find_col = |names: &[&str]| -> Option<usize> {
        headers
            .iter()
            .position(|h| names.iter().any(|n| h.trim().eq_ignore_ascii_case(n)))
    };
    let Some(name_col) = find_col(&["TaskName", "작업 이름"]) else {
        note_scan_warning("예약 작업 검사 결과를 해석하지 못했어요.");
        return out;
    };
    let run_col = find_col(&["Task To Run", "실행할 작업"]);

    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let fields = parse_csv_line(line);
        let Some(task_name) = fields.get(name_col) else {
            continue;
        };
        let task_name = task_name.trim().to_string();
        if task_name.is_empty()
            || task_name.eq_ignore_ascii_case("TaskName")
            || task_name.contains('"')
        {
            continue;
        }
        // 실행할 작업 문자열 전체가 아니라 실행 대상 경로만 대조한다.
        // 인자에 설치 경로가 언급된 것만으로는 high로 올리지 않는다.
        let run_command = run_col
            .and_then(|c| fields.get(c))
            .cloned()
            .unwrap_or_default();
        let target = command_target_path(&run_command);
        let path_match = match (&target, &install) {
            (Some(target), Some(dir)) => {
                path_is_within(target, dir)
                    && !path_is_within(target, &windows_root())
            }
            _ => false,
        };
        let name_match = !name_generic && name_boundary_match(&task_name, &name_norm);
        if !path_match && !name_match {
            continue;
        }
        // \Microsoft\ 작업은 삭제 검증에서 거부되므로 올리지 않는다.
        if task_name.to_lowercase().starts_with(r"\microsoft\")
            || task_name.eq_ignore_ascii_case(r"\Microsoft")
        {
            continue;
        }
        if let Some(target) = &target {
            if path_is_within(target, &windows_root()) && !path_match {
                continue;
            }
        }
        // 대상을 읽을 수 있고 설치 폴더 밖이면 약한 근거 후보 제외.
        if !path_match
            && target_readable_outside_install(target.as_deref(), install.as_deref())
        {
            continue;
        }
        push_leftover(
            &mut out,
            &mut seen,
            Leftover {
                kind: "task".into(),
                label: task_name
                    .rsplit('\\')
                    .next()
                    .unwrap_or(&task_name)
                    .to_string(),
                size_kb: None,
                path: task_name,
                confidence: if path_match { "high" } else { "low" }.into(),
                reason: "예약 작업이 남아 있어요".into(),
                ..Default::default()
            },
        );
    }
    out
}

#[cfg(not(windows))]
fn scan_tasks(_query: &LeftoverQuery) -> Vec<Leftover> {
    Vec::new()
}

/// 방화벽 규칙 검사 (netsh 출력 파싱).
/// 이름으로 삭제하면 동명 규칙이 전부 지워지므로, 같은 이름의 규칙이
/// 전부 설치 폴더 프로그램을 가리킬 때만 후보로 올린다.
#[cfg(windows)]
fn scan_firewall(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashMap::new();
    let Some(install) = install_dir_for_matching(query) else {
        return out;
    };
    let text = match run_hidden(
        "netsh.exe",
        &["advfirewall", "firewall", "show", "rule", "name=all"],
    ) {
        Ok((true, text)) => text,
        Ok((false, _)) | Err(_) => {
            note_scan_warning("방화벽 규칙 검사를 하지 못했어요.");
            return out;
        }
    };
    // 규칙 이름 -> 프로그램 경로 목록 (동명 규칙 전부 수집)
    let mut rules: Vec<(String, Vec<String>)> = Vec::new();
    let mut current_rule = String::new();
    for line in text.lines() {
        let line = line.trim();
        let lower = line.to_lowercase();
        if lower.starts_with("rule name:") || line.starts_with("규칙 이름:") {
            if let Some((_, value)) = line.split_once(':') {
                current_rule = value.trim().to_string();
                if !current_rule.is_empty()
                    && !rules.iter().any(|(name, _)| name == &current_rule)
                {
                    rules.push((current_rule.clone(), Vec::new()));
                }
            }
        } else if (lower.starts_with("program:") || line.starts_with("프로그램:"))
            && !current_rule.is_empty()
        {
            if let Some((_, value)) = line.split_once(':') {
                if let Some((_, programs)) =
                    rules.iter_mut().find(|(name, _)| name == &current_rule)
                {
                    programs.push(value.trim().to_string());
                }
            }
        }
    }
    for (rule_name, programs) in rules {
        if rule_name.contains('"')
            || rule_name.eq_ignore_ascii_case("all")
            || rule_name == "*"
            || programs.is_empty()
        {
            continue;
        }
        // 동명 규칙 전부가 설치 폴더 프로그램을 가리켜야 한다.
        let all_in_install = programs.iter().all(|program| {
            match data_target_path(program) {
                Some(target) => {
                    path_is_within(&target, &install)
                        && !path_is_within(&target, &windows_root())
                }
                None => false,
            }
        });
        if !all_in_install {
            continue;
        }
        push_leftover(
            &mut out,
            &mut seen,
            Leftover {
                kind: "firewall".into(),
                label: rule_name.clone(),
                size_kb: None,
                path: rule_name,
                confidence: "high".into(),
                reason: "설치 폴더를 가리키는 방화벽 규칙이 남아 있어요".into(),
                ..Default::default()
            },
        );
    }
    out
}

#[cfg(not(windows))]
fn scan_firewall(_query: &LeftoverQuery) -> Vec<Leftover> {
    Vec::new()
}

/// 드라이버 공급자+원래 이름이 프로그램 게시자+이름과 모두 맞는지 검사.
/// 검사(scan_drivers)와 삭제 시점 재검증이 같은 기준을 쓴다.
/// Microsoft 공급 드라이버는 항상 불일치로 본다.
fn driver_matches_program(
    provider: &str,
    original_name: &str,
    publisher: &str,
    program_name: &str,
) -> bool {
    let publisher_norm = normalize(publisher);
    if alnum_count(&publisher_norm) < 2 {
        return false;
    }
    // 2자 게시자(HP/LG)는 공급자 이름과 정확히 같을 때만 아래에서 허용한다.
    let short_publisher = alnum_count(&publisher_norm) == 2;
    if !short_publisher && is_generic_name(publisher) {
        return false;
    }
    const CORPORATE_SUFFIXES: [&str; 24] = [
        "inc", "ltd", "llc", "llp", "corp", "corporation", "company", "co",
        "gmbh", "sarl", "bv", "nv", "pty", "kk", "gk", "limited", "holdings",
        "group", "technologies", "technology", "systems", "electronics",
        "international", "industries",
    ];
    let name_tokens: Vec<String> = significant_name_tokens(program_name)
        .into_iter()
        .filter(|t| !CORPORATE_SUFFIXES.contains(&t.as_str()))
        .collect();
    let pub_tokens: Vec<String> = publisher_tokens(publisher)
        .into_iter()
        .filter(|t| !CORPORATE_SUFFIXES.contains(&t.as_str()))
        .collect();
    if pub_tokens.is_empty() {
        return false;
    }
    let provider_norm = normalize(provider);
    if provider_norm == "microsoft" || name_boundary_match(provider, "microsoft") {
        return false;
    }
    let publisher_match = if short_publisher {
        provider_norm == publisher_norm
    } else {
        provider_norm == publisher_norm
            || name_boundary_match(provider, &publisher_norm)
            || name_token_match(provider, &pub_tokens)
    };
    if !publisher_match {
        return false;
    }
    let stem = original_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(original_name)
        .trim_end_matches(".inf")
        .trim_end_matches(".INF");
    let name_norm = normalize(program_name);
    let exact_name = normalize(stem) == name_norm
        || name_boundary_match(stem, &name_norm)
        || (alnum_count(&name_norm) == 2 && normalize(stem) == name_norm);
    if short_publisher {
        return exact_name && !name_norm.is_empty();
    }
    (!is_generic_name(program_name) && exact_name)
        || name_token_match(stem, &name_tokens)
}

/// 드라이버 패키지 검사 (pnputil /enum-drivers).
/// 시스템 드라이버 오삭제를 막기 위해 게시자와 이름이 모두 맞을 때만 포함하고,
/// Microsoft 공급 드라이버는 제외한다.
#[cfg(windows)]
fn scan_drivers(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashMap::new();
    if alnum_count(&normalize(&query.publisher)) < 2
        || (alnum_count(&normalize(&query.publisher)) >= 3
            && is_generic_name(&query.publisher))
    {
        return out;
    }
    let text = match run_hidden("pnputil.exe", &["/enum-drivers"]) {
        Ok((true, text)) => text,
        Ok((false, _)) | Err(_) => {
            note_scan_warning("드라이버 패키지 검사를 하지 못했어요.");
            return out;
        }
    };
    // 블록 단위(빈 줄 구분)로 읽는다. pnputil 출력은 Windows 언어를 따르고
    // 인코딩도 달라질 수 있어, 라벨 대신 고정된 필드 순서
    // (게시 이름, 원래 이름, 공급자 이름, ...)로 해석한다.
    let mut fields: Vec<String> = Vec::new();
    let flush = |published: &str, original: &str, provider: &str,
                     out: &mut Vec<Leftover>, seen: &mut HashMap<String, usize>| {
        if published.is_empty() || original.is_empty() || provider.is_empty() {
            return;
        }
        if published.contains('"') || original.contains('"') || provider.contains('"') {
            return;
        }
        if !is_published_driver_name(published) {
            return;
        }
        if !driver_matches_program(provider, original, &query.publisher, &query.name) {
            return;
        }
        push_leftover(out, seen, Leftover {
            kind: "driver".into(),
            label: format!("{original} ({provider})"),
            size_kb: None,
            path: published.to_string(),
            confidence: "medium".into(),
            reason: "게시자와 이름이 모두 일치하는 드라이버 패키지가 남아 있어요".into(),
            ..Default::default()
        });
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            if fields.len() >= 3 {
                flush(&fields[0], &fields[1], &fields[2], &mut out, &mut seen);
            }
            fields.clear();
            continue;
        }
        if let Some((_, value)) = line.split_once(':') {
            fields.push(value.trim().to_string());
        }
    }
    if fields.len() >= 3 {
        flush(&fields[0], &fields[1], &fields[2], &mut out, &mut seen);
    }
    out
}

#[cfg(not(windows))]
fn scan_drivers(_query: &LeftoverQuery) -> Vec<Leftover> {
    Vec::new()
}

/// pnputil 게시 이름(oem<숫자>.inf) 형식인지 검증한다.
fn is_published_driver_name(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    let Some(rest) = lower.strip_prefix("oem") else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(".inf") else {
        return false;
    };
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// 강제 삭제 준비: 프로세스 종료 (삭제 자체는 잔여 삭제 흐름 사용)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ForcePrepareResult {
    name: String,
    publisher: String,
    install_location: String,
    killed_processes: u32,
    message: String,
}

#[cfg(windows)]
fn force_prepare_impl(id: &str) -> Result<ForcePrepareResult, String> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    // 프론트가 준 경로는 믿지 않고 id로 레지스트리를 다시 조회한다.
    let (hive_name, path) = parse_program_id(id)?;
    let hive = if hive_name == "HKLM" {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else {
        RegKey::predef(HKEY_CURRENT_USER)
    };
    let key = hive
        .open_subkey(path)
        .map_err(|_| "이미 삭제됐거나 찾을 수 없는 프로그램이에요.".to_string())?;
    let get_str = |name: &str| -> String { key.get_value::<String, _>(name).unwrap_or_default() };
    let get_u64 = |name: &str| -> Option<u64> { reg_value_to_u64(&key, name) };
    // 삭제 직전 재조회: 시스템 구성요소/삭제 불가 항목은 강제 삭제도 거부한다.
    if get_u64("SystemComponent").map(|v| v != 0).unwrap_or(false) {
        return Err(validation_error(
            "Windows 시스템 구성요소라 강제 삭제할 수 없어요.",
        ));
    }
    // NoRemove는 강제 삭제 취지상 허용한다 (시스템 구성요소는 위에서 차단).
    let no_remove = get_u64("NoRemove").map(|v| v != 0).unwrap_or(false);
    let name = get_str("DisplayName").trim().to_string();
    if name.is_empty() {
        return Err(validation_error("프로그램 이름을 확인하지 못했어요."));
    }
    let publisher = get_str("Publisher").trim().to_string();
    let install_location = get_str("InstallLocation").trim().to_string();
    let uninstall_string = get_str("UninstallString");
    let display_icon = get_str("DisplayIcon");
    drop(key);

    let mut killed: u32 = 0;
    let mut note = String::new();
    // 프로세스 종료는 근거가 확실한 로컬 설치 폴더만 대상으로 한다:
    // 공유 부모/UNC/상대 경로 거부, 다른 프로그램 설치 위치 포함 거부,
    // 이름 일치 또는 실행 파일 근거 요구.
    let query = LeftoverQuery {
        id: Some(id.to_string()),
        name: name.clone(),
        publisher: publisher.clone(),
        install_location: install_location.clone(),
        uninstall_string,
        display_icon,
    };
    if let Some(install) = sanitized_install_location(&install_location) {
        let safe = !install_contains_other_program(&install, Some(&query))
            && install_folder_has_evidence(&query, &install)
            && (!install.exists()
                || validate_fs_delete(&install.to_string_lossy()).is_ok());
        if safe {
            killed = kill_processes_under(&[install]);
            if killed > 0 {
                note = format!("실행 중인 프로세스 {killed}개를 종료했어요. ");
            }
        } else {
            note = "설치 위치 근거가 확실하지 않아 프로세스를 종료하지 않았어요. ".into();
        }
    } else if !install_location.trim().is_empty() {
        note = "설치 위치를 확인할 수 없어 프로세스를 종료하지 않았어요. ".into();
    }
    Ok(ForcePrepareResult {
        name,
        publisher,
        install_location,
        killed_processes: killed,
        message: format!(
            "{note}{}제거 프로그램 없이 강제 삭제를 진행해요.",
            if no_remove {
                "삭제 불가(NoRemove)로 표시된 프로그램이지만 "
            } else {
                ""
            }
        ),
    })
}

#[cfg(not(windows))]
fn force_prepare_impl(_id: &str) -> Result<ForcePrepareResult, String> {
    Err("강제 삭제는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn force_prepare(id: String) -> Result<ForcePrepareResult, String> {
    tauri::async_runtime::spawn_blocking(move || force_prepare_impl(&id))
        .await
        .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// Windows 스토어 앱 (Appx)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct StoreApp {
    name: String,
    version: String,
    publisher: String,
    package_full_name: String,
    removable: bool,
    warning: bool,
}

/// 지우면 안 되는 시스템 핵심 패키지인지 판단한다.
fn store_app_protected(name: &str) -> bool {
    let n = name.to_lowercase();
    const PREFIXES: [&str; 10] = [
        "microsoft.windows.",
        "microsoft.vclibs",
        "microsoft.net.",
        "microsoft.ui.xaml",
        "microsoft.services.store",
        "microsoft.storepurchaseapp",
        "microsoft.desktopappinstaller",
        "microsoft.sechealthui",
        "microsoft.windowsstore",
        "microsoft.aad.brokerplugin",
    ];
    PREFIXES.iter().any(|p| n.starts_with(p))
        || n == "microsoft.windowsstore"
        || n.contains("shellExperienceHost".to_lowercase().as_str())
}

/// 경고 문구가 섞인 출력에서 첫 번째로 해석되는 JSON 값을 찾는다.
/// 경고 문구 속 대괄호("[경고] ...")를 JSON 시작으로 오인하지 않게
/// 후보 위치마다 한 값만 파싱해 보고, 기대한 키가 있는 값만 인정한다.
#[allow(dead_code)]
fn parse_first_json_value(
    text: &str,
    required_key: Option<&str>,
) -> Option<serde_json::Value> {
    for (index, _) in text.match_indices(['[', '{']) {
        let mut stream =
            serde_json::Deserializer::from_str(&text[index..])
                .into_iter::<serde_json::Value>();
        if let Some(Ok(value)) = stream.next() {
            let shape_ok = match &value {
                serde_json::Value::Array(items) => {
                    required_key.is_none()
                        || items.iter().all(|item| {
                            item.get(required_key.unwrap()).is_some()
                        })
                }
                serde_json::Value::Object(_) => required_key
                    .map(|key| value.get(key).is_some())
                    .unwrap_or(true),
                _ => false,
            };
            if shape_ok {
                return Some(value);
            }
        }
    }
    None
}

#[cfg(windows)]
fn list_store_apps_impl() -> Result<Vec<StoreApp>, String> {
    // 0건이어도 []가 나오게 배열로 감싼다. 삭제 판정에 쓰는 필드를
    // 목록에서도 함께 받아 removable 판정을 삭제 쪽과 일치시킨다.
    let script = "$items = @(Get-AppxPackage | Select-Object Name, @{Name='Version';Expression={[string]$_.Version}}, Publisher, PackageFullName, NonRemovable, IsFramework, IsResourcePackage, @{Name='SignatureKind';Expression={[string]$_.SignatureKind}}, @{Name='InstallLocation';Expression={[string]$_.InstallLocation}}); ConvertTo-Json -InputObject $items -Depth 3";
    let (ok, text) = run_powershell(script, false)?;
    if !ok {
        let detail: String = text.trim().chars().take(300).collect();
        return Err(if detail.is_empty() {
            "스토어 앱 목록을 불러오지 못했어요.".into()
        } else {
            format!("스토어 앱 목록을 불러오지 못했어요: {detail}")
        });
    }
    if text.trim().is_empty() {
        return Ok(Vec::new()); // 0건은 오류가 아니다.
    }
    let value = parse_first_json_value(&text, Some("Name"))
        .ok_or_else(|| "스토어 앱 목록을 해석하지 못했어요.".to_string())?;
    let items: Vec<serde_json::Value> = match value {
        serde_json::Value::Array(a) => a,
        other => vec![other],
    };
    let get = |v: &serde_json::Value, key: &str| -> String {
        v.get(key)
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let mut apps: Vec<StoreApp> = items
        .iter()
        .filter_map(|v| {
            let name = get(v, "Name");
            if name.is_empty() {
                return None;
            }
            // 판정 필드가 없으면 삭제 쪽과 같이 fail-closed로 본다.
            let flag = |key: &str| v.get(key).and_then(|x| x.as_bool());
            let non_removable = flag("NonRemovable").unwrap_or(true);
            let is_framework = flag("IsFramework").unwrap_or(true);
            let is_resource = flag("IsResourcePackage").unwrap_or(true);
            let signature_kind = get(v, "SignatureKind");
            let install_location = get(v, "InstallLocation").to_lowercase();
            // 프레임워크/리소스 패키지는 예전처럼 목록에 올리지 않는다
            // (삭제 쪽 거부와 일치). 필드가 없을 때만 fail-closed로 남긴다.
            if flag("IsFramework") == Some(true)
                || flag("IsResourcePackage") == Some(true)
            {
                return None;
            }
            let protected = store_app_protected(&name)
                || signature_kind.eq_ignore_ascii_case("System")
                || install_location.contains(r"\windows\systemapps\");
            Some(StoreApp {
                version: get(v, "Version"),
                publisher: get(v, "Publisher"),
                package_full_name: get(v, "PackageFullName"),
                removable: !non_removable
                    && !is_framework
                    && !is_resource
                    && !protected,
                warning: protected || is_framework || is_resource,
                name,
            })
        })
        .collect();
    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps.dedup_by(|a, b| {
        !a.package_full_name.is_empty()
            && a.package_full_name.eq_ignore_ascii_case(&b.package_full_name)
    });
    Ok(apps)
}

#[cfg(not(windows))]
fn list_store_apps_impl() -> Result<Vec<StoreApp>, String> {
    Err("스토어 앱은 Windows에서만 볼 수 있어요.".into())
}

#[tauri::command]
async fn list_store_apps() -> Result<Vec<StoreApp>, String> {
    tauri::async_runtime::spawn_blocking(list_store_apps_impl)
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(windows)]
fn remove_store_app_impl(package_full_name: &str) -> Result<String, String> {
    let pkg = package_full_name.trim();
    if pkg.is_empty()
        || pkg.chars().count() > 256
        || !pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '~'))
    {
        return Err("잘못된 패키지 이름이에요.".into());
    }
    // 패키지 전체 이름 앞부분이 앱 이름이다. 핵심 앱은 백엔드에서도 막는다.
    let app_name = pkg.split('_').next().unwrap_or(pkg);
    if store_app_protected(app_name) {
        return Err("시스템 핵심 앱이라 삭제할 수 없어요.".into());
    }
    // 삭제 직전 재조회: 목록을 본 뒤 상태가 바뀌었을 수 있으므로
    // 프레임워크/리소스/NonRemovable/시스템 패키지는 여기서 거부한다.
    let query_script = format!(
        "$p = Get-AppxPackage | Where-Object {{ $_.PackageFullName -eq '{}' }} | Select-Object -First 1;          if ($null -eq $p) {{ Write-Output 'NOT_FOUND' }} else {{          [pscustomobject]@{{ Name = $p.Name; PackageFullName = $p.PackageFullName; IsFramework = [bool]$p.IsFramework;          IsResourcePackage = [bool]$p.IsResourcePackage; NonRemovable = [bool]$p.NonRemovable;          SignatureKind = [string]$p.SignatureKind; InstallLocation = [string]$p.InstallLocation }}          | ConvertTo-Json -Depth 3 }}",
        ps_escape(pkg)
    );
    let (query_ok, query_text) = run_powershell(&query_script, false)?;
    if query_text.lines().any(|line| line.trim() == "NOT_FOUND") {
        return Err("이미 삭제됐거나 찾을 수 없는 스토어 앱이에요.".into());
    }
    if !query_ok {
        return Err(format!(
            "스토어 앱 상태 확인 실패: {}",
            query_text.trim().chars().take(300).collect::<String>()
        ));
    }
    let info = parse_first_json_value(&query_text, Some("PackageFullName"))
        .ok_or_else(|| {
            "스토어 앱 상태를 확인하지 못해 삭제를 중단했어요.".to_string()
        })?;
    // 판정 필드가 하나라도 없으면 fail-closed로 중단한다.
    for key in [
        "Name",
        "PackageFullName",
        "IsFramework",
        "IsResourcePackage",
        "NonRemovable",
        "SignatureKind",
        "InstallLocation",
    ] {
        if info.get(key).is_none() {
            return Err(
                "스토어 앱 상태를 확인하지 못해 삭제를 중단했어요.".into(),
            );
        }
    }
    let returned_full_name = info
        .get("PackageFullName")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if !returned_full_name.eq_ignore_ascii_case(pkg) {
        return Err("스토어 앱 상태가 요청과 달라 삭제를 중단했어요.".into());
    }
    let flag = |key: &str| info.get(key).and_then(|v| v.as_bool()).unwrap_or(true);
    let real_name = info.get("Name").and_then(|v| v.as_str()).unwrap_or_default();
    let signature_kind = info
        .get("SignatureKind")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let install_location = info
        .get("InstallLocation")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_lowercase();
    if flag("IsFramework") || flag("IsResourcePackage") {
        return Err("프레임워크 패키지라 삭제할 수 없어요.".into());
    }
    if flag("NonRemovable") {
        return Err("삭제할 수 없도록 등록된 스토어 앱이에요.".into());
    }
    if signature_kind.eq_ignore_ascii_case("System")
        || store_app_protected(real_name)
        || install_location.contains(r"\windows\systemapps\")
    {
        return Err("시스템 패키지라 삭제할 수 없어요.".into());
    }
    let script = format!(
        "Remove-AppxPackage -Package '{}' -ErrorAction Stop; Write-Output 'OK'",
        ps_escape(pkg)
    );
    let (ok, text) = run_powershell_with_timeout(&script, false, 300)?;
    if ok && text.contains("OK") {
        Ok("삭제했어요.".into())
    } else {
        let detail = text.trim();
        Err(if detail.is_empty() {
            "스토어 앱 삭제에 실패했어요. 관리자 권한이 필요할 수 있어요.".into()
        } else {
            format!("스토어 앱 삭제 실패: {}", detail.chars().take(300).collect::<String>())
        })
    }
}

#[cfg(not(windows))]
fn remove_store_app_impl(_package_full_name: &str) -> Result<String, String> {
    Err("스토어 앱 삭제는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn remove_store_app(package_full_name: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || remove_store_app_impl(&package_full_name))
        .await
        .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// 설치 모니터링 (설치 전후 차이 기록)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone)]
struct MonitorRecord {
    program_name: String,
    /// Uninstall 키 식별자 (옛 기록에는 없음)
    #[serde(default)]
    program_id: String,
    /// 설치 위치 (옛 기록에는 없음)
    #[serde(default)]
    install_location: String,
    #[serde(default)]
    installer_file: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    registry_keys: Vec<String>,
    #[serde(default)]
    startup_values: Vec<String>,
    #[serde(default)]
    timestamp: u64,
}

fn read_monitors(app: &AppHandle) -> Result<Vec<MonitorRecord>, String> {
    let file = app_data_file(app, "monitors.json")?;
    match read_json_file_or_quarantine::<Vec<MonitorRecord>>(&file) {
        Ok(Some(mut records)) => {
            records.retain(|r| {
                !r.program_name.trim().is_empty()
                    && r.program_name.chars().count() <= 512
                    && r.program_id.chars().count() <= 4096
                    && r.paths.len() <= 500
                    && r.registry_keys.len() <= 500
                    && r.startup_values.len() <= 500
                    && r.paths.iter().all(|p| p.chars().count() <= 4096)
            });
            if records.len() > 500 {
                let excess = records.len() - 500;
                records.drain(0..excess);
            }
            Ok(records)
        }
        Ok(None) => Ok(Vec::new()),
        Err(e) => Err(format!("모니터링 기록 읽기 실패: {e}")),
    }
}

fn write_monitors(app: &AppHandle, records: &[MonitorRecord]) -> Result<(), String> {
    let file = app_data_file(app, "monitors.json")?;
    let records = if records.len() > 500 {
        &records[records.len() - 500..]
    } else {
        records
    };
    let text =
        serde_json::to_string_pretty(records).map_err(|e| format!("모니터링 기록 저장 실패: {e}"))?;
    atomic_write(&file, text.as_bytes()).map_err(|e| format!("모니터링 기록 저장 실패: {e}"))
}

#[tauri::command]
async fn list_monitors(app: AppHandle) -> Result<Vec<MonitorRecord>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = records_lock();
        let mut records = read_monitors(&app)?;
        records.reverse();
        Ok(records)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn delete_monitor(
    app: AppHandle,
    program_name: String,
    program_id: Option<String>,
) -> Result<(), String> {
    if program_name.chars().count() > 512
        || program_id
            .as_deref()
            .map(|id| id.chars().count() > 1024)
            .unwrap_or(false)
    {
        return Err("잘못된 프로그램 이름이에요.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = records_lock();
        let target = normalize(&program_name);
        let target_id = program_id
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let mut records = read_monitors(&app)?;
        records.retain(|r| {
            if !target_id.is_empty() && !r.program_id.trim().is_empty() {
                r.program_id.trim().to_lowercase() != target_id
            } else {
                normalize(&r.program_name) != target
            }
        });
        write_monitors(&app, &records)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// 모니터링 기록을 잔여 항목으로 바꾼다 (이름이 맞는 프로그램 삭제 시 합쳐짐).
#[cfg(windows)]
fn monitor_leftovers(query: &LeftoverQuery, monitors: &[MonitorRecord]) -> Vec<Leftover> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let mut out = Vec::new();
    let mut seen = HashMap::new();
    let query_norm = normalize(&query.name);
    if query_norm.is_empty() {
        return out;
    }
    let query_id = query.id.as_deref().unwrap_or_default().trim().to_lowercase();
    let query_install = expand_env(query.install_location.trim().trim_matches('"'));
    let query_install_path = install_dir_for_matching(query);
    for record in monitors {
        // 이름 완전 일치(정규화)가 필수이고, 부분 문자열로는 합치지 않는다.
        if normalize(&record.program_name) != query_norm {
            continue;
        }
        // 프로그램 id 또는 설치 위치 대조까지 맞아야 같은 프로그램으로 본다.
        let id_match = !query_id.is_empty()
            && (record.program_id.trim().to_lowercase() == query_id
                || record
                    .registry_keys
                    .iter()
                    .any(|k| k.trim().to_lowercase() == query_id));
        let install_match = !query_install.trim().is_empty()
            && ((!record.install_location.trim().is_empty()
                && path_is_within(
                    Path::new(record.install_location.trim().trim_matches('"')),
                    Path::new(&query_install),
                )
                && path_is_within(
                    Path::new(&query_install),
                    Path::new(record.install_location.trim().trim_matches('"')),
                ))
                || record.paths.iter().any(|path| {
                    path_is_within(Path::new(path), Path::new(&query_install))
                        || path_is_within(Path::new(&query_install), Path::new(path))
                }));
        // 대조할 정보가 기록/질의 양쪽에 있는데도 안 맞으면 합치지 않는다.
        // 옛 기록처럼 대조 정보가 전혀 없을 때만 이름 완전 일치로 판단한다.
        let has_record_evidence = !record.program_id.trim().is_empty()
            || !record.registry_keys.is_empty()
            || !record.install_location.trim().is_empty()
            || !record.paths.is_empty();
        let has_query_evidence = !query_id.is_empty() || !query_install.trim().is_empty();
        if has_record_evidence && has_query_evidence && !id_match && !install_match {
            continue;
        }
        // 기록 id와 질의 id가 둘 다 있는데 다르면 신뢰도를 low로 제한한다.
        let id_mismatch = !query_id.is_empty()
            && !record.program_id.trim().is_empty()
            && record.program_id.trim().to_lowercase() != query_id
            && !id_match;
        for path in &record.paths {
            let p = PathBuf::from(path);
            if !p.exists() {
                continue;
            }
            // InstallLocation과 겹치는 폴더만 high다. 설치 폴더의 상위
            // (게시자) 폴더나 겹치지 않는 경로는 low 표시 전용이다.
            let overlaps_install = query_install_path
                .as_ref()
                .map(|install| path_is_within(&p, install))
                .unwrap_or(false);
            let confidence = if overlaps_install && !id_mismatch {
                "high"
            } else {
                "low"
            };
            push_leftover(
                &mut out,
                &mut seen,
                Leftover {
                    kind: if p.is_dir() { "folder" } else { "file" }.into(),
                    label: p
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| path.clone()),
                    size_kb: leftover_size_kb(&p),
                    path: path.clone(),
                    confidence: confidence.into(),
                    reason: "설치 모니터링에 기록된 항목이에요".into(),
                    ..Default::default()
                },
            );
        }
        for key in &record.registry_keys {
            if let Some((hive_name, path)) = key.split_once('|') {
                let hive = if hive_name == "HKLM" {
                    RegKey::predef(HKEY_LOCAL_MACHINE)
                } else {
                    RegKey::predef(HKEY_CURRENT_USER)
                };
                if hive.open_subkey(path).is_ok() {
                    push_leftover(
                        &mut out,
                        &mut seen,
                        Leftover {
                            kind: "registry".into(),
                            label: path.rsplit('\\').next().unwrap_or(path).to_string(),
                            size_kb: None,
                            path: key.clone(),
                            confidence: if id_match || install_match {
                                "high"
                            } else {
                                "low"
                            }
                            .into(),
                            reason: "설치 모니터링에 기록된 레지스트리 키예요".into(),
                    ..Default::default()
                },
                    );
                }
            }
        }
        for value in &record.startup_values {
            push_leftover(
                &mut out,
                &mut seen,
                Leftover {
                    kind: "startup".into(),
                    label: value.rsplit("::").next().unwrap_or(value).to_string(),
                    size_kb: None,
                    path: value.clone(),
                    confidence: if id_match || install_match {
                        "high"
                    } else {
                        "low"
                    }
                    .into(),
                    reason: "설치 모니터링에 기록된 시작 프로그램이에요".into(),
                    ..Default::default()
                },
            );
        }
    }
    out
}

#[cfg(not(windows))]
fn monitor_leftovers(_query: &LeftoverQuery, _monitors: &[MonitorRecord]) -> Vec<Leftover> {
    Vec::new()
}

/// 설치 전후 스냅샷 (폴더 1~2단계, Uninstall 키, Run 값).
#[cfg(windows)]
struct InstallSnapshot {
    folders: HashMap<String, String>, // 소문자 경로 -> 원본 경로
    uninstall: HashMap<String, String>, // "HKLM|경로" -> DisplayName
    run_values: HashSet<String>,      // "HKCU|키::값이름"
}

/// 새로 생긴 폴더 중 기록할 것만 고른다. 1단계 폴더 아래에 새 2단계
/// 폴더가 함께 생겼으면 1단계는 게시자/공유 부모로 보고 제외하고,
/// 1단계만 새로 생긴 경우(직접 설치)는 기록한다.
#[cfg(windows)]
fn select_new_monitor_folders(
    before: &InstallSnapshot,
    after: &InstallSnapshot,
) -> Vec<String> {
    let mut new_folders: Vec<String> = after
        .folders
        .iter()
        .filter(|(lower, _)| !before.folders.contains_key(*lower))
        .map(|(_, original)| original.clone())
        .collect();
    new_folders.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    let lowers: Vec<String> = new_folders.iter().map(|p| p.to_lowercase()).collect();
    let mut paths: Vec<String> = Vec::new();
    for (index, folder) in new_folders.iter().enumerate() {
        let lower = &lowers[index];
        // 새 자식 폴더가 있는 부모는 게시자/공유 폴더로 본다.
        let has_new_child = lowers
            .iter()
            .any(|other| other.starts_with(&format!("{lower}\\")));
        if has_new_child {
            continue;
        }
        if paths.iter().any(|kept: &String| {
            lower.starts_with(&format!("{}\\", kept.to_lowercase()))
        }) {
            continue;
        }
        paths.push(folder.clone());
        if paths.len() >= 200 {
            break;
        }
    }
    paths
}

#[cfg(windows)]
fn take_snapshot() -> InstallSnapshot {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let mut folders: HashMap<String, String> = HashMap::new();
    let bases: Vec<PathBuf> = [
        env_path("ProgramFiles"),
        env_path("ProgramFiles(x86)"),
        env_path("LOCALAPPDATA"),
        env_path("APPDATA"),
        env_path("ProgramData"),
    ]
    .into_iter()
    .flatten()
    .collect();
    for base in &bases {
        let Ok(entries) = std::fs::read_dir(base) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            if !entry.path().is_dir() {
                continue;
            }
            // 1단계 폴더도 후보에 포함한다 (Program Files\<프로그램> 직접
            // 설치). 게시자 부모인 경우는 새 폴더 선택 단계에서 거른다.
            folders.insert(
                entry.path().to_string_lossy().to_lowercase(),
                entry.path().to_string_lossy().to_string(),
            );
            if let Ok(sub_entries) = std::fs::read_dir(entry.path()) {
                for sub in sub_entries.filter_map(|e| e.ok()) {
                    if sub.path().is_dir() {
                        folders.insert(
                            sub.path().to_string_lossy().to_lowercase(),
                            sub.path().to_string_lossy().to_string(),
                        );
                    }
                }
            }
        }
    }

    let mut uninstall: HashMap<String, String> = HashMap::new();
    for (hive_name, root_path) in UNINSTALL_ROOTS {
        let hive = if hive_name == "HKLM" {
            RegKey::predef(HKEY_LOCAL_MACHINE)
        } else {
            RegKey::predef(HKEY_CURRENT_USER)
        };
        let Ok(root) = hive.open_subkey(root_path) else {
            continue;
        };
        for sub_name in root.enum_keys().filter_map(|r| r.ok()) {
            let display = root
                .open_subkey(&sub_name)
                .and_then(|k| k.get_value::<String, _>("DisplayName"))
                .unwrap_or_default();
            uninstall.insert(
                format!("{hive_name}|{root_path}\\{sub_name}"),
                display.trim().to_string(),
            );
        }
    }

    let mut run_values: HashSet<String> = HashSet::new();
    let run_roots = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    ];
    for (hive_name, hive) in [
        ("HKLM", RegKey::predef(HKEY_LOCAL_MACHINE)),
        ("HKCU", RegKey::predef(HKEY_CURRENT_USER)),
    ] {
        for root in run_roots {
            if let Ok(key) = hive.open_subkey(root) {
                for (value_name, _) in key.enum_values().filter_map(|r| r.ok()) {
                    run_values.insert(format!(
                        "{hive_name}|{root}::{}",
                        encode_reg_value_name(&value_name)
                    ));
                }
            }
        }
    }

    InstallSnapshot {
        folders,
        uninstall,
        run_values,
    }
}

#[cfg(windows)]
fn monitor_install_impl(app: AppHandle) -> Result<Option<MonitorRecord>, String> {
    // 설치 파일 선택 (PowerShell 파일 대화상자)
    let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = '설치 파일 (*.exe;*.msi)|*.exe;*.msi'; $d.Title = '모니터링하며 설치할 파일 선택'; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.FileName }";
    let (_, text) = run_powershell_with_timeout(script, true, 600)?;
    let installer = text
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .unwrap_or_default()
        .to_string();
    if installer.is_empty() {
        return Ok(None); // 사용자가 취소함
    }
    let installer_path = PathBuf::from(&installer);
    let ext = installer_path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if !installer_path.is_file() || (ext != "exe" && ext != "msi") {
        return Err("설치 파일(.exe/.msi)을 선택해주세요.".into());
    }

    let before = take_snapshot();

    // 설치 프로그램 실행 후 종료 대기 (창 표시, 권한 필요 시 상승).
    // 종료 코드를 확인하고, 새 Uninstall 키가 나타나는지 폴링해 판정한다.
    let run_installer = |path: &Path| -> Result<Option<i32>, String> {
        // 타임아웃(60분)을 두고 실행한다. 승격 실행도 같은 상한을 쓴다.
        let spawned = if ext == "msi" {
            std::process::Command::new(system32_exe("msiexec.exe"))
                .arg("/i")
                .arg(path)
                .spawn()
        } else {
            std::process::Command::new(path).spawn()
        };
        let status = match spawned {
            Ok(mut child) => {
                let deadline = std::time::Instant::now()
                    + std::time::Duration::from_secs(3600);
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) => break Ok(status),
                        Ok(None) => {
                            if std::time::Instant::now() >= deadline {
                                kill_process_tree(child.id());
                                let _ = child.kill();
                                let _ = child.wait();
                                return Err(
                                    "설치 프로그램이 60분 안에 끝나지 않아 중단했어요.                                      분리 실행된 설치 프로그램이 남아 있을 수 있으니 확인해주세요."
                                        .into(),
                                );
                            }
                            std::thread::sleep(
                                std::time::Duration::from_millis(200),
                            );
                        }
                        Err(e) => break Err(e),
                    }
                }
            }
            Err(e) => Err(e),
        };
        match status {
            Ok(status) => Ok(status.code()),
            Err(e) if e.raw_os_error() == Some(740) => {
                // 경로는 환경변수로 넘기고 UAC 취소를 다른 오류와 구분한다.
                let (script, elev_exe) = if ext == "msi" {
                    (
                        format!(
                            "try {{ $p = Start-Process -FilePath $env:DOHWA_ELEV_EXE -ArgumentList '/i',('\"' + $env:DOHWA_ELEV_ARGS + '\"') -Verb RunAs -Wait -PassThru; Write-Output \"EXIT:$($p.ExitCode)\" }} {}",
                            PS_ELEVATION_CATCH
                        ),
                        system32_exe("msiexec.exe").to_string_lossy().to_string(),
                    )
                } else {
                    (
                        format!(
                            "try {{ $p = Start-Process -FilePath $env:DOHWA_ELEV_EXE -Verb RunAs -Wait -PassThru; Write-Output \"EXIT:$($p.ExitCode)\" }} {}",
                            PS_ELEVATION_CATCH
                        ),
                        path.to_string_lossy().to_string(),
                    )
                };
                let (_ok, _code, text, _stderr) = run_powershell_timeout_code(
                    &script,
                    3600,
                    &[
                        ("DOHWA_ELEV_EXE", &elev_exe),
                        ("DOHWA_ELEV_ARGS", &path.to_string_lossy()),
                    ],
                )?;
                if is_uac_cancelled(&text) {
                    return Err("관리자 권한 승인이 취소돼 설치를 실행하지 않았어요.".into());
                }
                if let Some(message) = elevation_failure_message(&text) {
                    return Err(format!("설치 프로그램 승격 실행 실패: {message}"));
                }
                let code = text.lines().find_map(|line| {
                    line.trim()
                        .strip_prefix("EXIT:")
                        .and_then(|v| v.trim().parse::<i32>().ok())
                });
                Ok(code)
            }
            Err(e) => Err(format!("설치 프로그램 실행 실패: {e}")),
        }
    };
    let exit_code = run_installer(&installer_path)?;

    // 설치 프로그램이 자식 프로세스로 넘어가는 경우를 위해
    // 새 Uninstall 키가 나타날 때까지 최대 20초 폴링한다.
    let mut after = take_snapshot();
    for _ in 0..20 {
        if after
            .uninstall
            .keys()
            .any(|id| !before.uninstall.contains_key(id))
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
        after = take_snapshot();
    }
    let has_new_uninstall = after
        .uninstall
        .keys()
        .any(|id| !before.uninstall.contains_key(id));

    let paths = select_new_monitor_folders(&before, &after);

    // 종료 코드가 실패인데 새 키/폴더/시작 항목도 없으면 설치 실패로 보고
    // 기록을 남기지 않는다. 변경이 있으면 기록은 남긴다.
    let installer_failed = matches!(exit_code, Some(code) if code != 0 && code != 3010);
    let has_changes = has_new_uninstall
        || !paths.is_empty()
        || after.run_values.difference(&before.run_values).next().is_some();
    if installer_failed && !has_changes {
        return Err(format!(
            "설치 프로그램이 실패로 종료됐어요. (종료 코드 {}) 기록을 남기지 않았어요.",
            exit_code.unwrap_or(-1)
        ));
    }

    // HashMap 순회 순서에 기대지 않게 정렬해 결정적으로 고른다.
    let mut new_keys: Vec<(&String, &String)> = after
        .uninstall
        .iter()
        .filter(|(id, _)| !before.uninstall.contains_key(*id))
        .collect();
    new_keys.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
    let mut registry_keys: Vec<String> = Vec::new();
    let mut program_name = String::new();
    for (id, display) in new_keys {
        registry_keys.push(id.clone());
        if program_name.is_empty() && !display.trim().is_empty() {
            program_name = display.trim().to_string();
        }
    }
    if program_name.is_empty() {
        program_name = installer_path
            .file_stem()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "알 수 없는 프로그램".into());
    }
    // 기록 시점에 실제로 존재하는 시작 값/폴더만 남긴다.
    let mut startup_values: Vec<String> = after
        .run_values
        .difference(&before.run_values)
        .filter(|value| after.run_values.contains(*value))
        .cloned()
        .collect();
    startup_values.sort();
    let paths: Vec<String> = paths
        .into_iter()
        .filter(|path| Path::new(path).exists())
        .collect();

    // 새 Uninstall 키로 실제 프로그램 id/설치 위치를 대조해 기록한다.
    let mut candidates: Vec<Program> = list_programs_light()
        .into_iter()
        .filter(|program| {
            registry_keys
                .iter()
                .any(|id| id.eq_ignore_ascii_case(&program.id))
        })
        .collect();
    candidates.sort_by(|a, b| a.id.to_lowercase().cmp(&b.id.to_lowercase()));
    let matched_program = candidates.into_iter().next();
    if program_name == installer_path
        .file_stem()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
    {
        if let Some(program) = &matched_program {
            if !program.name.trim().is_empty() {
                program_name = program.name.clone();
            }
        }
    }
    let record = MonitorRecord {
        program_name: program_name.clone(),
        program_id: matched_program
            .as_ref()
            .map(|program| program.id.clone())
            .unwrap_or_else(|| registry_keys.first().cloned().unwrap_or_default()),
        install_location: matched_program
            .as_ref()
            .map(|program| program.install_location.clone())
            .unwrap_or_default(),
        installer_file: installer,
        paths,
        registry_keys,
        startup_values,
        timestamp: now_secs(),
    };
    {
        let _guard = records_lock();
        let mut records = read_monitors(&app)?;
        // 기록 키는 program_id가 우선이다 (이름이 같은 다른 프로그램 보호).
        records.retain(|r| {
            if !record.program_id.trim().is_empty()
                && !r.program_id.trim().is_empty()
            {
                !r.program_id.eq_ignore_ascii_case(&record.program_id)
            } else {
                normalize(&r.program_name) != normalize(&program_name)
            }
        });
        records.push(record.clone());
        write_monitors(&app, &records)?;
    }
    Ok(Some(record))
}

#[cfg(not(windows))]
fn monitor_install_impl(_app: AppHandle) -> Result<Option<MonitorRecord>, String> {
    Err("설치 모니터링은 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn monitor_install(app: AppHandle) -> Result<Option<MonitorRecord>, String> {
    tauri::async_runtime::spawn_blocking(move || monitor_install_impl(app))
        .await
        .map_err(|e| e.to_string())?
}


// ---------------------------------------------------------------------------
// 설치 감시 (ON/OFF 토글): 새 프로그램 설치 시 Windows 토스트 알림
// ---------------------------------------------------------------------------

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static INSTALL_WATCH_ON: AtomicBool = AtomicBool::new(false);
static INSTALL_WATCH_GEN: AtomicU64 = AtomicU64::new(0);
/// 토글 전환(기준점 캡처 포함)을 직렬화한다.
static INSTALL_WATCH_TOGGLE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn format_size_kb(kb: Option<u64>) -> String {
    match kb {
        None => "알 수 없음".into(),
        Some(kb) if kb < 1024 => format!("{kb} KB"),
        Some(kb) if kb < 1024 * 1024 => format!("{:.1} MB", kb as f64 / 1024.0),
        Some(kb) => format!("{:.2} GB", kb as f64 / 1024.0 / 1024.0),
    }
}

fn xml_escape(s: &str) -> String {
    // XML 1.0에서 허용되지 않는 제어문자는 제거한다 (토스트 실패 방지).
    let cleaned: String = s
        .chars()
        .filter(|c| {
            matches!(c, '\t' | '\n' | '\r')
                || (!c.is_control() && *c != '\u{fffe}' && *c != '\u{ffff}')
        })
        .take(500)
        .collect();
    cleaned
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Windows 토스트 알림을 띄운다. 자체 AUMID가 등록돼 있지 않아
/// PowerShell AUMID를 폴백으로 써서 실제로 표시되게 한다.
#[cfg(windows)]
fn show_toast(title: &str, lines: &[String]) {
    let mut texts = format!("<text>{}</text>", xml_escape(title));
    for line in lines {
        texts.push_str(&format!("<text>{}</text>", xml_escape(line)));
    }
    let xml = format!(
        "<toast><visual><binding template=\"ToastGeneric\">{texts}</binding></visual></toast>"
    );
    let script = format!(
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; \
         [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; \
         $doc = New-Object Windows.Data.Xml.Dom.XmlDocument; \
         $doc.LoadXml('{}'); \
         $toast = [Windows.UI.Notifications.ToastNotification]::new($doc); \
         [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe').Show($toast)",
        ps_escape(&xml)
    );
    let _ = run_powershell_with_timeout(&script, false, 30);
}

#[cfg(not(windows))]
fn show_toast(_title: &str, _lines: &[String]) {}

/// 아이콘 추출 없이 Uninstall 목록만 가볍게 읽는다 (감시 폴링용).
#[cfg(windows)]
fn list_programs_light() -> Vec<Program> {
    let mut programs: Vec<Program> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (hive, root) in UNINSTALL_ROOTS {
        for program in read_uninstall_root(hive, root) {
            let location_key = install_location_for_matching(&program.install_location)
                .map(|p| normalize_path_for_compare(&p))
                .unwrap_or_else(|| program.install_location.trim().to_lowercase());
            let key = format!(
                "{}|{}|{}|{}|{}",
                program.name.to_lowercase(),
                program.publisher.to_lowercase(),
                program.version.to_lowercase(),
                program.system,
                location_key
            );
            if seen.insert(key) {
                programs.push(program);
            }
        }
    }
    programs
}

#[cfg(not(windows))]
fn list_programs_light() -> Vec<Program> {
    Vec::new()
}

/// 감시용 프로그램 동일성 키. 버전은 넣지 않아 업데이트를 새 설치와
/// 구분할 수 있게 한다. id가 있으면 id, 없으면 이름|게시자|설치 위치.
fn program_watch_key(p: &Program) -> String {
    if !p.id.trim().is_empty() {
        return format!("id:{}", p.id.trim().to_lowercase());
    }
    let location_key = install_location_for_matching(&p.install_location)
        .map(|path| normalize_path_for_compare(&path))
        .unwrap_or_else(|| p.install_location.trim().to_lowercase());
    format!(
        "name:{}|{}|{}",
        p.name.trim().to_lowercase(),
        p.publisher.trim().to_lowercase(),
        location_key
    )
}

#[cfg(windows)]
fn notify_new_program(program: &Program, updated_from: Option<&str>) {
    let location = if !program.install_location.trim().is_empty() {
        program.install_location.trim().to_string()
    } else {
        // 설치 경로가 없으면 제거 프로그램이 있는 폴더로 대신한다.
        let (exe, _) = parse_command(&program.uninstall_string);
        PathBuf::from(&exe)
            .parent()
            .map(|d| d.to_string_lossy().to_string())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "알 수 없음".into())
    };
    let size_kb = program.size_kb.or_else(|| {
        let path = PathBuf::from(&location);
        if path.is_dir() {
            dir_size_kb(&path)
        } else {
            None
        }
    });
    let form = if program.is_msi {
        "MSI"
    } else if location.to_lowercase().contains(r"\windowsapps\") {
        "Microsoft Store 앱"
    } else {
        "EXE (일반 설치)"
    };
    let version = program.version.trim();
    let title = match updated_from {
        Some(old) if !old.trim().is_empty() && !version.is_empty() => format!(
            "프로그램이 업데이트됐어요: {} {} → {}",
            program.name,
            old.trim(),
            version
        ),
        Some(_) => format!(
            "프로그램이 업데이트됐어요: {}{}",
            program.name,
            if version.is_empty() {
                String::new()
            } else {
                format!(" {version}")
            }
        ),
        None => format!(
            "새 프로그램이 설치됐어요: {}{}",
            program.name,
            if version.is_empty() {
                String::new()
            } else {
                format!(" {version}")
            }
        ),
    };
    show_toast(
        &title,
        &[
            format!("전체 용량: {} · 형태: {}", format_size_kb(size_kb), form),
            format!("설치 경로: {location}"),
        ],
    );
}

#[cfg(windows)]
fn install_watch_thread(
    app: AppHandle,
    generation: u64,
    mut known: HashMap<String, String>,
    mut snapshot: InstallSnapshot,
) {
    let alive = || {
        INSTALL_WATCH_ON.load(Ordering::SeqCst)
            && INSTALL_WATCH_GEN.load(Ordering::SeqCst) == generation
    };
    let mut empty_polls: u32 = 0;
    while alive() {
        // 끄면 빨리 멈추도록 0.5초씩 나눠 잔다 (총 5초 간격 폴링).
        for _ in 0..10 {
            if !alive() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        if !alive() {
            return;
        }
        let programs = list_programs_light();
        if !alive() {
            return;
        }
        if programs.is_empty() {
            // 읽기 실패로 본 빈 목록으로 기준점을 비우지 않는다.
            continue;
        }
        // 새 설치와 버전 변경(업데이트)을 구분한다.
        let mut new_programs: Vec<Program> = Vec::new();
        let mut updated_programs: Vec<(Program, String)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        for program in &programs {
            if program.system {
                continue;
            }
            let key = program_watch_key(program);
            if !seen_keys.insert(key.clone()) {
                continue;
            }
            match known.get(&key) {
                None => new_programs.push(program.clone()),
                Some(old_version)
                    if !old_version.trim().is_empty()
                        && !program.version.trim().is_empty()
                        && !old_version
                            .trim()
                            .eq_ignore_ascii_case(program.version.trim()) =>
                {
                    updated_programs
                        .push((program.clone(), old_version.clone()));
                }
                _ => {}
            }
        }
        known = programs
            .iter()
            .map(|p| (program_watch_key(p), p.version.clone()))
            .collect();
        if new_programs.is_empty() && updated_programs.is_empty() {
            empty_polls += 1;
            // 새 프로그램이 없어도 스냅샷을 주기적으로(60초) 갱신해
            // 오래된 폴더 차이가 다음 설치에 잘못 붙지 않게 한다.
            if empty_polls >= 12 {
                let refreshed = take_snapshot();
                if !alive() {
                    return;
                }
                snapshot = refreshed;
                empty_polls = 0;
            }
            continue;
        }
        empty_polls = 0;
        for program in &new_programs {
            if !alive() {
                return;
            }
            notify_new_program(program, None);
        }
        for (program, old_version) in &updated_programs {
            if !alive() {
                return;
            }
            notify_new_program(program, Some(old_version));
        }
        if !alive() {
            return;
        }
        // 업데이트만 있으면 설치 기록을 새로 만들지 않고 스냅샷만 갱신한다.
        let after = take_snapshot();
        if !alive() {
            return;
        }
        if !new_programs.is_empty() {
            // 폴더 스냅샷 차이로 monitors.json에도 기록해 삭제 때 활용한다.
            // 여러 개가 한꺼번에 설치되면 폴더를 누구 것인지 알 수 없어
            // 그때는 레지스트리 키만 각 프로그램에 기록한다.
            let paths: Vec<String> = select_new_monitor_folders(&snapshot, &after)
                .into_iter()
                .filter(|path| Path::new(path).exists())
                .collect();
            let startup_values: Vec<String> = after
                .run_values
                .difference(&snapshot.run_values)
                .filter(|value| after.run_values.contains(*value))
                .cloned()
                .collect();
            let _guard = records_lock();
            // 기록 직전에도 꺼졌는지 확인한다.
            if !alive() {
                return;
            }
            if let Ok(mut records) = read_monitors(&app) {
                for program in &new_programs {
                    let single = new_programs.len() == 1;
                    records.retain(|r| {
                        if !program.id.trim().is_empty()
                            && !r.program_id.trim().is_empty()
                        {
                            !r.program_id.eq_ignore_ascii_case(&program.id)
                        } else {
                            normalize(&r.program_name) != normalize(&program.name)
                        }
                    });
                    records.push(MonitorRecord {
                        program_name: program.name.clone(),
                        program_id: program.id.clone(),
                        install_location: program.install_location.clone(),
                        installer_file: String::new(),
                        paths: if single { paths.clone() } else { Vec::new() },
                        registry_keys: vec![program.id.clone()],
                        startup_values: if single {
                            startup_values.clone()
                        } else {
                            Vec::new()
                        },
                        timestamp: now_secs(),
                    });
                }
                if alive() {
                    let _ = write_monitors(&app, &records);
                }
            }
        }
        snapshot = after;
    }
}

#[tauri::command]
async fn set_install_watch(app: AppHandle, enabled: bool) -> bool {
    // 기준점 캡처가 블로킹이라 spawn_blocking에서 전환 전체를 직렬화한다.
    tauri::async_runtime::spawn_blocking(move || {
        let _toggle_guard = INSTALL_WATCH_TOGGLE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // swap으로 확인-저장을 원자화한다. 같은 값 재호출이면 세대를
        // 올리지 않아 기존 스레드가 죽지 않는다.
        let was_on = INSTALL_WATCH_ON.swap(enabled, Ordering::SeqCst);
        if was_on == enabled {
            return enabled;
        }
        let generation = INSTALL_WATCH_GEN.fetch_add(1, Ordering::SeqCst) + 1;
        if enabled {
            #[cfg(windows)]
            {
                // 켜는 순간 기준점을 잡아 스레드 시작 전 설치를 놓치지 않는다.
                let known: HashMap<String, String> = list_programs_light()
                    .iter()
                    .map(|p| (program_watch_key(p), p.version.clone()))
                    .collect();
                let snapshot = take_snapshot();
                // 캡처 중 다시 꺼졌으면 스레드를 만들지 않는다.
                if INSTALL_WATCH_ON.load(Ordering::SeqCst)
                    && INSTALL_WATCH_GEN.load(Ordering::SeqCst) == generation
                {
                    std::thread::spawn(move || {
                        install_watch_thread(app, generation, known, snapshot)
                    });
                }
            }
            #[cfg(not(windows))]
            {
                let _ = app;
                let _ = generation;
            }
        }
        enabled
    })
    .await
    .unwrap_or(enabled)
}

// ---------------------------------------------------------------------------
// 도구: 시작 프로그램 관리
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct StartupItem {
    /// reg|HKCU|<키 경로>|<값 이름> 또는 lnk|<파일 경로>
    id: String,
    name: String,
    command: String,
    source: String, // registry | shortcut
    enabled: bool,
}

#[derive(Serialize, Deserialize, Clone)]
struct DisabledStartup {
    hive: String,
    key_path: String,
    value_name: String,
    command: String,
    /// 원래 값 타입 ("REG_SZ" | "REG_EXPAND_SZ" | "REG_MULTI_SZ", 옛 기록은 REG_SZ)
    #[serde(default = "default_startup_value_type")]
    value_type: String,
    /// 원래 원본 바이트 hex (정확한 롤백용, 옛 기록에는 없음)
    #[serde(default)]
    raw_hex: String,
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.is_ascii() || hex.len() % 2 != 0 || hex.len() > 1024 * 1024 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

fn default_startup_value_type() -> String {
    "REG_SZ".into()
}

fn read_disabled_startup(app: &AppHandle) -> Result<Vec<DisabledStartup>, String> {
    let file = app_data_file(app, "startup_disabled.json")?;
    // 손상 시 격리하고 오류를 돌려준다 (빈 목록으로 덮어써 복원 정보를 잃지 않음).
    match read_json_file_or_quarantine::<Vec<DisabledStartup>>(&file) {
        Ok(Some(items)) => {
            // 내용 검증 + 대소문자 중복 제거 (첫 기록 유지).
            let mut seen: HashSet<String> = HashSet::new();
            Ok(items
                .into_iter()
                .filter(|d| {
                    (d.hive.eq_ignore_ascii_case("HKLM")
                        || d.hive.eq_ignore_ascii_case("HKCU"))
                        && STARTUP_RUN_ROOTS
                            .iter()
                            .any(|r| r.eq_ignore_ascii_case(&d.key_path))
                        && !d.value_name.is_empty()
                        && d.value_name.chars().count() <= 1024
                        && d.command.chars().count() <= 8192
                        && seen.insert(format!(
                            "{}|{}|{}",
                            d.hive.to_uppercase(),
                            d.key_path.to_lowercase(),
                            d.value_name.to_lowercase()
                        ))
                })
                .take(1000)
                .collect())
        }
        Ok(None) => Ok(Vec::new()),
        Err(e) => Err(format!("시작 프로그램 상태 읽기 실패: {e}")),
    }
}

fn write_disabled_startup(app: &AppHandle, items: &[DisabledStartup]) -> Result<(), String> {
    let file = app_data_file(app, "startup_disabled.json")?;
    let text = serde_json::to_string_pretty(items)
        .map_err(|e| format!("시작 프로그램 상태 저장 실패: {e}"))?;
    atomic_write(&file, text.as_bytes())
        .map_err(|e| format!("시작 프로그램 상태 저장 실패: {e}"))
}

const STARTUP_RUN_ROOTS: [&str; 2] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
];

fn startup_folders() -> Vec<PathBuf> {
    let mut folders = Vec::new();
    if let Some(appdata) = env_path("APPDATA") {
        folders.push(appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Some(program_data) = env_path("ProgramData") {
        folders.push(program_data.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    folders
}

#[cfg(windows)]
fn list_startup_items_impl(app: &AppHandle) -> Result<Vec<StartupItem>, String> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let mut items: Vec<StartupItem> = Vec::new();
    // 대소문자만 다른 중복 기록/값은 한 번만 보여준다 (켜진 쪽 우선).
    let mut seen_reg: HashSet<String> = HashSet::new();
    for (hive_name, hive) in [
        ("HKCU", RegKey::predef(HKEY_CURRENT_USER)),
        ("HKLM", RegKey::predef(HKEY_LOCAL_MACHINE)),
    ] {
        for root in STARTUP_RUN_ROOTS {
            let Ok(key) = hive.open_subkey(root) else {
                continue;
            };
            for (value_name, _) in key.enum_values().filter_map(|r| r.ok()) {
                let seen_key = format!(
                    "{hive_name}|{}|{}",
                    root.to_lowercase(),
                    value_name.to_lowercase()
                );
                if !seen_reg.insert(seen_key) {
                    continue;
                }
                // REG_MULTI_SZ는 여러 문자열을 "; "로 이어 표시한다.
                let command: String = match key.get_raw_value(&value_name) {
                    Ok(raw)
                        if raw.vtype == winreg::enums::RegType::REG_MULTI_SZ =>
                    {
                        reg_string_from_bytes(&raw.bytes)
                            .split('\0')
                            .filter(|part| !part.is_empty())
                            .collect::<Vec<_>>()
                            .join("; ")
                    }
                    _ => key
                        .get_value::<String, _>(&value_name)
                        .unwrap_or_default(),
                };
                items.push(StartupItem {
                    id: format!(
                        "reg|{hive_name}|{root}|{}",
                        encode_reg_value_name(&value_name)
                    ),
                    name: value_name,
                    command,
                    source: "registry".into(),
                    enabled: true,
                });
            }
        }
    }
    for disabled in read_disabled_startup(app)? {
        let seen_key = format!(
            "{}|{}|{}",
            disabled.hive.to_uppercase(),
            disabled.key_path.to_lowercase(),
            disabled.value_name.to_lowercase()
        );
        if !seen_reg.insert(seen_key) {
            continue;
        }
        items.push(StartupItem {
            id: format!(
                "reg|{}|{}|{}",
                disabled.hive,
                disabled.key_path,
                encode_reg_value_name(&disabled.value_name)
            ),
            name: disabled.value_name,
            command: disabled.command,
            source: "registry".into(),
            enabled: false,
        });
    }
    for folder in startup_folders() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            let file_name = entry.file_name().to_string_lossy().to_string();
            let lower = file_name.to_lowercase();
            let (enabled, name) = if lower.ends_with(".lnk") {
                (true, file_name[..file_name.len() - 4].to_string())
            } else if lower.ends_with(".lnk.disabled") {
                (false, file_name[..file_name.len() - 13].to_string())
            } else {
                continue;
            };
            items.push(StartupItem {
                id: format!("lnk|{}", path.to_string_lossy()),
                name,
                command: path.to_string_lossy().to_string(),
                source: "shortcut".into(),
                enabled,
            });
        }
    }
    items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(items)
}

#[cfg(not(windows))]
fn list_startup_items_impl(_app: &AppHandle) -> Result<Vec<StartupItem>, String> {
    Err("시작 프로그램 관리는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn list_startup_items(app: AppHandle) -> Result<Vec<StartupItem>, String> {
    tauri::async_runtime::spawn_blocking(move || list_startup_items_impl(&app))
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(windows)]
fn set_startup_enabled_impl(app: &AppHandle, id: &str, enabled: bool) -> Result<(), String> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_SET_VALUE};
    use winreg::{RegKey, RegValue};

    if let Some(rest) = id.strip_prefix("reg|") {
        let parts: Vec<&str> = rest.splitn(3, '|').collect();
        if parts.len() != 3 {
            return Err("잘못된 시작 프로그램 식별자예요.".into());
        }
        let (hive_name, key_path) = (parts[0], parts[1]);
        // 목록에서 인코딩한 값 이름을 원래대로 되돌린다 (% : | \\ / 제어문자).
        let value_name_owned = percent_decode_reg_name(parts[2]);
        let value_name = value_name_owned.as_str();
        if hive_name != "HKLM" && hive_name != "HKCU" {
            return Err("허용되지 않은 레지스트리 하이브예요.".into());
        }
        if !STARTUP_RUN_ROOTS
            .iter()
            .any(|r| r.eq_ignore_ascii_case(key_path))
        {
            return Err("허용되지 않은 시작 프로그램 경로예요.".into());
        }
        let hive = if hive_name == "HKLM" {
            RegKey::predef(HKEY_LOCAL_MACHINE)
        } else {
            RegKey::predef(HKEY_CURRENT_USER)
        };
        let _guard = records_lock();
        let mut disabled = read_disabled_startup(app)?;
        if enabled {
            // 대소문자만 다른 기록도 같은 항목으로 찾고, 중복 기록은 함께 정리한다.
            let matches_entry = |d: &DisabledStartup| {
                d.hive.eq_ignore_ascii_case(hive_name)
                    && d.key_path.eq_ignore_ascii_case(key_path)
                    && d.value_name.eq_ignore_ascii_case(value_name)
            };
            let pos = disabled
                .iter()
                .position(&matches_entry)
                .ok_or_else(|| "꺼둔 기록을 찾지 못했어요.".to_string())?;
            let entry = disabled[pos].clone();
            let vtype = match entry.value_type.as_str() {
                "REG_EXPAND_SZ" => winreg::enums::RegType::REG_EXPAND_SZ,
                "REG_MULTI_SZ" => winreg::enums::RegType::REG_MULTI_SZ,
                _ => winreg::enums::RegType::REG_SZ,
            };
            let bytes = if entry.raw_hex.is_empty() {
                reg_string_to_bytes(&entry.command)
            } else {
                hex_to_bytes(&entry.raw_hex).ok_or_else(|| {
                    "꺼둔 기록이 손상돼 켜지 않았어요.".to_string()
                })?
            };
            let key = hive
                .open_subkey_with_flags(key_path, KEY_SET_VALUE)
                .map_err(|e| format!("시작 프로그램 키 열기 실패(관리자 권한이 필요할 수 있어요): {e}"))?;
            // 그 사이 같은 이름의 값이 새로 생겼으면 덮어쓰지 않는다.
            match key.get_raw_value(value_name) {
                Ok(_) => {
                    return Err(
                        "같은 이름의 시작 프로그램 값이 이미 있어 덮어쓰지 않았어요."
                            .into(),
                    )
                }
                Err(e) if reg_error_is_not_found(&e) => {}
                Err(e) => {
                    return Err(format!("시작 프로그램 값 확인 실패: {e}"))
                }
            }
            // 원래 값 타입/원본 바이트 그대로 복원한다.
            key.set_raw_value(&entry.value_name, &RegValue { vtype, bytes })
                .map_err(|e| format!("시작 프로그램 켜기 실패: {e}"))?;
            disabled.retain(|d| !matches_entry(d));
            // 두 단계 중 기록 저장이 실패하면 레지스트리 값을 되돌린다.
            if let Err(e) = write_disabled_startup(app, &disabled) {
                // 원래 상태는 "값 없음"이었으므로 방금 쓴 값만 지우면 정확히 되돌아간다.
                return Err(match key.delete_value(&entry.value_name) {
                    Ok(()) => format!("시작 프로그램 상태 저장 실패로 되돌렸어요: {e}"),
                    Err(rollback_err) => format!(
                        "시작 프로그램 상태 저장 실패: {e} (되돌리기도 실패: {rollback_err})"
                    ),
                });
            }
        } else {
            let key = hive
                .open_subkey(key_path)
                .map_err(|e| format!("시작 프로그램 키 열기 실패: {e}"))?;
            let raw = key
                .get_raw_value(value_name)
                .map_err(|_| "이미 꺼져 있거나 없는 항목이에요.".to_string())?;
            // 문자열 타입만 보관/복원한다. 다른 타입은 건드리지 않는다.
            let value_type = match raw.vtype {
                winreg::enums::RegType::REG_SZ => "REG_SZ",
                winreg::enums::RegType::REG_EXPAND_SZ => "REG_EXPAND_SZ",
                winreg::enums::RegType::REG_MULTI_SZ => "REG_MULTI_SZ",
                _ => {
                    return Err(
                        "문자열이 아닌 시작 프로그램 값이라 끄지 않았어요.".into(),
                    )
                }
            };
            let command = if value_type == "REG_MULTI_SZ" {
                reg_string_from_bytes(&raw.bytes)
                    .split('\0')
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join("; ")
            } else {
                reg_string_from_bytes(&raw.bytes)
            };
            let raw_hex = bytes_to_hex(&raw.bytes);
            let original_raw = raw;
            drop(key);
            // 보관 먼저, 그다음 제거 (복원 가능하게)
            let original_disabled = disabled.clone();
            disabled.retain(|d| {
                !(d.hive.eq_ignore_ascii_case(hive_name)
                    && d.key_path.eq_ignore_ascii_case(key_path)
                    && d.value_name.eq_ignore_ascii_case(value_name))
            });
            disabled.push(DisabledStartup {
                hive: hive_name.to_string(),
                key_path: key_path.to_string(),
                value_name: value_name.to_string(),
                command,
                value_type: value_type.to_string(),
                raw_hex,
            });
            write_disabled_startup(app, &disabled)?;
            // 지우기 직전 값이 그대로인지 다시 확인한다 (그 사이 바뀐 값 보호).
            let delete_result = hive
                .open_subkey_with_flags(key_path, KEY_SET_VALUE)
                .and_then(|key| {
                    let current = key.get_raw_value(value_name)?;
                    if current.vtype != original_raw.vtype
                        || current.bytes != original_raw.bytes
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Other,
                            "값이 그 사이 바뀌어 끄지 않았어요",
                        ));
                    }
                    key.delete_value(value_name)
                });
            if let Err(e) = delete_result {
                // 값 제거 실패 시 보관 기록을 원래대로 되돌린다.
                return Err(match write_disabled_startup(app, &original_disabled) {
                    Ok(()) => format!(
                        "시작 프로그램 끄기 실패(관리자 권한이 필요할 수 있어요): {e}"
                    ),
                    Err(rollback_err) => format!(
                        "시작 프로그램 끄기 실패: {e} (기록 되돌리기도 실패: {rollback_err})"
                    ),
                });
            }
        }
        return Ok(());
    }

    if let Some(path_raw) = id.strip_prefix("lnk|") {
        let path = PathBuf::from(path_raw);
        if is_unc_path(&path) || is_device_path(&path) {
            return Err("허용되지 않은 바로가기 경로예요.".into());
        }
        // 시작 폴더 안의 바로가기만 이름 변경을 허용한다.
        let parent_ok = path
            .parent()
            .map(|parent| {
                startup_folders().iter().any(|f| {
                    normalize_path_for_compare(f) == normalize_path_for_compare(parent)
                })
            })
            .unwrap_or(false);
        if !parent_ok {
            return Err("허용되지 않은 바로가기 경로예요.".into());
        }
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let lower = file_name.to_lowercase();
        let new_name = if enabled && lower.ends_with(".lnk.disabled") {
            file_name[..file_name.len() - 9].to_string() // ".disabled" 제거
        } else if !enabled && lower.ends_with(".lnk") {
            format!("{file_name}.disabled")
        } else {
            return Err("이미 원하는 상태예요.".into());
        };
        validate_single_path_component(&new_name)?;
        let new_path = path.with_file_name(new_name);
        if new_path.exists() {
            return Err("같은 이름의 바로가기가 이미 있어요.".into());
        }
        std::fs::rename(&path, &new_path)
            .map_err(|e| format!("바로가기 이름 변경 실패: {e}"))?;
        return Ok(());
    }

    Err("잘못된 시작 프로그램 식별자예요.".into())
}

#[cfg(not(windows))]
fn set_startup_enabled_impl(_app: &AppHandle, _id: &str, _enabled: bool) -> Result<(), String> {
    Err("시작 프로그램 관리는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn set_startup_enabled(
    app: AppHandle,
    id: String,
    enabled: bool,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || set_startup_enabled_impl(&app, &id, enabled))
        .await
        .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// 도구: 브라우저 확장 삭제 (Chrome / Edge)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct BrowserExtension {
    browser: String,
    profile: String,
    id: String,
    name: String,
    version: String,
    path: String,
}

/// 크기 상한을 두고 JSON 파일을 읽는다 (거대한 manifest로 멈추지 않게).
fn read_json_capped(path: &Path, max_bytes: u64) -> Option<serde_json::Value> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// manifest의 __MSG_키__ 이름을 _locales에서 찾는다.
/// locale/키는 문자셋을 제한해 경로 탈출을 막는다.
fn resolve_extension_name(ext_dir: &Path, manifest: &serde_json::Value) -> String {
    let raw = manifest
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if let Some(key) = raw
        .strip_prefix("__MSG_")
        .and_then(|s| s.strip_suffix("__"))
    {
        let key_ok = !key.is_empty()
            && key.chars().count() <= 128
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '@');
        if !key_ok {
            return raw;
        }
        let locale = manifest
            .get("default_locale")
            .and_then(|v| v.as_str())
            .unwrap_or("en");
        let locale_ok = |loc: &str| {
            !loc.is_empty()
                && loc.chars().count() <= 35
                && loc
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        };
        for loc in [locale, "en", "ko"] {
            if !locale_ok(loc) {
                continue;
            }
            let messages = ext_dir.join("_locales").join(loc).join("messages.json");
            if let Some(value) = read_json_capped(&messages, 1024 * 1024) {
                if let Some(message) = value
                    .get(key)
                    .and_then(|v| v.get("message"))
                    .and_then(|v| v.as_str())
                {
                    return message.chars().take(512).collect();
                }
            }
        }
    }
    raw.chars().take(512).collect()
}

/// 버전 폴더 이름("1.10.0_0")을 숫자 구간으로 나눈다 (문자열 정렬 금지).
fn extension_version_key(name: &str) -> Vec<u64> {
    name.split('_')
        .next()
        .unwrap_or_default()
        .split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
}

fn is_symlink_path(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn list_browser_extensions_impl() -> Result<Vec<BrowserExtension>, String> {
    let local = env_path("LOCALAPPDATA").ok_or("AppData 폴더를 찾지 못했어요.")?;
    let browsers: Vec<(&str, PathBuf)> = vec![
        ("Chrome", local.join(r"Google\Chrome\User Data")),
        ("Edge", local.join(r"Microsoft\Edge\User Data")),
        (
            "Brave",
            local.join(r"BraveSoftware\Brave-Browser\User Data"),
        ),
        ("Whale", local.join(r"Naver\Naver Whale\User Data")),
        ("Vivaldi", local.join(r"Vivaldi\User Data")),
        ("Chromium", local.join(r"Chromium\User Data")),
        (
            "Yandex",
            local.join(r"Yandex\YandexBrowser\User Data"),
        ),
    ];
    let mut out: Vec<BrowserExtension> = Vec::new();
    for (browser, user_data) in &browsers {
        let Ok(profiles) = std::fs::read_dir(user_data) else {
            continue;
        };
        for profile in profiles.filter_map(|e| e.ok()) {
            let profile_name = profile.file_name().to_string_lossy().to_string();
            // 실제 프로필 폴더만 본다 (Default / Profile N / Guest Profile).
            let is_profile = profile_name == "Default"
                || profile_name == "Guest Profile"
                || profile_name
                    .strip_prefix("Profile ")
                    .map(|rest| {
                        !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
                    })
                    .unwrap_or(false);
            if !is_profile || is_symlink_path(&profile.path()) {
                continue;
            }
            let extensions_dir = profile.path().join("Extensions");
            if !extensions_dir.is_dir() || is_symlink_path(&extensions_dir) {
                continue;
            }
            let Ok(ext_entries) = std::fs::read_dir(&extensions_dir) else {
                continue;
            };
            for ext_entry in ext_entries.filter_map(|e| e.ok()) {
                let ext_id = ext_entry.file_name().to_string_lossy().to_string();
                let id_ok = (16..=64).contains(&ext_id.chars().count())
                    && ext_id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
                if !id_ok
                    || ext_id.eq_ignore_ascii_case("Temp")
                    || !ext_entry.path().is_dir()
                    || is_symlink_path(&ext_entry.path())
                {
                    continue;
                }
                // 버전 폴더 중 manifest.json이 있는 가장 높은 버전을 쓴다.
                let Ok(version_entries) = std::fs::read_dir(ext_entry.path()) else {
                    continue;
                };
                let mut version_dirs: Vec<PathBuf> = version_entries
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|path| {
                        !is_symlink_path(path) && path.join("manifest.json").is_file()
                    })
                    .collect();
                version_dirs.sort_by(|a, b| {
                    let a_name = a.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                    let b_name = b.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                    extension_version_key(&a_name)
                        .cmp(&extension_version_key(&b_name))
                        .then_with(|| a_name.cmp(&b_name))
                });
                let Some(version_dir) = version_dirs.last() else {
                    continue;
                };
                // manifest 크기 상한 1MB.
                let Some(manifest) =
                    read_json_capped(&version_dir.join("manifest.json"), 1024 * 1024)
                else {
                    continue;
                };
                let name = resolve_extension_name(version_dir, &manifest);
                out.push(BrowserExtension {
                    browser: browser.to_string(),
                    profile: profile_name.clone(),
                    id: ext_id.clone(),
                    name: if name.is_empty() { ext_id } else { name },
                    version: manifest
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .chars()
                        .take(64)
                        .collect(),
                    path: ext_entry.path().to_string_lossy().to_string(),
                });
            }
        }
    }
    out.sort_by(|a, b| {
        a.browser
            .cmp(&b.browser)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(out)
}

#[tauri::command]
async fn list_browser_extensions() -> Result<Vec<BrowserExtension>, String> {
    tauri::async_runtime::spawn_blocking(list_browser_extensions_impl)
        .await
        .map_err(|e| e.to_string())?
}

/// 브라우저 프로세스가 실행 중인지 확인한다. 확인할 수 없으면 None.
#[cfg(windows)]
fn browser_process_running(exe_name: &str) -> Option<bool> {
    let filter = format!("IMAGENAME eq {exe_name}");
    let (ok, stdout, _stderr) = run_system_command(
        "tasklist.exe",
        &["/FI", &filter, "/FO", "CSV", "/NH"],
        15,
    )
    .ok()?;
    if !ok {
        return None;
    }
    Some(
        stdout
            .lines()
            .any(|line| line.to_lowercase().contains(&exe_name.to_lowercase())),
    )
}

#[cfg(windows)]
fn delete_browser_extension_impl(path: &str) -> Result<(), String> {
    // 링크 자체는 거부한다 (canonicalize가 대상을 가리키게 하지 않음).
    if is_symlink_path(Path::new(path.trim())) {
        return Err(validation_error("링크인 확장 폴더는 삭제하지 않아요."));
    }
    let canonical = validate_fs_delete(path)?;
    // LOCALAPPDATA도 canonicalize해 8.3 짧은 이름/정션/이동된 프로필
    // 차이를 없앤 뒤, 그 아래 상대 구조로 대조한다.
    let local = env_path("LOCALAPPDATA").ok_or("AppData 폴더를 찾지 못했어요.")?;
    let local_canonical = std::fs::canonicalize(&local).unwrap_or(local);
    let relative = canonical
        .strip_prefix(&local_canonical)
        .map_err(|_| validation_error("브라우저 확장 폴더가 아니에요."))?;
    let components: Vec<String> = relative
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    // (상대 경로 패턴, 프로세스 이름, 표시 이름)
    const BROWSERS: &[(&[&str], &str, &str)] = &[
        (&["google", "chrome", "user data"], "chrome.exe", "Chrome"),
        (&["microsoft", "edge", "user data"], "msedge.exe", "Edge"),
        (
            &["bravesoftware", "brave-browser", "user data"],
            "brave.exe",
            "Brave",
        ),
        (&["naver", "naver whale", "user data"], "whale.exe", "Whale"),
        (&["vivaldi", "user data"], "vivaldi.exe", "Vivaldi"),
        (&["chromium", "user data"], "chrome.exe", "Chromium"),
        (
            &["yandex", "yandexbrowser", "user data"],
            "browser.exe",
            "Yandex",
        ),
    ];
    let profile_ok = |name: &str| {
        name == "default"
            || name == "guest profile"
            || name
                .strip_prefix("profile ")
                .map(|rest| {
                    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
                })
                .unwrap_or(false)
    };
    let id_ok = |name: &str| {
        (16..=64).contains(&name.chars().count())
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            && name != "temp"
    };
    let matched_browser = BROWSERS.iter().find(|(pattern, _, _)| {
        components.len() == pattern.len() + 3
            && components[..pattern.len()]
                .iter()
                .map(|c| c.as_str())
                .eq(pattern.iter().copied())
            && profile_ok(&components[pattern.len()])
            && components[pattern.len() + 1] == "extensions"
            && id_ok(&components[pattern.len() + 2])
    });
    let Some((_, process_name, browser_name)) = matched_browser else {
        return Err(validation_error("브라우저 확장 폴더가 아니에요."));
    };

    // 삭제 직전 manifest를 다시 검증한다. 버전 폴더 중 하나라도
    // 읽을 수 있는 manifest.json(name/version)이 있어야 확장으로 본다.
    let mut manifest_ok = false;
    if let Ok(entries) = std::fs::read_dir(&canonical) {
        for entry in entries.filter_map(|e| e.ok()) {
            if is_symlink_path(&entry.path()) || !entry.path().is_dir() {
                continue;
            }
            if let Some(manifest) =
                read_json_capped(&entry.path().join("manifest.json"), 1024 * 1024)
            {
                let has_name = manifest
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false);
                let has_version = manifest
                    .get("version")
                    .and_then(|v| v.as_str())
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false);
                if has_name && has_version {
                    manifest_ok = true;
                    break;
                }
            }
        }
    }
    if !manifest_ok {
        return Err(validation_error(
            "확장 manifest를 확인하지 못해 삭제하지 않았어요. 이미 일부만 남은 폴더일 수 있어요.",
        ));
    }

    // 브라우저가 실행 중이면 종료 시 설정(Secure Preferences)을 다시 써서
    // 확장 등록이 남거나 폴더가 되살아날 수 있어 먼저 닫게 안내한다.
    if browser_process_running(process_name) == Some(true) {
        return Err(format!(
            "{browser_name}가 실행 중이라 삭제하지 않았어요. 브라우저를 완전히 종료한 뒤 다시 시도해주세요. \
             실행 중에 폴더만 지우면 확장 등록이 남을 수 있어요."
        ));
    }

    trash::delete(&canonical).map_err(|e| {
        format!(
            "휴지통으로 보내기 실패: {e} (브라우저가 실행 중이면 종료 후 다시 시도해주세요)"
        )
    })?;
    if canonical.exists() {
        return Err(
            "확장 폴더가 아직 남아 있어요. 브라우저를 종료한 뒤 다시 시도해주세요."
                .into(),
        );
    }
    Ok(())
}

#[cfg(not(windows))]
fn delete_browser_extension_impl(_path: &str) -> Result<(), String> {
    Err("브라우저 확장 삭제는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn delete_browser_extension(path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || delete_browser_extension_impl(&path))
        .await
        .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// 도구: 파일 파쇄 (무작위 덮어쓰기 후 삭제)
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn pick_files_for_shred_impl() -> Result<Vec<String>, String> {
    let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Multiselect = $true; $d.Title = '파쇄할 파일 선택'; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output ($d.FileNames -join [Environment]::NewLine) }";
    let (_, text) = run_powershell_with_timeout(script, true, 600)?;
    Ok(text
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

#[cfg(not(windows))]
fn pick_files_for_shred_impl() -> Result<Vec<String>, String> {
    Err("파일 파쇄는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn pick_files_for_shred() -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(pick_files_for_shred_impl)
        .await
        .map_err(|e| e.to_string())?
}

/// 하드링크 개수. 확인할 수 없으면 None.
#[cfg(windows)]
fn hard_link_count(path: &Path) -> Option<u32> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut c_void,
        ) -> *mut c_void;
        fn GetFileInformationByHandle(
            file: *mut c_void,
            info: *mut ByHandleFileInformation,
        ) -> i32;
        fn CloseHandle(object: *mut c_void) -> i32;
    }
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_ALL,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle as isize == -1 {
        return None;
    }
    let mut info = ByHandleFileInformation {
        file_attributes: 0,
        creation_time: FileTime { low: 0, high: 0 },
        last_access_time: FileTime { low: 0, high: 0 },
        last_write_time: FileTime { low: 0, high: 0 },
        volume_serial_number: 0,
        file_size_high: 0,
        file_size_low: 0,
        number_of_links: 0,
        file_index_high: 0,
        file_index_low: 0,
    };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        None
    } else {
        Some(info.number_of_links)
    }
}

#[cfg(unix)]
fn hard_link_count(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|m| m.nlink().min(u32::MAX as u64) as u32)
}

#[cfg(not(any(windows, unix)))]
fn hard_link_count(_path: &Path) -> Option<u32> {
    None
}

/// OS 난수로 버퍼를 채운다. Windows는 BCryptGenRandom 직접 호출,
/// 그 외에는 OS 난수 토큰을 씨앗으로 해시 체인을 만든다.
fn fill_os_random(buffer: &mut [u8]) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        for chunk in buffer.chunks_mut(65536) {
            let status = unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err("OS 난수를 만들지 못해 파쇄를 중단했어요.".into());
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let seed = random_token();
        let mut counter: u64 = 0;
        for chunk in buffer.chunks_mut(32) {
            let digest = sha256_hex(format!("{seed}|{counter}").as_bytes());
            counter += 1;
            for (i, byte) in chunk.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16).unwrap_or(0);
            }
        }
        Ok(())
    }
}

/// NTFS 대체 데이터 스트림(ADS) 목록: (스트림 이름 ":이름:$DATA", 크기).
/// 기본 스트림("::$DATA")은 제외한다. 확인할 수 없으면 Err(fail-closed).
#[cfg(windows)]
fn alternate_data_streams(path: &Path) -> Result<Vec<(String, u64)>, String> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    #[repr(C)]
    struct FindStreamData {
        stream_size: i64,
        stream_name: [u16; 296],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstStreamW(
            file_name: *const u16,
            info_level: u32,
            find_stream_data: *mut FindStreamData,
            flags: u32,
        ) -> *mut std::ffi::c_void;
        fn FindNextStreamW(
            find_stream: *mut std::ffi::c_void,
            find_stream_data: *mut FindStreamData,
        ) -> i32;
        fn FindClose(find_file: *mut std::ffi::c_void) -> i32;
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut data = FindStreamData {
        stream_size: 0,
        stream_name: [0; 296],
    };
    let handle = unsafe { FindFirstStreamW(wide.as_ptr(), 0, &mut data, 0) };
    if handle.is_null() || handle as isize == -1 {
        // 스트림이 없는 파일 시스템 등에서는 기본 스트림만 있다고 본다.
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            // ERROR_HANDLE_EOF / ERROR_INVALID_FUNCTION / ERROR_NOT_SUPPORTED
            Some(38) | Some(1) | Some(50) => Ok(Vec::new()),
            _ => Err(format!(
                "대체 데이터 스트림을 확인하지 못해 파쇄하지 않았어요: {err}"
            )),
        };
    }
    let mut streams = Vec::new();
    loop {
        let name_len = data
            .stream_name
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(data.stream_name.len());
        let name = std::ffi::OsString::from_wide(&data.stream_name[..name_len])
            .to_string_lossy()
            .to_string();
        if !name.is_empty() && name != "::$DATA" {
            streams.push((name, data.stream_size.max(0) as u64));
        }
        let ok = unsafe { FindNextStreamW(handle, &mut data) };
        if ok == 0 {
            break;
        }
        if streams.len() > 1024 {
            unsafe { FindClose(handle) };
            return Err("대체 데이터 스트림이 너무 많아 파쇄하지 않았어요.".into());
        }
    }
    unsafe { FindClose(handle) };
    Ok(streams)
}

#[cfg(not(windows))]
fn alternate_data_streams(_path: &Path) -> Result<Vec<(String, u64)>, String> {
    Ok(Vec::new())
}

/// OneDrive 등 클라우드 플레이스홀더인지 검사한다. 플레이스홀더를 열면
/// 내려받기가 일어나고 클라우드 사본/버전 기록이 남을 수 있어 파쇄를 거부한다.
fn is_cloud_placeholder(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
        const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
        const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
        if let Ok(meta) = std::fs::metadata(path) {
            let attrs = meta.file_attributes();
            return attrs
                & (FILE_ATTRIBUTE_OFFLINE
                    | FILE_ATTRIBUTE_RECALL_ON_OPEN
                    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
                != 0;
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

fn shred_one_file(path: &Path) -> Result<(), String> {
    use std::io::{Seek, SeekFrom, Write};

    // 링크 자체는 파쇄하지 않는다 (대상이 다른 파일일 수 있음).
    let link_meta =
        std::fs::symlink_metadata(path).map_err(|e| format!("파일 확인 실패: {e}"))?;
    if link_meta.file_type().is_symlink() {
        return Err(validation_error("링크 파일은 파쇄하지 않아요."));
    }
    let meta = std::fs::metadata(path).map_err(|e| format!("파일 확인 실패: {e}"))?;
    if !meta.is_file() {
        return Err("파일만 파쇄할 수 있어요.".into());
    }
    if is_cloud_placeholder(path) {
        return Err(validation_error(
            "OneDrive 플레이스홀더 파일이라 파쇄하지 않았어요. 파일을 이 장치에 항상 유지로 내려받은 뒤 다시 시도하거나, OneDrive 휴지통/버전 기록까지 확인해주세요.",
        ));
    }
    // 하드링크가 2개 이상이면 다른 이름의 파일까지 덮어쓰므로 거부한다.
    match hard_link_count(path) {
        Some(count) if count >= 2 => {
            return Err(validation_error(&format!(
                "하드링크가 {count}개인 파일이라 파쇄하지 않았어요. 다른 이름으로 연결된 파일까지 덮어쓸 수 있어요."
            )));
        }
        Some(_) => {}
        None => {
            return Err(validation_error(
                "하드링크 개수를 확인하지 못해 파쇄하지 않았어요.",
            ));
        }
    }
    let streams = alternate_data_streams(path)?;
    let len = meta.len();
    let was_readonly = meta.permissions().readonly();
    // 읽기 전용이면 풀어준다. 실패하면 파쇄를 시작하지 않는다.
    if was_readonly {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        std::fs::set_permissions(path, perms)
            .map_err(|e| format!("읽기 전용 해제에 실패해 파쇄하지 않았어요: {e}"))?;
    }

    // 중간 실패 시 원래 읽기 전용 권한을 되돌리고 부분 상태를 알린다.
    let restore_readonly = |path: &Path| -> bool {
        if !was_readonly {
            return true;
        }
        match std::fs::metadata(path) {
            Ok(current) => {
                let mut perms = current.permissions();
                perms.set_readonly(true);
                std::fs::set_permissions(path, perms).is_ok()
            }
            Err(_) => false,
        }
    };

    let overwrite_range = |file: &mut std::fs::File,
                           start: u64,
                           length: u64,
                           buffer: &mut [u8]|
     -> Result<(), String> {
        file.seek(SeekFrom::Start(start))
            .map_err(|e| format!("파일 위치 이동 실패: {e}"))?;
        let mut remaining = length;
        while remaining > 0 {
            let chunk = remaining.min(buffer.len() as u64) as usize;
            fill_os_random(&mut buffer[..chunk])?;
            file.write_all(&buffer[..chunk])
                .map_err(|e| format!("덮어쓰기 실패: {e}"))?;
            remaining -= chunk as u64;
        }
        file.sync_all().map_err(|e| format!("덮어쓰기 확정 실패: {e}"))
    };

    let result = (|| -> Result<(), String> {
        let mut buffer = vec![0u8; 64 * 1024];
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("파일 열기 실패: {e}"))?;
        for _pass in 0..3 {
            overwrite_range(&mut file, 0, len, &mut buffer)?;
        }
        // 파쇄 중 파일이 자랐으면 꼬리도 덮어쓴다 (최대 3회 재확인).
        let mut covered = len;
        for _ in 0..3 {
            let current_len = file
                .metadata()
                .map(|m| m.len())
                .map_err(|e| format!("파일 크기 확인 실패: {e}"))?;
            if current_len <= covered {
                break;
            }
            overwrite_range(&mut file, covered, current_len - covered, &mut buffer)?;
            covered = current_len;
        }
        // 대체 데이터 스트림도 같은 방식으로 덮어쓰고 비운다.
        for (stream_name, stream_len) in &streams {
            let stream_path = PathBuf::from(format!(
                "{}{}",
                path.to_string_lossy(),
                stream_name
            ));
            let mut stream_file = std::fs::OpenOptions::new()
                .write(true)
                .open(&stream_path)
                .map_err(|e| {
                    format!("대체 데이터 스트림({stream_name}) 열기 실패: {e}")
                })?;
            for _pass in 0..3 {
                overwrite_range(&mut stream_file, 0, *stream_len, &mut buffer)?;
            }
            let current_len = stream_file
                .metadata()
                .map(|m| m.len())
                .unwrap_or(*stream_len);
            if current_len > *stream_len {
                overwrite_range(
                    &mut stream_file,
                    *stream_len,
                    current_len - *stream_len,
                    &mut buffer,
                )?;
            }
            stream_file
                .set_len(0)
                .map_err(|e| format!("대체 데이터 스트림 비우기 실패: {e}"))?;
        }
        file.set_len(0).map_err(|e| format!("파일 비우기 실패: {e}"))?;
        drop(file);
        std::fs::remove_file(path).map_err(|e| format!("파일 삭제 실패: {e}"))
    })();

    match result {
        Ok(()) => Ok(()),
        Err(error) => {
            let still_exists = path.exists();
            let restored = if still_exists {
                restore_readonly(path)
            } else {
                true
            };
            Err(format!(
                "{error} (부분 상태: 파일이 {}일부 덮어써졌을 수 있어요{})",
                if still_exists { "남아 있고 " } else { "없고 " },
                if was_readonly {
                    if restored {
                        ", 읽기 전용 권한은 복원했어요"
                    } else {
                        ", 읽기 전용 권한 복원에 실패했어요"
                    }
                } else {
                    ""
                }
            ))
        }
    }
}

fn shred_files_impl(paths: Vec<String>) -> DeleteResult {
    let mut deleted = Vec::new();
    let mut failed = Vec::new();
    if paths.len() > 1000 {
        return DeleteResult {
            deleted,
            failed: vec![DeleteFailure {
                path: String::new(),
                error: "한 번에 파쇄할 수 있는 파일은 1000개까지예요.".into(),
                kind: "file".into(),
            }],
            scheduled: Vec::new(),
            backup_dir: None,
        };
    }
    for raw in &paths {
        // canonicalize 전에 링크인지 먼저 확인한다.
        let result = if is_symlink_path(Path::new(raw.trim())) {
            Err(validation_error("링크 파일은 파쇄하지 않아요."))
        } else {
            validate_fs_delete(raw).and_then(|p| shred_one_file(&p))
        };
        match result {
            Ok(()) => deleted.push(raw.clone()),
            Err(error) => failed.push(DeleteFailure {
                path: raw.clone(),
                error,
                kind: "file".into(),
            }),
        }
    }
    DeleteResult {
        deleted,
        failed,
        scheduled: Vec::new(),
        backup_dir: None,
    }
}

#[tauri::command]
async fn shred_files(paths: Vec<String>) -> Result<DeleteResult, String> {
    tauri::async_runtime::spawn_blocking(move || shred_files_impl(paths))
        .await
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// 도구: 프로그램 업데이트 확인 (winget)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct WingetUpgrade {
    name: String,
    id: String,
    current: String,
    available: String,
}

/// 콘솔 표시 너비 (한글/한자/전각은 2칸, 결합 문자는 0칸).
fn char_display_width(c: char) -> usize {
    let cp = c as u32;
    if cp == 0
        || (0x0300..=0x036F).contains(&cp)
        || (0x200B..=0x200F).contains(&cp)
        || cp == 0xFEFF
    {
        return 0;
    }
    if (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE30..=0xFE6F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || (0x20000..=0x3FFFD).contains(&cp)
    {
        return 2;
    }
    1
}

fn display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

/// 표시 너비 구간으로 문자열을 자른다 (winget 표 파싱용).
/// 한글 이름이 있어도 열 위치가 밀리지 않는다.
fn slice_display(s: &str, start: usize, end: Option<usize>) -> String {
    let mut out = String::new();
    let mut column = 0usize;
    for c in s.chars() {
        let width = char_display_width(c);
        let next = column + width;
        if next > start && end.map(|e| column < e).unwrap_or(true) {
            out.push(c);
        }
        column = next;
        if end.map(|e| column >= e).unwrap_or(false) {
            break;
        }
    }
    out.trim().to_string()
}

fn display_index_of(haystack: &str, needle: &str) -> Option<usize> {
    haystack
        .find(needle)
        .map(|byte_idx| display_width(&haystack[..byte_idx]))
}

/// winget 실행 파일 절대 경로 (WindowsApps 앱 실행 별칭).
/// System32에 없으므로 PATH 탐색에 의존하지 않고 이 경로만 쓴다.
#[cfg(windows)]
fn winget_exe() -> Result<PathBuf, String> {
    let local = env_path("LOCALAPPDATA").ok_or_else(|| {
        "winget을 찾지 못했어요. Microsoft Store에서 '앱 설치 관리자'를 설치하면 사용할 수 있어요."
            .to_string()
    })?;
    let path = local
        .join("Microsoft")
        .join("WindowsApps")
        .join("winget.exe");
    if path.is_file() {
        Ok(path)
    } else {
        Err(
            "winget을 찾지 못했어요. Microsoft Store에서 '앱 설치 관리자'를 설치하면 사용할 수 있어요."
                .into(),
        )
    }
}

#[cfg(windows)]
fn list_winget_upgrades_impl() -> Result<Vec<WingetUpgrade>, String> {
    let exe = winget_exe()?;
    let (ok, text) = run_hidden_path(
        &exe,
        &["upgrade", "--accept-source-agreements"],
        120,
    )
    .map_err(|e| format!("winget 실행 실패: {e}"))?;
    let lines: Vec<&str> = text.lines().collect();
    // 헤더 줄 찾기: Id 열과 버전 열이 있는 줄
    let header_pos = lines.iter().position(|line| {
        (display_index_of(line, "Id").is_some() || display_index_of(line, "ID").is_some())
            && (line.contains("Version") || line.contains("버전"))
    });
    let Some(header_pos) = header_pos else {
        // 0건 안내 문구일 때만 빈 목록이고, 그 외 실패는 오류로 구분한다.
        let lower = text.to_lowercase();
        let no_upgrades = lower.contains("no available upgrade")
            || lower.contains("no installed package found")
            || text.contains("사용 가능한 업그레이드가 없")
            || text.contains("업데이트가 있는 프로그램이 없")
            || text.contains("설치된 패키지를 찾을 수 없");
        if no_upgrades {
            return Ok(Vec::new());
        }
        if !ok {
            let detail: String = text.trim().chars().take(300).collect();
            return Err(if detail.is_empty() {
                "winget 업데이트 목록을 불러오지 못했어요.".into()
            } else {
                format!("winget 업데이트 목록을 불러오지 못했어요: {detail}")
            });
        }
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }
        return Err("winget 출력을 해석하지 못했어요.".into());
    };
    let header = lines[header_pos];
    let id_col = display_index_of(header, "Id")
        .or_else(|| display_index_of(header, "ID"))
        .unwrap_or(0);
    let version_col = display_index_of(header, "Version")
        .or_else(|| display_index_of(header, "버전"))
        .unwrap_or(0);
    let available_col = display_index_of(header, "Available")
        .or_else(|| display_index_of(header, "사용 가능"))
        .or_else(|| display_index_of(header, "사용가능"));
    let source_col = display_index_of(header, "Source")
        .or_else(|| display_index_of(header, "원본"));

    let mut out = Vec::new();
    for line in &lines[header_pos + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.chars().all(|c| c == '-') {
            continue;
        }
        // 표 아래 안내 문구(개수 등)는 건너뛴다: id 열이 비면 표가 끝난 것.
        let id = slice_display(line, id_col, Some(version_col));
        if id.is_empty()
            || id.contains(' ')
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        {
            continue;
        }
        let current = slice_display(line, version_col, available_col);
        let available = available_col
            .map(|col| slice_display(line, col, source_col))
            .unwrap_or_default();
        out.push(WingetUpgrade {
            name: slice_display(line, 0, Some(id_col)),
            id,
            current,
            available,
        });
    }
    Ok(out)
}

#[cfg(not(windows))]
fn list_winget_upgrades_impl() -> Result<Vec<WingetUpgrade>, String> {
    Err("업데이트 확인은 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn list_winget_upgrades() -> Result<Vec<WingetUpgrade>, String> {
    tauri::async_runtime::spawn_blocking(list_winget_upgrades_impl)
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(windows)]
fn upgrade_winget_package_impl(app: &AppHandle, id: &str) -> Result<String, String> {
    use std::io::Read;
    use tauri::Emitter;

    let id = id.trim();
    if id.is_empty()
        || id.starts_with('-')
        || id.chars().count() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
    {
        return Err("잘못된 패키지 id예요.".into());
    }
    // 현재 업그레이드 목록에 있는 id만 실행한다 (목록 조회 실패 시 중단).
    let upgrades = list_winget_upgrades_impl()?;
    let matched = upgrades
        .iter()
        .find(|u| u.id.eq_ignore_ascii_case(id))
        .ok_or_else(|| {
            "현재 업그레이드 목록에 없는 패키지라 실행하지 않았어요.".to_string()
        })?;
    let matched_id = matched.id.clone();
    let exe = winget_exe()?;
    // 출력을 받아 진행률(%)을 winget-progress 이벤트로 보내고, 실패 시
    // 마지막 출력 줄을 사유로 붙인다. 프론트가 이벤트를 듣지 않아도
    // 기존 완료/실패 반환 계약은 그대로다.
    let mut child = std::process::Command::new(&exe)
        .args([
            "upgrade",
            "--id",
            &matched_id,
            "--exact",
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("winget 실행 실패: {e}"))?;

    let tail: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut readers = Vec::new();
    for pipe in [
        child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>),
        child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let tail = std::sync::Arc::clone(&tail);
        let app = app.clone();
        let event_id = matched_id.clone();
        readers.push(std::thread::spawn(move || {
            let mut pipe = pipe;
            let mut buffer = [0u8; 4096];
            let mut pending = String::new();
            loop {
                match pipe.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        pending.push_str(&decode_console_output(&buffer[..n]));
                        // 진행 표시는 \r로 같은 줄을 덮어쓰므로 둘 다 나눈다.
                        let parts: Vec<String> = pending
                            .split(['\r', '\n'])
                            .map(|part| part.to_string())
                            .collect();
                        let (complete, rest) = parts.split_at(parts.len().saturating_sub(1));
                        for line in complete {
                            let line = line.trim().to_string();
                            if line.is_empty() {
                                continue;
                            }
                            let percent = line
                                .split('%')
                                .next()
                                .and_then(|before| {
                                    before
                                        .rsplit(|c: char| !c.is_ascii_digit())
                                        .next()
                                        .and_then(|digits| digits.parse::<u32>().ok())
                                })
                                .filter(|value| *value <= 100);
                            let _ = app.emit(
                                "winget-progress",
                                serde_json::json!({
                                    "id": event_id,
                                    "percent": percent,
                                    "line": line.chars().take(300).collect::<String>(),
                                }),
                            );
                            if let Ok(mut lines) = tail.lock() {
                                lines.push(line);
                                if lines.len() > 50 {
                                    let excess = lines.len() - 50;
                                    lines.drain(0..excess);
                                }
                            }
                        }
                        pending = rest.first().cloned().unwrap_or_default();
                        if pending.chars().count() > 4096 {
                            pending = pending.chars().rev().take(1024).collect::<String>()
                                .chars().rev().collect();
                        }
                    }
                }
            }
        }));
    }
    let tail_text = |tail: &std::sync::Arc<std::sync::Mutex<Vec<String>>>| -> String {
        tail.lock()
            .map(|lines| {
                lines
                    .iter()
                    .rev()
                    .find(|line| {
                        let lower = line.to_lowercase();
                        lower.contains("fail")
                            || lower.contains("error")
                            || line.contains("실패")
                            || line.contains("오류")
                    })
                    .or_else(|| lines.last())
                    .map(|line| line.chars().take(300).collect::<String>())
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    };

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(30 * 60);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    // winget과 그 자식 트리를 종료한다. 승격돼 분리된
                    // 설치 프로그램은 남을 수 있어 그 사실을 알린다.
                    kill_process_tree(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    for reader in readers {
                        let _ = reader.join();
                    }
                    let detail = tail_text(&tail);
                    return Err(format!(
                        "업데이트가 30분 안에 끝나지 않아 winget을 중단했어요. \
                         관리자 권한으로 분리 실행된 설치 프로그램이 남아 있을 수 있으니 \
                         작업 관리자에서 설치 프로그램이 끝난 뒤 다시 시도해주세요.{}",
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(" (마지막 출력: {detail})")
                        }
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Err(e) => return Err(format!("winget 상태 확인 실패: {e}")),
        }
    };
    for reader in readers {
        let _ = reader.join();
    }
    let detail = tail_text(&tail);
    match status.code() {
        Some(0) => Ok("업데이트가 끝났어요.".into()),
        Some(3010) | Some(1641) => {
            Ok("업데이트가 끝났어요. 재부팅이 필요해요.".into())
        }
        Some(code) => Err(if detail.is_empty() {
            format!("업데이트가 실패했어요. (종료 코드 {code})")
        } else {
            format!("업데이트가 실패했어요. (종료 코드 {code}) {detail}")
        }),
        None => Err(if detail.is_empty() {
            "업데이트 결과를 확인하지 못했어요.".into()
        } else {
            format!("업데이트 결과를 확인하지 못했어요. {detail}")
        }),
    }
}

#[cfg(not(windows))]
fn upgrade_winget_package_impl(_app: &AppHandle, _id: &str) -> Result<String, String> {
    Err("업데이트는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn upgrade_winget_package(
    app: AppHandle,
    id: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        upgrade_winget_package_impl(&app, &id)
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// 앱 시작
// ---------------------------------------------------------------------------

/// 패닉이 나면 앱 데이터 폴더에 panic.log를 남긴다 (release panic=abort에서도
/// 훅은 먼저 실행된다).
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;
        let Some(appdata) = env_path("APPDATA") else {
            return;
        };
        let dir = appdata.join(APP_DATA_DIR_NAME);
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".into());
        let message = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "unknown panic".into()
        };
        let log_path = dir.join("panic.log");
        // 1MB를 넘으면 이전 로그로 밀어내고 새로 시작한다.
        if std::fs::metadata(&log_path)
            .map(|m| m.len() > 1024 * 1024)
            .unwrap_or(false)
        {
            let old_path = dir.join("panic.log.old");
            let _ = std::fs::remove_file(&old_path);
            let _ = std::fs::rename(&log_path, &old_path);
        }
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            let message: String = message
                .chars()
                .filter(|c| !c.is_control() || *c == '\t')
                .take(2000)
                .collect();
            let _ = writeln!(
                file,
                "{} panic at {location}: {message}",
                now_secs()
            );
        }
    }));
}

/// 이름 있는 뮤텍스로 단일 인스턴스를 보장한다 (새 크레이트 없이 FFI).
/// 이미 실행 중이면 true. 뮤텍스 생성 자체가 실패하면 실행을 막지 않는다.
#[cfg(windows)]
fn another_instance_running() -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(
            mutex_attributes: *mut c_void,
            initial_owner: i32,
            name: *const u16,
        ) -> *mut c_void;
        fn GetLastError() -> u32;
    }
    const ERROR_ALREADY_EXISTS: u32 = 183;
    let name: Vec<u16> = format!("Local\\{APP_DATA_DIR_NAME}-single-instance")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
    if handle.is_null() {
        return false;
    }
    // 핸들을 닫지 않고 프로세스 수명 동안 유지한다.
    let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    static SINGLE_INSTANCE_HANDLE: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    SINGLE_INSTANCE_HANDLE.store(handle as usize, Ordering::SeqCst);
    already
}

/// 이미 실행 중인 창의 제목을 찾아 앞으로 가져온다 (최소화면 복원).
#[cfg(windows)]
fn bring_existing_window_to_front() {
    use std::ffi::c_void;
    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            enum_proc: Option<extern "system" fn(*mut c_void, isize) -> i32>,
            l_param: isize,
        ) -> i32;
        fn GetWindowTextW(
            hwnd: *mut c_void,
            string: *mut u16,
            max_count: i32,
        ) -> i32;
        fn IsWindowVisible(hwnd: *mut c_void) -> i32;
        fn ShowWindow(hwnd: *mut c_void, cmd_show: i32) -> i32;
        fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
    }
    extern "system" fn enum_proc(hwnd: *mut std::ffi::c_void, _l_param: isize) -> i32 {
        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let mut buffer = [0u16; 256];
            let len = GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32);
            if len <= 0 {
                return 1;
            }
            let title =
                String::from_utf16_lossy(&buffer[..len as usize]);
            if title.starts_with("도화가 CLEANER") {
                const SW_RESTORE: i32 = 9;
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
                return 0; // 찾았으면 중단
            }
            1
        }
    }
    unsafe {
        EnumWindows(Some(enum_proc), 0);
    }
}

#[cfg(not(windows))]
fn another_instance_running() -> bool {
    false
}

fn main() {
    install_panic_hook();
    // 관리자 권한 헬퍼 모드: Tauri 없이 삭제만 수행하고 종료한다.
    if let Some(code) = elevated_delete_main() {
        std::process::exit(code);
    }
    if another_instance_running() {
        #[cfg(windows)]
        bring_existing_window_to_front();
        return;
    }
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            app_version,
            list_programs,
            uninstall_program,
            scan_leftovers,
            cancel_scan_leftovers,
            delete_leftovers,
            create_restore_point,
            add_history,
            list_history,
            clear_history,
            check_update,
            download_and_install_update,
            open_url,
            open_folder,
            force_prepare,
            list_store_apps,
            remove_store_app,
            monitor_install,
            set_install_watch,
            list_monitors,
            delete_monitor,
            list_startup_items,
            set_startup_enabled,
            list_browser_extensions,
            delete_browser_extension,
            pick_files_for_shred,
            shred_files,
            list_winget_upgrades,
            upgrade_winget_package
        ])
        .setup(|app| {
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title(format!("도화가 CLEANER v{}", env!("CARGO_PKG_VERSION")))
                .inner_size(1180.0, 800.0)
                .min_inner_size(900.0, 600.0)
                .center()
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running 도화가 CLEANER");
}
