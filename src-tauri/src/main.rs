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

/// Windows 설치 루트(%SystemRoot%, 없으면 C:\Windows)를 반환한다.
#[allow(dead_code)]
fn windows_root() -> PathBuf {
    for var in ["SystemRoot", "windir"] {
        if let Some(value) = std::env::var_os(var) {
            if !value.is_empty() {
                return PathBuf::from(value);
            }
        }
    }
    PathBuf::from(r"C:\Windows")
}

/// 시스템 실행 파일의 절대 경로를 반환한다. PATH/현재 폴더 탐색에 의존하지 않는다.
/// - "powershell"/"powershell.exe" → System32\WindowsPowerShell\v1.0\powershell.exe
/// - "curl"/"curl.exe" → System32\curl.exe
/// - "explorer"/"explorer.exe" → %SystemRoot%\explorer.exe
/// - 그 외 이름 → System32\<파일명> (경로 구분자가 섞여 있으면 파일명만 취한다)
#[allow(dead_code)]
fn system32_exe(name: &str) -> PathBuf {
    let root = windows_root();
    let lower = name.trim().to_lowercase();
    match lower.as_str() {
        "powershell" | "powershell.exe" => root
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe"),
        "curl" | "curl.exe" => root.join("System32").join("curl.exe"),
        "explorer" | "explorer.exe" => root.join("explorer.exe"),
        _ => {
            let file_name = Path::new(name.trim())
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| name.trim().to_string());
            root.join("System32").join(file_name)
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

/// 명령을 실행하고 stdout/stderr를 각각 최대 4MB까지 수집한다(초과분은 버리되
/// 파이프는 계속 비워 자식이 막히지 않게 한다).
/// 반환: (성공 여부, 종료 코드, stdout, stderr). 출력은 UTF-8 lossy 변환.
/// `timeout_secs`가 0이면 타임아웃 없음, 그 외에는 초과 시 자식을 kill하고 Err.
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
        String::from_utf8_lossy(&bytes).to_string()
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

/// 같은 폴더에 난수 이름 임시 파일로 쓰고 sync한 뒤 rename으로 교체한다.
/// 부모 폴더가 없으면 만든다. Windows에서는 MoveFileExW(REPLACE_EXISTING)로
/// 기존 파일을 원자적으로 교체한다.
#[allow(dead_code)]
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| "저장할 파일 이름을 확인하지 못했어요.".to_string())?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&parent)
        .map_err(|e| format!("폴더 생성 실패 ({}): {e}", parent.display()))?;

    let tmp_path = parent.join(format!(".{file_name}.tmp-{}", random_token()));
    let write_result = (|| -> Result<(), String> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("임시 파일 생성 실패: {e}"))?;
        file.write_all(bytes)
            .map_err(|e| format!("파일 쓰기 실패: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("파일 동기화 실패: {e}"))?;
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
                random_token()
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
/// 중복 구분자와 끝 구분자 정리. `\\?\UNC\서버\공유`는 `\\서버\공유`가 된다.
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
    let is_unc = raw.starts_with(r"\\");
    let mut out = String::with_capacity(raw.len());
    let mut prev_backslash = false;
    for c in raw.chars() {
        if c == '\\' {
            if prev_backslash && !(is_unc && out.len() < 2) {
                continue;
            }
            prev_backslash = true;
        } else {
            prev_backslash = false;
        }
        out.push(c);
    }
    while out.len() > 1 && out.ends_with('\\') {
        out.pop();
    }
    out
}

/// child가 parent와 같거나 parent 아래인지 경계까지 검사한다.
/// 대소문자와 슬래시 방향은 무시한다. (`C:\App2`는 `C:\App` 아래가 아니다)
#[allow(dead_code)]
fn path_is_within(child: &Path, parent: &Path) -> bool {
    let child_norm = normalize_path_for_compare(child);
    let parent_norm = normalize_path_for_compare(parent);
    if child_norm.is_empty() || parent_norm.is_empty() {
        return false;
    }
    child_norm == parent_norm
        || child_norm
            .strip_prefix(&parent_norm)
            .map(|rest| rest.starts_with('\\'))
            .unwrap_or(false)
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

#[derive(Serialize)]
struct UninstallResult {
    success: bool,
    exit_code: Option<i32>,
    reboot_required: bool,
    /// 제거 프로그램 종료 후에도 Uninstall 키가 남아 있는지
    still_registered: bool,
    message: String,
}

/// 잔여 항목 검사 요청 (삭제한 프로그램 정보).
#[derive(Deserialize)]
struct LeftoverQuery {
    id: Option<String>,
    name: String,
    publisher: String,
    install_location: String,
}

#[derive(Serialize, Clone)]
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
}

#[derive(Serialize, Deserialize, Clone)]
struct DeleteItem {
    kind: String,
    path: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct DeleteFailure {
    path: String,
    error: String,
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

#[derive(Serialize)]
struct RestorePointResult {
    success: bool,
    message: String,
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
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut epoch =
        days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;

    // 시간대 오프셋(+09:00 등)이 있으면 UTC로 되돌린다. Z는 그대로.
    let rest = &s[19..];
    if let Some(pos) = rest.find(['+', '-']) {
        let offset = &rest[pos..];
        let sign: i64 = if offset.starts_with('+') { 1 } else { -1 };
        let digits: String = offset[1..].chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 4 {
            let oh: i64 = digits[0..2].parse().ok()?;
            let om: i64 = digits[2..4].parse().ok()?;
            epoch -= sign * (oh * 3600 + om * 60);
        }
    }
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
        let script = format!(
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; \
             (Invoke-WebRequest -UseBasicParsing -TimeoutSec 25 -Uri '{}' \
             -Headers @{{'User-Agent'='dohwa-cleaner';'Accept'='application/vnd.github+json'}}).Content",
            url.replace('\'', "''")
        );
        let mut cmd = std::process::Command::new(powershell_exe());
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
        let (success, _code, stdout, stderr) = run_command_timeout(&mut cmd, 30)
            .map_err(|e| format!("업데이트 확인 실패: {e}"))?;
        if !success {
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

fn fetch_update_info() -> Result<UpdateInfo, String> {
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
            name.ends_with("-setup.exe")
                && validate_single_path_component(name).is_ok()
                && validate_download_url(url).is_ok()
        })
    });
    let download_url = setup_asset
        .and_then(|a| a["browser_download_url"].as_str())
        .map(|u| u.to_string());
    let setup_file_name = setup_asset
        .and_then(|a| a["name"].as_str())
        .map(|n| n.to_string());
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
    // 버전이 같으므로 설치 파일이 올라온 시각과 내 빌드 시각을 비교한다.
    // 내 빌드의 자산은 빌드 시작 몇 분 뒤에 올라오므로 10분 여유를 둔다.
    let asset_epoch = setup_asset
        .and_then(|a| a["updated_at"].as_str())
        .or_else(|| json["published_at"].as_str())
        .and_then(parse_iso8601_epoch);
    let update_available = asset_epoch
        .map(|t| t > build_epoch() + 600)
        .unwrap_or(false);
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
    if file_name.ends_with("-setup.exe") {
        Ok(())
    } else {
        Err("업데이트 파일 주소를 확인하지 못했어요.".into())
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

/// 설치 완료 후 다시 실행할 exe 경로를 정한다.
/// 설치된 위치에서 실행 중이면 그 경로, 포터블 실행이면 기본 설치 경로를 쓴다.
#[cfg(windows)]
fn relaunch_target() -> Option<PathBuf> {
    if let Ok(current) = std::env::current_exe() {
        let name_ok = current
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase() == "dohwa-cleaner.exe")
            .unwrap_or(false);
        if name_ok {
            if let Some(parent) = current.parent() {
                let parent_lower = parent.to_string_lossy().to_lowercase();
                // NSIS 설치 폴더에는 uninstall.exe가 함께 있다.
                let installed_here = parent.join("uninstall.exe").is_file()
                    || parent_lower.contains(r"\appdata\local\")
                    || parent_lower.contains(r"\program files");
                if installed_here {
                    return Some(current);
                }
            }
        }
    }
    env_path("LOCALAPPDATA").map(|p| p.join("도화가 CLEANER").join("dohwa-cleaner.exe"))
}

/// curl(System32 절대 경로, https 강제)로 파일을 내려받는다.
#[cfg(windows)]
fn curl_download(url: &str, dest: &Path, max_time_secs: u64) -> Result<(), String> {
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
    Ok(())
}

/// 최신 설치 파일을 내려받아 SHA256SUMS.txt 해시와 대조한 뒤 무인 설치를
/// 시작하고 앱을 종료한다. 설치가 끝나면 헬퍼가 앱을 다시 실행한다.
/// 해시가 없거나 다르면 설치하지 않고 중단한다.
#[cfg(windows)]
fn download_and_install_update_impl(app: AppHandle) -> Result<(), String> {
    // 프론트 값을 믿지 않고 GitHub API에서 최신 릴리스를 다시 조회한다.
    let info = fetch_update_info()?;
    if !info.update_available {
        return Err("이미 최신 버전이에요.".into());
    }
    let url = info
        .download_url
        .ok_or("업데이트 설치 파일을 찾지 못했어요.")?;
    validate_download_url(&url)?;
    let sums_url = info
        .sha256sums_url
        .ok_or("업데이트 검증 파일(SHA256SUMS.txt)이 없어 설치를 중단했어요.")?;
    validate_sha256sums_url(&sums_url)?;
    let setup_file_name = info
        .setup_file_name
        .filter(|name| {
            name.ends_with("-setup.exe")
                && validate_single_path_component(name).is_ok()
        })
        .ok_or("업데이트 설치 파일 이름을 확인하지 못했어요.")?;

    // 난수 이름 임시 폴더를 신규 생성으로 강제한다(이미 있으면 실패).
    let dir = std::env::temp_dir().join(format!(
        "dohwa-cleaner-update-{}",
        random_token()
    ));
    std::fs::create_dir(&dir).map_err(|e| format!("임시 폴더 생성 실패: {e}"))?;
    let installer = dir.join(&setup_file_name);
    let sums_path = dir.join("SHA256SUMS.txt");

    let download_result = (|| -> Result<(), String> {
        curl_download(&sums_url, &sums_path, 60)?;
        curl_download(&url, &installer, 300)?;
        let size = std::fs::metadata(&installer).map(|m| m.len()).unwrap_or(0);
        if size < 100_000 {
            return Err("업데이트 파일이 올바르지 않아 설치를 중단했어요.".into());
        }
        // SHA256SUMS.txt에서 설치 파일명의 해시를 찾아 실제 해시와 대조한다.
        let sums_text = std::fs::read_to_string(&sums_path)
            .map_err(|e| format!("업데이트 검증 파일을 읽지 못했어요: {e}"))?;
        let expected = sums_text.lines().find_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = parts.next()?;
            let name = parts.next()?.trim_start_matches('*');
            let base_name = name.rsplit(['/', '\\']).next().unwrap_or(name);
            if base_name == setup_file_name
                && hash.len() == 64
                && hash.chars().all(|c| c.is_ascii_hexdigit())
            {
                Some(hash.to_lowercase())
            } else {
                None
            }
        });
        let expected = expected.ok_or(
            "업데이트 검증 파일에 설치 파일 해시가 없어 설치를 중단했어요.",
        )?;
        let installer_bytes = std::fs::read(&installer)
            .map_err(|e| format!("업데이트 파일을 읽지 못했어요: {e}"))?;
        if sha256_hex(&installer_bytes) != expected {
            return Err(
                "업데이트 파일 해시가 일치하지 않아 설치를 중단했어요.".into(),
            );
        }
        Ok(())
    })();
    if let Err(e) = download_result {
        // 검증되지 않은 설치 파일이 남지 않게 임시 폴더를 지운다.
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }

    // 앱이 종료된 뒤 무인 설치(/S)를 실행하고, 종료 코드가 0/3010일 때만
    // 앱을 다시 켜는 헬퍼를 띄운다. 실패하면 로그 파일을 남기고, 로그 경로를
    // 임시 폴더의 고정 파일에 기록한다(메시지 박스/토스트 없음).
    let quote = |p: &Path| p.to_string_lossy().replace('\'', "''");
    let log_path = dir.join("update-failure.log");
    let log_pointer = std::env::temp_dir().join("dohwa-cleaner-update-last-failure.txt");
    let relaunch = relaunch_target()
        .map(|target| {
            format!(
                "if (Test-Path -LiteralPath '{}') {{ Start-Process -FilePath '{}' }}",
                quote(&target),
                quote(&target)
            )
        })
        .unwrap_or_default();
    let script = format!(
        "$logPath = '{log}'; $pointerPath = '{pointer}'; \
         try {{ \
           Start-Sleep -Milliseconds 800; \
           $p = Start-Process -FilePath '{installer}' -ArgumentList '/S' -Wait -PassThru; \
           $p.WaitForExit(); \
           if ($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010) {{ {relaunch} }} \
           else {{ \
             \"$(Get-Date -Format o) update install failed, exit code: $($p.ExitCode), installer: {installer}\" | Out-File -LiteralPath $logPath -Encoding utf8; \
             $logPath | Out-File -LiteralPath $pointerPath -Encoding utf8 \
           }} \
         }} catch {{ \
           \"$(Get-Date -Format o) update install error: $_\" | Out-File -LiteralPath $logPath -Encoding utf8; \
           $logPath | Out-File -LiteralPath $pointerPath -Encoding utf8 \
         }}",
        log = quote(&log_path),
        pointer = quote(&log_pointer),
        installer = quote(&installer),
        relaunch = relaunch,
    );
    let script_path = dir.join("update-helper.ps1");
    atomic_write(&script_path, script.as_bytes())
        .map_err(|e| format!("업데이트 준비 실패: {e}"))?;
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new(powershell_exe())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-File",
            ])
            .arg(&script_path)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
    }
        .map_err(|e| format!("업데이트 설치 시작 실패: {e}"))?;

    // 설치 프로그램이 파일을 덮어쓸 수 있게 앱을 종료한다.
    app.exit(0);
    Ok(())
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
/// cmd /C start를 쓰지 않고 ShellExecuteW로 직접 연다. URL은 허용 문자만 통과한다
/// (&, ^, %, | 같은 메타문자와 공백/제어문자는 거부).
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    let allowed = url.starts_with(RELEASE_PAGE_PREFIX)
        && !url.contains("/../")
        && !url.ends_with("/..")
        && url.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, ':' | '/' | '.' | '_' | '-' | '~' | '?' | '=' | '#' | '+')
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

/// 백업 폴더 등을 탐색기로 연다. UNC/장치 경로는 거부하고, canonicalize 후
/// 허용 루트(사용자 프로필, Program Files, ProgramData, 앱 데이터, TEMP)
/// 아래 폴더만 연다. 탐색기는 절대 경로로 실행한다.
#[tauri::command]
fn open_folder(path: String) -> Result<(), String> {
    let raw = PathBuf::from(path.trim());
    if raw.as_os_str().is_empty() || is_unc_path(&raw) || is_device_path(&raw) {
        return Err("허용되지 않은 폴더 경로예요.".into());
    }
    let canonical = std::fs::canonicalize(&raw)
        .map_err(|_| "폴더를 찾지 못했어요.".to_string())?;
    // canonicalize 결과의 \\?\UNC\... / \\.\... 도 거부한다.
    if is_unc_path(&canonical) {
        return Err("허용되지 않은 폴더 경로예요.".into());
    }
    // \\?\C:\... verbatim 접두사는 떼고 비교/실행한다.
    let canonical_text = canonical.to_string_lossy().to_string();
    let target = if let Some(rest) = canonical_text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        canonical
    };
    if !target.is_dir() {
        return Err("폴더를 찾지 못했어요.".into());
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    for var in [
        "USERPROFILE",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
    ] {
        if let Some(value) = std::env::var_os(var) {
            if !value.is_empty() {
                roots.push(PathBuf::from(value));
            }
        }
    }
    roots.push(std::env::temp_dir());
    let allowed = roots.iter().any(|root| {
        // 루트도 canonicalize해 심볼릭 링크/짧은 이름 차이를 없앤다.
        let root_canonical = std::fs::canonicalize(root)
            .map(|p| {
                let text = p.to_string_lossy().to_string();
                match text.strip_prefix(r"\\?\") {
                    Some(rest) => PathBuf::from(rest),
                    None => p,
                }
            })
            .unwrap_or_else(|_| root.clone());
        path_is_within(&target, &root_canonical)
    });
    if !allowed {
        return Err("허용되지 않은 폴더 경로예요.".into());
    }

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
fn parse_program_id(id: &str) -> Result<(&str, &str), String> {
    let (hive, path) = id
        .split_once('|')
        .ok_or_else(|| "잘못된 프로그램 식별자예요.".to_string())?;
    let lower = path.to_lowercase();
    for (root_hive, root) in UNINSTALL_ROOTS {
        if hive != root_hive {
            continue;
        }
        let prefix = format!("{}\\", root.to_lowercase());
        if let Some(rest) = lower.strip_prefix(&prefix) {
            if !rest.is_empty() && !rest.contains('\\') {
                return Ok((hive, path));
            }
        }
    }
    Err("허용되지 않은 프로그램 식별자예요.".into())
}

fn format_install_date(raw: &str) -> String {
    let s = raw.trim();
    if s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()) {
        format!("{}-{}-{}", &s[0..4], &s[4..6], &s[6..8])
    } else {
        s.to_string()
    }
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

#[cfg(windows)]
fn read_uninstall_root(hive_name: &str, root_path: &str) -> Vec<Program> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let hive = if hive_name == "HKLM" {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else {
        RegKey::predef(HKEY_CURRENT_USER)
    };
    let Ok(root) = hive.open_subkey(root_path) else {
        return Vec::new();
    };
    let mut programs = Vec::new();
    for sub_name in root.enum_keys().filter_map(|r| r.ok()) {
        let Ok(key) = root.open_subkey(&sub_name) else {
            continue;
        };
        let get_str = |name: &str| -> String {
            key.get_value::<String, _>(name).unwrap_or_default()
        };
        let get_u32 = |name: &str| -> Option<u32> {
            key.get_value::<u32, _>(name).ok().or_else(|| {
                key.get_value::<String, _>(name)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
            })
        };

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
            size_kb: get_u32("EstimatedSize").map(|v| v as u64),
            install_location: get_str("InstallLocation").trim().to_string(),
            icon_path: clean_icon_path(&display_icon),
            icon: None,
            display_icon,
            uninstall_string: uninstall_string.clone(),
            system: get_u32("SystemComponent") == Some(1),
            uninstallable: get_u32("NoRemove") != Some(1),
            has_quiet_uninstall: !get_str("QuietUninstallString").trim().is_empty(),
            is_msi: is_msiexec_command(&uninstall_string),
        });
    }
    programs
}

#[cfg(windows)]
fn list_programs_impl() -> Result<Vec<Program>, String> {
    // 레지스트리 4개 경로(HKLM/HKCU x 64/32비트)를 병렬로 읽는다.
    let per_root: Vec<Vec<Program>> = std::thread::scope(|scope| {
        let handles: Vec<_> = UNINSTALL_ROOTS
            .iter()
            .map(|(hive, root)| scope.spawn(move || read_uninstall_root(hive, root)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });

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
            let dedupe_key = format!(
                "{}|{}|{}|{}|{}",
                id_root,
                program.name.to_lowercase(),
                program.publisher.to_lowercase(),
                program.version.to_lowercase(),
                program.system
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
#[cfg(windows)]
fn icon_candidates(program: &Program) -> Vec<(String, i32)> {
    let mut candidates: Vec<(String, i32)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |path: String, index: i32, candidates: &mut Vec<(String, i32)>| {
        // UNC/장치/네트워크 드라이브 경로는 네트워크 접근을 유발하므로 건너뛴다.
        let candidate_path = Path::new(&path);
        if is_unc_path(candidate_path)
            || is_device_path(candidate_path)
            || path_is_remote_drive(candidate_path)
        {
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
    if is_unc_path(&dir) || is_device_path(&dir) || path_is_remote_drive(&dir) {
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
    let mut best: Option<(i32, String)> = None;
    let mut scanned = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir, 0)];
    while let Some((current, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            scanned += 1;
            if scanned > 400 {
                break;
            }
            let path = entry.path();
            if path.is_dir() {
                if depth == 0 {
                    stack.push((path, depth + 1));
                }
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
            // 제거/설치/업데이트용 실행 파일 아이콘은 프로그램 아이콘이 아니다.
            if ["unins", "uninstall", "setup", "install", "update", "crash"]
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
            } else if !publisher_norm.is_empty() && stem_norm == publisher_norm {
                40
            } else {
                10
            };
            if is_generic_name(&stem) {
                score -= 5;
            }
            if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                best = Some((score, path.to_string_lossy().to_string()));
            }
        }
    }
    best.map(|(_, path)| path)
}

/// 프로그램 하나의 아이콘 data URL을 구한다. 같은 파일은 캐시를 재사용한다.
#[cfg(windows)]
fn program_icon(
    program: &Program,
    cache: &mut HashMap<String, Option<String>>,
) -> Option<String> {
    for (path, index) in icon_candidates(program) {
        let candidate_path = Path::new(&path);
        if is_unc_path(candidate_path)
            || is_device_path(candidate_path)
            || path_is_remote_drive(candidate_path)
        {
            continue;
        }
        let key = format!("{}|{}", path.to_lowercase(), index);
        let icon = cache
            .entry(key)
            .or_insert_with(|| win_icon::extract_icon_data_url(&path, index))
            .clone();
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
    let chunk = programs.len().div_ceil(8).max(1);
    std::thread::scope(|scope| {
        for part in programs.chunks_mut(chunk) {
            scope.spawn(move || {
                let mut cache: HashMap<String, Option<String>> = HashMap::new();
                for program in part.iter_mut() {
                    program.icon = program_icon(program, &mut cache);
                }
            });
        }
    });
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
        let png = encode_png_rgba(width, height, &rgba);
        Some(format!("data:image/png;base64,{}", base64_encode(&png)))
    }
}

/// %ProgramFiles% 같은 환경 변수를 펼친다.
fn expand_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let var = &after[..end];
                match std::env::var(var) {
                    Ok(val) => out.push_str(&val),
                    Err(_) => {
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

    // 따옴표 없는 형태는 먼저 %VAR%를 펼쳐 실제 경로로 경계를 찾는다.
    // 인자 안 따옴표는 split_args가 그대로 존중한다.
    let expanded = expand_env(s);
    let positions = find_exe_positions(&expanded);
    let boundary_ok = |end: usize| -> bool {
        expanded[end..]
            .chars()
            .next()
            .map(|c| c.is_whitespace() || c == '/' || c == '-')
            .unwrap_or(true)
    };
    // 1) 실제로 존재하는 exe 파일을 경계로 우선한다.
    for &pos in &positions {
        let end = pos + 4;
        if !boundary_ok(end) {
            continue;
        }
        let candidate = expanded[..end].trim();
        if Path::new(candidate).is_file() {
            return (candidate.to_string(), split_args(&expanded[end..]));
        }
    }
    // 2) 존재하는 파일이 없으면(삭제됨, MsiExec.exe 같은 PATH 이름 등)
    //    경계가 맞는 첫 .exe에서 나눈다.
    for &pos in &positions {
        let end = pos + 4;
        if boundary_ok(end) {
            return (
                expanded[..end].trim().to_string(),
                split_args(&expanded[end..]),
            );
        }
    }
    match expanded.split_once(char::is_whitespace) {
        Some((exe, rest)) => (exe.to_string(), split_args(rest)),
        None => (expanded, Vec::new()),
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
        .file_name()
        .map(|n| n.to_string_lossy().eq_ignore_ascii_case("msiexec.exe"))
        .unwrap_or(false)
}

/// MSI 삭제 명령이면 제품 코드 GUID를 반환한다. msiexec.exe이면서
/// `/X{GUID}`/`/X {GUID}`/`/uninstall {GUID}` 형태일 때만 MSI 삭제로 판정한다.
/// `/package`, `/f`, `/I` 등은 MSI 삭제로 구성하지 않는다(일반 실행).
#[allow(dead_code)]
fn msi_uninstall_guid(exe: &str, args: &[String]) -> Option<String> {
    let exe_name_ok = Path::new(exe)
        .file_name()
        .map(|n| n.to_string_lossy().eq_ignore_ascii_case("msiexec.exe"))
        .unwrap_or(false);
    if !exe_name_ok {
        return None;
    }
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let lower = arg.to_lowercase();
        for prefix in ["/x", "/uninstall"] {
            if lower == prefix {
                if let Some(next) = args.get(i + 1) {
                    if is_product_code_guid(next) {
                        return Some(next.clone());
                    }
                }
            } else if let Some(rest) = lower.strip_prefix(prefix) {
                // 원본에서 GUID 부분만 잘라 대소문자를 보존한다.
                if rest.starts_with('{') {
                    let guid = &arg[prefix.len()..];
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

/// 삭제 명령 실행 실패 구분. 조용한 삭제 폴백은 실행 자체 실패(Spawn)일 때만
/// 하고, 종료 코드 실패나 타임아웃에서는 일반 삭제를 다시 실행하지 않는다.
#[cfg(windows)]
enum UninstallRunError {
    /// spawn 자체가 실패 (파일 없음, 740 승격 시작 실패 등)
    Spawn(String),
    /// 30분 타임아웃으로 중단
    Timeout(String),
}

#[cfg(windows)]
impl UninstallRunError {
    fn message(&self) -> &str {
        match self {
            UninstallRunError::Spawn(message) => message,
            UninstallRunError::Timeout(message) => message,
        }
    }
}

/// 자식 프로세스가 끝날 때까지 기다린다. 타임아웃이면 직접 자식만 kill한다
/// (손자 프로세스는 남을 수 있다).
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
#[cfg(windows)]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| c == ' ' || c == '\t' || c == '"')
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

/// 삭제 명령 하나를 실행하고 종료 코드를 돌려준다.
/// - MSI 삭제(/X{GUID}, /uninstall {GUID})만 `/X{GUID}`(+조용하면
///   `/quiet /norestart`)로 구성한다. /package, /f, /I 등은 일반 실행.
/// - 관리자 권한이 필요해 실행 자체가 막히면(740) 권한 상승으로 한 번 더 시도한다.
/// - 창이 보여야 하므로 CREATE_NO_WINDOW를 쓰지 않는다. 30분 타임아웃 적용.
#[cfg(windows)]
fn run_uninstall_command(
    command: &str,
    quiet: bool,
) -> Result<Option<i32>, UninstallRunError> {
    const UNINSTALL_TIMEOUT_SECS: u64 = 30 * 60;
    let (exe, args) = parse_command(command);
    // 경로 없는 시스템 실행 파일은 System32 절대 경로로 바꿔 PATH 탐색을 피한다.
    let exe_path = if !exe.contains('\\') && !exe.contains('/') {
        let lower = exe.to_lowercase();
        if matches!(
            lower.as_str(),
            "msiexec.exe" | "rundll32.exe" | "regsvr32.exe"
        ) {
            system32_exe(&lower).to_string_lossy().to_string()
        } else {
            exe.clone()
        }
    } else {
        exe.clone()
    };
    let args: Vec<String> = match msi_uninstall_guid(&exe, &args) {
        Some(guid) => {
            let mut normalized = vec![format!("/X{guid}")];
            if quiet {
                normalized.push("/quiet".to_string());
            }
            normalized.push("/norestart".to_string());
            normalized
        }
        None => args,
    };

    match std::process::Command::new(&exe_path).args(&args).spawn() {
        Ok(mut child) => wait_child_timeout(&mut child, UNINSTALL_TIMEOUT_SECS),
        Err(e) if e.raw_os_error() == Some(740) => {
            // 관리자 권한 필요: 권한 상승(UAC)으로 다시 실행한다.
            // 인자는 Windows 규칙으로 인용해 하나의 문자열로 넘기고,
            // PowerShell 문자열은 작은따옴표 이스케이프로 안전하게 감싼다.
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let esc = |v: &str| v.replace('\'', "''");
            let arg_string = args
                .iter()
                .map(|a| quote_windows_arg(a))
                .collect::<Vec<_>>()
                .join(" ");
            let script = if arg_string.is_empty() {
                format!(
                    "try {{ $p = Start-Process -FilePath '{}' -Verb RunAs -Wait -PassThru; \
                     $p.WaitForExit(); exit $p.ExitCode }} catch {{ exit 1223 }}",
                    esc(&exe_path)
                )
            } else {
                format!(
                    "try {{ $p = Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs -Wait -PassThru; \
                     $p.WaitForExit(); exit $p.ExitCode }} catch {{ exit 1223 }}",
                    esc(&exe_path),
                    esc(&arg_string)
                )
            };
            let mut child = std::process::Command::new(powershell_exe())
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| {
                    UninstallRunError::Spawn(format!("삭제 프로그램 실행 실패: {e}"))
                })?;
            wait_child_timeout(&mut child, UNINSTALL_TIMEOUT_SECS)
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
    let get_u32 = |name: &str| -> Option<u32> {
        key.get_value::<u32, _>(name).ok().or_else(|| {
            key.get_value::<String, _>(name)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
        })
    };
    // 시스템 구성요소이거나 제거 불가로 표시된 항목은 삭제하지 않는다.
    if get_u32("SystemComponent") == Some(1) {
        return Err("Windows 시스템 구성요소라 삭제할 수 없어요.".into());
    }
    if get_u32("NoRemove") == Some(1) {
        return Err("제거할 수 없는 프로그램으로 표시돼 있어요.".into());
    }
    let uninstall_string: String = key
        .get_value::<String, _>("UninstallString")
        .unwrap_or_default();
    let quiet_string: String = key
        .get_value::<String, _>("QuietUninstallString")
        .unwrap_or_default();
    drop(key);

    let mut note = String::new();
    let use_quiet = quiet && !quiet_string.trim().is_empty();
    let command = if use_quiet {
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

    let exit_code = match run_uninstall_command(&command, quiet) {
        Ok(code) => code,
        Err(UninstallRunError::Spawn(message)) => {
            // 조용한 삭제 명령 자체가 실행되지 않을 때만 일반 삭제로 다시 시도한다.
            // 종료 코드 실패/타임아웃에서는 재실행하지 않는다.
            if use_quiet
                && !uninstall_string.trim().is_empty()
                && uninstall_string.trim() != command
            {
                note = "조용한 삭제가 안 돼서 일반 삭제로 다시 실행했어요. ".to_string();
                run_uninstall_command(uninstall_string.trim(), false)
                    .map_err(|e| e.message().to_string())?
            } else {
                return Err(message);
            }
        }
        Err(UninstallRunError::Timeout(message)) => return Err(message),
    };

    // 자식 프로세스로 위임하는 제거 프로그램은 종료 직후에도 키가 남아 있을 수
    // 있어, 성공 종료 시 짧게 기다리며 키가 사라지는지 재확인한다.
    let mut still_registered = hive.open_subkey(path).is_ok();
    if still_registered && matches!(exit_code, Some(0) | Some(3010) | Some(1641)) {
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            still_registered = hive.open_subkey(path).is_ok();
            if !still_registered {
                break;
            }
        }
    }

    let (success, reboot_required, message) = match exit_code {
        Some(0) => (true, false, "삭제가 끝났어요.".to_string()),
        Some(3010) | Some(1641) => (
            true,
            true,
            "삭제가 끝났어요. 재부팅이 필요해요.".to_string(),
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
    let message = if success && still_registered {
        format!("{message} 다만 레지스트리 항목이 아직 남아 있어요.")
    } else {
        message
    };

    Ok(UninstallResult {
        success,
        exit_code,
        reboot_required,
        still_registered,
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

/// 비교용으로 소문자화하고 영문/숫자/한글만 남긴다.
fn normalize(s: &str) -> String {
    // '+'/'#'는 이름 구분자로 유지한다 (Notepad++ != Notepad, C# != C).
    s.chars()
        .filter(|c| c.is_alphanumeric() || *c == '+' || *c == '#')
        .flat_map(|c| c.to_lowercase())
        .collect()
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

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from).filter(|p| !p.as_os_str().is_empty())
}

/// 폴더 크기를 KB로 잰다. 항목이 너무 많으면 중간에 멈추고 None을 반환한다.
fn dir_size_kb(path: &Path) -> Option<u64> {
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
                return None;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total += meta.len();
            }
        }
    }
    Some(total / 1024)
}

fn leftover_size_kb(path: &Path) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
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

fn push_leftover(list: &mut Vec<Leftover>, seen: &mut HashSet<String>, item: Leftover) {
    let key = format!("{}|{}", item.kind, item.path.to_lowercase());
    if seen.insert(key.clone()) {
        list.push(item);
        return;
    }
    // 병합 시 같은 항목은 높은 신뢰도 쪽을 유지한다.
    if let Some(existing) = list
        .iter_mut()
        .find(|i| format!("{}|{}", i.kind, i.path.to_lowercase()) == key)
    {
        if confidence_rank(&item.confidence) > confidence_rank(&existing.confidence) {
            *existing = item;
        }
    }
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

/// 설치 위치 문자열을 검증해 설치 폴더로 쓸 수 있을 때만 돌려준다.
/// 공유 부모/루트/UNC/장치 경로는 설치 폴더로 취급하지 않는다.
fn sanitized_install_location(raw: &str) -> Option<PathBuf> {
    let cleaned = raw.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }
    let path = PathBuf::from(expand_env(cleaned));
    if is_unc_path(&path) || is_device_path(&path) {
        return None;
    }
    // 드라이브 루트(C:\\)나 상대 경로는 설치 폴더가 아니다.
    let norm = normalize_path_for_compare(&path);
    if norm.len() <= 3 || !norm.contains('\\') {
        return None;
    }
    // C:\App 처럼 한 단계 폴더는 허용하되, 공유 부모 자체는 거부한다.
    for shared in shared_parent_paths() {
        if normalize_path_for_compare(&shared) == norm {
            return None;
        }
    }
    Some(path)
}

fn install_dir(query: &LeftoverQuery) -> Option<PathBuf> {
    sanitized_install_location(&query.install_location)
}

/// 명령 문자열에서 실제 실행 파일 경로만 뽑아 설치 폴더 안인지 본다.
/// 인자에 설치 경로가 언급만 된 경우는 매칭하지 않는다.
/// rundll32/regsvr32처럼 호스트가 DLL을 여는 경우에만 첫 경로 인자를 본다.
fn command_exe_in_install(data: &str, install: &Path) -> bool {
    let cleaned = data.trim().trim_start_matches(r"\??\");
    if cleaned.is_empty() {
        return false;
    }
    let (exe, args) = parse_command(cleaned);
    let exe_path = PathBuf::from(expand_env(exe.trim().trim_matches('"')));
    if path_is_within(&exe_path, install) {
        return true;
    }
    let exe_name = exe_path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if matches!(exe_name.as_str(), "rundll32.exe" | "regsvr32.exe") {
        for arg in &args {
            // "C:\App\file.dll,EntryPoint" 형태에서 DLL 경로만 취한다.
            let candidate = arg.split(',').next().unwrap_or(arg).trim().trim_matches('"');
            if candidate.contains('\\') || candidate.contains('/') {
                let p = PathBuf::from(expand_env(candidate));
                if path_is_within(&p, install) {
                    return true;
                }
            }
        }
    }
    false
}

/// 경로 값(명령이 아닌 파일/폴더 경로)이 설치 폴더 안인지 경계 검사로 본다.
fn data_path_in_install(data: &str, install: &Path) -> bool {
    let cleaned = data.trim().trim_matches('"').trim().trim_start_matches(r"\??\");
    if cleaned.is_empty() {
        return false;
    }
    // "C:\App\app.exe,0" 아이콘 인덱스 꼬리 제거
    let without_index = match cleaned.rsplit_once(',') {
        Some((head, tail)) if tail.trim().parse::<i32>().is_ok() => head.trim(),
        _ => cleaned,
    };
    let path = PathBuf::from(expand_env(without_index));
    if path_is_within(&path, install) {
        return true;
    }
    // 공백 포함 명령 형태면 실행 파일만 본다.
    if without_index.contains(char::is_whitespace) {
        return command_exe_in_install(without_index, install);
    }
    false
}


/// 후보 이름 안에 프로그램명이 구분자 경계로 들어 있는지 본다.
/// "Photocraft.Document"는 매칭, "AccountsControl"은 매칭 아님.
/// 여러 단어 이름은 연속 단어열이 이어 붙어 전체 이름과 같을 때도 매칭한다
/// (예: "MSI Afterburner Service" 안의 "MSI Afterburner").
/// 3자 이름(OBS)은 토큰 정확 일치일 때만 매칭한다.
fn name_boundary_match(candidate: &str, norm: &str) -> bool {
    if alnum_count(norm) < 3 {
        return false;
    }
    if normalize(candidate) == norm {
        return true;
    }
    let tokens = name_tokens_raw(candidate);
    if tokens.iter().any(|token| token == norm) {
        return true;
    }
    // 연속 토큰을 이어 붙인 값이 전체 이름과 같은지 (다단어 이름)
    for start in 0..tokens.len() {
        let mut joined = String::new();
        for token in &tokens[start..] {
            joined.push_str(token);
            if joined.len() > norm.len() {
                break;
            }
            if joined == norm {
                return true;
            }
        }
    }
    false
}

/// 프로그램 이름만으로 본 신뢰도. 게시자만 일치하는 경우는 포함하지 않는다
/// (게시자 폴더/키 자체를 후보로 올리지 않기 위함).
fn name_match_confidence(
    candidate: &str,
    name_norm: &str,
    name_generic: bool,
) -> Option<&'static str> {
    let cand = normalize(candidate);
    if cand.is_empty() || name_generic || name_norm.is_empty() {
        return None;
    }
    if cand == name_norm {
        return Some("medium");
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

/// 토큰 매칭 신뢰도: 단일 토큰 일치는 low, 2토큰 이상이거나
/// 토큰+추가 근거(게시자 부모/설치 경로 등)가 있을 때만 medium.
fn token_match_confidence(
    candidate: &str,
    tokens: &[String],
    extra_evidence: bool,
) -> Option<&'static str> {
    match name_token_match_count(candidate, tokens) {
        0 => None,
        1 if !extra_evidence => Some("low"),
        _ => Some("medium"),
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
    (!publisher_norm.is_empty() && normalize(candidate) == publisher_norm)
        || name_token_match(candidate, pub_tokens)
}

/// 설치 폴더 + AppData/ProgramData 폴더 검사.
fn scan_folders(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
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

    // 1) 설치 폴더가 남아 있는지 (공유 부모/루트는 설치 폴더로 취급하지 않음)
    if let Some(path) = install_dir(query) {
        if path.is_dir() {
            let folder_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let folder_norm = normalize(&folder_name);
            let mut confidence = if folder_norm == name_norm && !name_norm.is_empty() {
                "high"
            } else if folder_norm == publisher_norm && !publisher_norm.is_empty() {
                // 게시자 폴더 자체일 수 있어 다른 제품과 공유될 수 있다.
                "low"
            } else {
                "medium"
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
                if name_generic { "low" } else { "high" },
                format!("{base_label}에 프로그램 이름과 같은 폴더가 있어요"),
            ));
        }
        if publisher_ok && name_ok {
            candidates.push((
                base.join(publisher_component).join(name_component),
                if name_generic || publisher_generic {
                    "low"
                } else {
                    "high"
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
                if entry_norm == name_norm && !name_norm.is_empty() {
                    push_leftover(
                        &mut out,
                        &mut seen,
                        Leftover {
                            kind: "folder".into(),
                            label: entry_name,
                            size_kb: leftover_size_kb(&entry.path()),
                            path: entry.path().to_string_lossy().to_string(),
                            confidence: if name_generic { "low" } else { "medium" }.into(),
                            reason: format!("{base_label} 폴더 이름이 일치해요"),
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
                                name_match_confidence(&child_name, &name_norm, name_generic),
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

/// .lnk 파일 안에서 대상 경로 후보를 뽑아 설치 폴더 안인지 본다.
/// LinkInfo/문자열 데이터에 UTF-16LE 또는 ANSI로 들어 있는 절대 경로를
/// 경계 검사(path_is_within)로 확인한다. 부분 문자열 포함만으로는 인정하지 않는다.
fn shortcut_target_in_install(lnk_path: &Path, install: &Path) -> bool {
    let Ok(bytes) = std::fs::read(lnk_path) else {
        return false;
    };
    let bytes = &bytes[..bytes.len().min(512 * 1024)];
    // UTF-16LE 문자열들과 ANSI 문자열들을 모은다.
    let mut texts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let unit = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if unit == 0 {
            if cur.chars().count() >= 4 {
                texts.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        } else if let Some(c) = char::from_u32(unit as u32) {
            if !c.is_control() {
                cur.push(c);
            }
        }
        i += 2;
    }
    if cur.chars().count() >= 4 {
        texts.push(cur);
    }
    let ansi: String = bytes
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '\n'
            }
        })
        .collect();
    texts.extend(ansi.lines().filter(|l| l.len() >= 4).map(|l| l.to_string()));

    for text in &texts {
        // "X:\..." 형태의 절대 경로 시작 위치를 찾는다.
        let chars: Vec<(usize, char)> = text.char_indices().collect();
        for (idx, (byte_pos, c)) in chars.iter().enumerate() {
            if !c.is_ascii_alphabetic() {
                continue;
            }
            let rest = &text[*byte_pos..];
            let mut it = rest.chars();
            let _ = it.next();
            if it.next() != Some(':') {
                continue;
            }
            let after_colon = &rest[2..];
            if !after_colon.starts_with('\\') && !after_colon.starts_with('/') {
                continue;
            }
            // 앞 글자가 경로의 일부면 중간에서 자른 것이므로 건너뛴다.
            if idx > 0 {
                let prev = chars[idx - 1].1;
                if prev.is_alphanumeric() || prev == '\\' || prev == '/' {
                    continue;
                }
            }
            let candidate: String = rest
                .chars()
                .take_while(|c| !c.is_control() && *c != '"' && *c != '<' && *c != '>' && *c != '|')
                .collect();
            // 뒤에 붙은 인자/설명을 잘라내기 위해 경로 조각 단위로 줄여가며 본다.
            let mut trimmed = candidate.trim().to_string();
            loop {
                let path = PathBuf::from(expand_env(&trimmed));
                if path_is_within(&path, install) {
                    return true;
                }
                match trimmed.rfind(['\\', '/']) {
                    Some(pos) if pos > 2 => trimmed.truncate(pos),
                    _ => break,
                }
            }
        }
    }
    false
}

/// 바탕화면/시작 메뉴 바로가기 검사 (깊이 제한 재귀).
/// 토큰만 일치하는 바로가기는 대상 경로가 설치 폴더일 때만 올린다.
fn scan_shortcuts(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let name_norm = normalize(&query.name);
    if name_norm.is_empty() {
        return out;
    }
    let name_generic = is_generic_name(&query.name);
    let install = install_dir(query);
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
                if !exact_name && !boundary && token_conf.is_none() {
                    // 이름이 전혀 안 맞아도 대상이 설치 폴더면 후보로 올린다.
                    let target_match = install
                        .as_ref()
                        .map(|dir| shortcut_target_in_install(&path, dir))
                        .unwrap_or(false);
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
                        },
                    );
                    continue;
                }
                // 토큰/경계만 일치하면 대상 경로가 설치 폴더일 때만 올린다.
                // 전체 이름 정확 일치는 대상을 못 읽어도 medium으로 올린다.
                let target_match = install
                    .as_ref()
                    .map(|dir| shortcut_target_in_install(&path, dir))
                    .unwrap_or(false);
                let confidence = if target_match {
                    "high"
                } else if exact_name {
                    "medium"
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
                    },
                );
            }
        }
    }
    out
}

/// 남은 Uninstall 키, Software 레지스트리 키, 시작 프로그램(Run) 검사.
#[cfg(windows)]
fn scan_registry(query: &LeftoverQuery) -> Vec<Leftover> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let name = query.name.trim();
    let publisher = query.publisher.trim();
    let name_generic = is_generic_name(name);
    let publisher_generic = is_generic_name(publisher);
    let name_norm = normalize(name);
    let publisher_norm = normalize(publisher);
    let name_tokens = significant_name_tokens(name);
    let install = install_dir(query);
    // 이름/게시자를 레지스트리 키 조각으로 쓸 때는 단일 조각만 허용한다.
    let name_ok = validate_single_path_component(name).is_ok();
    let publisher_ok = validate_single_path_component(publisher).is_ok();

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
                if name_generic { "low" } else { "medium" },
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
                let data: String = key
                    .get_value::<String, _>(&value_name)
                    .unwrap_or_default();
                let exe_in_install = install
                    .as_ref()
                    .map(|dir| command_exe_in_install(&data, dir))
                    .unwrap_or(false);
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


/// 레지스트리 심층 검사: SOFTWARE 1~2단계 이름 매칭, Classes/CLSID,
/// App Paths, SharedDLLs, Shell Extensions, ContextMenuHandlers, MuiCache.
#[cfg(windows)]
fn scan_registry_deep(query: &LeftoverQuery) -> Vec<Leftover> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let name_generic = is_generic_name(&query.name);
    let publisher_generic = is_generic_name(&query.publisher);
    let name_norm = normalize(&query.name);
    let publisher_norm = normalize(&query.publisher);
    // 경로 포함 매칭은 부분 문자열이 아니라 경계 검사로 한다.
    // 명령 값은 실행 파일 경로만, 경로 값은 그 경로 자체만 본다.
    let install = install_dir(query);
    let command_match = |data: &str| {
        install
            .as_ref()
            .map(|dir| command_exe_in_install(data, dir))
            .unwrap_or(false)
    };
    let path_match = |data: &str| {
        install
            .as_ref()
            .map(|dir| data_path_in_install(data, dir))
            .unwrap_or(false)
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
                        });
                        continue; // 1단계가 통째로 지워지면 2단계는 중복
                    }
                }
                // 2단계 (게시자 폴더 아래 프로그램 키 포함)
                if let Ok(first_key) = hive.open_subkey(format!(r"{prefix}\{first}")) {
                    for second in first_key.enum_keys().filter_map(|r| r.ok()) {
                        // 게시자 폴더 아래면 토큰+게시자 근거로 medium 가능.
                        let second_conf = higher_confidence(
                            name_match_confidence(&second, &name_norm, name_generic),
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
                                        name_match_confidence(&third, &name_norm, name_generic),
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
                // 데이터 경로가 설치 폴더일 때만 high, 게시자 이름만이면 low.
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
                        for server in ["InprocServer32", "LocalServer32"] {
                            if let Ok(server_key) = hive.open_subkey(format!(
                                r"SOFTWARE\Classes\CLSID\{}\{server}",
                                value_name.trim()
                            )) {
                                let server_data: String =
                                    server_key.get_value::<String, _>("").unwrap_or_default();
                                if command_match(&server_data) {
                                    conf = Some("high");
                                    break;
                                }
                            }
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
                            for server in ["InprocServer32", "LocalServer32"] {
                                if let Ok(key) = hive.open_subkey(format!(
                                    r"SOFTWARE\Classes\CLSID\{clsid}\{server}"
                                )) {
                                    let data: String =
                                        key.get_value::<String, _>("").unwrap_or_default();
                                    if command_match(&data) {
                                        conf = Some("high");
                                        break;
                                    }
                                }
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
                });
            }
            if progids.is_empty() {
                continue;
            }
            for sub in &subs {
                if !sub.starts_with('.') {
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
                    if only_ours {
                        // 이 확장자 연결이 프로그램 전용일 때만 키 전체를 지운다.
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "registry".into(),
                            label: sub.clone(),
                            size_kb: None,
                            path: format!(r"{hive_name}|{prefix}\{sub}"),
                            confidence: conf.into(),
                            reason: "확장자 연결이 삭제한 프로그램만 가리켜요".into(),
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
                        });
                    }
                }
            }
            if !publisher_guids.is_empty() {
                if let Ok(root) = hive
                    .open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels")
                {
                    for channel in root.enum_keys().filter_map(|r| r.ok()) {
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
    let mut seen = HashSet::new();
    let Some(install) = install_dir(query) else {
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
    let mut seen = HashSet::new();
    let name_generic = is_generic_name(&query.name);
    let name_norm = normalize(&query.name);
    let publisher_norm = normalize(&query.publisher);
    let pub_tokens = publisher_tokens(&query.publisher);
    let install = install_dir(query);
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
        let category_start = out.len();
        let Ok(entries) = std::fs::read_dir(base) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            if out.len() - category_start >= 200 {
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
                                name_match_confidence(&child_name, &name_norm, name_generic),
                                name_match_confidence(&child_stem, &name_norm, name_generic),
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
                    && !name_generic
                    && (normalize(&entry_name) == name_norm || normalize(&stem) == name_norm)
                {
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
    let prefetch = windows_root().join("Prefetch");
    if let Ok(entries) = std::fs::read_dir(&prefetch) {
        let category_start = out.len();
        for entry in entries.filter_map(|e| e.ok()) {
            if out.len() - category_start >= 200 {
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
            let conf = if name_match {
                Some("medium")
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
                let target_match = install
                    .as_ref()
                    .map(|dir| shortcut_target_in_install(&path, dir))
                    .unwrap_or(false);
                let exact_name = !name_generic && normalize(&stem) == name_norm;
                if target_match || exact_name {
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "shortcut".into(),
                        label: stem,
                        size_kb: leftover_size_kb(&path),
                        path: path.to_string_lossy().to_string(),
                        confidence: if target_match { "medium" } else { "low" }.into(),
                        reason: "최근 항목 바로가기가 남아 있어요".into(),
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
                let conf = higher_confidence(
                    name_match_confidence(&entry_name, &name_norm, name_generic),
                    token_match_confidence(&entry_name, &name_tokens, false),
                );
                // 경계 일치(low)는 Installer 캐시 특성상 medium으로 본다.
                let conf = match conf {
                    Some("low") if name_boundary_match(&entry_name, &name_norm) => {
                        Some("medium")
                    }
                    other => other,
                };
                if let Some(conf) = conf {
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "folder".into(),
                        label: entry_name,
                        size_kb: leftover_size_kb(&path),
                        path: path.to_string_lossy().to_string(),
                        confidence: conf.into(),
                        reason: "Windows Installer 폴더에 이름이 일치하는 항목이 있어요".into(),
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
                            name_match_confidence(&entry_name, &name_norm, name_generic),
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
                        // 전체 이름 경계 일치는 AppData 안에서는 medium으로 본다.
                        let conf = if conf == "low"
                            && name_boundary_match(&entry_name, &name_norm)
                        {
                            "medium"
                        } else {
                            conf
                        };
                        let is_dir = path.is_dir() && !is_symlink;
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: if is_dir { "folder" } else { "file" }.into(),
                            label: entry_name,
                            size_kb: leftover_size_kb(&path),
                            path: path.to_string_lossy().to_string(),
                            confidence: conf.into(),
                            reason: "AppData 하위에 프로그램 이름이 포함된 항목이 있어요".into(),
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
            }
        }
    }
    if sanitized_install_location(&query.install_location).is_none() {
        query.install_location = String::new();
    }
    query
}

#[cfg(windows)]
fn scan_leftovers_impl(
    query: LeftoverQuery,
    monitors: Vec<MonitorRecord>,
) -> Result<Vec<Leftover>, String> {
    let query = revalidate_leftover_query(query);
    // 폴더/바로가기/레지스트리/서비스/작업/방화벽/심층 검사를 병렬로 돌린다.
    let (folders, shortcuts, registry, services, tasks, firewall, reg_deep, fs_deep, envpath, drivers) =
        std::thread::scope(|scope| {
            let q = &query;
            let h1 = scope.spawn(move || scan_folders(q));
            let h2 = scope.spawn(move || scan_shortcuts(q));
            let h3 = scope.spawn(move || scan_registry(q));
            let h4 = scope.spawn(move || scan_services(q));
            let h5 = scope.spawn(move || scan_tasks(q));
            let h6 = scope.spawn(move || scan_firewall(q));
            let h7 = scope.spawn(move || scan_registry_deep(q));
            let h8 = scope.spawn(move || scan_filesystem_deep(q));
            let h9 = scope.spawn(move || scan_env_path(q));
            let h10 = scope.spawn(move || scan_drivers(q));
            (
                h1.join().unwrap_or_default(),
                h2.join().unwrap_or_default(),
                h3.join().unwrap_or_default(),
                h4.join().unwrap_or_default(),
                h5.join().unwrap_or_default(),
                h6.join().unwrap_or_default(),
                h7.join().unwrap_or_default(),
                h8.join().unwrap_or_default(),
                h9.join().unwrap_or_default(),
                h10.join().unwrap_or_default(),
            )
        });

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    // 설치 모니터링 기록을 먼저 넣어 확실한 항목으로 표시한다.
    for item in monitor_leftovers(&query, &monitors)
        .into_iter()
        .chain(folders)
        .chain(shortcuts)
        .chain(registry)
        .chain(services)
        .chain(tasks)
        .chain(firewall)
        .chain(reg_deep)
        .chain(fs_deep)
        .chain(envpath)
        .chain(drivers)
    {
        push_leftover(&mut out, &mut seen, item);
    }
    // 상위 폴더가 목록에 있으면 그 아래 하위 항목은 중복이라 제거하되,
    // 부모 신뢰도가 자식 이상일 때만 제거한다 (확실한 자식을 낮은 부모에
    // 묻히게 하지 않기 위함). 병합 시 같은 항목은 push_leftover가
    // 높은 신뢰도를 유지한다.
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
    let mut cmd = std::process::Command::new(powershell_exe());
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    let (ok, _code, stdout, stderr) = run_command_timeout(&mut cmd, timeout_secs)?;
    Ok((ok, stdout, stderr))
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
        c == '"' || c == '\'' || c.is_control() || (!allow_backslash && (c == '\\' || c == '/'))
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
    // Windows 폴더 아래는 전부 거부 (Prefetch .pf, Installer {GUID} 캐시만 예외)
    if components.first().map(|c| c.as_str()) == Some("windows") {
        let is_prefetch = components.len() == 3
            && components[1] == "prefetch"
            && components[2].ends_with(".pf");
        let is_msi_cache = components.len() >= 3
            && components[1] == "installer"
            && is_guid_segment(&components[2]);
        if !is_prefetch && !is_msi_cache {
            return Err(validation_error(
                "Windows 폴더 안의 항목은 삭제할 수 없어요.",
            ));
        }
        return Ok(());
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
    for var in [
        "SystemRoot",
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
    if !path.is_absolute() {
        return Err(validation_error("절대 경로만 삭제할 수 있어요."));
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
    if !raw.is_absolute() {
        return Err(validation_error("절대 경로만 삭제할 수 있어요."));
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
    if hive != "HKLM" && hive != "HKCU" {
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
                return Ok(());
            }
            _ => {}
        }
    }
    Err(validation_error("보호된 레지스트리 키는 삭제할 수 없어요."))
}

/// 레지스트리 "값" 삭제가 허용되는 키인지 전체 경로 허용 목록으로 검증한다.
fn validate_registry_value_delete(hive: &str, key_path: &str) -> Result<(), String> {
    if hive != "HKLM" && hive != "HKCU" {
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

/// .reg 백업 파일이 실제로 유효한지 확인한다 (크기 > 0, 헤더 확인).
fn verify_reg_backup_file(backup_file: &Path) -> bool {
    let Ok(bytes) = std::fs::read(backup_file) else {
        return false;
    };
    if bytes.is_empty() {
        return false;
    }
    let text = if bytes.starts_with(&[0xFF, 0xFE]) {
        // UTF-16LE BOM
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&bytes).to_string()
    };
    let head = text.trim_start_matches('\u{feff}').trim_start();
    head.starts_with("Windows Registry Editor Version") || head.starts_with("REGEDIT4")
}

#[cfg(windows)]
fn export_registry_key(hive: &str, path: &str, backup_file: &Path) -> Result<(), String> {
    let key_name = format!("{hive}\\{path}");
    let backup_text = backup_file.to_string_lossy().to_string();
    let run_export = |extra: Option<&str>| -> Result<bool, String> {
        // 이전 시도의 불완전한 파일이 성공으로 오인되지 않게 지운다.
        let _ = std::fs::remove_file(backup_file);
        let mut args: Vec<&str> = vec!["export", &key_name, &backup_text, "/y"];
        if let Some(flag) = extra {
            args.push(flag);
        }
        let (ok, _stdout, _stderr) = run_system_command("reg.exe", &args, 60)?;
        Ok(ok && verify_reg_backup_file(backup_file))
    };
    if run_export(None)? {
        return Ok(());
    }
    // WOW6432Node 등 32비트 뷰 키는 /reg:32로 한 번 더 시도한다.
    if run_export(Some("/reg:32"))? {
        return Ok(());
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

#[cfg(windows)]
fn reg_hive_key(hive_name: &str) -> winreg::RegKey {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    if hive_name == "HKLM" {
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
    if target_is_shared || path_components_lower(&target_path).len() < 2 {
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
    };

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
                    std::fs::remove_dir_all(&path)
                        .map_err(|e| format!("폴더 삭제 실패: {e}"))
                })
            } else {
                std::fs::remove_file(&path).map_err(|e| format!("파일 삭제 실패: {e}"))
            };
            match result {
                Ok(()) => Ok(item.path.clone()),
                // 삭제 도중 상위 폴더와 함께 사라졌으면 완료로 본다.
                Err(_) if is_missing(&path) => Ok(item.path.clone()),
                Err(e) => Err(fail(e)),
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
            let _guard = REG_VALUE_DELETE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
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
            // 같은 PATH 키를 병렬로 고치지 않게 직렬화한다.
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
                winreg::enums::RegType::REG_EXPAND_SZ | winreg::enums::RegType::REG_SZ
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
            let new_value = kept.join(";");
            drop(key);
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(backup_file_name(
                    index,
                    "envpath",
                    hive_name,
                    "reg",
                ));
                export_registry_key(hive_name, key_path, &backup_file).map_err(fail)?;
            }
            // 원래 값 타입(REG_EXPAND_SZ/REG_SZ)을 유지해 쓴다.
            let write_key = reg_hive_key(hive_name)
                .open_subkey_with_flags(key_path, winreg::enums::KEY_SET_VALUE)
                .map_err(|e| fail(format!("환경 변수 키 열기 실패: {e}")))?;
            let new_raw = winreg::RegValue {
                bytes: reg_string_to_bytes(&new_value),
                vtype: raw_value.vtype,
            };
            write_key
                .set_raw_value("Path", &new_raw)
                .map_err(|e| {
                    fail(format!(
                        "PATH 수정 실패(관리자 권한이 필요할 수 있어요): {e}"
                    ))
                })?;
            Ok(item.path.clone())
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
                .unwrap_or_default();
            drop(service_key);
            for raw in [&image_raw, &service_dll] {
                let cleaned = raw.trim().trim_start_matches(r"\??\");
                if cleaned.is_empty() {
                    continue;
                }
                let (exe, _args) = parse_command(cleaned);
                let exe_path = PathBuf::from(expand_env(exe.trim().trim_matches('"')));
                if path_is_within(&exe_path, &windows_root()) {
                    return Err(fail(validation_error(
                        "Windows 폴더를 가리키는 서비스는 삭제할 수 없어요.",
                    )));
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
            if !commands.is_empty() {
                let all_system_commands = commands.iter().all(|command| {
                    let expanded = expand_env(command.trim().trim_matches('"'));
                    path_is_within(Path::new(&expanded), &windows_root())
                });
                let args_reference_outside = arguments.iter().any(|arg| {
                    let expanded = expand_env(arg);
                    expanded.contains(":\\")
                        && !path_is_within(
                            Path::new(expanded.trim().trim_matches('"')),
                            &windows_root(),
                        )
                });
                if all_system_commands && !args_reference_outside {
                    return Err(fail(validation_error(
                        "Windows 폴더만 실행하는 작업은 삭제할 수 없어요.",
                    )));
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
                    .map(|text| text.contains("<Task"))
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
            if programs.is_empty()
                || programs.iter().all(|program| {
                    let lower = program.to_lowercase();
                    lower == "any" || lower == "모두" || lower.is_empty()
                })
            {
                return Err(fail(validation_error(
                    "특정 프로그램을 가리키지 않는 방화벽 규칙은 삭제할 수 없어요.",
                )));
            }
            if programs.iter().all(|program| {
                let expanded = expand_env(program.trim().trim_matches('"'));
                path_is_within(Path::new(&expanded), &windows_root())
            }) {
                return Err(fail(validation_error(
                    "Windows 프로그램을 가리키는 방화벽 규칙은 삭제할 수 없어요.",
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
                let backed_up = std::fs::metadata(&backup_file)
                    .map(|meta| meta.len() > 0)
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
            let mut provider: Option<String> = None;
            let mut fields: Vec<String> = Vec::new();
            let mut check_block = |fields: &[String], provider: &mut Option<String>| {
                if fields.len() >= 3 && fields[0].eq_ignore_ascii_case(&name) {
                    *provider = Some(fields[2].clone());
                }
            };
            for line in enum_text.lines() {
                let line = line.trim();
                if line.is_empty() {
                    check_block(&fields, &mut provider);
                    fields.clear();
                    continue;
                }
                if let Some((_, value)) = line.split_once(':') {
                    fields.push(value.trim().to_string());
                }
            }
            check_block(&fields, &mut provider);
            let Some(provider) = provider else {
                return Ok(item.path.clone()); // 이미 없음
            };
            if normalize(&provider) == "microsoft"
                || name_boundary_match(&provider, "microsoft")
            {
                return Err(fail(validation_error(
                    "Microsoft 공급 드라이버는 삭제할 수 없어요.",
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
                let has_inf = std::fs::read_dir(&export_dir)
                    .map(|entries| {
                        entries.filter_map(|e| e.ok()).any(|entry| {
                            entry
                                .path()
                                .extension()
                                .map(|ext| ext.to_string_lossy().eq_ignore_ascii_case("inf"))
                                .unwrap_or(false)
                        })
                    })
                    .unwrap_or(false);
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
/// 폴더 항목은 그 폴더 아래, 파일 항목은 그 실행 파일 자체만 대상이다.
/// 파일이 들어 있는 부모 폴더 전체를 대상으로 넓히지 않는다.
fn kill_targets_for_items(items: &[DeleteItem]) -> KillTargets {
    let mut targets = KillTargets::default();
    for item in items {
        let path = PathBuf::from(item.path.trim().trim_matches('"'));
        if is_unc_path(&path) || is_device_path(&path) || !path.is_absolute() {
            continue;
        }
        match item.kind.as_str() {
            "folder" => {
                if !is_shared_kill_folder(&path)
                    && !targets
                        .folders
                        .iter()
                        .any(|f| normalize_path_for_compare(f)
                            == normalize_path_for_compare(&path))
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
                    && !path_is_within(&path, &windows_root())
                    && !targets
                        .exact_files
                        .iter()
                        .any(|f| normalize_path_for_compare(f)
                            == normalize_path_for_compare(&path))
                {
                    targets.exact_files.push(path);
                }
            }
            _ => {}
        }
    }
    targets.folders.truncate(20);
    targets.exact_files.truncate(50);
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
        .map(|file| file.to_string_lossy().to_string())
        .collect();
    if prefixes.is_empty() && exacts.is_empty() {
        return 0;
    }
    let quote_list = |values: &[String]| -> String {
        values
            .iter()
            .map(|value| format!("'{}'", delete_ps_escape(value)))
            .collect::<Vec<_>>()
            .join(",")
    };
    let script = format!(
        "$n = 0; $prefixes = @({prefix_list}); $exacts = @({exact_list}); \
         Get-Process | ForEach-Object {{ $proc = $_; \
         if ($proc.Id -eq {self_pid} -or $proc.Id -le 4 -or -not $proc.Path) {{ return }}; \
         if ($proc.Path.StartsWith(($env:SystemRoot + '\\'), [System.StringComparison]::OrdinalIgnoreCase)) {{ return }}; \
         $matched = $false; \
         foreach ($exact in $exacts) {{ if ($proc.Path.Equals($exact, [System.StringComparison]::OrdinalIgnoreCase)) {{ $matched = $true; break }} }}; \
         if (-not $matched) {{ foreach ($pre in $prefixes) {{ if ($proc.Path.StartsWith($pre, [System.StringComparison]::OrdinalIgnoreCase)) {{ $matched = $true; break }} }} }}; \
         if (-not $matched) {{ return }}; \
         try {{ $again = Get-Process -Id $proc.Id -ErrorAction Stop; \
         if (-not $again.Path -or -not $again.Path.Equals($proc.Path, [System.StringComparison]::OrdinalIgnoreCase)) {{ return }}; \
         try {{ if ($again.StartTime -ne $proc.StartTime) {{ return }} }} catch {{}}; \
         Stop-Process -Id $again.Id -Force -ErrorAction Stop; $n++ }} catch {{}} }}; \
         Write-Output $n",
        prefix_list = quote_list(&prefixes),
        exact_list = quote_list(&exacts),
        self_pid = std::process::id()
    );
    let killed = match run_powershell_timeout(&script, 30) {
        Ok((_, stdout, _)) => stdout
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
        let found = remaining.iter().position(|slot| {
            slot.as_ref()
                .map(|failure| failure.path.eq_ignore_ascii_case(&item.path))
                .unwrap_or(false)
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
    kill_processes_for_targets(&kill_targets_for_items(items));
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
        return (deleted, kept_failed);
    }
    kill_processes_for_targets(&kill_targets_for_items(&retry_items));
    let (retry_deleted, retry_failed) =
        delete_items_parallel(&retry_items, use_trash, backup_dir);
    deleted.extend(retry_deleted);
    kept_failed.extend(retry_failed);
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
        let total = entries.len();
        let mut scheduled_count = 0usize;
        let mut schedule_errors: Vec<String> = Vec::new();
        for entry in &entries {
            match schedule_one(entry) {
                Ok(()) => scheduled_count += 1,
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
                scheduled.push(format!(
                    "{} (부분 예약 {scheduled_count}/{total}개)",
                    failure.path
                ));
            }
            let mut reasons: Vec<String> = Vec::new();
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
    let request_name = request_file
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let result_name = result_file
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let request_token = elevated_file_token(&request_name, "elevated-request-");
    let result_token = elevated_file_token(&result_name, "elevated-result-");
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

    let exe = std::env::current_exe()
        .map_err(|e| format!("실행 파일 경로를 찾지 못했어요: {e}"))?;
    let script = format!(
        "try {{ $p = Start-Process -FilePath '{}' -ArgumentList '--elevated-delete','{}','{}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode }} catch {{ exit 1223 }}",
        delete_ps_escape(&exe.to_string_lossy()),
        delete_ps_escape(&request_file.to_string_lossy()),
        delete_ps_escape(&result_file.to_string_lossy())
    );
    // UAC 승인 대기 시간을 넉넉히 준다.
    let run = run_powershell_timeout(&script, 900);
    let result = match run {
        Ok((true, _, _)) => {
            let meta = std::fs::symlink_metadata(&result_file)
                .map_err(|e| format!("관리자 삭제 결과를 읽지 못했어요: {e}"))?;
            if meta.file_type().is_symlink() || meta.len() > 4 * 1024 * 1024 {
                Err("관리자 삭제 결과 파일을 확인할 수 없어요.".into())
            } else {
                let text = std::fs::read_to_string(&result_file)
                    .map_err(|e| format!("관리자 삭제 결과를 읽지 못했어요: {e}"))?;
                serde_json::from_str::<DeleteResult>(&text)
                    .map_err(|e| format!("관리자 삭제 결과 해석 실패: {e}"))
            }
        }
        Ok((false, _, _)) => Err("관리자 권한 승인이 거부됐거나 실행에 실패했어요.".into()),
        Err(e) => Err(e),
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
    if args.len() < 2 || args[1] != "--elevated-delete" {
        return None;
    }
    if args.len() != 4 {
        return Some(1);
    }
    let request_file = PathBuf::from(&args[2]);
    let result_file = PathBuf::from(&args[3]);
    let code = (|| -> Result<(), String> {
        let app_data = validate_elevated_paths(&request_file, &result_file)?;
        let meta = std::fs::metadata(&request_file)
            .map_err(|e| format!("요청 확인 실패: {e}"))?;
        if meta.len() > 4 * 1024 * 1024 {
            return Err("관리자 삭제 요청이 너무 커요.".into());
        }
        let text = std::fs::read_to_string(&request_file)
            .map_err(|e| format!("요청 읽기 실패: {e}"))?;
        let request: ElevatedRequest =
            serde_json::from_str(&text).map_err(|e| format!("요청 해석 실패: {e}"))?;
        if request.items.len() > 2000
            || request.items.iter().any(|item| {
                item.path.chars().count() > 4096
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

#[cfg(windows)]
fn delete_leftovers_impl(
    app: AppHandle,
    items: Vec<DeleteItem>,
    use_trash: bool,
    registry_backup: bool,
) -> Result<DeleteResult, String> {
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

    Ok(DeleteResult {
        deleted,
        failed: final_failed,
        scheduled,
        backup_dir: backup_dir.map(|p| p.to_string_lossy().to_string()),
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

fn create_restore_point_impl(description: &str) -> RestorePointResult {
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
                RestorePointResult {
                    success: true,
                    message: "복원 지점을 만들었어요.".into(),
                }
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
                let hint = if stdout.contains("RESTORE_POINT_SKIPPED")
                    || lower.contains("1440")
                    || lower.contains("already")
                {
                    "최근에 만든 복원 지점이 있어 건너뛰었을 수 있어요."
                } else if lower.contains("administrator")
                    || lower.contains("관리자")
                    || lower.contains("access is denied")
                    || lower.contains("액세스가 거부")
                {
                    "관리자 권한이 필요할 수 있어요."
                } else {
                    "시스템 보호가 꺼져 있거나 권한이 부족할 수 있어요."
                };
                RestorePointResult {
                    success: false,
                    message: if detail.is_empty() {
                        format!("복원 지점을 만들지 못했어요. {hint}")
                    } else {
                        format!("복원 지점을 만들지 못했어요. {hint} ({detail})")
                    },
                }
            }
            Err(e) => RestorePointResult {
                success: false,
                message: format!("복원 지점 생성 실행 실패: {e}"),
            },
        }
    }
    #[cfg(not(windows))]
    {
        let _ = description;
        RestorePointResult {
            success: false,
            message: "복원 지점은 Windows에서만 만들 수 있어요.".into(),
        }
    }
}

#[tauri::command]
async fn create_restore_point(description: String) -> RestorePointResult {
    tauri::async_runtime::spawn_blocking(move || create_restore_point_impl(&description))
        .await
        .unwrap_or(RestorePointResult {
            success: false,
            message: "복원 지점 생성이 중단됐어요.".into(),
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
        Ok(Some(entries)) => Ok(entries),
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
        entries.push(HistoryEntry {
            timestamp: now_secs(),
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
    let current_ids: Vec<String> = programs.iter().map(|p| p.id.to_lowercase()).collect();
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
                .filter(|id| id.chars().count() <= 1024)
                .collect(),
            // 첫 실행: 현재 목록을 기준점으로만 저장하고 기록하지 않는다.
            Ok(None) => return seed(&current_ids),
            // 손상: 격리됐으므로 현재 목록으로 재시드만 하고,
            // 전량을 새 설치로 기록하지 않는다.
            Err(_) => return seed(&current_ids),
        };

    let new_programs: Vec<&Program> = programs
        .iter()
        .filter(|p| !p.system && !known.contains(&p.id.to_lowercase()))
        .collect();
    if !new_programs.is_empty() {
        let mut entries = read_history(app)?;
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
            entries.push(HistoryEntry {
                timestamp: now_secs(),
                action: "install".into(),
                target: p.name.clone(),
                result: "성공".into(),
                detail: detail_parts.join(" · "),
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
    let mut args: Vec<&str> = vec!["-NoProfile", "-NonInteractive"];
    if sta {
        args.push("-STA");
    }
    args.push("-Command");
    args.push(script);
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
        c == '"' || c == '\'' || c.is_control() || (!allow_backslash && (c == '\\' || c == '/'))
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

/// 명령 문자열에서 실행 파일 경로만 뽑아 설치 폴더 아래인지 본다.
/// 인자 안에 설치 경로가 언급된 경우는 매칭하지 않는다.
fn command_exe_within_install(command: &str, install: &str) -> bool {
    let install = install.trim().trim_matches('"');
    if install.chars().count() < 6 {
        return false;
    }
    let (exe, _) = parse_command(command.trim());
    let exe = expand_env(exe.trim().trim_matches('"'));
    if exe.is_empty() {
        return false;
    }
    path_is_within(Path::new(&exe), Path::new(install))
}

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

/// 설치 폴더를 가리키거나 이름이 일치하는 Windows 서비스 검사.
#[cfg(windows)]
fn scan_services(query: &LeftoverQuery) -> Vec<Leftover> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let install = expand_env(query.install_location.trim().trim_matches('"'));
    let name_norm = normalize(&query.name);
    let name_generic = is_generic_name(&query.name);

    let hive = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(root) = hive.open_subkey(r"SYSTEM\CurrentControlSet\Services") else {
        return out;
    };
    for service_name in root.enum_keys().filter_map(|r| r.ok()) {
        if service_name.contains('"') {
            continue;
        }
        let Ok(key) = root.open_subkey(&service_name) else {
            continue;
        };
        let image_raw: String = key.get_value::<String, _>("ImagePath").unwrap_or_default();
        if image_raw.trim().is_empty() {
            continue;
        }
        let display_name: String = key
            .get_value::<String, _>("DisplayName")
            .unwrap_or_default();
        if display_name.contains('"') {
            continue;
        }
        let image_clean = image_raw.trim().trim_start_matches(r"\??\");
        let (exe, _) = parse_command(image_clean);
        let exe_expanded = expand_env(exe.trim().trim_matches('"'));
        let exe_lower = exe_expanded.to_lowercase();

        let path_match = command_exe_within_install(image_clean, &install);
        let name_match = !name_generic
            && (name_boundary_match(&display_name, &name_norm)
                || name_boundary_match(&service_name, &name_norm)
                || consecutive_significant_token_match(&display_name, &query.name)
                || consecutive_significant_token_match(&service_name, &query.name));
        if !path_match && !name_match {
            continue;
        }
        if !path_match && exe_lower.contains(r"\windows\") {
            continue;
        }
        push_leftover(
            &mut out,
            &mut seen,
            Leftover {
                kind: "service".into(),
                label: if display_name.trim().is_empty() {
                    service_name.clone()
                } else {
                    display_name.trim().to_string()
                },
                size_kb: None,
                path: service_name,
                confidence: if path_match { "high" } else { "medium" }.into(),
                reason: if path_match {
                    "설치 폴더를 가리키는 Windows 서비스가 남아 있어요".into()
                } else {
                    "이름이 일치하는 Windows 서비스가 남아 있어요".into()
                },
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
#[cfg(windows)]
fn scan_tasks(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let install = expand_env(query.install_location.trim().trim_matches('"'));
    let name_norm = normalize(&query.name);
    let name_generic = is_generic_name(&query.name);

    let Ok((_, text)) = run_hidden("schtasks.exe", &["/query", "/fo", "CSV", "/v"]) else {
        return out;
    };
    let mut lines = text.lines();
    let Some(header_line) = lines.next() else {
        return out;
    };
    let headers = parse_csv_line(header_line);
    let find_col = |names: &[&str]| -> Option<usize> {
        headers
            .iter()
            .position(|h| names.iter().any(|n| h.trim().eq_ignore_ascii_case(n)))
    };
    let Some(name_col) = find_col(&["TaskName", "작업 이름"]) else {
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
        // 실행할 작업 문자열 전체가 아니라 실행 파일 경로만 대조한다.
        // 인자에 설치 경로가 언급된 것만으로는 high로 올리지 않는다.
        let run_command = run_col
            .and_then(|c| fields.get(c))
            .cloned()
            .unwrap_or_default();
        let path_match = command_exe_within_install(&run_command, &install);
        let name_match = !name_generic && name_boundary_match(&task_name, &name_norm);
        if !path_match && !name_match {
            continue;
        }
        // Microsoft 기본 작업은 설치 폴더를 가리킬 때만 포함한다.
        if !path_match && task_name.to_lowercase().starts_with(r"\microsoft\") {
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
                confidence: if path_match { "high" } else { "medium" }.into(),
                reason: "예약 작업이 남아 있어요".into(),
            },
        );
    }
    out
}

#[cfg(not(windows))]
fn scan_tasks(_query: &LeftoverQuery) -> Vec<Leftover> {
    Vec::new()
}

/// 방화벽 규칙 검사 (netsh 출력 파싱, Program 경로가 설치 폴더 포함).
#[cfg(windows)]
fn scan_firewall(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let install = expand_env(query.install_location.trim().trim_matches('"'));
    if install.trim().chars().count() < 6 {
        return out;
    }
    let Ok((_, text)) = run_hidden(
        "netsh.exe",
        &["advfirewall", "firewall", "show", "rule", "name=all"],
    ) else {
        return out;
    };
    let mut current_rule = String::new();
    for line in text.lines() {
        let line = line.trim();
        let lower = line.to_lowercase();
        if lower.starts_with("rule name:") || line.starts_with("규칙 이름:") {
            if let Some((_, value)) = line.split_once(':') {
                current_rule = value.trim().to_string();
            }
        } else if (lower.starts_with("program:") || line.starts_with("프로그램:"))
            && !current_rule.is_empty()
        {
            if current_rule.contains('"') {
                continue;
            }
            if let Some((_, value)) = line.split_once(':') {
                if command_exe_within_install(value.trim(), &install) {
                    push_leftover(
                        &mut out,
                        &mut seen,
                        Leftover {
                            kind: "firewall".into(),
                            label: current_rule.clone(),
                            size_kb: None,
                            path: current_rule.clone(),
                            confidence: "high".into(),
                            reason: "설치 폴더를 가리키는 방화벽 규칙이 남아 있어요".into(),
                        },
                    );
                }
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn scan_firewall(_query: &LeftoverQuery) -> Vec<Leftover> {
    Vec::new()
}

/// 드라이버 패키지 검사 (pnputil /enum-drivers).
/// 시스템 드라이버 오삭제를 막기 위해 게시자와 이름이 모두 맞을 때만 포함하고,
/// Microsoft 공급 드라이버는 제외한다.
#[cfg(windows)]
fn scan_drivers(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let publisher_norm = normalize(&query.publisher);
    if publisher_norm.chars().count() < 3 || is_generic_name(&query.publisher) {
        return out;
    }
    let name_norm = normalize(&query.name);
    let name_generic = is_generic_name(&query.name);
    // 법인 접미사는 단독 토큰으로 절대 매칭하지 않는다.
    const CORPORATE_SUFFIXES: [&str; 24] = [
        "inc", "ltd", "llc", "llp", "corp", "corporation", "company", "co",
        "gmbh", "sarl", "bv", "nv", "pty", "kk", "gk", "limited", "holdings",
        "group", "technologies", "technology", "systems", "electronics",
        "international", "industries",
    ];
    let name_tokens: Vec<String> = significant_name_tokens(&query.name)
        .into_iter()
        .filter(|t| !CORPORATE_SUFFIXES.contains(&t.as_str()))
        .collect();
    let pub_tokens: Vec<String> = publisher_tokens(&query.publisher)
        .into_iter()
        .filter(|t| !CORPORATE_SUFFIXES.contains(&t.as_str()))
        .collect();
    if pub_tokens.is_empty() {
        return out;
    }

    let Ok((_, text)) = run_hidden("pnputil.exe", &["/enum-drivers"]) else {
        return out;
    };
    // 블록 단위(빈 줄 구분)로 읽는다. pnputil 출력은 Windows 언어를 따르고
    // 인코딩도 달라질 수 있어, 라벨 대신 고정된 필드 순서
    // (게시 이름, 원래 이름, 공급자 이름, ...)로 해석한다.
    let mut fields: Vec<String> = Vec::new();
    let mut flush = |published: &str, original: &str, provider: &str,
                     out: &mut Vec<Leftover>, seen: &mut HashSet<String>| {
        if published.is_empty() || original.is_empty() || provider.is_empty() {
            return;
        }
        if published.contains('"') || original.contains('"') || provider.contains('"') {
            return;
        }
        if !is_published_driver_name(published) {
            return;
        }
        let provider_norm = normalize(provider);
        if provider_norm == "microsoft" || name_boundary_match(provider, "microsoft") {
            return;
        }
        let publisher_match = provider_norm == publisher_norm
            || name_boundary_match(provider, &publisher_norm)
            || name_token_match(provider, &pub_tokens);
        if !publisher_match {
            return;
        }
        let stem = original
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(original)
            .trim_end_matches(".inf")
            .trim_end_matches(".INF");
        let name_match = (!name_generic
            && (normalize(stem) == name_norm || name_boundary_match(stem, &name_norm)))
            || name_token_match(stem, &name_tokens);
        if !name_match {
            return;
        }
        push_leftover(out, seen, Leftover {
            kind: "driver".into(),
            label: format!("{original} ({provider})"),
            size_kb: None,
            path: published.to_string(),
            confidence: "medium".into(),
            reason: "게시자와 이름이 모두 일치하는 드라이버 패키지가 남아 있어요".into(),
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
    let get_u32 = |name: &str| -> Option<u32> {
        key.get_value::<u32, _>(name).ok().or_else(|| {
            key.get_value::<String, _>(name)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
        })
    };
    // 삭제 직전 재조회: 시스템 구성요소/삭제 불가 항목은 강제 삭제도 거부한다.
    if get_u32("SystemComponent") == Some(1) {
        return Err(validation_error(
            "Windows 시스템 구성요소라 강제 삭제할 수 없어요.",
        ));
    }
    if get_u32("NoRemove") == Some(1) {
        return Err(validation_error(
            "삭제할 수 없도록 등록된 프로그램이라 강제 삭제할 수 없어요.",
        ));
    }
    let name = get_str("DisplayName").trim().to_string();
    if name.is_empty() {
        return Err(validation_error("프로그램 이름을 확인하지 못했어요."));
    }
    let publisher = get_str("Publisher").trim().to_string();
    let install_location = get_str("InstallLocation").trim().to_string();
    drop(key);

    let mut killed: u32 = 0;
    let mut note = String::new();
    let install = expand_env(install_location.trim().trim_matches('"'));
    if !install.trim().is_empty() {
        // 시스템 폴더를 가리키면 프로세스를 건드리지 않는다.
        let safe = !Path::new(&install).exists() || validate_fs_delete(&install).is_ok();
        if safe {
            killed = kill_processes_under(&[PathBuf::from(&install)]);
            if killed > 0 {
                note = format!("실행 중인 프로세스 {killed}개를 종료했어요. ");
            }
        } else {
            note = "설치 위치가 보호된 폴더라 프로세스를 종료하지 않았어요. ".into();
        }
    }
    Ok(ForcePrepareResult {
        name,
        publisher,
        install_location,
        killed_processes: killed,
        message: format!("{note}제거 프로그램 없이 강제 삭제를 진행해요."),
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

#[cfg(windows)]
fn list_store_apps_impl() -> Result<Vec<StoreApp>, String> {
    let script = "Get-AppxPackage | Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage } | Select-Object Name, @{Name='Version';Expression={[string]$_.Version}}, Publisher, PackageFullName, NonRemovable | ConvertTo-Json -Depth 3";
    let (ok, text) = run_powershell(script, false)?;
    if !ok && text.trim().is_empty() {
        return Err("스토어 앱 목록을 불러오지 못했어요.".into());
    }
    // 경고 문구가 섞여 있을 수 있어 JSON 시작 위치부터 읽는다.
    let start = text.find(['[', '{']).ok_or_else(|| "스토어 앱 목록을 해석하지 못했어요.".to_string())?;
    let value: serde_json::Value = serde_json::from_str(&text[start..])
        .map_err(|e| format!("스토어 앱 목록 해석 실패: {e}"))?;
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
            let non_removable = v
                .get("NonRemovable")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            let protected = store_app_protected(&name);
            Some(StoreApp {
                version: get(v, "Version"),
                publisher: get(v, "Publisher"),
                package_full_name: get(v, "PackageFullName"),
                removable: !non_removable && !protected,
                warning: protected,
                name,
            })
        })
        .collect();
    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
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
        "$p = Get-AppxPackage | Where-Object {{ $_.PackageFullName -eq '{}' }} | Select-Object -First 1;          if ($null -eq $p) {{ Write-Output 'NOT_FOUND' }} else {{          [pscustomobject]@{{ Name = $p.Name; IsFramework = [bool]$p.IsFramework;          IsResourcePackage = [bool]$p.IsResourcePackage; NonRemovable = [bool]$p.NonRemovable;          SignatureKind = [string]$p.SignatureKind; InstallLocation = [string]$p.InstallLocation }}          | ConvertTo-Json -Depth 3 }}",
        ps_escape(pkg)
    );
    let (query_ok, query_text) = run_powershell(&query_script, false)?;
    if query_text.contains("NOT_FOUND") {
        return Err("이미 삭제됐거나 찾을 수 없는 스토어 앱이에요.".into());
    }
    let json_start = query_text.find('{').ok_or_else(|| {
        if query_ok {
            "스토어 앱 상태를 확인하지 못해 삭제를 중단했어요.".to_string()
        } else {
            format!(
                "스토어 앱 상태 확인 실패: {}",
                query_text.trim().chars().take(300).collect::<String>()
            )
        }
    })?;
    let info: serde_json::Value = serde_json::from_str(&query_text[json_start..])
        .map_err(|e| format!("스토어 앱 상태 해석 실패: {e}"))?;
    let flag = |key: &str| info.get(key).and_then(|v| v.as_bool()).unwrap_or(false);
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
    installer_file: String,
    paths: Vec<String>,
    registry_keys: Vec<String>,
    startup_values: Vec<String>,
    timestamp: u64,
}

fn read_monitors(app: &AppHandle) -> Result<Vec<MonitorRecord>, String> {
    let file = app_data_file(app, "monitors.json")?;
    match read_json_file_or_quarantine::<Vec<MonitorRecord>>(&file) {
        Ok(Some(records)) => Ok(records),
        Ok(None) => Ok(Vec::new()),
        Err(e) => Err(format!("모니터링 기록 읽기 실패: {e}")),
    }
}

fn write_monitors(app: &AppHandle, records: &[MonitorRecord]) -> Result<(), String> {
    let file = app_data_file(app, "monitors.json")?;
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
async fn delete_monitor(app: AppHandle, program_name: String) -> Result<(), String> {
    if program_name.chars().count() > 512 {
        return Err("잘못된 프로그램 이름이에요.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = records_lock();
        let target = normalize(&program_name);
        let mut records = read_monitors(&app)?;
        records.retain(|r| normalize(&r.program_name) != target);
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
    let mut seen = HashSet::new();
    let query_norm = normalize(&query.name);
    if query_norm.is_empty() {
        return out;
    }
    let query_id = query.id.as_deref().unwrap_or_default().trim().to_lowercase();
    let query_install = expand_env(query.install_location.trim().trim_matches('"'));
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
        for path in &record.paths {
            let p = PathBuf::from(path);
            if !p.exists() {
                continue;
            }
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
                    confidence: "high".into(),
                    reason: "설치 모니터링에 기록된 항목이에요".into(),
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
                            confidence: "high".into(),
                            reason: "설치 모니터링에 기록된 레지스트리 키예요".into(),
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
                    confidence: "high".into(),
                    reason: "설치 모니터링에 기록된 시작 프로그램이에요".into(),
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
            // 1단계 폴더는 발행자/공유 폴더일 수 있어 기록하지 않고,
            // 그 아래 프로그램 폴더(2단계)만 기록한다.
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
        let status = if ext == "msi" {
            std::process::Command::new(system32_exe("msiexec.exe"))
                .arg("/i")
                .arg(path)
                .status()
        } else {
            std::process::Command::new(path).status()
        };
        match status {
            Ok(status) => Ok(status.code()),
            Err(e) if e.raw_os_error() == Some(740) => {
                let script = if ext == "msi" {
                    format!(
                        "$p = Start-Process -FilePath '{}' -ArgumentList '/i','\"{}\"' -Verb RunAs -Wait -PassThru; Write-Output \"EXIT:$($p.ExitCode)\"",
                        ps_escape(&system32_exe("msiexec.exe").to_string_lossy()),
                        ps_escape(&path.to_string_lossy())
                    )
                } else {
                    format!(
                        "$p = Start-Process -FilePath '{}' -Verb RunAs -Wait -PassThru; Write-Output \"EXIT:$($p.ExitCode)\"",
                        ps_escape(&path.to_string_lossy())
                    )
                };
                let (_ok, text) = run_powershell_with_timeout(&script, false, 3600)?;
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

    // 새로 생긴 폴더 중 가장 얕은 것만 남긴다 (부모가 있으면 자식은 제외).
    let mut new_folders: Vec<String> = after
        .folders
        .iter()
        .filter(|(lower, _)| !before.folders.contains_key(*lower))
        .map(|(_, original)| original.clone())
        .collect();
    new_folders.sort_by_key(|p| p.len());
    let mut paths: Vec<String> = Vec::new();
    for folder in new_folders {
        let lower = folder.to_lowercase();
        if paths
            .iter()
            .any(|kept| lower.starts_with(&format!("{}\\", kept.to_lowercase())))
        {
            continue;
        }
        paths.push(folder);
        if paths.len() >= 200 {
            break;
        }
    }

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

    let mut registry_keys: Vec<String> = Vec::new();
    let mut program_name = String::new();
    for (id, display) in &after.uninstall {
        if !before.uninstall.contains_key(id) {
            registry_keys.push(id.clone());
            if program_name.is_empty() && !display.trim().is_empty() {
                program_name = display.trim().to_string();
            }
        }
    }
    if program_name.is_empty() {
        program_name = installer_path
            .file_stem()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "알 수 없는 프로그램".into());
    }
    let startup_values: Vec<String> = after
        .run_values
        .difference(&before.run_values)
        .cloned()
        .collect();

    // 새 Uninstall 키로 실제 프로그램 id/설치 위치를 대조해 기록한다.
    let matched_program = list_programs_light().into_iter().find(|program| {
        registry_keys
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&program.id))
    });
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
        records.retain(|r| normalize(&r.program_name) != normalize(&program_name));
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

fn format_size_kb(kb: Option<u64>) -> String {
    match kb {
        None => "알 수 없음".into(),
        Some(kb) if kb < 1024 => format!("{kb} KB"),
        Some(kb) if kb < 1024 * 1024 => format!("{:.1} MB", kb as f64 / 1024.0),
        Some(kb) => format!("{:.2} GB", kb as f64 / 1024.0 / 1024.0),
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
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
            let key = format!(
                "{}|{}|{}|{}",
                program.name.to_lowercase(),
                program.publisher.to_lowercase(),
                program.version.to_lowercase(),
                program.system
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

fn program_watch_key(p: &Program) -> String {
    format!(
        "{}|{}|{}",
        p.name.to_lowercase(),
        p.publisher.to_lowercase(),
        p.version.to_lowercase()
    )
}

#[cfg(windows)]
fn notify_new_program(program: &Program) {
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
    let version = if program.version.trim().is_empty() {
        String::new()
    } else {
        format!(" {}", program.version.trim())
    };
    show_toast(
        &format!("새 프로그램이 설치됐어요: {}{}", program.name, version),
        &[
            format!("전체 용량: {} · 형태: {}", format_size_kb(size_kb), form),
            format!("설치 경로: {location}"),
        ],
    );
}

#[cfg(windows)]
fn install_watch_thread(app: AppHandle, generation: u64) {
    let alive = || {
        INSTALL_WATCH_ON.load(Ordering::SeqCst)
            && INSTALL_WATCH_GEN.load(Ordering::SeqCst) == generation
    };
    // 처음 켤 때 현재 목록을 기준점으로 잡는다 (알림 없음).
    let mut known: HashSet<String> = list_programs_light()
        .iter()
        .map(program_watch_key)
        .collect();
    let mut snapshot = take_snapshot();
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
        let new_programs: Vec<Program> = programs
            .iter()
            .filter(|p| !p.system && !known.contains(&program_watch_key(p)))
            .cloned()
            .collect();
        known = programs.iter().map(program_watch_key).collect();
        if new_programs.is_empty() {
            empty_polls += 1;
            // 새 프로그램이 없어도 스냅샷을 주기적으로(60초) 갱신해
            // 오래된 폴더 차이가 다음 설치에 잘못 붙지 않게 한다.
            if empty_polls >= 12 {
                snapshot = take_snapshot();
                empty_polls = 0;
            }
            continue;
        }
        empty_polls = 0;
        for program in &new_programs {
            notify_new_program(program);
        }
        // 폴더 스냅샷 차이로 monitors.json에도 기록해 삭제 때 활용한다.
        // 여러 개가 한꺼번에 설치되면 폴더를 누구 것인지 알 수 없어
        // 그때는 레지스트리 키만 각 프로그램에 기록한다.
        let after = take_snapshot();
        let mut new_folders: Vec<String> = after
            .folders
            .iter()
            .filter(|(lower, _)| !snapshot.folders.contains_key(*lower))
            .map(|(_, original)| original.clone())
            .collect();
        new_folders.sort_by_key(|p| p.len());
        let mut paths: Vec<String> = Vec::new();
        for folder in new_folders {
            let lower = folder.to_lowercase();
            if paths
                .iter()
                .any(|kept| lower.starts_with(&format!("{}\\", kept.to_lowercase())))
            {
                continue;
            }
            paths.push(folder);
            if paths.len() >= 200 {
                break;
            }
        }
        let startup_values: Vec<String> = after
            .run_values
            .difference(&snapshot.run_values)
            .cloned()
            .collect();
        let _guard = records_lock();
        if let Ok(mut records) = read_monitors(&app) {
            for program in &new_programs {
                let single = new_programs.len() == 1;
                records.retain(|r| normalize(&r.program_name) != normalize(&program.name));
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
            let _ = write_monitors(&app, &records);
        }
        snapshot = after;
    }
}

#[tauri::command]
async fn set_install_watch(app: AppHandle, enabled: bool) -> bool {
    // 같은 값 재호출이면 세대를 올리지 않아 기존 스레드가 죽지 않는다.
    let was_on = INSTALL_WATCH_ON.load(Ordering::SeqCst);
    if was_on == enabled {
        return enabled;
    }
    INSTALL_WATCH_ON.store(enabled, Ordering::SeqCst);
    // 상태가 바뀔 때만 세대를 올려 이전 스레드가 확실히 멈추게 한다.
    let generation = INSTALL_WATCH_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    if enabled {
        #[cfg(windows)]
        {
            std::thread::spawn(move || install_watch_thread(app, generation));
        }
        #[cfg(not(windows))]
        {
            let _ = app;
            let _ = generation;
        }
    }
    enabled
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
    /// 원래 값 타입 ("REG_SZ" | "REG_EXPAND_SZ", 옛 기록은 REG_SZ)
    #[serde(default = "default_startup_value_type")]
    value_type: String,
}

fn default_startup_value_type() -> String {
    "REG_SZ".into()
}

fn read_disabled_startup(app: &AppHandle) -> Result<Vec<DisabledStartup>, String> {
    let file = app_data_file(app, "startup_disabled.json")?;
    // 손상 시 격리하고 오류를 돌려준다 (빈 목록으로 덮어써 복원 정보를 잃지 않음).
    match read_json_file_or_quarantine::<Vec<DisabledStartup>>(&file) {
        Ok(Some(items)) => Ok(items),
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
    for (hive_name, hive) in [
        ("HKCU", RegKey::predef(HKEY_CURRENT_USER)),
        ("HKLM", RegKey::predef(HKEY_LOCAL_MACHINE)),
    ] {
        for root in STARTUP_RUN_ROOTS {
            let Ok(key) = hive.open_subkey(root) else {
                continue;
            };
            for (value_name, _) in key.enum_values().filter_map(|r| r.ok()) {
                let command: String = key
                    .get_value::<String, _>(&value_name)
                    .unwrap_or_default();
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
            let pos = disabled
                .iter()
                .position(|d| {
                    d.hive == hive_name
                        && d.key_path.eq_ignore_ascii_case(key_path)
                        && d.value_name == value_name
                })
                .ok_or_else(|| "꺼둔 기록을 찾지 못했어요.".to_string())?;
            let entry = disabled.remove(pos);
            let vtype = match entry.value_type.as_str() {
                "REG_EXPAND_SZ" => winreg::enums::RegType::REG_EXPAND_SZ,
                _ => winreg::enums::RegType::REG_SZ,
            };
            let key = hive
                .open_subkey_with_flags(key_path, KEY_SET_VALUE)
                .map_err(|e| format!("시작 프로그램 키 열기 실패(관리자 권한이 필요할 수 있어요): {e}"))?;
            // 원래 값 타입 그대로 복원한다.
            key.set_raw_value(
                value_name,
                &RegValue {
                    vtype,
                    bytes: reg_string_to_bytes(&entry.command),
                },
            )
            .map_err(|e| format!("시작 프로그램 켜기 실패: {e}"))?;
            // 두 단계 중 기록 저장이 실패하면 레지스트리 값을 되돌린다.
            if let Err(e) = write_disabled_startup(app, &disabled) {
                return Err(match key.delete_value(value_name) {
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
                _ => {
                    return Err(
                        "문자열이 아닌 시작 프로그램 값이라 끄지 않았어요.".into(),
                    )
                }
            };
            let command = reg_string_from_bytes(&raw.bytes);
            drop(key);
            // 보관 먼저, 그다음 제거 (복원 가능하게)
            let original_disabled = disabled.clone();
            disabled.retain(|d| {
                !(d.hive == hive_name
                    && d.key_path.eq_ignore_ascii_case(key_path)
                    && d.value_name == value_name)
            });
            disabled.push(DisabledStartup {
                hive: hive_name.to_string(),
                key_path: key_path.to_string(),
                value_name: value_name.to_string(),
                command,
                value_type: value_type.to_string(),
            });
            write_disabled_startup(app, &disabled)?;
            let delete_result = hive
                .open_subkey_with_flags(key_path, KEY_SET_VALUE)
                .and_then(|key| key.delete_value(value_name));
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
    let browsers: [(&str, PathBuf); 2] = [
        ("Chrome", local.join(r"Google\Chrome\User Data")),
        ("Edge", local.join(r"Microsoft\Edge\User Data")),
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

#[cfg(windows)]
fn delete_browser_extension_impl(path: &str) -> Result<(), String> {
    // 링크 자체는 거부한다 (canonicalize가 대상을 가리키게 하지 않음).
    if is_symlink_path(Path::new(path.trim())) {
        return Err(validation_error("링크인 확장 폴더는 삭제하지 않아요."));
    }
    let canonical = validate_fs_delete(path)?;
    // 실제 프로필 구조와 컴포넌트 단위로 대조한다:
    // ...\AppData\Local\(Google\Chrome|Microsoft\Edge)\User Data\
    //   <Default|Profile N|Guest Profile>\Extensions\<확장 id>
    let local = env_path("LOCALAPPDATA").ok_or("AppData 폴더를 찾지 못했어요.")?;
    if !path_is_within(&canonical, &local) {
        return Err(validation_error("브라우저 확장 폴더가 아니에요."));
    }
    let components = path_components_lower(&canonical);
    let structure_ok = components.windows(8).any(|w| {
        let browser_ok = (w[2] == "google" && w[3] == "chrome")
            || (w[2] == "microsoft" && w[3] == "edge");
        let profile_ok = w[5] == "default"
            || w[5] == "guest profile"
            || w[5]
                .strip_prefix("profile ")
                .map(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
                .unwrap_or(false);
        let id_ok = (16..=64).contains(&w[7].chars().count())
            && w[7]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        w[0] == "appdata"
            && w[1] == "local"
            && browser_ok
            && w[4] == "user data"
            && profile_ok
            && w[6] == "extensions"
            && id_ok
    }) && components
        .last()
        .map(|last| {
            components
                .windows(8)
                .any(|w| &w[7] == last && w[6] == "extensions")
        })
        .unwrap_or(false);
    // 확장 id가 마지막 컴포넌트여야 한다 (버전 폴더 등 하위 삭제 금지).
    let ends_with_id = components.len() >= 8
        && components[components.len() - 2] == "extensions";
    if !structure_ok || !ends_with_id {
        return Err(validation_error("브라우저 확장 폴더가 아니에요."));
    }
    trash::delete(&canonical).map_err(|e| format!("휴지통으로 보내기 실패: {e}"))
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
    let len = meta.len();
    // 읽기 전용이면 풀어준다. 실패하면 파쇄를 시작하지 않는다.
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        std::fs::set_permissions(path, perms)
            .map_err(|e| format!("읽기 전용 해제에 실패해 파쇄하지 않았어요: {e}"))?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| format!("파일 열기 실패: {e}"))?;
    let mut buffer = vec![0u8; 64 * 1024];
    for _pass in 0..3 {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("파일 위치 이동 실패: {e}"))?;
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(buffer.len() as u64) as usize;
            fill_os_random(&mut buffer[..chunk])?;
            file.write_all(&buffer[..chunk])
                .map_err(|e| format!("덮어쓰기 실패: {e}"))?;
            remaining -= chunk as u64;
        }
        file.sync_all().map_err(|e| format!("덮어쓰기 확정 실패: {e}"))?;
    }
    file.set_len(0).map_err(|e| format!("파일 비우기 실패: {e}"))?;
    drop(file);
    std::fs::remove_file(path).map_err(|e| format!("파일 삭제 실패: {e}"))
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

/// 문자 인덱스 구간으로 문자열을 자른다 (표 출력 파싱용).
fn slice_chars(s: &str, start: usize, end: Option<usize>) -> String {
    let chars: Vec<char> = s.chars().collect();
    if start >= chars.len() {
        return String::new();
    }
    let end = end.unwrap_or(chars.len()).min(chars.len());
    if end <= start {
        return String::new();
    }
    chars[start..end].iter().collect::<String>().trim().to_string()
}

fn char_index_of(haystack: &str, needle: &str) -> Option<usize> {
    haystack.find(needle).map(|byte_idx| haystack[..byte_idx].chars().count())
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
        (char_index_of(line, "Id").is_some() || char_index_of(line, "ID").is_some())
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
    let id_col = char_index_of(header, "Id")
        .or_else(|| char_index_of(header, "ID"))
        .unwrap_or(0);
    let version_col = char_index_of(header, "Version")
        .or_else(|| char_index_of(header, "버전"))
        .unwrap_or(0);
    let available_col = char_index_of(header, "Available")
        .or_else(|| char_index_of(header, "사용 가능"))
        .or_else(|| char_index_of(header, "사용가능"));
    let source_col = char_index_of(header, "Source")
        .or_else(|| char_index_of(header, "원본"));

    let mut out = Vec::new();
    for line in &lines[header_pos + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.chars().all(|c| c == '-') {
            continue;
        }
        // 표 아래 안내 문구(개수 등)는 건너뛴다: id 열이 비면 표가 끝난 것.
        let id = slice_chars(line, id_col, Some(version_col));
        if id.is_empty() || id.contains(' ') {
            continue;
        }
        let current = slice_chars(line, version_col, available_col);
        let available = available_col
            .map(|col| slice_chars(line, col, source_col))
            .unwrap_or_default();
        out.push(WingetUpgrade {
            name: slice_chars(line, 0, Some(id_col)),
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
fn upgrade_winget_package_impl(id: &str) -> Result<String, String> {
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
    let exe = winget_exe()?;
    // 업데이트 창이 보여도 되므로 CREATE_NO_WINDOW를 쓰지 않는다.
    // 30분 타임아웃이 지나면 winget을 종료하고 오류를 반환한다.
    let mut child = std::process::Command::new(&exe)
        .args([
            "upgrade",
            "--id",
            &matched.id,
            "--exact",
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ])
        .spawn()
        .map_err(|e| format!("winget 실행 실패: {e}"))?;
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(30 * 60);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(
                        "업데이트가 30분 안에 끝나지 않아 중단했어요. 설치 프로그램이 남아 있을 수 있으니 확인해주세요."
                            .into(),
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Err(e) => return Err(format!("winget 상태 확인 실패: {e}")),
        }
    };
    match status.code() {
        Some(0) => Ok("업데이트가 끝났어요.".into()),
        Some(code) => Err(format!("업데이트가 실패했어요. (종료 코드 {code})")),
        None => Err("업데이트 결과를 확인하지 못했어요.".into()),
    }
}

#[cfg(not(windows))]
fn upgrade_winget_package_impl(_id: &str) -> Result<String, String> {
    Err("업데이트는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn upgrade_winget_package(id: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || upgrade_winget_package_impl(&id))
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
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("panic.log"))
        {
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
        return;
    }
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            app_version,
            list_programs,
            uninstall_program,
            scan_leftovers,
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
