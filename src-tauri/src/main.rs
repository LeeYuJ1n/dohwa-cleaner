#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! 도화가 CLEANER v0.1.0 — 프로그램 삭제 전용 백엔드.
//!
//! 안전 원칙:
//! - 프론트가 준 삭제 명령 문자열은 믿지 않고, 레지스트리 키 식별자로 다시 조회해 실행한다.
//! - 잔여 항목 삭제 전 경로를 검증하고, 레지스트리는 .reg 백업 후에만 삭제한다.
//! - 파일/폴더는 기본 휴지통으로 보낸다.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

const RELEASES_API: &str =
    "https://api.github.com/repos/LeeYuJ1n/dohwa-cleaner/releases/latest";
const DOWNLOAD_PREFIX: &str =
    "https://github.com/LeeYuJ1n/dohwa-cleaner/releases/download/";
const RELEASE_PAGE_PREFIX: &str = "https://github.com/LeeYuJ1n/dohwa-cleaner/";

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
    /// folder | file | shortcut | registry | startup
    kind: String,
    /// 파일 경로 또는 "HKLM\SOFTWARE\..." 레지스트리 경로.
    /// startup은 "HKCU\...\Run::값이름" 형태.
    path: String,
    label: String,
    /// high(확실) | medium(보통) | low(주의)
    confidence: String,
    reason: String,
    size_kb: Option<u64>,
}

#[derive(Deserialize)]
struct DeleteItem {
    kind: String,
    path: String,
}

#[derive(Serialize)]
struct DeleteFailure {
    path: String,
    error: String,
}

#[derive(Serialize)]
struct DeleteResult {
    deleted: Vec<String>,
    failed: Vec<DeleteFailure>,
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

fn parse_version(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches('v')
        .split(['.', '-', '+'])
        .filter_map(|p| p.parse::<u64>().ok())
        .collect()
}

fn is_newer(latest: &str, current: &str) -> bool {
    let (l, c) = (parse_version(latest), parse_version(current));
    for i in 0..l.len().max(c.len()) {
        let (lv, cv) = (l.get(i).copied().unwrap_or(0), c.get(i).copied().unwrap_or(0));
        if lv != cv {
            return lv > cv;
        }
    }
    false
}

/// PowerShell로 HTTPS 요청을 보내 본문을 문자열로 받는다 (Windows 전용 앱).
fn http_get(url: &str) -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let script = format!(
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; \
             (Invoke-WebRequest -UseBasicParsing -Uri '{}' \
             -Headers @{{'User-Agent'='dohwa-cleaner';'Accept'='application/vnd.github+json'}}).Content",
            url.replace('\'', "''")
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("업데이트 확인 실행 실패: {e}"))?;
        if !out.status.success() {
            return Err("최신 버전을 확인하지 못했어요. 인터넷 연결을 확인해주세요.".into());
        }
        String::from_utf8(out.stdout).map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = url;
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
    let download_url = json["assets"].as_array().and_then(|assets| {
        assets.iter().find_map(|a| {
            let name = a["name"].as_str()?;
            let url = a["browser_download_url"].as_str()?;
            (name.ends_with("-setup.exe") && url.starts_with(DOWNLOAD_PREFIX))
                .then(|| url.to_string())
        })
    });
    let release_url = json["html_url"]
        .as_str()
        .filter(|u| u.starts_with(RELEASE_PAGE_PREFIX))
        .map(|u| u.to_string());
    Ok(UpdateInfo {
        update_available: is_newer(&latest, &current),
        current_version: current,
        latest_version: latest,
        download_url,
        release_url,
    })
}

#[tauri::command]
async fn check_update() -> Result<UpdateInfo, String> {
    tauri::async_runtime::spawn_blocking(fetch_update_info)
        .await
        .map_err(|e| e.to_string())?
}

/// GitHub 릴리스 주소만 기본 브라우저로 연다.
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    if !url.starts_with(RELEASE_PAGE_PREFIX) {
        return Err("허용되지 않은 주소예요.".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("cmd")
            .args(["/C", "start", "", &url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("브라우저 열기 실패: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err("Windows 프로그램에서만 가능해요.".into())
    }
}

/// 백업 폴더 등을 탐색기로 연다. 존재하는 폴더만 허용한다.
#[tauri::command]
fn open_folder(path: String) -> Result<(), String> {
    let p = PathBuf::from(&path);
    if !p.is_dir() {
        return Err("폴더를 찾지 못했어요.".into());
    }
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(&p)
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

/// DisplayIcon 값("C:\...\app.exe,0")에서 아이콘 파일 경로만 뽑는다.
fn clean_icon_path(raw: &str) -> String {
    let s = raw.trim().trim_matches('"');
    match s.rsplit_once(',') {
        Some((path, idx)) if idx.trim().parse::<i32>().is_ok() => {
            path.trim().trim_matches('"').to_string()
        }
        _ => s.to_string(),
    }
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
        programs.push(Program {
            id: format!("{}|{}\\{}", hive_name, root_path, sub_name),
            name,
            publisher: get_str("Publisher").trim().to_string(),
            version: get_str("DisplayVersion").trim().to_string(),
            install_date: format_install_date(&get_str("InstallDate")),
            size_kb: get_u32("EstimatedSize").map(|v| v as u64),
            install_location: get_str("InstallLocation").trim().to_string(),
            icon_path: clean_icon_path(&get_str("DisplayIcon")),
            system: get_u32("SystemComponent") == Some(1),
            uninstallable: get_u32("NoRemove") != Some(1),
            has_quiet_uninstall: !get_str("QuietUninstallString").trim().is_empty(),
            is_msi: uninstall_string.to_lowercase().contains("msiexec"),
        });
    }
    programs
}

#[cfg(windows)]
fn list_programs_impl() -> Result<Vec<Program>, String> {
    // 레지스트리 4개 경로(HKLM/HKCU x 64/32비트)를 병렬로 읽는다.
    // 아이콘 추출 같은 느린 작업은 하지 않고 경로만 수집한다.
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
            // 64비트/32비트 양쪽에 같은 항목이 있으면 한 번만 보여준다.
            let dedupe_key = format!(
                "{}|{}|{}|{}",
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
    Ok(programs)
}

#[cfg(not(windows))]
fn list_programs_impl() -> Result<Vec<Program>, String> {
    Err("프로그램 목록은 Windows에서만 불러올 수 있어요.".into())
}

#[tauri::command]
async fn list_programs() -> Result<Vec<Program>, String> {
    tauri::async_runtime::spawn_blocking(list_programs_impl)
        .await
        .map_err(|e| e.to_string())?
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

/// 따옴표를 존중하며 인자 문자열을 나눈다 (단순한 Windows 방식).
fn split_args(s: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

/// UninstallString을 실행 파일과 인자로 나눈다.
/// 예: `"C:\Program Files\App\unins000.exe" /S`, `MsiExec.exe /I{GUID}`
fn parse_command(cmd: &str) -> (String, Vec<String>) {
    let s = cmd.trim();
    let (exe, rest) = if let Some(stripped) = s.strip_prefix('"') {
        match stripped.find('"') {
            Some(end) => (stripped[..end].to_string(), &stripped[end + 1..]),
            None => (stripped.to_string(), ""),
        }
    } else if let Some(pos) = s.to_lowercase().find(".exe") {
        (s[..pos + 4].trim().to_string(), &s[pos + 4..])
    } else {
        match s.split_once(char::is_whitespace) {
            Some((exe, rest)) => (exe.to_string(), rest),
            None => (s.to_string(), ""),
        }
    };
    (expand_env(&exe), split_args(rest))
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
    let uninstall_string: String = key
        .get_value::<String, _>("UninstallString")
        .unwrap_or_default();
    let quiet_string: String = key
        .get_value::<String, _>("QuietUninstallString")
        .unwrap_or_default();
    drop(key);

    let mut note = String::new();
    let command = if quiet && !quiet_string.trim().is_empty() {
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

    let (exe, mut args) = parse_command(&command);
    let exe_name = Path::new(&exe)
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let is_msi = exe_name == "msiexec.exe" || exe_name == "msiexec";
    if is_msi {
        // /I{GUID}(설치/복구)를 /X{GUID}(삭제)로 바꾼다.
        for arg in args.iter_mut() {
            let lower = arg.to_lowercase();
            if lower.starts_with("/i{") {
                *arg = format!("/X{}", &arg[2..]);
            } else if lower == "/i" {
                *arg = "/X".to_string();
            }
        }
        if quiet
            && !args.iter().any(|a| {
                matches!(
                    a.to_lowercase().as_str(),
                    "/qn" | "/quiet" | "/qb" | "/passive"
                )
            })
        {
            args.push("/qn".to_string());
            args.push("/norestart".to_string());
        }
    }

    // 제거 프로그램 창이 보여야 하므로 CREATE_NO_WINDOW를 쓰지 않는다.
    let status = std::process::Command::new(&exe)
        .args(&args)
        .status()
        .map_err(|e| format!("삭제 프로그램 실행 실패: {e}"))?;
    let exit_code = status.code();

    // 자식 프로세스로 넘어가는 제거 프로그램은 키가 남아 있을 수 있다 (표시용 확인만).
    let still_registered = hive.open_subkey(path).is_ok();

    let (success, reboot_required, message) = match exit_code {
        Some(0) => (true, false, "삭제가 끝났어요.".to_string()),
        Some(3010) | Some(1641) => (
            true,
            true,
            "삭제가 끝났어요. 재부팅이 필요해요.".to_string(),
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
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// 너무 흔한 이름이면 다른 프로그램 폴더와 헷갈릴 수 있어 신뢰도를 낮춘다.
fn is_generic_name(s: &str) -> bool {
    const GENERIC: [&str; 24] = [
        "app",
        "application",
        "client",
        "common",
        "desktop",
        "helper",
        "install",
        "installer",
        "launcher",
        "manager",
        "microsoft",
        "program",
        "programs",
        "service",
        "services",
        "setup",
        "shared",
        "software",
        "tool",
        "tools",
        "update",
        "updater",
        "windows",
        "google",
    ];
    let n = normalize(s);
    n.chars().count() < 4 || GENERIC.contains(&n.as_str())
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

fn push_leftover(list: &mut Vec<Leftover>, seen: &mut HashSet<String>, item: Leftover) {
    let key = format!("{}|{}", item.kind, item.path.to_lowercase());
    if seen.insert(key) {
        list.push(item);
    }
}

/// 설치 폴더 + AppData/ProgramData 폴더 검사.
fn scan_folders(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let name_generic = is_generic_name(&query.name);
    let publisher_generic = is_generic_name(&query.publisher);
    let name_norm = normalize(&query.name);
    let publisher_norm = normalize(&query.publisher);

    // 1) 설치 폴더가 남아 있는지
    let install = query.install_location.trim().trim_matches('"');
    if !install.is_empty() {
        let path = PathBuf::from(expand_env(install));
        if path.is_dir() {
            let folder_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let folder_norm = normalize(&folder_name);
            let mut confidence = if folder_norm == name_norm || folder_norm == publisher_norm {
                "high"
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

    // 2) AppData Local/Roaming, ProgramData 아래 이름/게시자 폴더
    let bases: Vec<(PathBuf, &str)> = [
        (env_path("LOCALAPPDATA"), "AppData Local"),
        (env_path("APPDATA"), "AppData Roaming"),
        (env_path("ProgramData"), "ProgramData"),
    ]
    .into_iter()
    .filter_map(|(p, label)| p.map(|p| (p, label)))
    .collect();

    for (base, base_label) in &bases {
        // 정확한 이름/게시자\이름 경로
        let mut candidates: Vec<(PathBuf, &str, String)> = Vec::new();
        if !query.name.trim().is_empty() {
            candidates.push((
                base.join(query.name.trim()),
                if name_generic { "low" } else { "high" },
                format!("{base_label}에 프로그램 이름과 같은 폴더가 있어요"),
            ));
        }
        if !query.publisher.trim().is_empty() && !query.name.trim().is_empty() {
            candidates.push((
                base.join(query.publisher.trim()).join(query.name.trim()),
                if name_generic || publisher_generic {
                    "low"
                } else {
                    "high"
                },
                format!("{base_label}에 게시자\\프로그램 폴더가 있어요"),
            ));
        }
        if !query.publisher.trim().is_empty() {
            candidates.push((
                base.join(query.publisher.trim()),
                "low",
                format!("{base_label}의 게시자 폴더예요. 같은 게시자의 다른 프로그램과 공유할 수 있어요"),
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
        // 한 단계 아래 폴더 중 이름이 정규화 기준으로 같은 것 (공백/기호 차이 흡수)
        if let Ok(entries) = std::fs::read_dir(base) {
            for entry in entries.filter_map(|e| e.ok()) {
                let entry_name = entry.file_name().to_string_lossy().to_string();
                let entry_norm = normalize(&entry_name);
                if entry_norm.is_empty() {
                    continue;
                }
                let matched_name = entry_norm == name_norm && !name_norm.is_empty();
                let matched_publisher =
                    entry_norm == publisher_norm && !publisher_norm.is_empty();
                if (matched_name || matched_publisher) && entry.path().is_dir() {
                    let confidence = if matched_name && !name_generic {
                        "medium"
                    } else {
                        "low"
                    };
                    push_leftover(
                        &mut out,
                        &mut seen,
                        Leftover {
                            kind: "folder".into(),
                            label: entry_name,
                            size_kb: leftover_size_kb(&entry.path()),
                            path: entry.path().to_string_lossy().to_string(),
                            confidence: confidence.into(),
                            reason: format!("{base_label} 폴더 이름이 일치해요"),
                        },
                    );
                }
            }
        }
    }
    out
}

/// 바탕화면/시작 메뉴 바로가기 검사 (깊이 제한 재귀).
fn scan_shortcuts(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let name_norm = normalize(&query.name);
    if name_norm.is_empty() {
        return out;
    }
    let name_generic = is_generic_name(&query.name);

    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(profile) = env_path("USERPROFILE") {
        roots.push(profile.join("Desktop"));
    }
    if let Some(public) = env_path("PUBLIC") {
        roots.push(public.join("Desktop"));
    }
    if let Some(appdata) = env_path("APPDATA") {
        roots.push(appdata.join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Some(program_data) = env_path("ProgramData") {
        roots.push(program_data.join(r"Microsoft\Windows\Start Menu\Programs"));
    }

    for root in roots {
        let mut stack: Vec<(PathBuf, usize)> = vec![(root, 0)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.filter_map(|e| e.ok()) {
                let path = entry.path();
                if path.is_dir() {
                    if depth < 3 {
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
                let confidence = if stem_norm == name_norm {
                    if name_generic {
                        "medium"
                    } else {
                        "high"
                    }
                } else if stem_norm.contains(&name_norm) && name_norm.chars().count() >= 4 {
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
                        reason: "바로가기 이름이 프로그램 이름과 일치해요".into(),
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
    let install_norm = normalize(&query.install_location);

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
    let mut key_candidates: Vec<(String, &str, String)> = Vec::new();
    for prefix in [r"SOFTWARE", r"SOFTWARE\WOW6432Node"] {
        if !publisher.is_empty() && !name.is_empty() {
            key_candidates.push((
                format!(r"{prefix}\{publisher}\{name}"),
                if name_generic || publisher_generic {
                    "low"
                } else {
                    "medium"
                },
                "게시자\\프로그램 레지스트리 키가 남아 있어요".into(),
            ));
        }
        if !name.is_empty() {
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

    // 3) 시작 프로그램 Run / RunOnce 값
    let run_roots = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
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
                let value_norm = normalize(&value_name);
                let data_norm = normalize(&data);
                let matched = (!name_norm.is_empty()
                    && (value_norm == name_norm || value_norm.contains(&name_norm)))
                    || (!publisher_norm.is_empty() && value_norm.contains(&publisher_norm))
                    || (!install_norm.is_empty()
                        && install_norm.chars().count() >= 6
                        && data_norm.contains(&install_norm));
                if !matched {
                    continue;
                }
                let confidence = if name_generic && publisher_generic {
                    "low"
                } else {
                    "medium"
                };
                push_leftover(
                    &mut out,
                    &mut seen,
                    Leftover {
                        kind: "startup".into(),
                        label: value_name.clone(),
                        size_kb: None,
                        path: format!("{hive_name}|{root}::{value_name}"),
                        confidence: confidence.into(),
                        reason: "시작 프로그램 등록이 남아 있어요".into(),
                    },
                );
            }
        }
    }
    out
}

#[cfg(windows)]
fn scan_leftovers_impl(query: LeftoverQuery) -> Result<Vec<Leftover>, String> {
    // 폴더/바로가기/레지스트리 검사를 병렬로 돌린다.
    let (folders, shortcuts, registry) = std::thread::scope(|scope| {
        let q1 = &query;
        let q2 = &query;
        let q3 = &query;
        let h1 = scope.spawn(move || scan_folders(q1));
        let h2 = scope.spawn(move || scan_shortcuts(q2));
        let h3 = scope.spawn(move || scan_registry(q3));
        (
            h1.join().unwrap_or_default(),
            h2.join().unwrap_or_default(),
            h3.join().unwrap_or_default(),
        )
    });

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in folders.into_iter().chain(shortcuts).chain(registry) {
        push_leftover(&mut out, &mut seen, item);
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
    Ok(out)
}

#[cfg(not(windows))]
fn scan_leftovers_impl(_query: LeftoverQuery) -> Result<Vec<Leftover>, String> {
    Err("잔여 항목 검사는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn scan_leftovers(query: LeftoverQuery) -> Result<Vec<Leftover>, String> {
    tauri::async_runtime::spawn_blocking(move || scan_leftovers_impl(query))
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

/// 삭제해도 되는 파일/폴더 경로인지 검증하고 정규화된 경로를 반환한다.
fn validate_fs_delete(raw: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(raw.trim().trim_matches('"'));
    let canonical = std::fs::canonicalize(&path)
        .map_err(|_| "이미 없거나 접근할 수 없는 항목이에요.".to_string())?;
    let components = path_components_lower(&canonical);
    if components.is_empty() {
        return Err("드라이브 루트는 삭제할 수 없어요.".into());
    }
    // 드라이브 루트 바로 아래 시스템 폴더 자체는 거부
    const ROOT_DENY: [&str; 10] = [
        "windows",
        "users",
        "program files",
        "program files (x86)",
        "programdata",
        "system volume information",
        "$recycle.bin",
        "recovery",
        "boot",
        "efi",
    ];
    if components.len() == 1 && ROOT_DENY.contains(&components[0].as_str()) {
        return Err("시스템 폴더는 삭제할 수 없어요.".into());
    }
    // Windows 폴더 아래는 전부 거부
    if components.first().map(|c| c.as_str()) == Some("windows") {
        return Err("Windows 폴더 안의 항목은 삭제할 수 없어요.".into());
    }

    // 보호 폴더 자체이거나 그 상위 폴더이면 거부
    let mut protected: Vec<PathBuf> = Vec::new();
    for var in [
        "SystemRoot",
        "USERPROFILE",
        "PUBLIC",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "LOCALAPPDATA",
        "APPDATA",
    ] {
        if let Some(p) = env_path(var) {
            protected.push(p);
        }
    }
    if let Some(profile) = env_path("USERPROFILE") {
        if let Some(parent) = profile.parent() {
            protected.push(parent.to_path_buf()); // C:\Users
        }
        protected.push(profile.join("Desktop"));
        protected.push(profile.join("Documents"));
        protected.push(profile.join("Downloads"));
        protected.push(profile.join("AppData"));
    }
    let canonical_lower = canonical.to_string_lossy().to_lowercase();
    for p in &protected {
        let p_canonical = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        let p_lower = p_canonical.to_string_lossy().to_lowercase();
        if canonical_lower == p_lower {
            return Err("보호된 폴더는 삭제할 수 없어요.".into());
        }
        // 보호 폴더의 상위 폴더를 지우려는 경우
        if p_lower.starts_with(&format!("{canonical_lower}\\")) {
            return Err("보호된 폴더를 포함하는 경로는 삭제할 수 없어요.".into());
        }
    }
    Ok(canonical)
}

/// 삭제해도 되는 레지스트리 키인지 검증한다.
fn validate_registry_delete(hive: &str, path: &str) -> Result<(), String> {
    if hive != "HKLM" && hive != "HKCU" {
        return Err("허용되지 않은 레지스트리 하이브예요.".into());
    }
    // 남은 Uninstall 키는 허용
    let id = format!("{hive}|{path}");
    if parse_program_id(&id).is_ok() {
        return Ok(());
    }
    let segments: Vec<String> = path
        .split('\\')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase())
        .collect();
    if segments.len() < 2 || segments[0] != "software" {
        return Err("허용되지 않은 레지스트리 경로예요.".into());
    }
    let rest: &[String] = if segments[1] == "wow6432node" {
        if segments.len() < 3 {
            return Err("허용되지 않은 레지스트리 경로예요.".into());
        }
        &segments[2..]
    } else {
        &segments[1..]
    };
    if rest.is_empty() {
        return Err("허용되지 않은 레지스트리 경로예요.".into());
    }
    match rest[0].as_str() {
        "classes" | "policies" | "windows" => {
            Err("보호된 레지스트리 키는 삭제할 수 없어요.".into())
        }
        "microsoft" => {
            // SOFTWARE\Microsoft\<특정 프로그램>만 허용, Windows 하위는 거부
            if rest.len() >= 2 && rest[1] != "windows" {
                Ok(())
            } else {
                Err("보호된 레지스트리 키는 삭제할 수 없어요.".into())
            }
        }
        _ => Ok(()),
    }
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
    cleaned.chars().take(60).collect()
}

#[cfg(windows)]
fn export_registry_key(hive: &str, path: &str, backup_file: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let key_name = format!("{hive}\\{path}");
    let out = std::process::Command::new("reg.exe")
        .args([
            "export",
            &key_name,
            &backup_file.to_string_lossy(),
            "/y",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("레지스트리 백업 실행 실패: {e}"))?;
    if out.status.success() && backup_file.exists() {
        Ok(())
    } else {
        Err("레지스트리 백업에 실패해서 삭제하지 않았어요.".into())
    }
}

/// 항목 하나를 삭제한다. 성공하면 표시용 경로를 반환한다.
#[cfg(windows)]
fn delete_one_item(
    index: usize,
    item: &DeleteItem,
    use_trash: bool,
    backup_dir: Option<&Path>,
) -> Result<String, DeleteFailure> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let fail = |error: String| DeleteFailure {
        path: item.path.clone(),
        error,
    };

    match item.kind.as_str() {
        "folder" | "file" | "shortcut" => {
            let path = validate_fs_delete(&item.path).map_err(fail)?;
            if use_trash {
                trash::delete(&path).map_err(|e| fail(format!("휴지통으로 보내기 실패: {e}")))?;
            } else if path.is_dir() {
                std::fs::remove_dir_all(&path)
                    .map_err(|e| fail(format!("폴더 삭제 실패: {e}")))?;
            } else {
                std::fs::remove_file(&path)
                    .map_err(|e| fail(format!("파일 삭제 실패: {e}")))?;
            }
            Ok(item.path.clone())
        }
        "registry" => {
            let (hive_name, path) = item
                .path
                .split_once('|')
                .ok_or_else(|| fail("잘못된 레지스트리 경로예요.".into()))?;
            validate_registry_delete(hive_name, path).map_err(fail)?;
            let backup_dir = backup_dir.ok_or_else(|| fail("백업 폴더를 만들지 못했어요.".into()))?;
            let backup_file = backup_dir.join(format!(
                "{:03}-{}.reg",
                index,
                sanitize_file_name(path.rsplit('\\').next().unwrap_or(path))
            ));
            // 백업에 성공한 경우에만 삭제한다.
            export_registry_key(hive_name, path, &backup_file).map_err(fail)?;
            let hive = if hive_name == "HKLM" {
                RegKey::predef(HKEY_LOCAL_MACHINE)
            } else {
                RegKey::predef(HKEY_CURRENT_USER)
            };
            hive.delete_subkey_all(path)
                .map_err(|e| fail(format!("레지스트리 키 삭제 실패: {e}")))?;
            Ok(item.path.clone())
        }
        "startup" => {
            let (hive_name, rest) = item
                .path
                .split_once('|')
                .ok_or_else(|| fail("잘못된 시작 프로그램 경로예요.".into()))?;
            let (key_path, value_name) = rest
                .split_once("::")
                .ok_or_else(|| fail("잘못된 시작 프로그램 경로예요.".into()))?;
            if hive_name != "HKLM" && hive_name != "HKCU" {
                return Err(fail("허용되지 않은 레지스트리 하이브예요.".into()));
            }
            let lower = key_path.to_lowercase();
            let allowed = lower.ends_with(r"\currentversion\run")
                || lower.ends_with(r"\currentversion\runonce");
            if !allowed {
                return Err(fail("허용되지 않은 시작 프로그램 경로예요.".into()));
            }
            let backup_dir = backup_dir.ok_or_else(|| fail("백업 폴더를 만들지 못했어요.".into()))?;
            let backup_file = backup_dir.join(format!(
                "{:03}-startup-{}.reg",
                index,
                sanitize_file_name(value_name)
            ));
            export_registry_key(hive_name, key_path, &backup_file).map_err(fail)?;
            let hive = if hive_name == "HKLM" {
                RegKey::predef(HKEY_LOCAL_MACHINE)
            } else {
                RegKey::predef(HKEY_CURRENT_USER)
            };
            let key = hive
                .open_subkey(key_path)
                .map_err(|e| fail(format!("시작 프로그램 키 열기 실패: {e}")))?;
            // winreg의 delete_value는 쓰기 권한으로 연 키가 필요하다.
            drop(key);
            let key = hive
                .open_subkey_with_flags(key_path, winreg::enums::KEY_SET_VALUE)
                .map_err(|e| fail(format!("시작 프로그램 키 열기 실패: {e}")))?;
            key.delete_value(value_name)
                .map_err(|e| fail(format!("시작 프로그램 삭제 실패: {e}")))?;
            Ok(item.path.clone())
        }
        _ => Err(fail("알 수 없는 항목 종류예요.".into())),
    }
}

#[cfg(windows)]
fn delete_leftovers_impl(
    app: AppHandle,
    items: Vec<DeleteItem>,
    use_trash: bool,
) -> Result<DeleteResult, String> {
    // 레지스트리 백업 폴더는 한 번만 만들어 공유한다 (충돌 방지).
    let needs_backup = items
        .iter()
        .any(|i| i.kind == "registry" || i.kind == "startup");
    let backup_dir: Option<PathBuf> = if needs_backup {
        let base = app
            .path()
            .app_data_dir()
            .map_err(|e| format!("앱 데이터 폴더를 찾지 못했어요: {e}"))?
            .join("backups")
            .join(format!("backup-{}", now_secs()));
        std::fs::create_dir_all(&base)
            .map_err(|e| format!("백업 폴더 생성 실패: {e}"))?;
        Some(base)
    } else {
        None
    };

    // 항목별 병렬 삭제 (한 번에 최대 8개 스레드).
    let mut deleted: Vec<String> = Vec::new();
    let mut failed: Vec<DeleteFailure> = Vec::new();
    let indexed: Vec<(usize, &DeleteItem)> = items.iter().enumerate().collect();
    for chunk in indexed.chunks(8) {
        let results: Vec<Result<String, DeleteFailure>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|(index, item)| {
                    let backup_ref = backup_dir.as_deref();
                    scope.spawn(move || delete_one_item(*index, item, use_trash, backup_ref))
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        Err(DeleteFailure {
                            path: String::new(),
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

    Ok(DeleteResult {
        deleted,
        failed,
        backup_dir: backup_dir.map(|p| p.to_string_lossy().to_string()),
    })
}

#[cfg(not(windows))]
fn delete_leftovers_impl(
    _app: AppHandle,
    _items: Vec<DeleteItem>,
    _use_trash: bool,
) -> Result<DeleteResult, String> {
    Err("잔여 항목 삭제는 Windows에서만 가능해요.".into())
}

#[tauri::command]
async fn delete_leftovers(
    app: AppHandle,
    items: Vec<DeleteItem>,
    use_trash: bool,
) -> Result<DeleteResult, String> {
    tauri::async_runtime::spawn_blocking(move || delete_leftovers_impl(app, items, use_trash))
        .await
        .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// 시스템 복원 지점
// ---------------------------------------------------------------------------

fn create_restore_point_impl(description: &str) -> RestorePointResult {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let script = format!(
            "Checkpoint-Computer -Description '{}' -RestorePointType 'MODIFY_SETTINGS'",
            description.replace('\'', "''")
        );
        match std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(out) if out.status.success() => RestorePointResult {
                success: true,
                message: "복원 지점을 만들었어요.".into(),
            },
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let hint = if stderr.to_lowercase().contains("administrator")
                    || stderr.contains("관리자")
                {
                    "관리자 권한이 필요할 수 있어요."
                } else if stderr.to_lowercase().contains("1440")
                    || stderr.to_lowercase().contains("already")
                {
                    "최근에 만든 복원 지점이 있어 건너뛰었을 수 있어요."
                } else {
                    "시스템 보호가 꺼져 있거나 권한이 부족할 수 있어요."
                };
                RestorePointResult {
                    success: false,
                    message: format!("복원 지점을 만들지 못했어요. {hint}"),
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
    if !file.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(&file)
        .map_err(|e| format!("기록 읽기 실패: {e}"))?;
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&text).map_err(|e| format!("기록 해석 실패: {e}"))
}

fn write_history(app: &AppHandle, entries: &[HistoryEntry]) -> Result<(), String> {
    let file = history_file(app)?;
    let text = serde_json::to_string_pretty(entries)
        .map_err(|e| format!("기록 저장 실패: {e}"))?;
    std::fs::write(&file, text).map_err(|e| format!("기록 저장 실패: {e}"))
}

#[tauri::command]
fn add_history(app: AppHandle, entry: NewHistoryEntry) -> Result<(), String> {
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
}

#[tauri::command]
fn list_history(app: AppHandle) -> Result<Vec<HistoryEntry>, String> {
    let mut entries = read_history(&app)?;
    entries.reverse();
    Ok(entries)
}

#[tauri::command]
fn clear_history(app: AppHandle) -> Result<(), String> {
    write_history(&app, &[])
}

// ---------------------------------------------------------------------------
// 앱 시작
// ---------------------------------------------------------------------------

fn main() {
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
            open_url,
            open_folder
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
