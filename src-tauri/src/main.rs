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
    let setup_asset = json["assets"].as_array().and_then(|assets| {
        assets.iter().find(|a| {
            let name = a["name"].as_str().unwrap_or_default();
            let url = a["browser_download_url"].as_str().unwrap_or_default();
            name.ends_with("-setup.exe") && url.starts_with(DOWNLOAD_PREFIX)
        })
    });
    let download_url = setup_asset
        .and_then(|a| a["browser_download_url"].as_str())
        .map(|u| u.to_string());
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
    })
}

#[tauri::command]
async fn check_update() -> Result<UpdateInfo, String> {
    tauri::async_runtime::spawn_blocking(fetch_update_info)
        .await
        .map_err(|e| e.to_string())?
}

/// 업데이트 설치 파일 주소가 우리 저장소의 릴리스 다운로드인지 엄격히 검증한다.
/// 프론트가 준 주소는 쓰지 않고, 백엔드가 GitHub API에서 다시 조회한 값만 넘긴다.
fn validate_download_url(url: &str) -> Result<(), String> {
    let valid = url.starts_with(DOWNLOAD_PREFIX)
        && url.ends_with("-setup.exe")
        && !url.chars().any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'));
    if valid {
        Ok(())
    } else {
        Err("업데이트 파일 주소를 확인하지 못했어요.".into())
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

/// 최신 설치 파일을 내려받아 무인 설치를 시작하고 앱을 종료한다.
/// 설치가 끝나면 헬퍼가 앱을 다시 실행한다.
#[cfg(windows)]
fn download_and_install_update_impl(app: AppHandle) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // 프론트 값을 믿지 않고 GitHub API에서 최신 릴리스를 다시 조회한다.
    let info = fetch_update_info()?;
    if !info.update_available {
        return Err("이미 최신 버전이에요.".into());
    }
    let url = info
        .download_url
        .ok_or("업데이트 설치 파일을 찾지 못했어요.")?;
    validate_download_url(&url)?;

    let dir = std::env::temp_dir().join(format!("dohwa-cleaner-update-{}", now_secs()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("임시 폴더 생성 실패: {e}"))?;
    let installer = dir.join("dohwa-cleaner-setup.exe");

    let out = std::process::Command::new("curl.exe")
        .args([
            "-L",
            "--fail",
            "--silent",
            "--show-error",
            "--retry",
            "2",
            "-o",
        ])
        .arg(&installer)
        .arg(&url)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("업데이트 다운로드 실행 실패: {e}"))?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if detail.is_empty() {
            "업데이트 다운로드에 실패했어요. 인터넷 연결을 확인해주세요.".into()
        } else {
            format!("업데이트 다운로드에 실패했어요. ({detail})")
        });
    }
    let size = std::fs::metadata(&installer).map(|m| m.len()).unwrap_or(0);
    if size < 100_000 {
        return Err("업데이트 파일이 올바르지 않아 설치를 중단했어요.".into());
    }

    // 앱이 종료된 뒤 무인 설치(/S)를 실행하고, 끝나면 앱을 다시 켜는 헬퍼를 띄운다.
    let quote = |p: &Path| p.to_string_lossy().replace('\'', "''");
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
        "Start-Sleep -Milliseconds 800; \
         Start-Process -FilePath '{}' -ArgumentList '/S' -Wait; {relaunch}",
        quote(&installer)
    );
    let script_path = dir.join("update-helper.ps1");
    std::fs::write(&script_path, script)
        .map_err(|e| format!("업데이트 준비 실패: {e}"))?;
    std::process::Command::new("powershell")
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
            is_msi: uninstall_string.to_lowercase().contains("msiexec"),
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

    /// 파일에서 HICON 하나를 추출한다. 48x48을 우선 시도한다.
    unsafe fn extract_hicon(wide_path: &[u16], index: i32, is_ico: bool) -> Option<Hicon> {
        // 1) 원하는 크기(48x48)로 바로 추출
        let mut hicon: Hicon = std::ptr::null_mut();
        let mut icon_id: Uint = 0;
        let count = PrivateExtractIconsW(
            wide_path.as_ptr(),
            index,
            32,
            32,
            &mut hicon,
            &mut icon_id,
            1,
            0,
        );
        if count >= 1 && !hicon.is_null() {
            return Some(hicon);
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


/// 삭제 명령 하나를 실행하고 종료 코드를 돌려준다.
/// 관리자 권한이 필요해 실행 자체가 막히면(740) 권한 상승으로 한 번 더 시도한다.
#[cfg(windows)]
fn run_uninstall_command(command: &str, quiet: bool) -> Result<Option<i32>, String> {
    let (exe, mut args) = parse_command(command);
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
    match std::process::Command::new(&exe).args(&args).status() {
        Ok(status) => Ok(status.code()),
        Err(e) if e.raw_os_error() == Some(740) => {
            // 관리자 권한 필요: 권한 상승(UAC)으로 다시 실행한다.
            let esc = |v: &str| v.replace('\'', "''");
            let arg_list = args
                .iter()
                .map(|a| format!("'{}'", esc(a)))
                .collect::<Vec<_>>()
                .join(",");
            let script = if arg_list.is_empty() {
                format!(
                    "$p = Start-Process -FilePath '{}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
                    esc(&exe)
                )
            } else {
                format!(
                    "$p = Start-Process -FilePath '{}' -ArgumentList {} -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
                    esc(&exe),
                    arg_list
                )
            };
            let status = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-Command", &script])
                .status()
                .map_err(|e| format!("삭제 프로그램 실행 실패: {e}"))?;
            Ok(status.code())
        }
        Err(e) => Err(format!("삭제 프로그램 실행 실패: {e}")),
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

    let mut exit_code = match run_uninstall_command(&command, quiet) {
        Ok(code) => code,
        Err(e) => {
            // 조용한 삭제 명령 자체가 실행되지 않으면 일반 삭제로 한 번 더 시도한다.
            if use_quiet && !uninstall_string.trim().is_empty()
                && uninstall_string.trim() != command
            {
                note = "조용한 삭제가 안 돼서 일반 삭제로 다시 실행했어요. ".to_string();
                run_uninstall_command(uninstall_string.trim(), false)?
            } else {
                return Err(e);
            }
        }
    };
    // 조용한 삭제가 창도 없이 실패하면 일반 삭제(창 표시)로 한 번 더 시도한다.
    if use_quiet
        && !matches!(exit_code, Some(0) | Some(3010) | Some(1641))
        && !uninstall_string.trim().is_empty()
        && uninstall_string.trim() != command
    {
        note = "조용한 삭제가 안 돼서 일반 삭제로 다시 실행했어요. ".to_string();
        exit_code = run_uninstall_command(uninstall_string.trim(), false)?;
    }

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

/// 지난번 목록과 비교해 새로 설치된 프로그램을 기록에 남긴다.
/// known_programs.json이 없으면(첫 실행) 현재 목록을 기준점으로만 저장한다.
fn record_new_installs(app: &AppHandle, programs: &[Program]) -> Result<(), String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("앱 데이터 폴더를 찾지 못했어요: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("앱 데이터 폴더 생성 실패: {e}"))?;
    let known_file = dir.join("known_programs.json");
    let current_ids: Vec<String> = programs.iter().map(|p| p.id.to_lowercase()).collect();

    if known_file.exists() {
        let text = std::fs::read_to_string(&known_file).unwrap_or_default();
        let known: HashSet<String> =
            serde_json::from_str::<Vec<String>>(&text).unwrap_or_default().into_iter().collect();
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
    }

    let text = serde_json::to_string(&current_ids)
        .map_err(|e| format!("설치 목록 저장 실패: {e}"))?;
    std::fs::write(&known_file, text).map_err(|e| format!("설치 목록 저장 실패: {e}"))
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
            download_and_install_update,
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
