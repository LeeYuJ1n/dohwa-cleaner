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
    const GENERIC: [&str; 132] = [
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


/// 후보 이름 안에 프로그램명이 구분자 경계로 들어 있는지 본다.
/// "Photocraft.Document"는 매칭, "AccountsControl"은 매칭 아님.
fn name_boundary_match(candidate: &str, norm: &str) -> bool {
    if norm.chars().count() < 4 {
        return false;
    }
    if normalize(candidate) == norm {
        return true;
    }
    candidate
        .split(|c: char| !c.is_alphanumeric())
        .any(|token| normalize(token) == norm)
}

/// 후보 이름이 프로그램명/게시자와 일치하면 신뢰도를 반환한다.
/// 일반명(흔한 이름)은 매칭에서 제외하고, 포함 매칭은 구분자 경계가 있을 때만 인정한다.
fn match_confidence(
    candidate: &str,
    name_norm: &str,
    publisher_norm: &str,
    name_generic: bool,
    publisher_generic: bool,
) -> Option<&'static str> {
    let cand = normalize(candidate);
    if cand.is_empty() {
        return None;
    }
    if !name_generic && !name_norm.is_empty() {
        if cand == name_norm {
            return Some("medium");
        }
        if name_boundary_match(candidate, name_norm) {
            return Some("low");
        }
    }
    if !publisher_generic && !publisher_norm.is_empty() {
        if cand == publisher_norm || name_boundary_match(candidate, publisher_norm) {
            return Some("low");
        }
    }
    None
}

/// 버전이 붙은 표시 이름("MSI Afterburner 4.6.6")에서도 핵심 단어만 뽑는다.
/// 흔한 단어와 짧은 단어는 제외해 무관한 항목을 지우지 않는다.
fn significant_name_tokens(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in raw.split(|c: char| !c.is_alphanumeric()) {
        let norm = normalize(token);
        if norm.chars().count() >= 5
            && !norm.chars().all(|c| c.is_ascii_digit())
            && !is_generic_name(&norm)
            && !out.contains(&norm)
        {
            out.push(norm);
        }
    }
    out
}

/// 후보 이름의 단어 중 하나가 핵심 단어와 정확히 일치하는지 본다.
fn name_token_match(candidate: &str, tokens: &[String]) -> bool {
    if tokens.is_empty() {
        return false;
    }
    candidate
        .split(|c: char| !c.is_alphanumeric())
        .any(|token| tokens.contains(&normalize(token)))
}

/// 게시자 이름의 단어들 (MSI처럼 짧은 게시자도 부모 폴더 판단에만 쓴다).
fn publisher_tokens(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in raw.split(|c: char| !c.is_alphanumeric()) {
        let norm = normalize(token);
        if norm.chars().count() >= 3 && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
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

/// 바탕화면/시작 메뉴 바로가기 검사 (깊이 제한 재귀).
fn scan_shortcuts(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let name_norm = normalize(&query.name);
    if name_norm.is_empty() {
        return out;
    }
    let name_generic = is_generic_name(&query.name);

    // (루트, 최대 깊이, OneDrive 루트처럼 첫 단계만 바탕화면류로 제한할지)
    // OneDrive 바탕화면 하위 폴더(File\Utility 등) 안의 바로가기도 찾는다.
    let mut roots: Vec<(PathBuf, usize, bool)> = Vec::new();
    if let Some(profile) = env_path("USERPROFILE") {
        roots.push((profile.join("Desktop"), 5, false));
    }
    if let Some(public) = env_path("PUBLIC") {
        roots.push((public.join("Desktop"), 5, false));
    }
    if let Some(appdata) = env_path("APPDATA") {
        roots.push((appdata.join(r"Microsoft\Windows\Start Menu\Programs"), 5, false));
    }
    if let Some(program_data) = env_path("ProgramData") {
        roots.push((program_data.join(r"Microsoft\Windows\Start Menu\Programs"), 5, false));
    }
    // OneDrive로 이동된 실제 바탕화면 등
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
    let name_tokens = significant_name_tokens(&query.name);

    for (root, max_depth, restrict_first) in roots {
        let mut stack: Vec<(PathBuf, usize)> = vec![(root, 0)];
        while let Some((dir, depth)) = stack.pop() {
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
                    if depth < max_depth {
                        if restrict_first && depth == 0 {
                            // OneDrive 전체를 훑지 않고 바탕화면류 폴더만 들어간다.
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
                let confidence = if stem_norm == name_norm {
                    if name_generic {
                        "medium"
                    } else {
                        "high"
                    }
                } else if (!name_generic && name_boundary_match(&stem, &name_norm))
                    || name_token_match(&stem, &name_tokens)
                {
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
                let data_norm = normalize(&data);
                let matched = (!name_generic && name_boundary_match(&value_name, &name_norm))
                    || (!publisher_generic && name_boundary_match(&value_name, &publisher_norm))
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
    let install_norm = normalize(&query.install_location);
    let install_match = |data: &str| {
        install_norm.chars().count() >= 6 && normalize(data).contains(&install_norm)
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
            for first in root.enum_keys().filter_map(|r| r.ok()) {
                if out.len() > 400 {
                    return out;
                }
                let first_lower = first.to_lowercase();
                if PROTECTED_FIRST.contains(&first_lower.as_str()) {
                    // Microsoft 등 보호/공용 키 아래는 이름 매칭으로 삭제하지 않는다.
                    // (경로 기반 매칭은 App Paths 등 별도 검사가 담당)
                    continue;
                }
                // 게시자 폴더(WOW6432Node\MSI 등)는 다른 제품이 있을 수 있어
                // 이름이 게시자와 같아도 통째로 지우지 않고 하위만 본다.
                let first_is_publisher = name_token_match(&first, &pub_tokens)
                    || (!publisher_norm.is_empty() && normalize(&first) == publisher_norm);
                let first_conf = match_confidence(
                    &first,
                    &name_norm,
                    &publisher_norm,
                    name_generic,
                    publisher_generic,
                )
                .or_else(|| {
                    if name_token_match(&first, &name_tokens) {
                        Some("medium")
                    } else {
                        None
                    }
                });
                if let Some(conf) = first_conf {
                    if !first_is_publisher || name_token_match(&first, &name_tokens) {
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
                        let second_conf = match_confidence(
                            &second,
                            &name_norm,
                            &publisher_norm,
                            name_generic,
                            publisher_generic,
                        )
                        .or_else(|| {
                            if name_token_match(&second, &name_tokens) {
                                Some("medium")
                            } else {
                                None
                            }
                        });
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
                                    if name_token_match(&third, &name_tokens) {
                                        push_leftover(&mut out, &mut seen, Leftover {
                                            kind: "registry".into(),
                                            label: third.clone(),
                                            size_kb: None,
                                            path: format!(
                                                r"{hive_name}|{prefix}\{first}\{second}\{third}"
                                            ),
                                            confidence: "medium".into(),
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
                let class_conf = match_confidence(
                    &sub,
                    &name_norm,
                    &publisher_norm,
                    name_generic,
                    publisher_generic,
                )
                .or_else(|| {
                    if name_token_match(&sub, &name_tokens) {
                        Some("medium")
                    } else {
                        None
                    }
                });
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
            for clsid in root.enum_keys().filter_map(|r| r.ok()) {
                if out.len() > 400 {
                    return out;
                }
                let mut matched = false;
                for server in ["InprocServer32", "LocalServer32"] {
                    if let Ok(key) = hive.open_subkey(format!(r"{prefix}\{clsid}\{server}")) {
                        let data: String = key.get_value::<String, _>("").unwrap_or_default();
                        if install_match(&data) {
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
                let conf = if install_match(&data) {
                    Some("high")
                } else {
                    match_confidence(stem, &name_norm, &publisher_norm, name_generic, publisher_generic)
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

        // 5) SharedDLLs 값: 값 이름(경로)이 설치 폴더 포함
        for prefix in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\SharedDLLs",
        ] {
            if let Ok(key) = hive.open_subkey(prefix) {
                for (value_name, _) in key.enum_values().filter_map(|r| r.ok()) {
                    if install_match(&value_name) {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "regvalue".into(),
                            label: value_name.clone(),
                            size_kb: None,
                            path: format!(r"{hive_name}|{prefix}::{value_name}"),
                            confidence: "high".into(),
                            reason: "SharedDLLs 등록 경로가 설치 폴더예요".into(),
                        });
                    }
                }
            }
        }

        // 6) Shell Extensions Approved 값: 데이터(이름) 매칭
        for prefix in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Extensions\Approved",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Shell Extensions\Approved",
        ] {
            if let Ok(key) = hive.open_subkey(prefix) {
                for (value_name, _) in key.enum_values().filter_map(|r| r.ok()) {
                    let data: String = key.get_value::<String, _>(&value_name).unwrap_or_default();
                    if match_confidence(&data, &name_norm, &publisher_norm, name_generic, publisher_generic).is_some() {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "regvalue".into(),
                            label: data.clone(),
                            size_kb: None,
                            path: format!(r"{hive_name}|{prefix}::{value_name}"),
                            confidence: "medium".into(),
                            reason: "탐색기 확장 승인 목록에 이름이 남아 있어요".into(),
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
                    let mut conf = match_confidence(
                        &sub,
                        &name_norm,
                        &publisher_norm,
                        name_generic,
                        publisher_generic,
                    );
                    if conf.is_none() {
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
                                    if install_match(&data) {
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
                    if install_match(&value_name) {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "regvalue".into(),
                            label: value_name.clone(),
                            size_kb: None,
                            path: format!(r"{hive_name}|{prefix}::{value_name}"),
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
            let mut full_typelib_guids: HashSet<String> = HashSet::new();
            if let Ok(root) = hive.open_subkey(format!(r"{prefix}\TypeLib")) {
                for guid in root.enum_keys().filter_map(|r| r.ok()) {
                    if out.len() > 400 {
                        return out;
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
                                if install_match(&data) {
                                    matched = true;
                                }
                            }
                        }
                        if let Ok(vkey) =
                            hive.open_subkey(format!(r"{prefix}\TypeLib\{guid}\{version}"))
                        {
                            let helpdir: String =
                                vkey.get_value::<String, _>("HELPDIR").unwrap_or_default();
                            if install_match(&helpdir) {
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
                        full_typelib_guids.insert(guid.to_lowercase());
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
            // Interface: ProxyStub CLSID 서버 경로가 설치 폴더이거나,
            // 프로그램 TypeLib GUID를 참조하면 지운다.
            if let Ok(root) = hive.open_subkey(format!(r"{prefix}\Interface")) {
                for iid in root.enum_keys().filter_map(|r| r.ok()) {
                    if out.len() > 400 {
                        return out;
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
                                if install_match(&data) {
                                    matched = true;
                                }
                            }
                        }
                    }
                    if !matched {
                        let typelib_ref = hive
                            .open_subkey(format!(r"{prefix}\Interface\{iid}"))
                            .and_then(|k| k.get_value::<String, _>("TypeLib"))
                            .unwrap_or_default();
                        if full_typelib_guids.contains(&typelib_ref.to_lowercase()) {
                            matched = true;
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
            // AppID: 값(DllSurrogate 등) 경로가 설치 폴더일 때만 지운다.
            if let Ok(root) = hive.open_subkey(format!(r"{prefix}\AppID")) {
                for sub in root.enum_keys().filter_map(|r| r.ok()) {
                    if let Ok(key) = root.open_subkey(&sub) {
                        let matched = key.enum_values().filter_map(|r| r.ok()).any(
                            |(value_name, _)| {
                                let data: String =
                                    key.get_value::<String, _>(&value_name).unwrap_or_default();
                                install_match(&data)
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

        // 10) 파일 연결·URL 프로토콜: 실행 명령 경로가 설치 폴더인 ProgID/프로토콜과,
        // 그 ProgID를 가리키는 확장자 연결만 정리한다. 다른 프로그램 연결은 건드리지 않는다.
        for prefix in [r"SOFTWARE\Classes", r"SOFTWARE\WOW6432Node\Classes"] {
            let Ok(root) = hive.open_subkey(prefix) else {
                continue;
            };
            let subs: Vec<String> = root.enum_keys().filter_map(|r| r.ok()).collect();
            let mut progids: HashSet<String> = HashSet::new();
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
                let command_match = install_match(&command);
                let name_match = match_confidence(
                    sub,
                    &name_norm,
                    &publisher_norm,
                    name_generic,
                    publisher_generic,
                )
                .is_some()
                    || name_token_match(sub, &name_tokens);
                if command_match || name_match {
                    progids.insert(sub.to_lowercase());
                }
                if command_match {
                    // URL Protocol 값이 있으면 프로토콜 핸들러 등록이다.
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
                        confidence: "high".into(),
                        reason: if is_protocol {
                            "URL 프로토콜 핸들러가 설치 폴더를 가리켜요".into()
                        } else {
                            "파일 연결 ProgID 실행 명령이 설치 폴더를 가리켜요".into()
                        },
                    });
                }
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
                    .filter(|n| progids.contains(&n.to_lowercase()))
                    .collect();
                let only_ours = open_with
                    .iter()
                    .all(|n| progids.contains(&n.to_lowercase()));
                if progids.contains(&default_progid) && only_ours {
                    // 이 확장자 연결이 프로그램 전용일 때만 키 전체를 지운다.
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "registry".into(),
                        label: sub.clone(),
                        size_kb: None,
                        path: format!(r"{hive_name}|{prefix}\{sub}"),
                        confidence: "high".into(),
                        reason: "확장자 연결이 삭제한 프로그램만 가리켜요".into(),
                    });
                } else {
                    // 다른 프로그램도 쓰는 연결은 기본값을 건드리지 않고
                    // 프로그램의 OpenWithProgids 항목만 뺀다.
                    for value_name in ours {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "regvalue".into(),
                            label: format!("{sub} 연결 목록의 {value_name}"),
                            size_kb: None,
                            path: format!(
                                r"{hive_name}|{prefix}\{sub}\OpenWithProgids::{value_name}"
                            ),
                            confidence: "high".into(),
                            reason: "확장자 연결 목록에 프로그램 항목이 남아 있어요".into(),
                        });
                    }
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
                if install_match(&manifest) {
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
                    if install_match(&library) {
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
                        install_match(&data)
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
#[cfg(windows)]
fn scan_env_path(query: &LeftoverQuery) -> Vec<Leftover> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let install_norm = normalize(&query.install_location);
    if install_norm.chars().count() < 6 {
        return out;
    }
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
            let seg = segment.trim();
            if seg.is_empty() {
                continue;
            }
            let seg_norm = normalize(&expand_env(seg));
            if seg_norm == install_norm || seg_norm.starts_with(&install_norm) {
                push_leftover(&mut out, &mut seen, Leftover {
                    kind: "envpath".into(),
                    label: format!("PATH: {seg}"),
                    size_kb: None,
                    path: format!(r"{hive_name}|{key_path}::Path::{seg}"),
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
fn scan_filesystem_deep(query: &LeftoverQuery) -> Vec<Leftover> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let name_generic = is_generic_name(&query.name);
    let publisher_generic = is_generic_name(&query.publisher);
    let name_norm = normalize(&query.name);
    let publisher_norm = normalize(&query.publisher);
    let install_lower = expand_env(query.install_location.trim().trim_matches('"')).to_lowercase();
    let name_tokens = significant_name_tokens(&query.name);

    let mut bases: Vec<(PathBuf, &str)> = Vec::new();
    for (var, label) in [
        ("ProgramFiles", "Program Files"),
        ("ProgramFiles(x86)", "Program Files (x86)"),
        ("ProgramData", "ProgramData"),
        ("LOCALAPPDATA", "AppData Local"),
        ("APPDATA", "AppData Roaming"),
        ("TEMP", "Temp"),
        ("PUBLIC", "Public"),
    ] {
        if let Some(p) = env_path(var) {
            bases.push((p, label));
        }
    }
    if let Some(profile) = env_path("USERPROFILE") {
        bases.push((profile.join("Documents"), "문서"));
        bases.push((profile.join("Downloads"), "다운로드"));
        bases.push((profile.join("Desktop"), "바탕화면"));
    }
    for (label, path) in user_shell_folders() {
        let label: &'static str = match label.as_str() {
            "문서" => "문서",
            "다운로드" => "다운로드",
            _ => "바탕화면",
        };
        bases.push((path, label));
    }
    for var in ["OneDrive", "OneDriveConsumer"] {
        if let Some(p) = env_path(var) {
            bases.push((p, "OneDrive"));
        }
    }

    for (base, base_label) in &bases {
        let Ok(entries) = std::fs::read_dir(base) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if !install_lower.is_empty()
                && path.to_string_lossy().to_lowercase() == install_lower
            {
                continue; // 설치 폴더는 scan_folders가 담당
            }
            let entry_name = entry.file_name().to_string_lossy().to_string();
            let stem = path
                .file_stem()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| entry_name.clone());
            let conf = match_confidence(&entry_name, &name_norm, &publisher_norm, name_generic, publisher_generic)
                .or_else(|| match_confidence(&stem, &name_norm, &publisher_norm, name_generic, publisher_generic))
                .or_else(|| {
                    if name_token_match(&entry_name, &name_tokens)
                        || name_token_match(&stem, &name_tokens)
                    {
                        Some("medium")
                    } else {
                        None
                    }
                });
            if let Some(conf) = conf {
                let is_dir = path.is_dir();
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
    let mut exe_stems: Vec<String> = Vec::new();
    if !query.install_location.trim().is_empty() {
        let install_dir = PathBuf::from(expand_env(query.install_location.trim().trim_matches('"')));
        if let Ok(entries) = std::fs::read_dir(&install_dir) {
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
    if let Some(root) = env_path("SystemRoot") {
        let prefetch = root.join("Prefetch");
        if let Ok(entries) = std::fs::read_dir(&prefetch) {
            for entry in entries.filter_map(|e| e.ok()) {
                let path = entry.path();
                if !path.extension().map(|e| e.to_string_lossy().to_lowercase() == "pf").unwrap_or(false) {
                    continue;
                }
                let stem = path.file_stem().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                let stem_norm = normalize(&stem);
                let matched = exe_stems.iter().any(|e| !e.is_empty() && stem_norm.starts_with(e))
                    || (!name_generic && name_boundary_match(&stem, &name_norm));
                if matched {
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "file".into(),
                        label: entry.file_name().to_string_lossy().to_string(),
                        size_kb: leftover_size_kb(&path),
                        path: path.to_string_lossy().to_string(),
                        confidence: "medium".into(),
                        reason: "Prefetch 실행 기록이 남아 있어요".into(),
                    });
                }
            }
        }
    }

    // Recent 바로가기 이름 매칭
    if let Some(appdata) = env_path("APPDATA") {
        let recent = appdata.join(r"Microsoft\Windows\Recent");
        if let Ok(entries) = std::fs::read_dir(&recent) {
            for entry in entries.filter_map(|e| e.ok()) {
                let path = entry.path();
                if !path.extension().map(|e| e.to_string_lossy().to_lowercase() == "lnk").unwrap_or(false) {
                    continue;
                }
                let stem = path.file_stem().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                if match_confidence(&stem, &name_norm, &publisher_norm, name_generic, publisher_generic).is_some()
                    || name_token_match(&stem, &name_tokens)
                {
                    push_leftover(&mut out, &mut seen, Leftover {
                        kind: "shortcut".into(),
                        label: stem,
                        size_kb: leftover_size_kb(&path),
                        path: path.to_string_lossy().to_string(),
                        confidence: "low".into(),
                        reason: "최근 항목 바로가기가 남아 있어요".into(),
                    });
                }
            }
        }
    }

    // MSI 캐시: Windows\Installer\{GUID} 폴더 (GUID는 Uninstall 키와 동일)
    if let Some(root) = env_path("SystemRoot") {
        let installer = root.join("Installer");
        let guid = query.id.as_deref().and_then(|id| {
            let start = id.find('{')?;
            let end = id.find('}')?;
            if end > start { Some(id[start..=end].to_string()) } else { None }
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
        // 이름이 일치하는 Installer 하위 폴더
        if !name_generic && name_norm.chars().count() >= 4 {
            if let Ok(entries) = std::fs::read_dir(&installer) {
                for entry in entries.filter_map(|e| e.ok()) {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let entry_name = entry.file_name().to_string_lossy().to_string();
                    if name_boundary_match(&entry_name, &name_norm) {
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: "folder".into(),
                            label: entry_name,
                            size_kb: leftover_size_kb(&path),
                            path: path.to_string_lossy().to_string(),
                            confidence: "medium".into(),
                            reason: "Windows Installer 폴더에 이름이 일치하는 항목이 있어요".into(),
                        });
                    }
                }
            }
        }
    }

    // AppData Local/Roaming 2~3단계: 이름에 프로그램명이 포함된 파일/폴더
    // (예: Roaming\IObit\...\PhotoCraft.history)
    if (!name_generic && name_norm.chars().count() >= 4) || !name_tokens.is_empty() {
        for var in ["LOCALAPPDATA", "APPDATA"] {
            let Some(base) = env_path(var) else { continue };
            let mut stack: Vec<(PathBuf, usize)> = vec![(base, 0)];
            while let Some((dir, depth)) = stack.pop() {
                let Ok(entries) = std::fs::read_dir(&dir) else { continue };
                for entry in entries.filter_map(|e| e.ok()) {
                    let path = entry.path();
                    let entry_name = entry.file_name().to_string_lossy().to_string();
                    // 우리 앱 데이터(백업 .reg 포함)는 제외
                    if entry_name == "io.github.leeyuj1n.dohwa-cleaner" {
                        continue;
                    }
                    let is_symlink = entry
                        .file_type()
                        .map(|t| t.is_symlink())
                        .unwrap_or(false);
                    let matched = depth >= 1
                        && (name_boundary_match(&entry_name, &name_norm)
                            || name_token_match(&entry_name, &name_tokens));
                    if matched {
                        let is_dir = path.is_dir() && !is_symlink;
                        push_leftover(&mut out, &mut seen, Leftover {
                            kind: if is_dir { "folder" } else { "file" }.into(),
                            label: entry_name,
                            size_kb: leftover_size_kb(&path),
                            path: path.to_string_lossy().to_string(),
                            confidence: "medium".into(),
                            reason: "AppData 하위에 프로그램 이름이 포함된 항목이 있어요".into(),
                        });
                        continue; // 매칭된 폴더 안은 더 들어가지 않음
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

#[cfg(windows)]
fn scan_leftovers_impl(
    query: LeftoverQuery,
    monitors: Vec<MonitorRecord>,
) -> Result<Vec<Leftover>, String> {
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
    // 상위 폴더가 목록에 있으면 그 아래 하위 파일/폴더는 중복이라 제거한다.
    // (폴더 삭제로 충분하고, 하위 항목이 "이미 없음" 실패로 표시되는 것을 막는다)
    let norm_fs = |path: &str| {
        path.trim()
            .trim_matches('"')
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    let folder_paths: Vec<String> = out
        .iter()
        .filter(|i| i.kind == "folder")
        .map(|i| norm_fs(&i.path))
        .collect();
    out.retain(|item| {
        if !matches!(item.kind.as_str(), "folder" | "file" | "shortcut") {
            return true;
        }
        let item_path = norm_fs(&item.path);
        !folder_paths.iter().any(|folder| {
            item_path.len() > folder.len()
                && item_path.starts_with(folder.as_str())
                && item_path[folder.len()..].starts_with('\\')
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
    // Windows 폴더 아래는 전부 거부 (Prefetch .pf, Installer {GUID} 캐시만 예외)
    if components.first().map(|c| c.as_str()) == Some("windows") {
        let is_prefetch = components.len() == 3
            && components[1] == "prefetch"
            && components[2].ends_with(".pf");
        let is_msi_cache = components.len() >= 3
            && components[1] == "installer"
            && components[2].starts_with('{')
            && components[2].ends_with('}')
            && components[2].chars().count() == 38;
        if !is_prefetch && !is_msi_cache {
            return Err("Windows 폴더 안의 항목은 삭제할 수 없어요.".into());
        }
        return Ok(canonical);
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
    // 성능 카운터 키만 정확히 허용: SYSTEM\CurrentControlSet\Services\<서비스>\Performance
    if hive == "HKLM"
        && segments.len() == 5
        && segments[0] == "system"
        && segments[1] == "currentcontrolset"
        && segments[2] == "services"
        && segments[4] == "performance"
    {
        return Ok(());
    }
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
        "policies" | "windows" => {
            Err("보호된 레지스트리 키는 삭제할 수 없어요.".into())
        }
        "classes" => {
            // Classes 루트와 공용 루트(CLSID/Interface 등) 자체는 거부,
            // 그 아래 특정 등록 키만 허용한다.
            if rest.len() < 2 {
                return Err("보호된 레지스트리 키는 삭제할 수 없어요.".into());
            }
            const PROTECTED_CLASSES: [&str; 5] =
                ["clsid", "interface", "typelib", "appid", "component categories"];
            if PROTECTED_CLASSES.contains(&rest[1].as_str()) && rest.len() < 3 {
                return Err("보호된 레지스트리 키는 삭제할 수 없어요.".into());
            }
            Ok(())
        }
        "microsoft" => {
            if rest.len() < 2 {
                return Err("보호된 레지스트리 키는 삭제할 수 없어요.".into());
            }
            if rest[1] != "windows" {
                // SOFTWARE\Microsoft\<특정 프로그램>
                return Ok(());
            }
            // Microsoft\Windows 아래는 App Paths/Uninstall/WINEVT 특정 키만 허용
            let joined = rest.join("\\");
            if ((joined.contains("currentversion\\app paths\\")
                || joined.contains("currentversion\\uninstall\\"))
                && rest.len() >= 5)
                || ((joined.contains("currentversion\\winevt\\publishers\\")
                    || joined.contains("currentversion\\winevt\\channels\\"))
                    && rest.len() == 6)
            {
                Ok(())
            } else {
                Err("보호된 레지스트리 키는 삭제할 수 없어요.".into())
            }
        }
        _ => Ok(()),
    }
}


/// 레지스트리 "값" 삭제가 허용되는 키인지 검증한다.
fn validate_registry_value_delete(hive: &str, key_path: &str) -> Result<(), String> {
    if hive != "HKLM" && hive != "HKCU" {
        return Err("허용되지 않은 레지스트리 하이브예요.".into());
    }
    let lower = key_path.to_lowercase();
    const ALLOWED_SUFFIXES: [&str; 6] = [
        r"\currentversion\shareddlls",
        r"\explorer\shell extensions\approved",
        r"\shell\muicache",
        r"\shellnoroam\muicache",
        r"\currentversion\run",
        r"\currentversion\runonce",
    ];
    if ALLOWED_SUFFIXES.iter().any(|suf| lower.ends_with(suf)) {
        return Ok(());
    }
    // 그 외에는 키 삭제 허용 범위 안의 키에서만 값을 지운다.
    validate_registry_delete(hive, key_path)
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
    let backup_text = backup_file.to_string_lossy().to_string();
    let run_export = |extra: Option<&str>| -> Result<bool, String> {
        let mut args: Vec<&str> = vec!["export", &key_name, &backup_text, "/y"];
        if let Some(flag) = extra {
            args.push(flag);
        }
        let out = std::process::Command::new("reg.exe")
            .args(&args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("레지스트리 백업 실행 실패: {e}"))?;
        Ok(out.status.success() && backup_file.exists())
    };
    if run_export(None)? {
        return Ok(());
    }
    // WOW6432Node 등 32비트 뷰 키는 /reg:32로 한 번 더 시도한다.
    if run_export(Some("/reg:32"))? {
        return Ok(());
    }
    Err("레지스트리 백업에 실패해서 삭제하지 않았어요.".into())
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
            // 상위 폴더가 먼저 지워졌거나 이미 없으면 완료로 본다.
            let raw_path = PathBuf::from(item.path.trim().trim_matches('"'));
            let is_missing = |p: &Path| {
                matches!(
                    std::fs::symlink_metadata(p),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                )
            };
            if is_missing(&raw_path) {
                return Ok(item.path.clone());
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
            let result = if use_trash {
                trash::delete(&path).map_err(|e| format!("휴지통으로 보내기 실패: {e}"))
            } else if path.is_dir() {
                std::fs::remove_dir_all(&path).map_err(|e| format!("폴더 삭제 실패: {e}"))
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
                .ok_or_else(|| fail("잘못된 레지스트리 경로예요.".into()))?;
            validate_registry_delete(hive_name, path).map_err(fail)?;
            // 이미 없는 키는 성공으로 본다.
            {
                let hive_check = if hive_name == "HKLM" {
                    RegKey::predef(HKEY_LOCAL_MACHINE)
                } else {
                    RegKey::predef(HKEY_CURRENT_USER)
                };
                if hive_check.open_subkey(path).is_err() {
                    return Ok(item.path.clone());
                }
            }
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(format!(
                    "{:03}-{}.reg",
                    index,
                    sanitize_file_name(path.rsplit('\\').next().unwrap_or(path))
                ));
                // 백업 설정이 켜져 있으면 백업에 성공한 경우에만 삭제한다.
                // 단, 그 사이 키가 사라졌으면 이미 삭제된 것으로 보고 완료 처리한다.
                if let Err(e) = export_registry_key(hive_name, path, &backup_file) {
                    let hive_check = if hive_name == "HKLM" {
                        RegKey::predef(HKEY_LOCAL_MACHINE)
                    } else {
                        RegKey::predef(HKEY_CURRENT_USER)
                    };
                    if hive_check.open_subkey(path).is_err() {
                        return Ok(item.path.clone());
                    }
                    return Err(fail(e));
                }
            }
            let hive = if hive_name == "HKLM" {
                RegKey::predef(HKEY_LOCAL_MACHINE)
            } else {
                RegKey::predef(HKEY_CURRENT_USER)
            };
            match hive.delete_subkey_all(path) {
                Ok(()) => Ok(item.path.clone()),
                Err(first_err) => {
                    // WOW6432Node 등 뷰 문제로 실패하면 reg.exe로 한 번 더 시도한다.
                    let key_name = format!("{hive_name}\\{path}");
                    let (ok, text) =
                        run_hidden("reg.exe", &["delete", &key_name, "/f"]).map_err(fail)?;
                    if ok || hive.open_subkey(path).is_err() {
                        Ok(item.path.clone())
                    } else {
                        Err(fail(format!(
                            "레지스트리 키 삭제 실패: {first_err} / {}",
                            text.trim().chars().take(160).collect::<String>()
                        )))
                    }
                }
            }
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
            {
                let hive_check = if hive_name == "HKLM" {
                    RegKey::predef(HKEY_LOCAL_MACHINE)
                } else {
                    RegKey::predef(HKEY_CURRENT_USER)
                };
                match hive_check.open_subkey(key_path) {
                    Err(_) => return Ok(item.path.clone()),
                    Ok(key) if key.get_raw_value(value_name).is_err() => {
                        return Ok(item.path.clone());
                    }
                    _ => {}
                }
            }
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(format!(
                    "{:03}-startup-{}.reg",
                    index,
                    sanitize_file_name(value_name)
                ));
                export_registry_key(hive_name, key_path, &backup_file).map_err(fail)?;
            }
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

        "regvalue" => {
            let (hive_name, rest) = item
                .path
                .split_once('|')
                .ok_or_else(|| fail("잘못된 레지스트리 값 경로예요.".into()))?;
            let (key_path, value_name) = rest
                .split_once("::")
                .ok_or_else(|| fail("잘못된 레지스트리 값 경로예요.".into()))?;
            validate_registry_value_delete(hive_name, key_path).map_err(fail)?;
            {
                let hive_check = if hive_name == "HKLM" {
                    RegKey::predef(HKEY_LOCAL_MACHINE)
                } else {
                    RegKey::predef(HKEY_CURRENT_USER)
                };
                match hive_check.open_subkey(key_path) {
                    Err(_) => return Ok(item.path.clone()),
                    Ok(key) if key.get_raw_value(value_name).is_err() => {
                        return Ok(item.path.clone());
                    }
                    _ => {}
                }
            }
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(format!(
                    "{:03}-regvalue-{}.reg",
                    index,
                    sanitize_file_name(key_path.rsplit('\\').next().unwrap_or(key_path))
                ));
                export_registry_key(hive_name, key_path, &backup_file).map_err(fail)?;
            }
            let hive = if hive_name == "HKLM" {
                RegKey::predef(HKEY_LOCAL_MACHINE)
            } else {
                RegKey::predef(HKEY_CURRENT_USER)
            };
            let key = hive
                .open_subkey_with_flags(key_path, winreg::enums::KEY_SET_VALUE)
                .map_err(|e| fail(format!("레지스트리 키 열기 실패: {e}")))?;
            key.delete_value(value_name)
                .map_err(|e| fail(format!("레지스트리 값 삭제 실패: {e}")))?;
            Ok(item.path.clone())
        }
        "envpath" => {
            // "HKLM|SYSTEM\...\Environment::Path::구간"
            let (hive_name, rest) = item
                .path
                .split_once('|')
                .ok_or_else(|| fail("잘못된 PATH 경로예요.".into()))?;
            let mut parts = rest.splitn(3, "::");
            let key_path = parts.next().unwrap_or_default();
            let value_name = parts.next().unwrap_or_default();
            let segment = parts.next().unwrap_or_default();
            let allowed = (hive_name == "HKLM"
                && key_path == r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
                || (hive_name == "HKCU" && key_path == "Environment");
            if !allowed || value_name != "Path" || segment.is_empty() {
                return Err(fail("허용되지 않은 PATH 경로예요.".into()));
            }
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(format!("{:03}-envpath-{hive_name}.reg", index));
                export_registry_key(hive_name, key_path, &backup_file).map_err(fail)?;
            }
            let hive = if hive_name == "HKLM" {
                RegKey::predef(HKEY_LOCAL_MACHINE)
            } else {
                RegKey::predef(HKEY_CURRENT_USER)
            };
            let key = hive
                .open_subkey(key_path)
                .map_err(|e| fail(format!("환경 변수 키 열기 실패: {e}")))?;
            let current: String = key.get_value::<String, _>("Path").unwrap_or_default();
            let seg_norm = normalize(&expand_env(segment));
            let kept: Vec<&str> = current
                .split(';')
                .filter(|seg| {
                    let t = seg.trim();
                    !t.is_empty() && normalize(&expand_env(t)) != seg_norm
                })
                .collect();
            let new_value = kept.join(";");
            if new_value == current {
                return Ok(item.path.clone()); // 이미 제거됨
            }
            let reg_key = format!(r"{hive_name}\{key_path}");
            let (ok, text) = run_hidden(
                "reg.exe",
                &[
                    "add",
                    &reg_key,
                    "/v",
                    "Path",
                    "/t",
                    "REG_EXPAND_SZ",
                    "/d",
                    &new_value,
                    "/f",
                ],
            )
            .map_err(fail)?;
            if ok {
                Ok(item.path.clone())
            } else {
                Err(fail(format!(
                    "PATH 수정 실패(관리자 권한이 필요할 수 있어요): {}",
                    text.trim().chars().take(200).collect::<String>()
                )))
            }
        }
        "service" => {
            let name = validate_external_name(&item.path, false).map_err(fail)?;
            if let Some(backup_dir) = backup_dir {
                let backup_file = backup_dir.join(format!(
                    "{:03}-service-{}.reg",
                    index,
                    sanitize_file_name(&name)
                ));
                export_registry_key(
                    "HKLM",
                    &format!(r"SYSTEM\CurrentControlSet\Services\{name}"),
                    &backup_file,
                )
                .map_err(fail)?;
            }
            let _ = run_hidden("sc.exe", &["stop", &name]);
            let (ok, text) = run_hidden("sc.exe", &["delete", &name]).map_err(fail)?;
            // 1072: 이미 삭제 표시됨 (재부팅 후 사라짐)도 성공으로 본다.
            if ok || text.contains("1072") {
                Ok(item.path.clone())
            } else {
                Err(fail(format!(
                    "서비스 삭제 실패(관리자 권한이 필요할 수 있어요): {}",
                    text.trim().chars().take(200).collect::<String>()
                )))
            }
        }
        "task" => {
            let name = validate_external_name(&item.path, true).map_err(fail)?;
            let (ok, text) =
                run_hidden("schtasks.exe", &["/delete", "/tn", &name, "/f"]).map_err(fail)?;
            if ok {
                Ok(item.path.clone())
            } else {
                Err(fail(format!(
                    "예약 작업 삭제 실패: {}",
                    text.trim().chars().take(200).collect::<String>()
                )))
            }
        }
        "firewall" => {
            let name = validate_external_name(&item.path, false).map_err(fail)?;
            let rule_arg = format!("name={name}");
            let (ok, text) = run_hidden(
                "netsh.exe",
                &["advfirewall", "firewall", "delete", "rule", &rule_arg],
            )
            .map_err(fail)?;
            if ok {
                Ok(item.path.clone())
            } else {
                Err(fail(format!(
                    "방화벽 규칙 삭제 실패(관리자 권한이 필요할 수 있어요): {}",
                    text.trim().chars().take(200).collect::<String>()
                )))
            }
        }
        "driver" => {
            let name = item.path.trim().to_string();
            if !is_published_driver_name(&name) {
                return Err(fail("잘못된 드라이버 패키지 이름이에요.".into()));
            }
            // 백업 설정이 켜져 있으면 드라이버를 내보낸 뒤에만 삭제한다.
            if let Some(backup_dir) = backup_dir {
                let export_dir = backup_dir.join(format!(
                    "driver-{}",
                    sanitize_file_name(name.trim_end_matches(".inf"))
                ));
                std::fs::create_dir_all(&export_dir)
                    .map_err(|e| fail(format!("드라이버 백업 폴더 생성 실패: {e}")))?;
                let (ok, text) = run_hidden(
                    "pnputil.exe",
                    &[
                        "/export-driver",
                        &name,
                        &export_dir.to_string_lossy(),
                    ],
                )
                .map_err(fail)?;
                if !ok {
                    return Err(fail(format!(
                        "드라이버 백업에 실패해서 삭제하지 않았어요: {}",
                        text.trim().chars().take(200).collect::<String>()
                    )));
                }
            }
            let (ok, text) = run_hidden(
                "pnputil.exe",
                &["/delete-driver", &name, "/uninstall"],
            )
            .map_err(fail)?;
            if ok {
                Ok(item.path.clone())
            } else {
                Err(fail(format!(
                    "드라이버 삭제 실패(관리자 권한이 필요하거나 사용 중일 수 있어요): {}",
                    text.trim().chars().take(200).collect::<String>()
                )))
            }
        }
        _ => Err(fail("알 수 없는 항목 종류예요.".into())),
    }
}

/// 항목들을 병렬로 삭제한다 (한 번에 최대 8개 스레드).
#[cfg(windows)]
fn delete_items_parallel(
    items: &[DeleteItem],
    use_trash: bool,
    backup_dir: Option<&Path>,
) -> (Vec<String>, Vec<DeleteFailure>) {
    let mut deleted: Vec<String> = Vec::new();
    let mut failed: Vec<DeleteFailure> = Vec::new();
    let indexed: Vec<(usize, &DeleteItem)> = items.iter().enumerate().collect();
    for chunk in indexed.chunks(8) {
        let results: Vec<Result<String, DeleteFailure>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|(index, item)| {
                    scope.spawn(move || delete_one_item(*index, item, use_trash, backup_dir))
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
    (deleted, failed)
}


/// 삭제 대상 폴더 아래 경로로 실행 중인 프로세스를 종료한다.
/// 시스템 폴더의 프로세스와 우리 앱 자신은 건드리지 않는다. 종료한 개수를 반환.
#[cfg(windows)]
fn kill_processes_under(folders: &[PathBuf]) -> u32 {
    let mut prefixes: Vec<String> = Vec::new();
    for folder in folders {
        // 보호/시스템 폴더를 가리키면 프로세스를 건드리지 않는다.
        // 폴더가 이미 지워졌어도 그 경로로 실행 중인 프로세스는 종료 대상이다.
        let folder_text = folder.to_string_lossy().to_string();
        let lower = folder_text.to_lowercase();
        let looks_system = lower.contains(":\\windows\\")
            || lower.trim_end_matches('\\').matches('\\').count() < 1;
        if looks_system
            || (folder.exists() && validate_fs_delete(&folder_text).is_err())
        {
            continue;
        }
        let prefix = format!("{}\\", folder.to_string_lossy().trim_end_matches('\\'));
        if !prefixes.iter().any(|p| p.eq_ignore_ascii_case(&prefix)) {
            prefixes.push(prefix);
        }
        if prefixes.len() >= 20 {
            break;
        }
    }
    if prefixes.is_empty() {
        return 0;
    }
    let list = prefixes
        .iter()
        .map(|p| format!("'{}'", ps_escape(p)))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "$n = 0; $prefixes = @({list}); Get-Process | ForEach-Object {{ $proc = $_; if ($proc.Id -eq {self_pid} -or $proc.Id -le 4 -or -not $proc.Path) {{ return }}; if ($proc.Path.StartsWith(($env:SystemRoot + '\\'), [System.StringComparison]::OrdinalIgnoreCase)) {{ return }}; foreach ($pre in $prefixes) {{ if ($proc.Path.StartsWith($pre, [System.StringComparison]::OrdinalIgnoreCase)) {{ try {{ Stop-Process -Id $proc.Id -Force -ErrorAction Stop; $n++ }} catch {{}}; break }} }} }}; Write-Output $n",
        self_pid = std::process::id()
    );
    let killed = match run_powershell(&script, false) {
        Ok((_, text)) => text
            .lines()
            .last()
            .and_then(|l| l.trim().parse::<u32>().ok())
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
fn kill_processes_under(_folders: &[PathBuf]) -> u32 {
    0
}

/// 삭제 항목에서 프로세스 종료 대상 폴더를 뽑는다.
/// 폴더 항목 자체와, 실행 파일이 들어 있는 부모 폴더가 대상이다.
fn fs_target_folders(items: &[DeleteItem]) -> Vec<PathBuf> {
    let mut folders: Vec<PathBuf> = Vec::new();
    for item in items {
        let path = PathBuf::from(item.path.trim().trim_matches('"'));
        let folder = match item.kind.as_str() {
            "folder" => Some(path),
            "file" => {
                let is_binary = path
                    .extension()
                    .map(|e| {
                        matches!(
                            e.to_string_lossy().to_lowercase().as_str(),
                            "exe" | "dll" | "sys"
                        )
                    })
                    .unwrap_or(false);
                if is_binary {
                    path.parent().map(|p| p.to_path_buf())
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(folder) = folder {
            if !folders
                .iter()
                .any(|f| f.to_string_lossy().eq_ignore_ascii_case(&folder.to_string_lossy()))
            {
                folders.push(folder);
            }
        }
    }
    folders
}

fn is_fs_kind(kind: &str) -> bool {
    matches!(kind, "folder" | "file" | "shortcut")
}

/// 삭제 전에 잠근 프로세스를 종료하고, 실패하면 한 번 더 종료 후 재시도한다.
fn delete_with_kill_retry(
    items: &[DeleteItem],
    use_trash: bool,
    backup_dir: Option<&Path>,
) -> (Vec<String>, Vec<DeleteFailure>) {
    kill_processes_under(&fs_target_folders(items));
    let (mut deleted, failed) = delete_items_parallel(items, use_trash, backup_dir);
    // 파일/폴더 실패만 프로세스 종료 후 한 번 더 시도한다.
    let failed_paths: HashSet<String> = failed.iter().map(|f| f.path.to_lowercase()).collect();
    let retry_items: Vec<DeleteItem> = items
        .iter()
        .filter(|i| is_fs_kind(&i.kind) && failed_paths.contains(&i.path.to_lowercase()))
        .cloned()
        .collect();
    if retry_items.is_empty() {
        return (deleted, failed);
    }
    kill_processes_under(&fs_target_folders(&retry_items));
    let (retry_deleted, retry_failed) =
        delete_items_parallel(&retry_items, use_trash, backup_dir);
    deleted.extend(retry_deleted);
    let retry_paths: HashSet<String> =
        retry_items.iter().map(|i| i.path.to_lowercase()).collect();
    let mut final_failed: Vec<DeleteFailure> = failed
        .into_iter()
        .filter(|f| !retry_paths.contains(&f.path.to_lowercase()))
        .collect();
    final_failed.extend(retry_failed);
    (deleted, final_failed)
}

/// 잠겨서 못 지운 파일/폴더를 재부팅 시 삭제로 예약한다 (MoveFileExW).
/// 예약에 성공한 경로와, 그래도 실패한 항목을 나눠 반환한다.
/// 폴더는 하위 파일부터 예약해야 재부팅 때 비어 있는 폴더까지 지워진다.
#[cfg(windows)]
fn schedule_reboot_delete(
    items: &[DeleteItem],
    failed: Vec<DeleteFailure>,
) -> (Vec<String>, Vec<DeleteFailure>) {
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

    let schedule_one = |path: &Path| -> bool {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            MoveFileExW(
                wide.as_ptr(),
                std::ptr::null(),
                MOVEFILE_DELAY_UNTIL_REBOOT,
            ) != 0
        }
    };

    let mut scheduled: Vec<String> = Vec::new();
    let mut still_failed: Vec<DeleteFailure> = Vec::new();
    for failure in failed {
        let item = items
            .iter()
            .find(|i| i.path.eq_ignore_ascii_case(&failure.path));
        let Some(item) = item.filter(|i| is_fs_kind(&i.kind)) else {
            still_failed.push(failure);
            continue;
        };
        let Ok(path) = validate_fs_delete(&item.path) else {
            still_failed.push(failure);
            continue;
        };
        // 하위 항목을 깊은 것부터 모은다.
        let mut entries: Vec<PathBuf> = Vec::new();
        if path.is_dir() {
            let mut stack = vec![path.clone()];
            while let Some(dir) = stack.pop() {
                if let Ok(read) = std::fs::read_dir(&dir) {
                    for entry in read.filter_map(|e| e.ok()) {
                        let entry_path = entry.path();
                        let is_symlink = entry
                            .file_type()
                            .map(|t| t.is_symlink())
                            .unwrap_or(false);
                        if entry_path.is_dir() && !is_symlink {
                            stack.push(entry_path.clone());
                        }
                        entries.push(entry_path);
                    }
                }
            }
            entries.sort_by_key(|e| std::cmp::Reverse(e.components().count()));
        }
        entries.push(path);
        let mut all_ok = true;
        for entry in &entries {
            if !schedule_one(entry) {
                all_ok = false;
            }
        }
        if all_ok {
            scheduled.push(failure.path);
        } else {
            still_failed.push(DeleteFailure {
                path: failure.path,
                error: format!(
                    "{} (재부팅 시 삭제 예약도 실패했어요. 관리자 권한이 필요할 수 있어요)",
                    failure.error
                ),
            });
        }
    }
    (scheduled, still_failed)
}

#[cfg(not(windows))]
fn schedule_reboot_delete(
    _items: &[DeleteItem],
    failed: Vec<DeleteFailure>,
) -> (Vec<String>, Vec<DeleteFailure>) {
    (Vec::new(), failed)
}

/// 관리자 권한 헬퍼에 넘기는 삭제 요청.
#[derive(Serialize, Deserialize)]
struct ElevatedRequest {
    items: Vec<DeleteItem>,
    use_trash: bool,
    backup_dir: Option<String>,
}

/// 자기 자신을 관리자 권한으로 재실행해 실패 항목만 다시 삭제한다.
/// UAC 승인이 필요하고, 거부하면 Err를 반환한다. 헬퍼 모드에서는 재귀하지 않는다.
#[cfg(windows)]
fn run_elevated_delete(
    app_data: &Path,
    items: Vec<DeleteItem>,
    use_trash: bool,
    backup_dir: Option<&Path>,
) -> Result<DeleteResult, String> {
    let stamp = now_secs();
    let request_file = app_data.join(format!("elevated-request-{stamp}.json"));
    let result_file = app_data.join(format!("elevated-result-{stamp}.json"));
    let elevated_backup = backup_dir.map(|d| d.join("elevated"));
    if let Some(dir) = &elevated_backup {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("관리자 백업 폴더 생성 실패: {e}"))?;
    }
    let request = ElevatedRequest {
        items,
        use_trash,
        backup_dir: elevated_backup
            .as_ref()
            .map(|d| d.to_string_lossy().to_string()),
    };
    let text = serde_json::to_string(&request)
        .map_err(|e| format!("관리자 삭제 요청 저장 실패: {e}"))?;
    std::fs::write(&request_file, text)
        .map_err(|e| format!("관리자 삭제 요청 저장 실패: {e}"))?;

    let exe = std::env::current_exe()
        .map_err(|e| format!("실행 파일 경로를 찾지 못했어요: {e}"))?;
    let quote = |path: &Path| path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "try {{ $p = Start-Process -FilePath '{}' -ArgumentList '--elevated-delete','{}','{}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode }} catch {{ exit 1223 }}",
        quote(&exe),
        quote(&request_file),
        quote(&result_file)
    );
    let run = run_hidden(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    );
    let result = match run {
        Ok((true, _)) => {
            let text = std::fs::read_to_string(&result_file)
                .map_err(|e| format!("관리자 삭제 결과를 읽지 못했어요: {e}"))?;
            serde_json::from_str::<DeleteResult>(&text)
                .map_err(|e| format!("관리자 삭제 결과 해석 실패: {e}"))
        }
        Ok((false, _)) => Err("관리자 권한 승인이 거부됐거나 실행에 실패했어요.".into()),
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
    if args.len() < 4 || args[1] != "--elevated-delete" {
        return None;
    }
    let request_file = PathBuf::from(&args[2]);
    let result_file = PathBuf::from(&args[3]);
    let code = (|| -> Result<(), String> {
        let text = std::fs::read_to_string(&request_file)
            .map_err(|e| format!("요청 읽기 실패: {e}"))?;
        let request: ElevatedRequest =
            serde_json::from_str(&text).map_err(|e| format!("요청 해석 실패: {e}"))?;
        let backup_dir = request.backup_dir.as_ref().map(PathBuf::from);
        if let Some(dir) = &backup_dir {
            let _ = std::fs::create_dir_all(dir);
        }
        // 헬퍼 모드에서는 관리자 재시도를 하지 않는다 (무한 재귀 방지).
        // 관리자 권한이라 잠근 프로세스 종료와 재부팅 예약까지 여기서 한다.
        let (deleted, failed) =
            delete_with_kill_retry(&request.items, request.use_trash, backup_dir.as_deref());
        let (scheduled, failed) = if request.use_trash {
            (Vec::new(), failed)
        } else {
            schedule_reboot_delete(&request.items, failed)
        };
        let result = DeleteResult {
            deleted,
            failed,
            scheduled,
            backup_dir: request.backup_dir.clone(),
        };
        let out = serde_json::to_string(&result)
            .map_err(|e| format!("결과 저장 실패: {e}"))?;
        std::fs::write(&result_file, out).map_err(|e| format!("결과 저장 실패: {e}"))?;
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
    // 레지스트리 백업 폴더는 한 번만 만들어 공유한다 (충돌 방지).
    let needs_backup = registry_backup && items.iter().any(|i| {
        matches!(
            i.kind.as_str(),
            "registry" | "regvalue" | "startup" | "service" | "envpath" | "driver"
        )
    });
    let backup_dir: Option<PathBuf> = if needs_backup {
        let base = app_data
            .join("backups")
            .join(format!("backup-{}", now_secs()));
        std::fs::create_dir_all(&base)
            .map_err(|e| format!("백업 폴더 생성 실패: {e}"))?;
        Some(base)
    } else {
        None
    };

    let (mut deleted, failed) =
        delete_with_kill_retry(&items, use_trash, backup_dir.as_deref());
    let mut scheduled: Vec<String> = Vec::new();

    // 실패 항목 중 검증 거부/이미 없음이 아닌 것은 관리자 권한으로 한 번 더 시도한다.
    let mut final_failed: Vec<DeleteFailure> = Vec::new();
    if !failed.is_empty() {
        let failed_paths: HashSet<String> =
            failed.iter().map(|f| f.path.to_lowercase()).collect();
        let retry_items: Vec<DeleteItem> = items
            .iter()
            .filter(|i| failed_paths.contains(&i.path.to_lowercase()))
            .filter(|i| {
                let err = failed
                    .iter()
                    .find(|f| f.path.to_lowercase() == i.path.to_lowercase())
                    .map(|f| f.error.as_str())
                    .unwrap_or_default();
                !err.contains("이미 없거나")
                    && !err.contains("보호된")
                    && !err.contains("허용되지 않은")
                    && !err.contains("알 수 없는")
                    && !err.contains("잘못된")
            })
            .cloned()
            .collect();
        if retry_items.is_empty() {
            final_failed = failed;
        } else {
            // 재시도 대상이 아닌 실패는 그대로 둔다.
            let retry_paths: HashSet<String> =
                retry_items.iter().map(|i| i.path.to_lowercase()).collect();
            for f in &failed {
                if !retry_paths.contains(&f.path.to_lowercase()) {
                    final_failed.push(f.clone());
                }
            }
            match run_elevated_delete(
                &app_data,
                retry_items,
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
                    let retry_failed: Vec<DeleteFailure> = failed
                        .into_iter()
                        .filter(|f| retry_paths.contains(&f.path.to_lowercase()))
                        .map(|f| DeleteFailure {
                            path: f.path,
                            error: format!("{} (관리자 재시도 실패: {e})", f.error),
                        })
                        .collect();
                    if use_trash {
                        final_failed.extend(retry_failed);
                    } else {
                        let (sched, rest) = schedule_reboot_delete(&items, retry_failed);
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
// 공통 실행 헬퍼 (창 없이 실행, 출력 캡처)
// ---------------------------------------------------------------------------

/// 명령을 창 없이 실행하고 (성공 여부, stdout+stderr)를 반환한다.
#[cfg(windows)]
fn run_hidden(program: &str, args: &[&str]) -> Result<(bool, String), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("{program} 실행 실패: {e}"))?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.trim().is_empty() {
        if !text.trim().is_empty() {
            text.push('\n');
        }
        text.push_str(&stderr);
    }
    Ok((out.status.success(), text))
}

#[cfg(not(windows))]
fn run_hidden(_program: &str, _args: &[&str]) -> Result<(bool, String), String> {
    Err("Windows에서만 사용할 수 있어요.".into())
}

/// PowerShell 스크립트를 창 없이 실행한다. 파일 선택 대화상자는 STA가 필요하다.
fn run_powershell(script: &str, sta: bool) -> Result<(bool, String), String> {
    let mut args: Vec<&str> = vec!["-NoProfile", "-NonInteractive"];
    if sta {
        args.push("-STA");
    }
    args.push("-Command");
    args.push(script);
    run_hidden("powershell.exe", &args)
}

/// PowerShell 작은따옴표 문자열 안에 넣을 수 있게 이스케이프한다.
fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

/// 서비스/작업/방화벽 규칙 이름 검증 (인젝션 방지).
/// 따옴표, 개행, 제어문자는 거부한다.
fn validate_external_name(name: &str, allow_backslash: bool) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 512 {
        return Err("잘못된 이름이에요.".into());
    }
    if name
        .chars()
        .any(|c| c == '"' || c == '\'' || c.is_control() || (!allow_backslash && c == '\\'))
    {
        return Err("허용되지 않은 문자가 들어 있어요.".into());
    }
    if name.starts_with('-') {
        return Err("허용되지 않은 이름이에요.".into());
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

/// 설치 폴더를 가리키거나 이름이 일치하는 Windows 서비스 검사.
#[cfg(windows)]
fn scan_services(query: &LeftoverQuery) -> Vec<Leftover> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let install = expand_env(query.install_location.trim().trim_matches('"'));
    let install_lower = install.trim_end_matches('\\').to_lowercase();
    let name_norm = normalize(&query.name);
    let name_generic = is_generic_name(&query.name);

    let hive = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(root) = hive.open_subkey(r"SYSTEM\CurrentControlSet\Services") else {
        return out;
    };
    for service_name in root.enum_keys().filter_map(|r| r.ok()) {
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
        // \??\ 접두사와 인자를 떼고 실행 파일 경로만 본다.
        let image_clean = image_raw.trim().trim_start_matches(r"\??\");
        let (exe, _) = parse_command(image_clean);
        let exe_lower = exe.to_lowercase();

        let path_match = install_lower.len() >= 6
            && (exe_lower == install_lower
                || exe_lower.starts_with(&format!("{install_lower}\\")));
        let name_match = !name_generic
            && (name_boundary_match(&display_name, &name_norm)
                || name_boundary_match(&service_name, &name_norm));
        if !path_match && !name_match {
            continue;
        }
        // Windows 폴더 안의 서비스는 이름만으로 지우지 않는다.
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
    let install_lower = expand_env(query.install_location.trim().trim_matches('"'))
        .trim_end_matches('\\')
        .to_lowercase();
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
        if task_name.is_empty() || task_name.eq_ignore_ascii_case("TaskName") {
            continue;
        }
        let run_path = run_col
            .and_then(|c| fields.get(c))
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        let path_match =
            install_lower.len() >= 6 && run_path.contains(&install_lower);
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
    let install_lower = expand_env(query.install_location.trim().trim_matches('"'))
        .trim_end_matches('\\')
        .to_lowercase();
    if install_lower.len() < 6 {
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
            if let Some((_, value)) = line.split_once(':') {
                let program = expand_env(value.trim()).to_lowercase();
                if program.contains(&install_lower) {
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
    let name_tokens = significant_name_tokens(&query.name);
    let pub_tokens = publisher_tokens(&query.publisher);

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
    let name = get_str("DisplayName").trim().to_string();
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
    let script = format!(
        "Remove-AppxPackage -Package '{}' -ErrorAction Stop; Write-Output 'OK'",
        ps_escape(pkg)
    );
    let (ok, text) = run_powershell(&script, false)?;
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
    installer_file: String,
    paths: Vec<String>,
    registry_keys: Vec<String>,
    startup_values: Vec<String>,
    timestamp: u64,
}

fn read_monitors(app: &AppHandle) -> Result<Vec<MonitorRecord>, String> {
    let file = app_data_file(app, "monitors.json")?;
    if !file.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(&file).map_err(|e| format!("모니터링 기록 읽기 실패: {e}"))?;
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&text).map_err(|e| format!("모니터링 기록 해석 실패: {e}"))
}

fn write_monitors(app: &AppHandle, records: &[MonitorRecord]) -> Result<(), String> {
    let file = app_data_file(app, "monitors.json")?;
    let text =
        serde_json::to_string_pretty(records).map_err(|e| format!("모니터링 기록 저장 실패: {e}"))?;
    std::fs::write(&file, text).map_err(|e| format!("모니터링 기록 저장 실패: {e}"))
}

#[tauri::command]
fn list_monitors(app: AppHandle) -> Result<Vec<MonitorRecord>, String> {
    let mut records = read_monitors(&app)?;
    records.reverse();
    Ok(records)
}

#[tauri::command]
fn delete_monitor(app: AppHandle, program_name: String) -> Result<(), String> {
    let target = normalize(&program_name);
    let mut records = read_monitors(&app)?;
    records.retain(|r| normalize(&r.program_name) != target);
    write_monitors(&app, &records)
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
    for record in monitors {
        let record_norm = normalize(&record.program_name);
        if record_norm.is_empty()
            || (record_norm != query_norm
                && !record_norm.contains(&query_norm)
                && !query_norm.contains(&record_norm))
        {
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
    ];
    for (hive_name, hive) in [
        ("HKLM", RegKey::predef(HKEY_LOCAL_MACHINE)),
        ("HKCU", RegKey::predef(HKEY_CURRENT_USER)),
    ] {
        for root in run_roots {
            if let Ok(key) = hive.open_subkey(root) {
                for (value_name, _) in key.enum_values().filter_map(|r| r.ok()) {
                    run_values.insert(format!("{hive_name}|{root}::{value_name}"));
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
    let (_, text) = run_powershell(script, true)?;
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

    // 설치 프로그램 실행 후 종료 대기 (창 표시, 권한 필요 시 상승)
    let run_installer = |path: &Path| -> Result<(), String> {
        let status = if ext == "msi" {
            std::process::Command::new("msiexec.exe")
                .args(["/i", &path.to_string_lossy()])
                .status()
        } else {
            std::process::Command::new(path).status()
        };
        match status {
            Ok(_) => Ok(()),
            Err(e) if e.raw_os_error() == Some(740) => {
                let script = if ext == "msi" {
                    format!(
                        "$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList '/i','\"{}\"' -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
                        ps_escape(&path.to_string_lossy())
                    )
                } else {
                    format!(
                        "$p = Start-Process -FilePath '{}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
                        ps_escape(&path.to_string_lossy())
                    )
                };
                run_powershell(&script, false).map(|_| ())
            }
            Err(e) => Err(format!("설치 프로그램 실행 실패: {e}")),
        }
    };
    run_installer(&installer_path)?;
    // 설치 프로그램이 자식 프로세스로 넘어가는 경우를 위해 잠깐 기다린다.
    std::thread::sleep(std::time::Duration::from_millis(1500));

    let after = take_snapshot();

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

    let record = MonitorRecord {
        program_name: program_name.clone(),
        installer_file: installer,
        paths,
        registry_keys,
        startup_values,
        timestamp: now_secs(),
    };
    let mut records = read_monitors(&app)?;
    records.retain(|r| normalize(&r.program_name) != normalize(&program_name));
    records.push(record.clone());
    write_monitors(&app, &records)?;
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
    let _ = run_powershell(&script, false);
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
            continue;
        }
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
        if let Ok(mut records) = read_monitors(&app) {
            for program in &new_programs {
                let single = new_programs.len() == 1;
                records.retain(|r| normalize(&r.program_name) != normalize(&program.name));
                records.push(MonitorRecord {
                    program_name: program.name.clone(),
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
fn set_install_watch(app: AppHandle, enabled: bool) -> bool {
    let was_on = INSTALL_WATCH_ON.swap(enabled, Ordering::SeqCst);
    // 세대를 올려 이전 스레드가 확실히 멈추게 한다.
    let generation = INSTALL_WATCH_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    if enabled && !was_on {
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
}

fn read_disabled_startup(app: &AppHandle) -> Vec<DisabledStartup> {
    let Ok(file) = app_data_file(app, "startup_disabled.json") else {
        return Vec::new();
    };
    let text = std::fs::read_to_string(&file).unwrap_or_default();
    serde_json::from_str(&text).unwrap_or_default()
}

fn write_disabled_startup(app: &AppHandle, items: &[DisabledStartup]) -> Result<(), String> {
    let file = app_data_file(app, "startup_disabled.json")?;
    let text = serde_json::to_string_pretty(items)
        .map_err(|e| format!("시작 프로그램 상태 저장 실패: {e}"))?;
    std::fs::write(&file, text).map_err(|e| format!("시작 프로그램 상태 저장 실패: {e}"))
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
                    id: format!("reg|{hive_name}|{root}|{value_name}"),
                    name: value_name,
                    command,
                    source: "registry".into(),
                    enabled: true,
                });
            }
        }
    }
    for disabled in read_disabled_startup(app) {
        items.push(StartupItem {
            id: format!(
                "reg|{}|{}|{}",
                disabled.hive, disabled.key_path, disabled.value_name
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
    use winreg::RegKey;

    if let Some(rest) = id.strip_prefix("reg|") {
        let parts: Vec<&str> = rest.splitn(3, '|').collect();
        if parts.len() != 3 {
            return Err("잘못된 시작 프로그램 식별자예요.".into());
        }
        let (hive_name, key_path, value_name) = (parts[0], parts[1], parts[2]);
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
        let mut disabled = read_disabled_startup(app);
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
            let key = hive
                .open_subkey_with_flags(key_path, KEY_SET_VALUE)
                .map_err(|e| format!("시작 프로그램 키 열기 실패(관리자 권한이 필요할 수 있어요): {e}"))?;
            key.set_value(value_name, &entry.command)
                .map_err(|e| format!("시작 프로그램 켜기 실패: {e}"))?;
            write_disabled_startup(app, &disabled)?;
        } else {
            let key = hive
                .open_subkey(key_path)
                .map_err(|e| format!("시작 프로그램 키 열기 실패: {e}"))?;
            let command: String = key
                .get_value::<String, _>(value_name)
                .map_err(|_| "이미 꺼져 있거나 없는 항목이에요.".to_string())?;
            drop(key);
            // 보관 먼저, 그다음 제거 (복원 가능하게)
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
            });
            write_disabled_startup(app, &disabled)?;
            let key = hive
                .open_subkey_with_flags(key_path, KEY_SET_VALUE)
                .map_err(|e| format!("시작 프로그램 키 열기 실패(관리자 권한이 필요할 수 있어요): {e}"))?;
            key.delete_value(value_name)
                .map_err(|e| format!("시작 프로그램 끄기 실패: {e}"))?;
        }
        return Ok(());
    }

    if let Some(path_raw) = id.strip_prefix("lnk|") {
        let path = PathBuf::from(path_raw);
        // 시작 폴더 안의 바로가기만 이름 변경을 허용한다.
        let parent_ok = path
            .parent()
            .map(|parent| {
                startup_folders()
                    .iter()
                    .any(|f| f.to_string_lossy().eq_ignore_ascii_case(&parent.to_string_lossy()))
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
        let new_path = path.with_file_name(new_name);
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

/// manifest의 __MSG_키__ 이름을 _locales에서 찾는다.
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
        let locale = manifest
            .get("default_locale")
            .and_then(|v| v.as_str())
            .unwrap_or("en");
        for loc in [locale, "en", "ko"] {
            let messages = ext_dir.join("_locales").join(loc).join("messages.json");
            if let Ok(text) = std::fs::read_to_string(&messages) {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(message) = value
                        .get(key)
                        .and_then(|v| v.get("message"))
                        .and_then(|v| v.as_str())
                    {
                        return message.to_string();
                    }
                }
            }
        }
    }
    raw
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
            let extensions_dir = profile.path().join("Extensions");
            if !extensions_dir.is_dir() {
                continue;
            }
            let profile_name = profile.file_name().to_string_lossy().to_string();
            let Ok(ext_entries) = std::fs::read_dir(&extensions_dir) else {
                continue;
            };
            for ext_entry in ext_entries.filter_map(|e| e.ok()) {
                let ext_id = ext_entry.file_name().to_string_lossy().to_string();
                if ext_id == "Temp" || !ext_entry.path().is_dir() {
                    continue;
                }
                // 버전 폴더 중 manifest.json이 있는 가장 최근 것을 쓴다.
                let Ok(version_entries) = std::fs::read_dir(ext_entry.path()) else {
                    continue;
                };
                let mut version_dirs: Vec<PathBuf> = version_entries
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.join("manifest.json").is_file())
                    .collect();
                version_dirs.sort();
                let Some(version_dir) = version_dirs.last() else {
                    continue;
                };
                let manifest_text =
                    std::fs::read_to_string(version_dir.join("manifest.json"))
                        .unwrap_or_default();
                let manifest: serde_json::Value =
                    serde_json::from_str(&manifest_text).unwrap_or(serde_json::Value::Null);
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
                        .to_string(),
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
    let canonical = validate_fs_delete(path)?;
    // Chrome/Edge 프로필의 Extensions 아래 폴더만 허용한다.
    let components = path_components_lower(&canonical);
    let under_extensions = components
        .windows(2)
        .any(|w| w[0] == "extensions" && !w[1].is_empty())
        && components.iter().any(|c| c == "user data");
    if !under_extensions {
        return Err("브라우저 확장 폴더가 아니에요.".into());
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
    let (_, text) = run_powershell(script, true)?;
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

fn shred_one_file(path: &Path) -> Result<(), String> {
    use std::io::{Seek, SeekFrom, Write};

    let meta = std::fs::metadata(path).map_err(|e| format!("파일 확인 실패: {e}"))?;
    if !meta.is_file() {
        return Err("파일만 파쇄할 수 있어요.".into());
    }
    let len = meta.len();
    // 읽기 전용이면 풀어준다.
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(path, perms);
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| format!("파일 열기 실패: {e}"))?;
    // 시간과 프로세스 id로 만든 간단한 의사난수 (xorshift64)
    let mut seed: u64 = now_secs()
        ^ ((std::process::id() as u64) << 32)
        ^ len.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    if seed == 0 {
        seed = 0x2545_F491_4F6C_DD1D;
    }
    let mut next_byte = move || -> u8 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 32) as u8
    };
    let mut buffer = vec![0u8; 64 * 1024];
    for _pass in 0..3 {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("파일 위치 이동 실패: {e}"))?;
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(buffer.len() as u64) as usize;
            for byte in buffer.iter_mut().take(chunk) {
                *byte = next_byte();
            }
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
    for raw in &paths {
        match validate_fs_delete(raw).and_then(|p| shred_one_file(&p)) {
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

#[cfg(windows)]
fn list_winget_upgrades_impl() -> Result<Vec<WingetUpgrade>, String> {
    let (ok, text) = run_hidden(
        "winget.exe",
        &["upgrade", "--accept-source-agreements"],
    )
    .map_err(|_| {
        "winget을 찾지 못했어요. Microsoft Store에서 '앱 설치 관리자'를 설치하면 사용할 수 있어요."
            .to_string()
    })?;
    let _ = ok;
    let lines: Vec<&str> = text.lines().collect();
    // 헤더 줄 찾기: Id 열과 버전 열이 있는 줄
    let header_pos = lines.iter().position(|line| {
        (char_index_of(line, "Id").is_some() || char_index_of(line, "ID").is_some())
            && (line.contains("Version") || line.contains("버전"))
    });
    let Some(header_pos) = header_pos else {
        // 업데이트가 없으면 헤더 없이 안내 문구만 나온다.
        return Ok(Vec::new());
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
        || id.chars().count() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
    {
        return Err("잘못된 패키지 id예요.".into());
    }
    // 업데이트 창이 보여도 되므로 CREATE_NO_WINDOW를 쓰지 않는다.
    let status = std::process::Command::new("winget.exe")
        .args([
            "upgrade",
            "--id",
            id,
            "--exact",
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ])
        .status()
        .map_err(|e| format!("winget 실행 실패: {e}"))?;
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

fn main() {
    // 관리자 권한 헬퍼 모드: Tauri 없이 삭제만 수행하고 종료한다.
    if let Some(code) = elevated_delete_main() {
        std::process::exit(code);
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
