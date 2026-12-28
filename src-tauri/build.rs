fn main() {
    // 버전은 v0.1.0으로 고정되므로, 업데이트 감지는 단조 증가하는 빌드 ID
    // (GitHub Actions 실행 ID)로 비교한다. 워크플로가 DOHWA_BUILD_ID로
    // 주입하고 같은 값을 릴리스 자산 build-id.txt로 올린다.
    // 캐시로 복원돼도 환경변수가 바뀌면 빌드 스크립트가 다시 실행돼
    // 옛 ID가 박히지 않는다. 로컬 빌드는 ID가 0이다.
    println!("cargo:rerun-if-env-changed=DOHWA_BUILD_ID");
    let build_id = std::env::var("DOHWA_BUILD_ID")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    println!("cargo:rustc-env=DOHWA_BUILD_ID={build_id}");

    // 빌드 시각은 표시/폴백용으로 함께 박는다.
    println!("cargo:rerun-if-env-changed=DOHWA_BUILD_EPOCH");
    let epoch = std::env::var("DOHWA_BUILD_EPOCH")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
    println!("cargo:rustc-env=DOHWA_BUILD_EPOCH={epoch}");

    // 커맨드를 매니페스트에 등록하고 capability에서 허용 목록으로 관리한다.
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(
            tauri_build::AppManifest::new().commands(&[
                "app_version",
                "list_programs",
                "uninstall_program",
                "scan_leftovers",
                "cancel_scan_leftovers",
                "delete_leftovers",
                "create_restore_point",
                "add_history",
                "list_history",
                "clear_history",
                "check_update",
                "download_and_install_update",
                "open_url",
                "open_folder",
                "force_prepare",
                "list_store_apps",
                "remove_store_app",
                "monitor_install",
                "set_install_watch",
                "list_monitors",
                "delete_monitor",
                "list_startup_items",
                "set_startup_enabled",
                "list_browser_extensions",
                "delete_browser_extension",
                "pick_files_for_shred",
                "shred_files",
                "list_winget_upgrades",
                "upgrade_winget_package",
            ]),
        ),
    )
    .expect("failed to run tauri-build");
}
