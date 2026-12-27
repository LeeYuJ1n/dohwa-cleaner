fn main() {
    // 버전은 v0.1.0으로 고정되므로, 업데이트 감지는 빌드 시각으로 비교한다.
    // 빌드할 때마다 시각이 바뀌어 재컴파일이 생기는 것은 감수한다.
    // 워크플로가 주입한 빌드 시각을 우선 쓴다. 캐시로 복원돼도 환경변수가
    // 바뀌면 빌드 스크립트가 다시 실행돼 옛 시각이 박히지 않는다.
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
