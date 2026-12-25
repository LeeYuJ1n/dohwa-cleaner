fn main() {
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
                "open_url",
                "open_folder",
            ]),
        ),
    )
    .expect("failed to run tauri-build");
}
