pub mod analyzer;
pub mod commands;
pub mod types;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_shell::init())
        .invoke_handler(tauri::generate_handler![
            commands::analyze_file,
            commands::get_file_strings,
            commands::export_json_report,
            commands::get_system_locale,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
