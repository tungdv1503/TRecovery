pub mod commands;
pub mod deelevate;
pub mod error;
pub mod portable;
pub mod preview;
pub mod state;

use portable::{prepare_webview_udf, show_native_error_dialog};
use state::AppState;
use tauri::{WebviewUrl, WebviewWindowBuilder};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let udf_config = match prepare_webview_udf() {
        Ok(cfg) => cfg,
        Err(msg) => {
            show_native_error_dialog("TRecovery — Portable Runtime Error", &msg);
            std::process::exit(1);
        }
    };

    let custom_data_dir = udf_config.custom_data_dir;
    let app_state = AppState::new(udf_config.udf_volume_guid, udf_config.udf_physical_disks);

    tauri::Builder::default()
        .manage(app_state)
        .plugin(tauri_plugin_dialog::init())
        .register_asynchronous_uri_scheme_protocol("preview", preview::handle_preview_request)
        .invoke_handler(tauri::generate_handler![
            commands::app::get_app_status,
            commands::app::close_session,
            commands::app::open_last_recovery_dir,
            commands::volumes::list_volumes,
            commands::scan::start_scan,
            commands::scan::cancel_scan,
            commands::query::query_entries,
            commands::query::get_entry_detail,
            commands::query::get_text_preview,
            commands::recovery::validate_destination,
            commands::recovery::recover_entries,
            commands::recovery::cancel_recovery,
        ])
        .setup(move |app| {
            // Programmatic main window creation ensures Portable mode applies `data_directory`
            // BEFORE WebView2 initializes %LOCALAPPDATA% on C:\.
            let mut builder =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .title("TRecovery")
                    .inner_size(1240.0, 780.0)
                    .min_inner_size(1024.0, 680.0);

            if let Some(data_dir) = custom_data_dir {
                builder = builder.data_directory(data_dir);
            }

            builder.build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running TRecovery application");
}
