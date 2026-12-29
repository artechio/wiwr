mod log_bus;

#[cfg(windows)]
mod cache;
#[cfg(windows)]
mod constants;
#[cfg(windows)]
mod explorer;
#[cfg(windows)]
mod fetch_pdb;
#[cfg(windows)]
mod inject;
#[cfg(windows)]
mod net;
#[cfg(windows)]
mod parse_pdb;
#[cfg(windows)]
mod pe_guid;
#[cfg(windows)]
mod scan_dll;
#[cfg(windows)]
mod startup;
#[cfg(windows)]
mod structural_scan;
#[cfg(windows)]
mod update;
#[cfg(windows)]
mod watch;

use log_bus::LogBus;
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PatchResult {
    ok: bool,
    message: String,
}

#[tauri::command]
fn remove_watermark(app: AppHandle, logs: State<'_, LogBus>) -> PatchResult {
    logs.clear();
    let emit = |line: String| {
        logs.push(line.clone());
        let _ = app.emit("wwr-log", line);
    };

    #[cfg(not(windows))]
    {
        emit("This app only runs on Windows.".into());
        return PatchResult {
            ok: false,
            message: "Windows only".into(),
        };
    }

    #[cfg(windows)]
    {
        match run_patch(&emit) {
            Ok(()) => {
                emit("Done. The desktop watermark should be gone.".into());
                if let Err(err) = startup::refresh_startup_install_if_enabled() {
                    emit(format!("Could not refresh the sign-in copy: {err}"));
                }
                PatchResult {
                    ok: true,
                    message: "The evaluation watermark was removed from this session.".into(),
                }
            }
            Err(err) => {
                emit(format!("ERROR: {err}"));
                PatchResult {
                    ok: false,
                    message: err,
                }
            }
        }
    }
}

#[tauri::command]
fn get_logs(logs: State<'_, LogBus>) -> Vec<String> {
    logs.snapshot()
}

#[tauri::command]
fn get_startup_enabled() -> bool {
    #[cfg(windows)]
    {
        startup::is_logon_run_enabled()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[tauri::command]
fn set_startup_enabled(enabled: bool) -> Result<bool, String> {
    #[cfg(windows)]
    {
        startup::set_logon_run(enabled)?;
        // Re-read so a missing/stale install is reported accurately.
        Ok(startup::is_logon_run_enabled())
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("Startup option is only available on Windows.".into())
    }
}

/// Interactive path: patch every running Explorer now.
#[cfg(windows)]
fn run_patch(emit: &dyn Fn(String)) -> Result<(), String> {
    emit("Waiting for the desktop shell…".into());
    explorer::wait_for_explorer();

    emit("Checking this Windows build…".into());
    let cache_key = pe_guid::shell32_cache_key(emit)?;

    emit("Finding the watermark painter…".into());
    let rva = cache::get_rva(&cache_key, emit, true)?;
    emit("Watermark painter located.".into());

    emit("Applying the fix in memory…".into());
    unsafe {
        inject::inject(rva, emit)?;
        emit("Refreshing the desktop…".into());
        inject::refresh();
    }
    Ok(())
}

/// Sign-in path. Resolve the patch location first (from the on-disk
/// shell32, usually from cache, no Explorer needed), then patch each Explorer
/// the moment its shell32 is mapped, for as long as the user is signed in.
#[cfg(windows)]
fn run_startup(slot: &watch::WatcherSlot, emit: &dyn Fn(String)) -> Result<(), String> {
    emit("Checking this Windows build…".into());
    let cache_key = pe_guid::shell32_cache_key(emit)?;
    // allow_scan is false: at sign-in we never write a heuristic guess, so a
    // wrong address can never crash Explorer on every logon.
    let rva = cache::get_rva(&cache_key, emit, false)?;
    emit("Watermark painter located.".into());
    watch::run(slot, rva, emit)
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateStatus {
    supported: bool,
    current: String,
    available: Option<String>,
    notes: String,
}

#[tauri::command]
async fn check_for_update() -> Result<UpdateStatus, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(|| {
            let found = update::check()?;
            Ok(UpdateStatus {
                supported: update::supported(),
                current: env!("CARGO_PKG_VERSION").into(),
                notes: found.as_ref().map(|m| m.notes.clone()).unwrap_or_default(),
                available: found.map(|m| m.version),
            })
        })
        .await
        .map_err(|e| e.to_string())?
    }
    #[cfg(not(windows))]
    {
        Ok(UpdateStatus {
            supported: false,
            current: env!("CARGO_PKG_VERSION").into(),
            available: None,
            notes: String::new(),
        })
    }
}

/// Download, verify, swap this exe (and the sign-in copy), then restart.
#[tauri::command]
async fn install_update(app: AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = tauri::async_runtime::spawn_blocking(|| -> Result<std::path::PathBuf, String> {
            let manifest = update::check()?.ok_or("You already have the latest version.")?;
            let bin = update::download_verified(&manifest)?;
            let me = std::env::current_exe().map_err(|e| e.to_string())?;
            update::install_to(&me, &bin)?;
            let installed = constants::installed_exe_path();
            let same = std::fs::canonicalize(&me).ok() == std::fs::canonicalize(&installed).ok();
            if same || startup::is_logon_run_enabled() {
                if !same {
                    update::install_to(&installed, &bin)?;
                }
                startup::record_installed_version(&update::manifest_version(&manifest));
            }
            if startup::is_logon_run_enabled() {
                watch::restart(&installed);
            }
            Ok(me)
        })
        .await
        .map_err(|e| e.to_string())??;

        std::process::Command::new(&exe)
            .spawn()
            .map_err(|e| format!("Updated, but could not restart: {e}. Open the app again."))?;
        app.exit(0);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("Updates are only available on Windows.".into())
    }
}

fn should_auto_apply_flag() -> bool {
    std::env::args().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower == "--apply" || lower == "/apply" || lower == "-apply"
    })
}

/// Headless sign-in path: no WebView/Tauri UI (more reliable at logon).
/// Returns `Some(exit_code)` when `--apply` was handled; `None` to open the UI.
#[cfg(windows)]
pub fn try_run_startup_apply() -> Option<i32> {
    if !should_auto_apply_flag() {
        return None;
    }

    startup::append_startup_log(&format!(
        "Headless apply launch args: {:?}",
        std::env::args().collect::<Vec<_>>()
    ));

    let slot = match watch::claim() {
        Ok(Some(slot)) => slot,
        Ok(None) => {
            startup::append_startup_log("Already watching in this session; nothing to do.");
            return Some(0);
        }
        Err(err) => {
            startup::append_startup_log(&format!("ERROR: {err}"));
            return Some(1);
        }
    };

    // No fixed delay: run_startup patches as soon as Explorer can take it.
    startup::cleanup_leftovers();
    if let Ok(me) = std::env::current_exe() {
        // Self-heal installs made before the mark was stripped at copy time.
        startup::strip_motw(&me);
    }
    // Must run BEFORE the patch: it carries the saved fix over from the old
    // install's folder. If it ran afterwards, the very first sign-in after an
    // upgrade would miss the cache and fall through to code that is skipped at
    // sign-in, leaving the watermark until the next logon.
    startup::migrate_legacy_install();

    let emit = |line: String| {
        startup::append_startup_log(&line);
    };

    match run_startup(&slot, &emit) {
        Ok(()) => {
            startup::append_startup_log("Auto-apply finished ok=true");
            Some(0)
        }
        Err(err) => {
            emit(format!("ERROR: {err}"));
            startup::append_startup_log(&format!("Auto-apply finished ok=false message={err}"));
            // A fixed release may be the way out, so still look for one.
            update::background_update_installed_copy();
            Some(1)
        }
    }
}

#[cfg(not(windows))]
pub fn try_run_startup_apply() -> Option<i32> {
    None
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Interactive UI only — startup re-apply is handled in main via try_run_startup_apply.
    #[cfg(windows)]
    {
        startup::migrate_legacy_install();
        startup::cleanup_leftovers();
    }

    tauri::Builder::default()
        .manage(LogBus::default())
        .invoke_handler(tauri::generate_handler![
            remove_watermark,
            get_logs,
            get_startup_enabled,
            set_startup_enabled,
            check_for_update,
            install_update
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
