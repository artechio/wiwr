//! Keeps the fix applied for the whole Windows session.
//!
//! The silent sign-in copy stays running, waits (without polling hard) for
//! Explorer to exit, and patches the new Explorer as soon as it loads.

use std::time::{Duration, Instant};

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, FALSE, FILETIME, HANDLE, WAIT_OBJECT_0,
};
use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows::Win32::System::Threading::{
    CreateEventW, GetExitCodeProcess, GetProcessTimes, OpenEventW, OpenProcess, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject, EVENT_MODIFY_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

use crate::{cache, explorer, inject, startup, update};

/// One per user session. Exists exactly as long as a watcher runs, and is
/// signalled to ask that watcher to quit.
const STOP_EVENT: PCWSTR = w!("Local\\WindowsInsiderWatermarkRemover.StopWatcher");

/// Poll rate while a new Explorer is expected, and for how long to keep it up.
const FAST_TICK: Duration = Duration::from_millis(100);
const FAST_FOR: Duration = Duration::from_secs(30);
/// Longest wait when nothing is going on. An Explorer exit ends it at once.
const IDLE_TICK: Duration = Duration::from_secs(2);

/// An Explorer that crashes this soon after the patch counts against the fix.
const CRASH_WINDOW: Duration = Duration::from_secs(60);
const MAX_CRASHES: u32 = 2;

const FIRST_UPDATE_CHECK: Duration = Duration::from_secs(150);
const UPDATE_CHECK_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// A kernel handle that closes itself.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Held for as long as this process is the session's watcher.
pub struct WatcherSlot(Owned);

/// `Ok(None)` when another watcher already runs in this session.
pub fn claim() -> Result<Option<WatcherSlot>, String> {
    unsafe {
        let event = CreateEventW(None, true, false, STOP_EVENT)
            .map_err(|e| format!("Could not start the watcher: {e}"))?;
        let taken = GetLastError() == ERROR_ALREADY_EXISTS;
        let slot = WatcherSlot(Owned(event));
        Ok((!taken).then_some(slot))
    }
}

/// Ask a running watcher to quit and wait briefly until it has.
pub fn stop_running() {
    for _ in 0..50 {
        unsafe {
            let Ok(event) = OpenEventW(EVENT_MODIFY_STATE, FALSE, STOP_EVENT) else {
                return; // No watcher (any more).
            };
            let _ = SetEvent(event);
            let _ = CloseHandle(event);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Start the installed silent copy now, replacing one that already runs.
pub fn restart(exe: &std::path::Path) {
    stop_running();
    if let Err(err) = std::process::Command::new(exe).arg("--apply").spawn() {
        startup::append_startup_log(&format!("Could not start the silent copy: {err}"));
    }
}

/// An Explorer we patched. Holding the handle keeps the PID from being reused
/// and lets us read the exit code afterwards.
struct Patched {
    pid: u32,
    process: Owned,
    at: Instant,
}

impl Patched {
    fn open(pid: u32) -> Result<Self, String> {
        let access = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        let process = unsafe { OpenProcess(access, FALSE, pid) }.map_err(|e| e.to_string())?;
        Ok(Self { pid, process: Owned(process), at: Instant::now() })
    }

    /// Exit code, or `None` while it is still running.
    fn exit_code(&self) -> Option<u32> {
        unsafe {
            if WaitForSingleObject(self.process.0, 0) != WAIT_OBJECT_0 {
                return None;
            }
            let mut code = 0u32;
            let _ = GetExitCodeProcess(self.process.0, &mut code);
            Some(code)
        }
    }

    fn age_secs(&self) -> Option<f64> {
        let ticks = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
        let (mut created, mut a, mut b, mut c) = Default::default();
        unsafe {
            GetProcessTimes(self.process.0, &mut created, &mut a, &mut b, &mut c).ok()?;
            let now = ticks(GetSystemTimeAsFileTime());
            Some(now.saturating_sub(ticks(created)) as f64 / 1e7)
        }
    }
}

/// Unhandled exceptions end a process with an NTSTATUS error (0xC.......).
/// A normal exit or a restart from Task Manager does not.
fn is_crash(exit_code: u32) -> bool {
    exit_code >= 0xC000_0000
}

/// Runs until asked to stop, or until the fix looks like it crashes Explorer.
pub fn run(slot: &WatcherSlot, rva: u32, emit: &dyn Fn(String)) -> Result<(), String> {
    let mut patched: Vec<Patched> = Vec::new();
    let mut seen: Vec<u32> = Vec::new();
    let mut last_err: Option<String> = None;
    let mut crashes = 0u32;
    let mut fast_until = Instant::now() + FAST_FOR;
    let mut next_update = Instant::now() + FIRST_UPDATE_CHECK;
    // Refresh the desktop right after its process is patched and once more a
    // little later, in case it painted the watermark before the patch landed.
    let mut refreshed_shell = 0u32;
    let mut refreshes_left = 0u8;
    let mut refresh_at = Instant::now();

    emit("Watching the desktop shell until you sign out.".into());

    loop {
        let mut early_crash = false;
        patched.retain(|p| {
            let Some(code) = p.exit_code() else { return true };
            if is_crash(code) {
                emit(format!("Shell process {} crashed (0x{code:08X}).", p.pid));
                if p.at.elapsed() < CRASH_WINDOW {
                    early_crash = true;
                } else {
                    crashes = 0;
                }
            }
            false
        });
        if early_crash {
            crashes += 1;
            if crashes >= MAX_CRASHES {
                // Never keep feeding a crash loop, now or at the next sign-in.
                cache::forget_saved_fix();
                return Err(
                    "Explorer crashed repeatedly right after the fix, so the fix was turned off \
                     and the saved location was cleared."
                        .into(),
                );
            }
        }

        let pids = explorer::explorer_pids();
        if pids != seen {
            fast_until = Instant::now() + FAST_FOR;
            seen = pids.clone();
        }

        for pid in pids.iter().copied() {
            if patched.iter().any(|p| p.pid == pid) {
                continue;
            }
            // Open our own handle first so an exit can never go unnoticed.
            let result = Patched::open(pid)
                .and_then(|p| unsafe { inject::inject_pid(rva, pid) }.map(|()| p));
            match result {
                Ok(mut p) => {
                    p.at = Instant::now();
                    let age = p.age_secs().unwrap_or_default();
                    emit(format!("Fix applied to shell process {pid}, {age:.1} s after it started."));
                    patched.push(p);
                    last_err = None;
                }
                Err(err) => {
                    // shell32 not mapped yet is normal for a fresh Explorer; log once.
                    if last_err.as_deref() != Some(err.as_str()) {
                        emit(format!("Not ready yet, retrying: {err}"));
                    }
                    last_err = Some(err);
                }
            }
        }

        // Only the process that owns the desktop needs a refresh; Explorer also
        // starts short-lived helper processes when folders open.
        if let Some(shell) = explorer::desktop_pid() {
            if shell != refreshed_shell && patched.iter().any(|p| p.pid == shell) {
                refreshed_shell = shell;
                refreshes_left = 2;
                refresh_at = Instant::now();
            }
            if refreshes_left > 0 && shell == refreshed_shell && Instant::now() >= refresh_at {
                unsafe { inject::refresh() };
                refreshes_left -= 1;
                refresh_at = Instant::now() + Duration::from_secs(3);
            }
        }

        if Instant::now() >= next_update {
            next_update = Instant::now() + UPDATE_CHECK_EVERY;
            // Off this thread: a slow download must not delay the next patch.
            std::thread::spawn(update::background_update_installed_copy);
        }

        let all_patched =
            !pids.is_empty() && pids.iter().all(|pid| patched.iter().any(|p| p.pid == *pid));
        let settled = all_patched && refreshes_left == 0;
        let tick = if settled || Instant::now() >= fast_until { IDLE_TICK } else { FAST_TICK };

        // Wakes on: stop request, any patched Explorer exiting, or the tick.
        let handles: Vec<HANDLE> = std::iter::once(slot.0 .0)
            .chain(patched.iter().map(|p| p.process.0))
            .take(64) // MAXIMUM_WAIT_OBJECTS
            .collect();
        let woke = unsafe { WaitForMultipleObjects(&handles, FALSE, tick.as_millis() as u32) };
        if woke == WAIT_OBJECT_0 {
            emit("Asked to stop watching.".into());
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_crash;

    #[test]
    fn only_exception_codes_count_as_crashes() {
        assert!(is_crash(0xC000_0005)); // access violation
        assert!(is_crash(0xC000_0409)); // fail fast
        assert!(!is_crash(0));
        assert!(!is_crash(1)); // ended from Task Manager
    }
}
