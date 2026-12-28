//! Periodic scans, restricted to the kernel's protected PID set.
//!
//! On-demand scans only see what a cheat left behind when a button was
//! pressed. This timer re-runs the targeted checks (module integrity, thread
//! anomalies / hardware breakpoints, VAD, YARA) for every protected PID and
//! emits findings as `auto-scan` events. A finding is reported once — and
//! again only after it has disappeared and come back. Clean passes stay silent.

use crate::detections;
use crate::driver_comm::DriverHandle;
use serde_json::json;
use std::collections::HashSet;
use std::time::Duration;
use tauri::{AppHandle, Emitter};

const FIRST_DELAY: Duration = Duration::from_secs(15);
const INTERVAL: Duration = Duration::from_secs(60);

pub fn start(app: AppHandle) {
    std::thread::spawn(move || {
        std::thread::sleep(FIRST_DELAY);
        let mut alerted: HashSet<String> = HashSet::new();
        loop {
            run_pass(&app, &mut alerted);
            std::thread::sleep(INTERVAL);
        }
    });
}

fn emit(app: &AppHandle, payload: serde_json::Value) {
    let _ = app.emit("auto-scan", &payload);
}

fn run_pass(app: &AppHandle, alerted: &mut HashSet<String>) {
    let Ok(handle) = DriverHandle::open() else {
        return;
    };
    let state = match handle.query_state() {
        Ok(s) => s,
        Err(_) => return,
    };
    let pids: Vec<u32> = state
        .get("protected")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u32)).collect())
        .unwrap_or_default();
    if pids.is_empty() {
        alerted.clear();
        return;
    }

    let mut current: HashSet<String> = HashSet::new();
    for pid in pids {
        scan_modules(app, pid, alerted, &mut current);
        scan_threads(app, pid, alerted, &mut current);
        scan_yara(app, pid, alerted, &mut current);
        start_vad(app, &handle, pid);
    }
    alerted.retain(|k| current.contains(k));
}

fn scan_modules(app: &AppHandle, pid: u32, alerted: &HashSet<String>, current: &mut HashSet<String>) {
    let Ok(mods) = detections::patch::check_process_modules(pid) else {
        return;
    };
    for m in mods {
        if m.matched != Some(false) {
            continue;
        }
        let key = format!("module:{pid}:{}", m.path);
        current.insert(key.clone());
        if !alerted.contains(&key) {
            emit(
                app,
                json!({
                    "kind": "module", "pid": pid, "path": m.path,
                    "mem_sha256": m.mem_sha256, "disk_sha256": m.disk_sha256,
                }),
            );
        }
    }
}

fn scan_threads(app: &AppHandle, pid: u32, alerted: &HashSet<String>, current: &mut HashSet<String>) {
    // This runs on the ticker thread, not the WebView main thread, so it can afford the
    // deep read; it is still bounded per thread inside threads.rs.
    let Ok(threads) = detections::threads::check_all_threads_opts(pid, true) else {
        return;
    };
    for t in threads {
        let hwbp = t.ctx_read && (t.dr7 & 0xff) != 0;
        if !t.suspicious && !hwbp {
            continue;
        }
        let key = format!("thread:{pid}:{}:{}:{}", t.tid, t.suspicious, hwbp);
        current.insert(key.clone());
        if !alerted.contains(&key) {
            emit(
                app,
                json!({
                    "kind": "thread", "pid": pid, "tid": t.tid,
                    "suspicious": t.suspicious, "hwbp": hwbp,
                    "rip": t.rip, "rip_module": t.rip_module,
                    "start_address": t.start_address, "start_module": t.start_module,
                    "dr0": t.dr0, "dr1": t.dr1, "dr2": t.dr2, "dr3": t.dr3, "dr7": t.dr7,
                }),
            );
        }
    }
}

fn scan_yara(app: &AppHandle, pid: u32, alerted: &HashSet<String>, current: &mut HashSet<String>) {
    let Ok((matches, _bytes)) = detections::sigscan::scan_process(pid) else {
        return;
    };
    for m in matches {
        let key = format!("yara:{pid}:{}:{}", m.rule_name, m.address);
        current.insert(key.clone());
        if !alerted.contains(&key) {
            emit(
                app,
                json!({
                    "kind": "yara", "pid": pid, "rule_name": m.rule_name,
                    "address": m.address, "region_protection": m.region_protection,
                    "region_type": m.region_type, "match_length": m.match_length,
                }),
            );
        }
    }
}

/// The kernel emits `vad_suspicious` / `vad_scan_complete` on the normal driver
/// queue. Before triggering it, tell the UI which regions are our own verified
/// hook trampolines so a protected game's clean results stay quiet.
fn start_vad(app: &AppHandle, handle: &DriverHandle, pid: u32) {
    let own = detections::patch::own_hook_regions(pid).unwrap_or_default();
    emit(app, json!({ "kind": "vad-own", "pid": pid, "bases": own }));
    let _ = handle.scan_vad(pid);
}
