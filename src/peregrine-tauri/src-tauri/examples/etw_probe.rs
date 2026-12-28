#[path = "../src/etw_ti.rs"]
mod etw_ti;

use std::io::Write;
use std::time::{Duration, Instant};

fn main() {
    let secs: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(14);
    let tmp = std::env::temp_dir();
    let go = tmp.join("etwprobe.go");
    let ready = tmp.join("etwprobe.ready");
    let _ = std::fs::remove_file(&go);
    let _ = std::fs::remove_file(&ready);
    println!("[probe] pid={} waiting for PPL signal...", std::process::id());
    let _ = std::io::stdout().flush();
    let t0 = Instant::now();
    while !go.exists() && t0.elapsed() < Duration::from_secs(25) {
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("[probe] signal seen after {:?}", t0.elapsed());

    let rx = match etw_ti::start_etw_session() {
        Ok(rx) => { println!("[probe] session started"); rx }
        Err(e) => { println!("[probe] start failed: {}", e); return; }
    };
    let _ = std::fs::write(&ready, "1");
    let _ = std::io::stdout().flush();

    let start = Instant::now();
    let mut total = 0u32;
    let mut remote = 0u32;
    let mut local_shown = 0u32;
    loop {
        let rem = Duration::from_secs(secs).saturating_sub(start.elapsed());
        if rem.is_zero() { break; }
        match rx.recv_timeout(rem.min(Duration::from_millis(300))) {
            Ok(ev) => {
                total += 1;
                let is_remote = ev.caller_pid != ev.target_pid || ev.scope != "local";
                if is_remote {
                    remote += 1;
                    if remote <= 80 {
                        println!(
                            "[R {}] {} {} {}({}) -> {}({}) addr=0x{:x} prot=0x{:x} size={} tid={:?} last=0x{:x?} tdh={}",
                            remote, ev.event_type, ev.scope,
                            ev.caller_name, ev.caller_pid, ev.target_name, ev.target_pid,
                            ev.base_address, ev.protection, ev.region_size, ev.target_tid,
                            ev.last_protection, ev.tdh_ok
                        );
                    }
                } else if local_shown < 5 {
                    local_shown += 1;
                    println!("[L {}] {} {}({})", total, ev.event_type, ev.caller_name, ev.caller_pid);
                }
                let _ = std::io::stdout().flush();
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => { println!("[probe] channel closed"); break; }
        }
    }
    println!("[probe] total events {} remote {}", total, remote);
    match etw_ti::stop_etw_session() {
        Ok(_) => println!("[probe] stopped"),
        Err(e) => println!("[probe] stop err {}", e),
    }
    let _ = std::fs::remove_file(&ready);
}
