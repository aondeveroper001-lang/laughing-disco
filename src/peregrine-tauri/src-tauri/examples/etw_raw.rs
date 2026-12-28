use std::collections::HashMap;
use std::io::Write;
use std::mem::size_of;
use std::ptr::copy_nonoverlapping;
use std::time::{Duration, Instant};

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::System::Diagnostics::Etw::*;

const ETW_TI_GUID: GUID = GUID::from_u128(0xf4e1897c_bb5d_5668_f1d8_040f4d8dd344);
const SESSION_NAME: &str = "PeregrineETWThreatIntelligenceRaw";

struct Ev {
    t_ms: u64,
    id: u16,
    ver: u8,
    task: u16,
    kw: u64,
    level: u8,
    opcode: u8,
    hdr_pid: u32,
    hdr_tid: u32,
    caller: u32,
    target: u32,
    base: u64,
    size: u64,
    prot: u32,
    tid: u32,
}

static mut TX: Option<std::sync::mpsc::Sender<Ev>> = None;
use std::sync::OnceLock;
static T0: OnceLock<Instant> = OnceLock::new();

fn tdh_bytes(event: *const EVENT_RECORD, name: &str) -> Option<Vec<u8>> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let desc = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wide.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let descs = [desc];
    let mut size: u32 = 0;
    let st = unsafe { TdhGetPropertySize(event, None, &descs, &mut size) };
    if st == 1168 || size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let st = unsafe { TdhGetProperty(event, None, &descs, &mut buf) };
    if st != 0 {
        return None;
    }
    Some(buf)
}

fn tdh_u32(event: *const EVENT_RECORD, name: &str) -> u32 {
    match tdh_bytes(event, name) {
        Some(b) => match b.len() {
            1 => b[0] as u32,
            2 => u16::from_le_bytes([b[0], b[1]]) as u32,
            4 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            8 => u64::from_le_bytes(b[0..8].try_into().unwrap_or([0; 8])) as u32,
            _ => 0,
        },
        None => 0,
    }
}

fn tdh_u64(event: *const EVENT_RECORD, name: &str) -> u64 {
    match tdh_bytes(event, name) {
        Some(b) => match b.len() {
            4 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64,
            8 => u64::from_le_bytes(b[0..8].try_into().unwrap_or([0; 8])),
            _ => 0,
        },
        None => 0,
    }
}

unsafe extern "system" fn cb(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let ev = unsafe { &*record };
    let d = ev.EventHeader.EventDescriptor;
    let t_ms = T0.get().map(|t| t.elapsed().as_millis() as u64).unwrap_or(0);
    let e = Ev {
        t_ms,
        id: d.Id,
        ver: d.Version,
        task: d.Task,
        kw: d.Keyword,
        level: d.Level,
        opcode: d.Opcode,
        hdr_pid: ev.EventHeader.ProcessId,
        hdr_tid: ev.EventHeader.ThreadId,
        caller: tdh_u32(record, "CallingProcessId"),
        target: tdh_u32(record, "TargetProcessId"),
        base: tdh_u64(record, "BaseAddress"),
        size: tdh_u64(record, "RegionSize"),
        prot: tdh_u32(record, "ProtectionMask"),
        tid: tdh_u32(record, "ThreadId"),
    };
    unsafe {
        let p = std::ptr::addr_of!(TX);
        if let Some(tx) = (*p).as_ref() {
            let _ = tx.send(e);
        }
    }
}

fn main() {
    let secs: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(20);
    let tmp = std::env::temp_dir();
    let go = tmp.join("etwprobe.go");
    let ready = tmp.join("etwprobe.ready");
    let _ = std::fs::remove_file(&go);
    let _ = std::fs::remove_file(&ready);
    println!("[raw] pid={} waiting for PPL signal...", std::process::id());
    let _ = std::io::stdout().flush();
    let t0 = Instant::now();
    while !go.exists() && t0.elapsed() < Duration::from_secs(25) {
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("[raw] signal seen after {:?}", t0.elapsed());

    let (tx, rx) = std::sync::mpsc::channel::<Ev>();
    unsafe {
        let p = std::ptr::addr_of_mut!(TX);
        *p = Some(tx);
    }
    T0.get_or_init(Instant::now);

    let wide: Vec<u16> = SESSION_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    let props_size = size_of::<EVENT_TRACE_PROPERTIES>();
    let total = props_size + wide.len() * 2;
    let mut buf = vec![0u8; total];
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*props).Wnode.BufferSize = total as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*props).LoggerNameOffset = props_size as u32;
        copy_nonoverlapping(wide.as_ptr(), buf.as_mut_ptr().add(props_size) as *mut u16, wide.len());
    }
    let mut stop_buf = buf.clone();
    unsafe {
        let _ = ControlTraceW(CONTROLTRACE_HANDLE::default(), PCWSTR(wide.as_ptr()), stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES, EVENT_TRACE_CONTROL_STOP);
    }
    let mut handle = CONTROLTRACE_HANDLE::default();
    let err = unsafe { StartTraceW(&mut handle, PCWSTR(wide.as_ptr()), props) };
    if err != WIN32_ERROR(0) {
        println!("[raw] StartTraceW failed: {:?}", err);
        return;
    }
    let err = unsafe { EnableTraceEx2(handle, &ETW_TI_GUID, EVENT_CONTROL_CODE_ENABLE_PROVIDER.0, 5, u64::MAX, 0, 0, None) };
    if err != WIN32_ERROR(0) {
        println!("[raw] EnableTraceEx2 failed: {:?}", err);
        return;
    }
    let mut wide_mut = wide.clone();
    let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
    logfile.LoggerName = PWSTR(wide_mut.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(cb);
    let trace_handle = unsafe { OpenTraceW(&mut logfile) };
    if trace_handle.Value == u64::MAX {
        println!("[raw] OpenTraceW failed");
        return;
    }
    let wide2 = wide.clone();
    std::thread::spawn(move || {
        let pt = unsafe { ProcessTrace(&[trace_handle], None, None) };
        let mut sbuf = vec![0u8; total];
        let sp = sbuf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        unsafe {
            (*sp).Wnode.BufferSize = total as u32;
            (*sp).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*sp).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*sp).LoggerNameOffset = props_size as u32;
            copy_nonoverlapping(wide2.as_ptr(), sbuf.as_mut_ptr().add(props_size) as *mut u16, wide2.len());
            let _ = ControlTraceW(CONTROLTRACE_HANDLE::default(), PCWSTR(wide2.as_ptr()), sp, EVENT_TRACE_CONTROL_STOP);
        }
        println!("[raw] ProcessTrace returned {:?}", pt);
        let _ = std::io::stdout().flush();
    });
    let _ = std::fs::write(&ready, "1");
    let _ = std::io::stdout().flush();

    let start = Instant::now();
    let mut total_n = 0u32;
    let mut groups: HashMap<(u16, u16, u64), u32> = HashMap::new();
    loop {
        let rem = Duration::from_secs(secs).saturating_sub(start.elapsed());
        if rem.is_zero() {
            break;
        }
        match rx.recv_timeout(rem.min(Duration::from_millis(200))) {
            Ok(e) => {
                total_n += 1;
                *groups.entry((e.id, e.task, e.kw)).or_insert(0) += 1;
                if total_n <= 4000 {
                    println!(
                        "[E {}] t={} id={} ver={} task={} kw=0x{:x} lvl={} op={} hdr=({},{}) caller={} target={} base=0x{:x} size={} prot=0x{:x} tid={}",
                        total_n, e.t_ms, e.id, e.ver, e.task, e.kw, e.level, e.opcode, e.hdr_pid, e.hdr_tid, e.caller, e.target, e.base, e.size, e.prot, e.tid
                    );
                    let _ = std::io::stdout().flush();
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => {
                println!("[raw] channel closed");
                break;
            }
        }
    }
    println!("[raw] total={} groups={:?}", total_n, groups);
    unsafe {
        let _ = CloseTrace(trace_handle);
    }
    let _ = std::fs::remove_file(&ready);
    std::thread::sleep(Duration::from_millis(800));
    println!("[raw] done");
}
