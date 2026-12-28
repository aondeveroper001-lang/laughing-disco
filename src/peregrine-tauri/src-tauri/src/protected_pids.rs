//! Protected-PID list published to the injected DLLs through shared memory
//! (`Local\PeregrineProtectedPids`, layout in PeregrineDLL/protected.h).
//!
//! Kernel ObCallback/ETW are game-scoped in the kernel; the DLL hooks used to
//! report every remote target and leaned on the UI to filter. Publishing the
//! kernel's protected set here lets the DLL drop non-game external reports
//! before they reach the pipe.

use std::sync::atomic::{fence, Ordering};
use std::sync::Mutex;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, FILE_MAP_ALL_ACCESS, PAGE_READWRITE,
};

const SECTION_NAME: &str = r"Local\PeregrineProtectedPids";
const MAGIC: u32 = 0x5052_4731;
const MAX_PIDS: usize = 64;

#[repr(C)]
struct SharedProtectedPids {
    seq: i32,
    magic: u32,
    count: u32,
    pids: [u32; MAX_PIDS],
}

const _: () = assert!(std::mem::size_of::<SharedProtectedPids>() == 4 + 4 + 4 + MAX_PIDS * 4);

struct Publisher {
    _mapping: HANDLE,
    view: *mut SharedProtectedPids,
}

unsafe impl Send for Publisher {}

static PUBLISHER: Mutex<Option<Publisher>> = Mutex::new(None);

fn open_publisher() -> Option<Publisher> {
    let wide: Vec<u16> = SECTION_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    let size = std::mem::size_of::<SharedProtectedPids>() as u32;
    let mapping = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            None,
            PAGE_READWRITE,
            0,
            size,
            PCWSTR(wide.as_ptr()),
        )
    }
    .ok()?;
    let view = unsafe { MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, size as usize) };
    if view.Value.is_null() {
        let _ = unsafe { CloseHandle(mapping) };
        return None;
    }
    Some(Publisher { _mapping: mapping, view: view.Value as *mut SharedProtectedPids })
}

fn write_pids(p: &Publisher, pids: &[u32]) {
    unsafe {
        let v = p.view;
        let seq = std::ptr::read_volatile(&(*v).seq);
        std::ptr::write_volatile(&mut (*v).seq, seq.wrapping_add(1));
        fence(Ordering::Release);
        std::ptr::write_volatile(&mut (*v).magic, MAGIC);
        let n = pids.len().min(MAX_PIDS);
        std::ptr::write_volatile(&mut (*v).count, n as u32);
        for (i, pid) in pids.iter().take(n).enumerate() {
            std::ptr::write_volatile(&mut (*v).pids[i], *pid);
        }
        fence(Ordering::Release);
        std::ptr::write_volatile(&mut (*v).seq, seq.wrapping_add(2));
    }
}

pub fn publish_protected(pids: &[u32]) {
    let mut guard = PUBLISHER.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        match open_publisher() {
            Some(p) => *guard = Some(p),
            None => {
                eprintln!("[DBG] protected PIDs: CreateFileMappingW failed");
                return;
            }
        }
    }
    if let Some(p) = guard.as_ref() {
        write_pids(p, pids);
    }
}

/// Mirrors the kernel's `protected` array from an IOCTL_QUERY_STATE reply.
pub fn publish_from_state(state: &serde_json::Value) {
    let pids: Vec<u32> = state
        .get("protected")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_u64().map(|n| n as u32))
                .collect()
        })
        .unwrap_or_default();
    publish_protected(&pids);
}

/// Re-reads the kernel state and republishes. Callers that just changed the
/// protected set (add/remove/clear) or the driver (re)connected use this so the
/// DLL sees the change without waiting for the next poll tick.
pub fn refresh_from_driver() {
    match crate::driver_comm::DriverHandle::open().and_then(|h| h.query_state()) {
        Ok(st) => publish_from_state(&st),
        Err(e) => eprintln!("[DBG] protected PIDs refresh failed: {e}"),
    }
}
