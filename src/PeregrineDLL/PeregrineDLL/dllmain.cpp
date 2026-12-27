// dllmain.cpp : Defines the entry point for the DLL application.
//
// Build roles (PEREGRINE_DLL_ROLE):
//   0 = Game   — full hooks + VEH / hardware-breakpoint detection (inject into protected game)
//   1 = Sensor — external API hooks + callstack, no HWBP (inject into cheats)
//
#include "pch.h"
#include "MinHook.h"
#include "ipc.h"
#include "callstack.h"
#include "hwbp.h"
#include "protected.h"
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
// user32 loaded dynamically only when needed (DebugEntry)

#ifndef PEREGRINE_DLL_ROLE
#define PEREGRINE_DLL_ROLE 0
#endif
#define PEREGRINE_ROLE_GAME   0
#define PEREGRINE_ROLE_SENSOR 1
#if PEREGRINE_DLL_ROLE == PEREGRINE_ROLE_SENSOR
#define PEREGRINE_IS_SENSOR 1
#else
#define PEREGRINE_IS_SENSOR 0
#endif

static void DebugLog(const char* format, ...) {
    char buf[512];
    va_list args;
    va_start(args, format);
    vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);
    OutputDebugStringA(buf);
}

static volatile LONG g_console_ready = 0;
static void EnsureConsole() {
    if (InterlockedCompareExchange(&g_console_ready, 1, 0) != 0) return;
    if (!AttachConsole(ATTACH_PARENT_PROCESS)) AllocConsole();
    FILE* dummy = nullptr;
    freopen_s(&dummy, "CONOUT$", "w", stdout);
    freopen_s(&dummy, "CONOUT$", "w", stderr);
    freopen_s(&dummy, "CONIN$", "r", stdin);
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);
}

static DWORD PID = GetCurrentProcessId();
static volatile LONG g_inited = 0;

typedef LONG NTSTATUS;
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)

// ============================================================
// Original function pointers
// ============================================================
typedef NTSTATUS(NTAPI* NtReadVirtualMemory_t)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS(NTAPI* NtWriteVirtualMemory_t)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef struct {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} PEREGRINE_CLIENT_ID;
typedef NTSTATUS(NTAPI* NtOpenProcess_t)(PHANDLE, ACCESS_MASK, PVOID, PEREGRINE_CLIENT_ID*);
typedef NTSTATUS(NTAPI* NtAllocateVirtualMemory_t)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS(NTAPI* NtProtectVirtualMemory_t)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtCreateThreadEx_t)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID,
                                            ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
#if !PEREGRINE_IS_SENSOR
typedef LONG(NTAPI* NtSetContextThread_t)(HANDLE, PCONTEXT);
#endif

static NtReadVirtualMemory_t     oNtReadVirtualMemory = nullptr;
static NtWriteVirtualMemory_t    oNtWriteVirtualMemory = nullptr;
static NtOpenProcess_t           oNtOpenProcess = nullptr;
static NtAllocateVirtualMemory_t oNtAllocateVirtualMemory = nullptr;
static NtProtectVirtualMemory_t  oNtProtectVirtualMemory = nullptr;
static NtCreateThreadEx_t        oNtCreateThreadEx = nullptr;
#if !PEREGRINE_IS_SENSOR
static NtSetContextThread_t      oNtSetContextThread = nullptr;
#endif

// ============================================================
// Hook implementations
// ============================================================
//
// Every hook: call through, run the call-stack check unconditionally, then
// report the operation if it targets a protected game process (the set the
// GUI publishes; see protected.h). Reports go through ipc_log_event_limited
// (per event + target PID), so an API called in a loop yields a few lines
// plus a suppressed count instead of a flood.

// A hook must be invisible to its caller: everything it does after the real
// call (PID lookups, the pipe write) may change the thread's last-error value,
// which the host reads right after the API returns.
struct KeepLastError {
    DWORD value;
    KeepLastError() : value(GetLastError()) {}
    ~KeepLastError() { SetLastError(value); }
};

// PID behind a process handle. GetProcessId needs QUERY_(LIMITED_)INFORMATION,
// which a handle opened with e.g. only PROCESS_VM_READ lacks — exactly the
// handle an external reader uses — so fall back to a re-opened duplicate.
// Returns 0 only if the target cannot be identified at all.
static DWORD TargetPidOf(HANDLE hProcess) {
    if (hProcess == GetCurrentProcess())
        return PID;

    DWORD pid = GetProcessId(hProcess);
    if (pid != 0)
        return pid;

    HANDLE dup = NULL;
    if (DuplicateHandle(GetCurrentProcess(), hProcess, GetCurrentProcess(), &dup,
            PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0)) {
        pid = GetProcessId(dup);
        CloseHandle(dup);
    }
    return pid;
}

// ReadProcessMemory / WriteProcessMemory are not hooked separately: both are
// thin wrappers over these two ntdll exports, so hooking here reports each
// operation exactly once and also covers callers that skip KernelBase.
static NTSTATUS NTAPI HookNtReadVirtualMemory(HANDLE hProcess, PVOID base, PVOID buf, SIZE_T size, PSIZE_T pRead) {
    NTSTATUS status = oNtReadVirtualMemory(hProcess, base, buf, size, pRead);
    KeepLastError keep;
    DWORD targetPID = TargetPidOf(hProcess);
    callstack_check("NtReadVirtualMemory", targetPID);
    if (targetPID != PID && ProtectedPidsContains(targetPID)) {
        ipc_log_event_limited("ReadProcessMemory", NULL, targetPID,
            "\"callerPID\":%lu,\"targetPID\":%lu,\"address\":%llu,\"size\":%llu",
            PID, targetPID, (unsigned long long)(ULONG_PTR)base, (unsigned long long)size);
    }
    return status;
}

static NTSTATUS NTAPI HookNtWriteVirtualMemory(HANDLE hProcess, PVOID base, PVOID buf, SIZE_T size, PSIZE_T pWritten) {
    NTSTATUS status = oNtWriteVirtualMemory(hProcess, base, buf, size, pWritten);
    KeepLastError keep;
    DWORD targetPID = TargetPidOf(hProcess);
    callstack_check("NtWriteVirtualMemory", targetPID);
    if (targetPID != PID && ProtectedPidsContains(targetPID)) {
        ipc_log_event_limited("WriteProcessMemory", NULL, targetPID,
            "\"callerPID\":%lu,\"targetPID\":%lu,\"address\":%llu,\"size\":%llu",
            PID, targetPID, (unsigned long long)(ULONG_PTR)base, (unsigned long long)size);
    }
    return status;
}

// Same access the kernel ObCallback reports (obCallback.c DANGEROUS_PROCESS_ACCESS),
// including not-yet-resolved generic / MAXIMUM_ALLOWED requests.
static const DWORD DANGEROUS_PROCESS_ACCESS =
    0x0001 | 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0040 | 0x0200 | 0x0800 |
    MAXIMUM_ALLOWED | GENERIC_ALL | GENERIC_EXECUTE | GENERIC_WRITE | GENERIC_READ;

static NTSTATUS NTAPI HookNtOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
    PVOID ObjectAttributes, PEREGRINE_CLIENT_ID* ClientId) {
    NTSTATUS status = oNtOpenProcess(ProcessHandle, DesiredAccess, ObjectAttributes, ClientId);
    KeepLastError keep;
    DWORD targetPID = 0;
    if (ClientId)
        targetPID = (DWORD)(ULONG_PTR)ClientId->UniqueProcess;
    else if (NT_SUCCESS(status) && ProcessHandle && *ProcessHandle)
        targetPID = TargetPidOf(*ProcessHandle);
    callstack_check("NtOpenProcess", targetPID);
    if (targetPID != PID && (DesiredAccess & DANGEROUS_PROCESS_ACCESS) &&
        ProtectedPidsContains(targetPID)) {
        ipc_log_event_limited("OpenProcess", NULL, targetPID,
            "\"callerPID\":%lu,\"targetPID\":%lu,\"access\":\"0x%08X\"",
            PID, targetPID, (DWORD)DesiredAccess);
    }
    return status;
}

static NTSTATUS NTAPI HookNtAllocateVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress,
    ULONG_PTR ZeroBits, PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect) {
    NTSTATUS status = oNtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits,
        RegionSize, AllocationType, Protect);
    KeepLastError keep;
    DWORD targetPID = TargetPidOf(ProcessHandle);
    callstack_check("NtAllocateVirtualMemory", targetPID);
    if (targetPID != PID && ProtectedPidsContains(targetPID)) {
        ULONG_PTR address = 0, size = 0;
        if (NT_SUCCESS(status)) {
            if (BaseAddress) address = (ULONG_PTR)*BaseAddress;
            if (RegionSize) size = (ULONG_PTR)*RegionSize;
        }
        ipc_log_event_limited("VirtualAllocEx", NULL, targetPID,
            "\"callerPID\":%lu,\"targetPID\":%lu,\"address\":%llu,\"size\":%llu,\"protect\":\"0x%08X\"",
            PID, targetPID, (unsigned long long)address, (unsigned long long)size, Protect);
    }
    return status;
}

static NTSTATUS NTAPI HookNtProtectVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress,
    PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect) {
    NTSTATUS status = oNtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize,
        NewProtect, OldProtect);
    KeepLastError keep;
    DWORD targetPID = TargetPidOf(ProcessHandle);
    callstack_check("NtProtectVirtualMemory", targetPID);
    if (targetPID != PID && ProtectedPidsContains(targetPID)) {
        ULONG_PTR address = 0, size = 0;
        if (NT_SUCCESS(status)) {
            if (BaseAddress) address = (ULONG_PTR)*BaseAddress;
            if (RegionSize) size = (ULONG_PTR)*RegionSize;
        }
        ipc_log_event_limited("VirtualProtectEx", NULL, targetPID,
            "\"callerPID\":%lu,\"targetPID\":%lu,\"address\":%llu,\"size\":%llu,\"newProtect\":\"0x%08X\"",
            PID, targetPID, (unsigned long long)address, (unsigned long long)size, NewProtect);
    }
    return status;
}

static NTSTATUS NTAPI HookNtCreateThreadEx(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess,
    PVOID ObjectAttributes, HANDLE ProcessHandle, PVOID StartRoutine, PVOID Argument,
    ULONG CreateFlags, SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize,
    PVOID AttributeList) {
    NTSTATUS status = oNtCreateThreadEx(ThreadHandle, DesiredAccess, ObjectAttributes,
        ProcessHandle, StartRoutine, Argument, CreateFlags, ZeroBits, StackSize,
        MaximumStackSize, AttributeList);
    KeepLastError keep;
    DWORD targetPID = TargetPidOf(ProcessHandle);
    callstack_check("NtCreateThreadEx", targetPID);
    if (targetPID != PID && ProtectedPidsContains(targetPID)) {
        ipc_log_event_limited("CreateRemoteThread", NULL, targetPID,
            "\"callerPID\":%lu,\"targetPID\":%lu,\"startAddress\":%llu",
            PID, targetPID, (unsigned long long)(ULONG_PTR)StartRoutine);
    }
    return status;
}

#if !PEREGRINE_IS_SENSOR
// Game only: somebody *inside* the game installs a hardware breakpoint on a
// game thread — the second half of a VEH/HWBP hook (see hwbp.c). A remote
// SetThreadContext from another process never passes through here; the
// watchdog in hwbp.c reports its result instead.
static LONG NTAPI HookNtSetContextThread(HANDLE hThread, PCONTEXT ctx) {
    // CONTEXT_DEBUG_REGISTERS from winnt.h: the value differs between x86 and x64.
    const bool setsBreakpoint =
        ctx &&
        (ctx->ContextFlags & CONTEXT_DEBUG_REGISTERS) == CONTEXT_DEBUG_REGISTERS &&
        (ctx->Dr7 & 0xFF) != 0;   // DR7 bits 0-7: local/global enables of DR0-DR3

    LONG status = oNtSetContextThread(hThread, ctx);
    KeepLastError keep;

    if (setsBreakpoint) {
        DWORD targetPID = GetProcessIdOfThread(hThread);
        callstack_check("NtSetContextThread", targetPID);
        if (targetPID == PID && ProtectedPidsContains(PID)) {
            ipc_log_event_limited("DebugRegisterSet", NULL, PID,
                "\"callerPID\":%lu,\"threadId\":%lu,\"dr7\":\"0x%llX\"",
                PID, (unsigned long)GetThreadId(hThread), (unsigned long long)ctx->Dr7);
        }
    }
    return status;
}
#endif

// ============================================================
// Hook setup helpers
// ============================================================

static void HookExport(HMODULE mod, LPCSTR name, void** pReal, void* hook) {
    if (!mod) return;
    if (void* p = (void*)GetProcAddress(mod, name)) {
        if (MH_CreateHook(p, hook, pReal) == MH_OK) MH_EnableHook(p);
    }
}

static bool InstallHook(HMODULE mod, LPCSTR name, void** pReal, void* hook) {
    HookExport(mod, name, pReal, hook);
    if (*pReal) {
        DebugLog("[PeregrineDLL] Hooked %s\n", name);
        return true;
    }
    DebugLog("[PeregrineDLL] Failed to hook %s\n", name);
    return false;
}

// ============================================================
// Init
// ============================================================

// The kernel injects us at kernel32 load, while the main thread is still in
// the loader's initial import pass. Installing hooks then lets the loader hit
// a hooked Nt* call while it holds its internal SRW lock; the hook's
// callstack_check -> RtlCaptureStackBackTrace -> RtlVirtualUnwind re-enters
// that lock on the same thread and deadlocks the process. Wait until the
// initial loader pass is over (main thread executing the exe itself) before
// patching anything.
static DWORD g_main_thread_id = 0;

static BOOL ModuleBounds(HMODULE mod, ULONG_PTR* pBase, ULONG_PTR* pEnd) {
    if (!mod) return FALSE;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)mod;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)((BYTE*)mod + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;
    *pBase = (ULONG_PTR)mod;
    *pEnd = (ULONG_PTR)mod + nt->OptionalHeader.SizeOfImage;
    return TRUE;
}

static BOOL MainThreadReachedExe(void) {
    if (!g_main_thread_id) return FALSE;
    ULONG_PTR exeBase = 0, exeEnd = 0;
    if (!ModuleBounds(GetModuleHandleW(NULL), &exeBase, &exeEnd)) return FALSE;
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                           FALSE, g_main_thread_id);
    if (!th) return FALSE;
    if (SuspendThread(th) == (DWORD)-1) { CloseHandle(th); return FALSE; }
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;
    BOOL ok = GetThreadContext(th, &ctx);
    ResumeThread(th);
    CloseHandle(th);
    if (!ok) return FALSE;
#ifdef _M_X64
    ULONG_PTR ip = ctx.Rip;
#else
    ULONG_PTR ip = ctx.Eip;
#endif
    return ip >= exeBase && ip < exeEnd;
}

static void WaitForProcessBoot(void) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    typedef LONG (NTAPI *LdrLockLoaderLock_t)(ULONG, PULONG, PULONG_PTR);
    typedef LONG (NTAPI *LdrUnlockLoaderLock_t)(ULONG, ULONG_PTR);
    LdrLockLoaderLock_t lockFn = ntdll ? (LdrLockLoaderLock_t)GetProcAddress(ntdll, "LdrLockLoaderLock") : NULL;
    LdrUnlockLoaderLock_t unlockFn = ntdll ? (LdrUnlockLoaderLock_t)GetProcAddress(ntdll, "LdrUnlockLoaderLock") : NULL;
    if (lockFn && unlockFn) {
        ULONG_PTR cookie = 0;
        ULONG disposition = 0;
        if (lockFn(0, &disposition, &cookie) >= 0)
            unlockFn(0, cookie);
    }
    for (int i = 0; i < 100; i++) {
        if (MainThreadReachedExe()) break;
        Sleep(20);
    }
}

static DWORD WINAPI InitThread(LPVOID) {
    if (InterlockedCompareExchange(&g_inited, 1, 0) != 0) return 0;
#if PEREGRINE_IS_SENSOR
    DebugLog("[PeregrineDLL] InitThread SENSOR started (PID=%lu)\n", PID);
#else
    DebugLog("[PeregrineDLL] InitThread GAME started (PID=%lu)\n", PID);
#endif

    WaitForProcessBoot();

    if (MH_Initialize() != MH_OK) {
        DebugLog("[PeregrineDLL] MH_Initialize failed\n");
        return 0;
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

    // Keep this list in sync with SELF_HOOKED_EXPORTS in
    // peregrine-tauri/src-tauri/src/detections/patch.rs (module integrity
    // excuses exactly these prologues as our own hooks).

    // Everything is hooked at the ntdll layer: KernelBase/kernel32 wrappers
    // (OpenProcess, VirtualAllocEx, VirtualProtectEx, CreateRemoteThread,
    // Read/WriteProcessMemory) all end up in these exports, so one layer
    // covers both the high-level callers and direct ntdll callers.
    callstack_init();
    InstallHook(ntdll, "NtReadVirtualMemory",     (void**)&oNtReadVirtualMemory,     (void*)HookNtReadVirtualMemory);
    InstallHook(ntdll, "NtWriteVirtualMemory",    (void**)&oNtWriteVirtualMemory,    (void*)HookNtWriteVirtualMemory);
    InstallHook(ntdll, "NtOpenProcess",           (void**)&oNtOpenProcess,           (void*)HookNtOpenProcess);
    InstallHook(ntdll, "NtAllocateVirtualMemory", (void**)&oNtAllocateVirtualMemory, (void*)HookNtAllocateVirtualMemory);
    InstallHook(ntdll, "NtProtectVirtualMemory",  (void**)&oNtProtectVirtualMemory,  (void*)HookNtProtectVirtualMemory);
    InstallHook(ntdll, "NtCreateThreadEx",        (void**)&oNtCreateThreadEx,        (void*)HookNtCreateThreadEx);

#if !PEREGRINE_IS_SENSOR
    // Game only: VEH handler / hardware breakpoint detection (hwbp.c)
    InstallHook(ntdll, "NtSetContextThread", (void**)&oNtSetContextThread, (void*)HookNtSetContextThread);
    InstallHook(ntdll, "RtlAddVectoredExceptionHandler", (void**)&hwbp_orig_add_veh, (void*)hwbp_hook_add_veh);
#endif

#if !PEREGRINE_IS_SENSOR
    hwbp_init();
#endif
    DebugLog("[PeregrineDLL] Initialization complete\n");

    // Image base name as UTF-8 (the pipe carries JSON; an ANSI name with
    // non-ASCII characters would make the whole message invalid).
    wchar_t exePath[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, exePath, MAX_PATH);
    const wchar_t* baseNameW = exePath;
    for (const wchar_t* p = exePath; *p; p++)
        if (*p == L'\\' || *p == L'/') baseNameW = p + 1;

    char baseName[MAX_PATH * 3] = {0};
    WideCharToMultiByte(CP_UTF8, 0, baseNameW, -1, baseName, sizeof(baseName), NULL, NULL);
    for (char* p = baseName; *p; p++)
        if (*p == '"' || *p == '\\' || (unsigned char)*p < 0x20) *p = '_';

#if PEREGRINE_IS_SENSOR
    ipc_log_event("hello",
        "\"callerPID\":%lu,\"image\":\"%s\",\"role\":\"sensor\"", PID, baseName);
#else
    ipc_log_event("hello",
        "\"callerPID\":%lu,\"image\":\"%s\",\"role\":\"game\"", PID, baseName);
#endif

    return 0;
}

extern "C" __declspec(dllexport) void CALLBACK DebugEntry(HWND, HINSTANCE, LPSTR, int) {
    EnsureConsole();
    DebugLog("[PeregrineDLL] DebugEntry running; press Ctrl+C or kill process to exit.\n");
    Sleep(INFINITE);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    UNREFERENCED_PARAMETER(hModule);
    UNREFERENCED_PARAMETER(lpReserved);
    switch (ul_reason_for_call) {
    case DLL_PROCESS_ATTACH: {
        DisableThreadLibraryCalls(hModule);
        g_main_thread_id = GetCurrentThreadId();
        HANDLE th = CreateThread(NULL, 0, InitThread, NULL, 0, NULL);
        if (th) CloseHandle(th);
        break;
    }
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}
