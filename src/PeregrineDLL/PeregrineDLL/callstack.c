#include "callstack.h"
#include "ipc.h"
#include "protected.h"
#include <string.h>
#include <intrin.h>

/* ------------------------------------------------------------ */
/* Address range cache                                          */
/* ------------------------------------------------------------ */
/*
 * Sorted ranges filled by a periodic VirtualQuery walk of this process:
 *   - image ranges: a stack value pointing into a module is fine
 *   - private executable ranges (JIT / manually mapped code): the only
 *     regions a foreign return address can live in
 * A scan then classifies a stack slot with two binary searches and touches
 * nothing else. Per-slot VirtualQuery or speculative reads made hooked APIs
 * cost milliseconds (or fault) during the game's startup burst.
 */

typedef struct {
    ULONG_PTR base;
    ULONG_PTR end;
} AddrRange;

#define MAX_MODULE_RANGES     512
#define MAX_EXEC_RANGES       256
#define CACHE_REFRESH_MS      5000

static AddrRange  g_modules[MAX_MODULE_RANGES];
static int        g_module_count = 0;
static AddrRange  g_exec_ranges[MAX_EXEC_RANGES];
static int        g_exec_count = 0;
static SRWLOCK    g_cache_lock = SRWLOCK_INIT;
static volatile LONG g_refreshing = 0;
static volatile ULONGLONG g_cache_last_refresh = 0;

static int range_cmp(const void* a, const void* b) {
    const AddrRange* ra = (const AddrRange*)a;
    const AddrRange* rb = (const AddrRange*)b;
    if (ra->base < rb->base) return -1;
    if (ra->base > rb->base) return  1;
    return 0;
}

static int is_executable_protect(DWORD protect) {
    DWORD prot = protect & 0xFF;
    return prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ ||
           prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY;
}

static void push_range(AddrRange* arr, int* count, int cap, ULONG_PTR base, ULONG_PTR end) {
    if (*count > 0 && arr[*count - 1].end == base) {
        arr[*count - 1].end = end;
    } else if (*count < cap) {
        arr[*count].base = base;
        arr[*count].end  = end;
        (*count)++;
    }
}

static void refresh_module_cache(void) {
    if (InterlockedCompareExchange(&g_refreshing, 1, 0) != 0)
        return;

    /* Only the thread holding g_refreshing uses these buffers. */
    static AddrRange tmp_img[MAX_MODULE_RANGES];
    static AddrRange tmp_exec[MAX_EXEC_RANGES];
    int img_count = 0, exec_count = 0;

    MEMORY_BASIC_INFORMATION mbi;
    ULONG_PTR addr = 0;
    while (VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        ULONG_PTR rBase = (ULONG_PTR)mbi.BaseAddress;
        ULONG_PTR rEnd  = rBase + mbi.RegionSize;
        if (mbi.Type == MEM_IMAGE) {
            push_range(tmp_img, &img_count, MAX_MODULE_RANGES, rBase, rEnd);
        } else if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                   is_executable_protect(mbi.Protect) &&
                   !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
            push_range(tmp_exec, &exec_count, MAX_EXEC_RANGES, rBase, rEnd);
        }
        ULONG_PTR next = rEnd;
        if (next <= addr) break;
        addr = next;
    }

    qsort(tmp_img, img_count, sizeof(AddrRange), range_cmp);
    qsort(tmp_exec, exec_count, sizeof(AddrRange), range_cmp);

    AcquireSRWLockExclusive(&g_cache_lock);
    memcpy(g_modules, tmp_img, img_count * sizeof(AddrRange));
    g_module_count = img_count;
    memcpy(g_exec_ranges, tmp_exec, exec_count * sizeof(AddrRange));
    g_exec_count = exec_count;
    ReleaseSRWLockExclusive(&g_cache_lock);

    g_cache_last_refresh = GetTickCount64();
    InterlockedExchange(&g_refreshing, 0);
}

/* ------------------------------------------------------------ */
/* Stack walk + detection                                       */
/* ------------------------------------------------------------ */
/*
 * No RtlCaptureStackBackTrace here. RtlVirtualUnwind takes ntdll's
 * unwind-related locks; hooks fire from loader threads (and from DllMain
 * bodies) while the loader holds those same locks, so the capture
 * self-deadlocks the process during startup (observed on Zenless Zone Zero:
 * loader thread inside NtProtectVirtualMemory stuck forever in
 * RtlWalkFrameChain). Instead scan this thread's own stack locally for
 * plausible return addresses: no ntdll locks, no unwind.
 */

#define MAX_FRAMES   32
#define STACK_SCAN_BYTES 0x4000

static int in_ranges(const AddrRange* ranges, int count, ULONG_PTR addr) {
    int lo = 0, hi = count - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (addr < ranges[mid].base)
            hi = mid - 1;
        else if (addr >= ranges[mid].end)
            lo = mid + 1;
        else
            return 1;
    }
    return 0;
}

/* Rejects arbitrary stack data that merely happens to point into executable
   private memory: a real return address sits right after a call, and for
   direct calls the call target is executable too. Only called for slots the
   cache already classified as private-executable. */
__declspec(noinline) static int prefix_is_call(ULONG_PTR v, int* pIsDirect, LONG* pDisp) {
    if (v < 8) return 0;
    __try {
        const unsigned char* p = (const unsigned char*)v;
        unsigned char c1 = p[-1], c2 = p[-2], c3 = p[-3], c5 = p[-5], c6 = p[-6];
        if (c5 == 0xE8) {
            *pIsDirect = 1;
            memcpy(pDisp, p - 4, sizeof(*pDisp));
            return 1;
        }
        if (c6 == 0xFF && (c5 == 0x15 || c5 == 0x25)) { *pIsDirect = 0; return 1; }
        if (c2 == 0xFF && (c1 & 0xF8) == 0xD0) { *pIsDirect = 0; return 1; }
        if (c3 == 0xFF && ((c2 >> 3) & 7) == 2 && (c2 & 0x07) <= 4 &&
            (c2 & 0xC0) == 0x40) { *pIsDirect = 0; return 1; }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return 0;
}

static int target_is_executable(ULONG_PTR target, const AddrRange* mods, int mod_count,
                                const AddrRange* execs, int exec_count) {
    if (in_ranges(mods, mod_count, target) || in_ranges(execs, exec_count, target))
        return 1;
    MEMORY_BASIC_INFORMATION tm;
    if (VirtualQuery((LPCVOID)target, &tm, sizeof(tm)) != sizeof(tm))
        return 0;
    return tm.State == MEM_COMMIT && !(tm.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
           is_executable_protect(tm.Protect);
}

int callstack_check(const char* hook_name, DWORD target_pid) {
    /* No rate limit on the check itself: a limiter in front of it would
       switch the detection off exactly when a hooked API is called in a loop.
       The message is limited instead. */
    ULONGLONG now = GetTickCount64();
    if (now - g_cache_last_refresh > CACHE_REFRESH_MS)
        refresh_module_cache();

    NT_TIB* tib = (NT_TIB*)NtCurrentTeb();
    ULONG_PTR stack_hi = (ULONG_PTR)tib->StackBase;
    ULONG_PTR start = ((ULONG_PTR)_AddressOfReturnAddress() + 7) & ~(ULONG_PTR)7;
    ULONG_PTR limit = start + STACK_SCAN_BYTES;
    if (limit > stack_hi || limit < start)
        limit = stack_hi;
    if (start >= limit)
        return 0;

    ULONG_PTR reported[MAX_FRAMES];
    memset(reported, 0, sizeof(reported));
    int report_count = 0;
    volatile int result = 0;
    unsigned int frame_index = 0;

    /* Read in place under the shared lock: copying the range tables per call
       would put arrays on the scanned stack itself. */
    AcquireSRWLockShared(&g_cache_lock);
    const AddrRange* mods = g_modules;
    const int mod_count = g_module_count;
    const AddrRange* execs = g_exec_ranges;
    const int exec_count = g_exec_count;

    __try {
        for (ULONG_PTR slot = start; slot + sizeof(ULONG_PTR) <= limit; slot += sizeof(ULONG_PTR)) {
            frame_index++;
            ULONG_PTR addr = *(volatile ULONG_PTR*)slot;
            if (addr < 0x10000 || addr > 0x00007FFFFFFFFFFFULL) continue;
            if (in_ranges(mods, mod_count, addr)) continue;
            if (!in_ranges(execs, exec_count, addr)) continue;

            int seen = 0;
            for (int k = 0; k < report_count; k++)
                if (reported[k] == addr) { seen = 1; break; }
            if (seen) continue;
            if (report_count < MAX_FRAMES)
                reported[report_count++] = addr;

            int isDirect = 0;
            LONG disp = 0;
            if (!prefix_is_call(addr, &isDirect, &disp))
                continue;
            if (isDirect &&
                !target_is_executable((ULONG_PTR)((intptr_t)addr + disp), mods, mod_count,
                                      execs, exec_count))
                continue;

                    MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) != sizeof(mbi))
                continue;

            /* Neither host nor target is protected: out of game scope, keep
               the finding local and put nothing on the wire. */
            if (!ProtectedPidsContains(GetCurrentProcessId()) && !ProtectedPidsContains(target_pid)) {
                result = 1;
                break;
            }
            ipc_log_event_limited("CallstackAnomaly", hook_name, target_pid,
                "\"hook\":\"%s\",\"targetPID\":%lu,\"address\":\"0x%llX\","
                "\"frameIndex\":%u,\"regionBase\":\"0x%llX\","
                "\"regionSize\":%llu,\"protect\":\"0x%lX\"",
                hook_name,
                (unsigned long)target_pid,
                (unsigned long long)addr,
                frame_index,
                (unsigned long long)(ULONG_PTR)mbi.BaseAddress,
                (unsigned long long)mbi.RegionSize,
                (unsigned long)mbi.Protect);
            result = 1;
            break;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    ReleaseSRWLockShared(&g_cache_lock);
    return result;
}

void callstack_init(void) {
    refresh_module_cache();
}
