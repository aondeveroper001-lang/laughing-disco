/*
 * Handle monitoring for PROTECTED processes — process handles AND thread handles.
 *
 * OpenThread needs no process handle: THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME
 * on a game thread is enough to hijack execution. Watching PsProcessType alone
 * leaves that half of the handle surface invisible, so both types are registered.
 *
 * Report + enforce: dangerous access bits are reported with the original
 * requested mask, then stripped from the handle the caller actually receives.
 * Benign bits (QUERY_LIMITED_INFORMATION, SYNCHRONIZE, ...) pass untouched.
 * The only exempt caller is the lsass process itself (resolved once at
 * registration): lsass maps Schannel credential state into the client through
 * its process handle and losing VM_READ/VM_WRITE/VM_OPERATION there breaks
 * every TLS connection the game makes. Other service-account processes
 * (LocalSystem / LocalService / NetworkService) are stripped like any caller.
 *
 * Reporting policy
 *   - target (or the thread's owning process) must be PROTECTED
 *   - kernel handles, self-access and TRUSTED callers are skipped
 *   - only access that lets the holder read, modify or control the target is
 *     reported (masks below — this is the single definition; the GUI only
 *     decodes bits, it does not filter again)
 *   - rate limit is on the *report*, never on the detection: see ObRateLimit
 */

#include "obCallback.h"
#include "Coms.h"
#include <ntstrsafe.h>

static PVOID g_ObRegistration = NULL;

/* Exported by ntoskrnl, not declared in the WDK headers. */
NTKERNELAPI PCHAR PsGetProcessImageFileName(_In_ PEPROCESS Process);

/* Access that has not been resolved to specific rights yet. MAXIMUM_ALLOWED in
   particular would otherwise grant everything while matching no specific bit. */
#define UNRESOLVED_ACCESS ( \
    0x02000000 /* MAXIMUM_ALLOWED */ | \
    0x10000000 /* GENERIC_ALL */     | \
    0x20000000 /* GENERIC_EXECUTE */ | \
    0x40000000 /* GENERIC_WRITE */   | \
    0x80000000 /* GENERIC_READ */ )

/* PROCESS_VM_READ is included on purpose: external ESP / aimbots are exactly
   OpenProcess(VM_READ) + a read loop. Its volume is handled by the rate limit. */
#define DANGEROUS_PROCESS_ACCESS ( \
    0x0001 /* PROCESS_TERMINATE */       | \
    0x0002 /* PROCESS_CREATE_THREAD */   | \
    0x0008 /* PROCESS_VM_OPERATION */    | \
    0x0010 /* PROCESS_VM_READ */         | \
    0x0020 /* PROCESS_VM_WRITE */        | \
    0x0040 /* PROCESS_DUP_HANDLE */      | \
    0x0200 /* PROCESS_SET_INFORMATION */ | \
    0x0800 /* PROCESS_SUSPEND_RESUME */  | \
    UNRESOLVED_ACCESS )

#define DANGEROUS_THREAD_ACCESS ( \
    0x0001 /* THREAD_TERMINATE */        | \
    0x0002 /* THREAD_SUSPEND_RESUME */   | \
    0x0008 /* THREAD_GET_CONTEXT */      | \
    0x0010 /* THREAD_SET_CONTEXT */      | \
    0x0020 /* THREAD_SET_INFORMATION */  | \
    UNRESOLVED_ACCESS )

typedef enum _OB_KIND {
    ObKindProcess = 0,
    ObKindThread  = 1,
} OB_KIND;

static __forceinline const CHAR* ObKindName(OB_KIND Kind)
{
    return Kind == ObKindThread ? "thread" : "process";
}

/* ------------------------------------------------------------------ */
/*  Report rate limit per (caller, target, kind)                       */
/* ------------------------------------------------------------------ */
/*
 * A handle-open loop must neither flood the event ring (which would push real
 * findings out) nor go silent. Per pair:
 *   - the first event is reported immediately
 *   - an event that requests dangerous bits not yet reported in the current
 *     window is reported immediately (an escalation is new information)
 *   - everything else inside the window is counted, and the count rides on the
 *     next report for that pair as "suppressed"
 * Suppressed events therefore never carry access bits the GUI has not already
 * seen for that pair. If a slot is reclaimed while it still holds a count, the
 * count is flushed as its own "ob_callback_suppressed" event.
 */

#define OB_RL_SLOTS        64
#define OB_RL_WINDOW_100NS (2ULL * 10 * 1000 * 1000) /* 2 s in 100 ns units */

typedef struct _OB_RL_ENTRY {
    BOOLEAN     InUse;
    UCHAR       Kind;
    HANDLE      CallerPid;
    HANDLE      TargetPid;
    ULONGLONG   WindowStart;
    ACCESS_MASK Reported;
    ULONG       Suppressed;
} OB_RL_ENTRY;

typedef struct _OB_RL_DECISION {
    BOOLEAN Report;
    ULONG   Suppressed;        /* repeats swallowed since the last report */

    BOOLEAN FlushEvicted;      /* a reclaimed slot still held a count */
    UCHAR   EvictedKind;
    HANDLE  EvictedCallerPid;
    HANDLE  EvictedTargetPid;
    ULONG   EvictedSuppressed;
} OB_RL_DECISION;

static OB_RL_ENTRY g_ObRl[OB_RL_SLOTS];
static KSPIN_LOCK  g_ObRlLock;

static VOID ObRateLimit(
    _In_ OB_KIND Kind,
    _In_ HANDLE CallerPid,
    _In_ HANDLE TargetPid,
    _In_ ACCESS_MASK Dangerous,
    _Out_ OB_RL_DECISION* Decision)
{
    RtlZeroMemory(Decision, sizeof(*Decision));

    const ULONGLONG now = KeQueryInterruptTime();
    KIRQL irql;
    KeAcquireSpinLock(&g_ObRlLock, &irql);

    OB_RL_ENTRY* entry = NULL;
    OB_RL_ENTRY* reclaim = &g_ObRl[0];

    for (ULONG i = 0; i < OB_RL_SLOTS; i++) {
        OB_RL_ENTRY* e = &g_ObRl[i];
        if (e->InUse && e->Kind == (UCHAR)Kind &&
            e->CallerPid == CallerPid && e->TargetPid == TargetPid) {
            entry = e;
            break;
        }
        /* Reclaim candidate: any free slot, else the oldest window. */
        if (reclaim->InUse && (!e->InUse || e->WindowStart < reclaim->WindowStart))
            reclaim = e;
    }

    if (entry != NULL) {
        const BOOLEAN expired = (now - entry->WindowStart) >= OB_RL_WINDOW_100NS;
        const ACCESS_MASK newBits = Dangerous & ~entry->Reported;

        if (expired) {
            entry->WindowStart = now;
            entry->Reported = Dangerous;
        } else if (newBits != 0) {
            entry->Reported |= Dangerous;
        }

        if (expired || newBits != 0) {
            Decision->Report = TRUE;
            Decision->Suppressed = entry->Suppressed;
            entry->Suppressed = 0;
        } else if (entry->Suppressed != MAXULONG) {
            entry->Suppressed++;
        }
    } else {
        if (reclaim->InUse && reclaim->Suppressed != 0) {
            Decision->FlushEvicted = TRUE;
            Decision->EvictedKind = reclaim->Kind;
            Decision->EvictedCallerPid = reclaim->CallerPid;
            Decision->EvictedTargetPid = reclaim->TargetPid;
            Decision->EvictedSuppressed = reclaim->Suppressed;
        }

        reclaim->InUse = TRUE;
        reclaim->Kind = (UCHAR)Kind;
        reclaim->CallerPid = CallerPid;
        reclaim->TargetPid = TargetPid;
        reclaim->WindowStart = now;
        reclaim->Reported = Dangerous;
        reclaim->Suppressed = 0;

        Decision->Report = TRUE;
    }

    KeReleaseSpinLock(&g_ObRlLock, irql);
}

/*
 * A burst that simply stops (the tool exits) never produces the "next report"
 * its count would ride on. Called from the GUI's event poll (PASSIVE_LEVEL):
 * emits the count of every pair whose window has run out as its own
 * "ob_callback_suppressed" event, at most a few times per second.
 */
#define OB_RL_FLUSH_INTERVAL_100NS (5ULL * 1000 * 1000) /* 500 ms */
#define OB_RL_FLUSH_BATCH          8

static ULONGLONG g_ObRlLastFlush = 0;

VOID ObFlushSuppressedReports(VOID)
{
    struct {
        UCHAR  Kind;
        HANDLE CallerPid;
        HANDLE TargetPid;
        ULONG  Suppressed;
    } pending[OB_RL_FLUSH_BATCH];
    ULONG count = 0;

    /* Table and lock are set up by createRegistration. */
    if (g_ObRegistration == NULL)
        return;

    const ULONGLONG now = KeQueryInterruptTime();
    KIRQL irql;
    KeAcquireSpinLock(&g_ObRlLock, &irql);

    if ((now - g_ObRlLastFlush) >= OB_RL_FLUSH_INTERVAL_100NS) {
        g_ObRlLastFlush = now;
        for (ULONG i = 0; i < OB_RL_SLOTS && count < OB_RL_FLUSH_BATCH; i++) {
            OB_RL_ENTRY* e = &g_ObRl[i];
            if (e->InUse && e->Suppressed != 0 &&
                (now - e->WindowStart) >= OB_RL_WINDOW_100NS) {
                pending[count].Kind = e->Kind;
                pending[count].CallerPid = e->CallerPid;
                pending[count].TargetPid = e->TargetPid;
                pending[count].Suppressed = e->Suppressed;
                count++;
                e->Suppressed = 0;
            }
        }
    }

    KeReleaseSpinLock(&g_ObRlLock, irql);

    for (ULONG i = 0; i < count; i++) {
        CHAR json[192];
        RtlStringCchPrintfA(
            json, ARRAYSIZE(json),
            "{ \"event\": \"ob_callback_suppressed\", \"type\": \"%s\", "
            "\"target_pid\": %lu, \"caller_pid\": %lu, \"suppressed\": %lu }",
            ObKindName((OB_KIND)pending[i].Kind),
            (ULONG)(ULONG_PTR)pending[i].TargetPid,
            (ULONG)(ULONG_PTR)pending[i].CallerPid,
            pending[i].Suppressed);
        ComsSendToUser(json, (ULONG)strlen(json));
    }
}

/* ------------------------------------------------------------------ */
/*  Exempt caller check — the real lsass, not the service SID class     */
/* ------------------------------------------------------------------ */
/*
 * Schannel keeps its credential state in lsass, which opens the client process
 * with VM rights to map that state back in. Stripping lsass breaks every TLS
 * handshake the game makes (login dies with a network error), so it is the one
 * OS caller the strip has to tolerate. It used to tolerate every LocalSystem /
 * LocalService / NetworkService token, which is the class a service-resident
 * cheat runs under, so the exemption is pinned to the lsass process object
 * resolved once at registration. csrss, WMI providers, Defender and the gaming
 * services are now stripped like any other caller and still reported.
 */

/* SystemProcessInformation is not described in the km headers. This is the
   published x64 prefix; the C_ASSERT lines fail the build if it is wrong. */
typedef struct _OB_SYS_PROC_ENTRY {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    UCHAR Reserved1[48];
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
} OB_SYS_PROC_ENTRY, *POB_SYS_PROC_ENTRY;

C_ASSERT(FIELD_OFFSET(OB_SYS_PROC_ENTRY, ImageName) == 56);
C_ASSERT(FIELD_OFFSET(OB_SYS_PROC_ENTRY, UniqueProcessId) == 80);

/* Undocumented in the km headers (same local declaration as DriverScan.c). */
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(
    _In_ ULONG SystemInformationClass,
    _Out_writes_bytes_opt_(SystemInformationLength) PVOID SystemInformation,
    _In_ ULONG SystemInformationLength,
    _Out_opt_ PULONG ReturnLength
);

#define OB_SYSTEM_PROCESS_INFORMATION 5
#define OB_LSASS_POOL_TAG 'aSLb'

static PEPROCESS g_ObLsassProcess = NULL;

/* Why the anchor did not resolve, reported to the GUI at registration. The
   fallback is weaker (a caller-chosen image name plus a LocalSystem token), so
   a field report that only says "lsass got stripped" needs this to be readable. */
typedef enum _OB_ANCHOR_RESULT {
    ObAnchorOk = 0,
    ObAnchorSizeQueryFailed,
    ObAnchorNoBuffer,
    ObAnchorQueryFailed,
    ObAnchorNotFound,
    ObAnchorLookupFailed,
    ObAnchorNotLocalSystem,
} OB_ANCHOR_RESULT;

static const CHAR* ObAnchorReasonName(_In_ OB_ANCHOR_RESULT Result)
{
    switch (Result) {
    case ObAnchorSizeQueryFailed: return "size query rejected";
    case ObAnchorNoBuffer:        return "pool allocation failed";
    case ObAnchorQueryFailed:     return "snapshot query failed";
    case ObAnchorNotFound:        return "no lsass.exe in the snapshot";
    case ObAnchorLookupFailed:    return "process lookup failed";
    case ObAnchorNotLocalSystem:  return "lsass-named process is not LocalSystem";
    default:                      return "anchored";
    }
}

static BOOLEAN ObImageNameIsLsassW(_In_ PCUNICODE_STRING Name)
{
    static const WCHAR Want[] = L"lsass.exe";
    const ULONG chars = (sizeof(Want) / sizeof(WCHAR)) - 1;

    if (!Name || !Name->Buffer || Name->Length != chars * sizeof(WCHAR))
        return FALSE;

    for (ULONG i = 0; i < chars; i++) {
        WCHAR c = Name->Buffer[i];
        if (c >= L'A' && c <= L'Z')
            c = (WCHAR)(c + (L'a' - L'A'));
        if (c != Want[i])
            return FALSE;
    }
    return TRUE;
}

/* EPROCESS.ImageFileName is CHAR[15] and is not guaranteed NUL-terminated. */
static BOOLEAN ObImageNameIsLsassA(_In_reads_(15) const CHAR* Name)
{
    static const CHAR Want[] = "lsass.exe";
    const ULONG chars = (sizeof(Want) / sizeof(CHAR)) - 1;

    for (ULONG i = 0; i < chars; i++) {
        CHAR c = Name[i];
        if (c >= 'A' && c <= 'Z')
            c = (CHAR)(c + ('a' - 'A'));
        if (c != Want[i])
            return FALSE;
    }
    return Name[chars] == '\0';
}

static BOOLEAN ObProcessRunsAsLocalSystem(_In_ PEPROCESS Process)
{
    PACCESS_TOKEN token = PsReferencePrimaryToken(Process);
    if (!token)
        return FALSE;

    BOOLEAN isSystem = FALSE;
    PTOKEN_USER user = NULL;
    if (NT_SUCCESS(SeQueryInformationToken(token, TokenUser, (PVOID*)&user)) && user) {
        isSystem = RtlEqualSid(user->User.Sid, SeExports->SeLocalSystemSid);
        ExFreePool(user);
    }
    PsDereferencePrimaryToken(token);
    return isSystem;
}

/*
 * PASSIVE_LEVEL only: it walks a multi-megabyte buffer. The held reference is
 * what makes the compare unambiguous - a recycled PID cannot look like lsass,
 * and if the real lsass goes away the pointer stops matching anything.
 */
static OB_ANCHOR_RESULT ObAnchorLsassProcess(VOID)
{
    ULONG needed = 0;
    NTSTATUS status = ZwQuerySystemInformation(OB_SYSTEM_PROCESS_INFORMATION, NULL, 0, &needed);
    if (status != STATUS_INFO_LENGTH_MISMATCH || needed == 0 || needed > (64u << 20)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "Peregrine: lsass anchor size 0x%08X needed=%lu\n", status, needed);
        return ObAnchorSizeQueryFailed;
    }

    PUCHAR buffer = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, needed, OB_LSASS_POOL_TAG);
    if (!buffer)
        return ObAnchorNoBuffer;

    HANDLE lsassPid = NULL;
    status = ZwQuerySystemInformation(OB_SYSTEM_PROCESS_INFORMATION, buffer, needed, NULL);
    if (NT_SUCCESS(status)) {
        ULONG offset = 0;
        while (offset + sizeof(OB_SYS_PROC_ENTRY) <= needed) {
            POB_SYS_PROC_ENTRY entry = (POB_SYS_PROC_ENTRY)(buffer + offset);
            if (ObImageNameIsLsassW(&entry->ImageName)) {
                lsassPid = entry->UniqueProcessId;
                break;
            }
            if (entry->NextEntryOffset == 0)
                break;
            offset += entry->NextEntryOffset;
        }
    } else {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "Peregrine: lsass anchor query 0x%08X\n", status);
        ExFreePoolWithTag(buffer, OB_LSASS_POOL_TAG);
        return ObAnchorQueryFailed;
    }
    ExFreePoolWithTag(buffer, OB_LSASS_POOL_TAG);

    if (lsassPid == NULL) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "Peregrine: lsass not found, exemption falls back to LocalSystem+name\n");
        return ObAnchorNotFound;
    }

    PEPROCESS proc = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(lsassPid, &proc)) || !proc)
        return ObAnchorLookupFailed;

    if (!ObProcessRunsAsLocalSystem(proc)) {
        ObDereferenceObject(proc);
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "Peregrine: pid %lu is named lsass but is not LocalSystem, not anchored\n",
            (ULONG)(ULONG_PTR)lsassPid);
        return ObAnchorNotLocalSystem;
    }

    g_ObLsassProcess = proc;
    return ObAnchorOk;
}

/*
 * One row telling the operator which rule is in force. Queued by ComsSendToUser
 * even with no reader attached, so the row written here at DriverEntry time is
 * delivered to the first GUI that polls.
 */
static VOID ObReportExemptStatus(_In_ OB_ANCHOR_RESULT Result)
{
    CHAR json[192];
    const ULONG pid = g_ObLsassProcess
        ? (ULONG)(ULONG_PTR)PsGetProcessId(g_ObLsassProcess)
        : 0;

    if (Result == ObAnchorOk) {
        RtlStringCchPrintfA(json, ARRAYSIZE(json),
            "{ \"event\": \"ob_exempt_status\", \"anchored\": true, \"lsass_pid\": %lu }", pid);
    } else {
        RtlStringCchPrintfA(json, ARRAYSIZE(json),
            "{ \"event\": \"ob_exempt_status\", \"anchored\": false, \"lsass_pid\": 0, "
            "\"reason\": \"%s\" }", ObAnchorReasonName(Result));
    }
    ComsSendToUser(json, (ULONG)strlen(json));
}

/*
 * Exempt = the anchored lsass. If the anchor was never resolved, fall back to
 * LocalSystem + the image base name so a lookup miss cannot break login; that
 * fallback is the only place a caller-chosen value takes part in the decision,
 * and it still needs a LocalSystem token.
 */
static BOOLEAN ObCallerIsExempt(VOID)
{
    PEPROCESS caller = PsGetCurrentProcess();

    if (g_ObLsassProcess)
        return caller == g_ObLsassProcess;

    if (!ObProcessRunsAsLocalSystem(caller))
        return FALSE;

    return ObImageNameIsLsassA(PsGetProcessImageFileName(caller));
}

/* ------------------------------------------------------------------ */
/*  Pre-operation callback (process + thread handles)                  */
/* ------------------------------------------------------------------ */

static OB_PREOP_CALLBACK_STATUS ObPreOperation(
    PVOID RegistrationContext,
    POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    UNREFERENCED_PARAMETER(RegistrationContext);

    /* 1. Kernel handles — always skip. */
    if (OperationInformation->KernelHandle)
        return OB_PREOP_SUCCESS;

    if (OperationInformation->Object == NULL)
        return OB_PREOP_SUCCESS;

    /* 2. Resolve the process the handle would give access to. */
    OB_KIND kind;
    HANDLE targetPid;
    HANDLE targetTid = NULL;
    ACCESS_MASK dangerousMask;

    if (OperationInformation->ObjectType == *PsProcessType) {
        kind = ObKindProcess;
        targetPid = PsGetProcessId((PEPROCESS)OperationInformation->Object);
        dangerousMask = DANGEROUS_PROCESS_ACCESS;
    } else if (OperationInformation->ObjectType == *PsThreadType) {
        kind = ObKindThread;
        targetPid = PsGetThreadProcessId((PETHREAD)OperationInformation->Object);
        targetTid = PsGetThreadId((PETHREAD)OperationInformation->Object);
        dangerousMask = DANGEROUS_THREAD_ACCESS;
    } else {
        return OB_PREOP_SUCCESS;
    }

    /* 3. Only PROTECTED targets are in scope. */
    if (!StateIsPidProtected(targetPid))
        return OB_PREOP_SUCCESS;

    /* 4. Desired access, and for duplicates the process receiving the handle. */
    ACCESS_MASK desiredAccess;
    const CHAR* opName;
    HANDLE recipientPid = NULL;

    if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE) {
        desiredAccess = OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
        opName = "create";
    } else if (OperationInformation->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        desiredAccess = OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess;
        opName = "duplicate";
        PVOID recipient = OperationInformation->Parameters->DuplicateHandleInformation.TargetProcess;
        if (recipient != NULL)
            recipientPid = PsGetProcessId((PEPROCESS)recipient);
    } else {
        return OB_PREOP_SUCCESS;
    }

    const HANDLE callerPid = PsGetCurrentProcessId();

    /* 5. Self-access: the game opening itself. A duplicate only counts as
          self-access if the handle also stays inside the game — the game
          handing a handle to another process is exactly what we want to see. */
    if (callerPid == targetPid &&
        (recipientPid == NULL || recipientPid == targetPid))
        return OB_PREOP_SUCCESS;

    /* 6. TRUSTED caller (the AC GUI itself). PROTECTED is deliberately not an
          exemption: being defended does not make a process one of us. Trust
          removes the ENFORCEMENT only — the open is still reported below.
          Measured 12:06 on the previous shape, where this returned early: the
          process that won the trust slot reached VM_ALLOCATE/VM_WRITE/DUP_HANDLE/
          SUSPEND_RESUME on a PROTECTED pid (battery 4/4) and produced ZERO
          [Handle Access] rows, i.e. the one caller with unrestricted reach was
          the one the log could not see. Same shape as the lsass anchor, which
          has always skipped 7b and kept 8. */
    const BOOLEAN trusted = StateIsPidTrusted(callerPid);

    /* 7. Only access that can read, modify or control the target. */
    const ACCESS_MASK dangerous = desiredAccess & dangerousMask;
    if (dangerous == 0)
        return OB_PREOP_SUCCESS;

    /* 7b. Enforce: remove the dangerous bits from the handle being granted.
           The report below keeps the original requested mask so the GUI shows
           what the caller asked for; effective_access shows what it got.
           The anchored lsass keeps its access (see ObCallerIsExempt), and so does
           the trusted caller: for both, effective_access == desired_access is the
           signal in the log that the access was granted, not taken away. */
    const BOOLEAN enforce = !trusted && !ObCallerIsExempt();
    const ACCESS_MASK effective = enforce ? (desiredAccess & ~dangerousMask) : desiredAccess;
    if (enforce) {
        if (OperationInformation->Operation == OB_OPERATION_HANDLE_CREATE)
            OperationInformation->Parameters->CreateHandleInformation.DesiredAccess = effective;
        else
            OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess = effective;
    }

    /* 8. Rate-limit the report (never the decision above). */
    OB_RL_DECISION decision;
    ObRateLimit(kind, callerPid, targetPid, dangerous, &decision);

    CHAR json[512];

    if (decision.FlushEvicted) {
        RtlStringCchPrintfA(
            json, ARRAYSIZE(json),
            "{ \"event\": \"ob_callback_suppressed\", \"type\": \"%s\", "
            "\"target_pid\": %lu, \"caller_pid\": %lu, \"suppressed\": %lu }",
            ObKindName((OB_KIND)decision.EvictedKind),
            (ULONG)(ULONG_PTR)decision.EvictedTargetPid,
            (ULONG)(ULONG_PTR)decision.EvictedCallerPid,
            decision.EvictedSuppressed);
        ComsSendToUser(json, (ULONG)strlen(json));
    }

    if (decision.Report) {
        /* Image name of the caller (EPROCESS.ImageFileName, at most 15 chars).
           Reported for every event and used for a decision only in the
           no-anchor fallback of ObCallerIsExempt, where it is paired with a
           LocalSystem token. Captured here because the process may be gone by
           the time the GUI could look the PID up. */
        CHAR callerName[40];
        if (!JsonEscapeString(callerName, sizeof(callerName),
                PsGetProcessImageFileName(PsGetCurrentProcess())))
            callerName[0] = '\0';

        RtlStringCchPrintfA(
            json, ARRAYSIZE(json),
            "{ \"event\": \"ob_callback\", \"type\": \"%s\", \"op\": \"%s\", "
            "\"target_pid\": %lu, \"target_tid\": %lu, \"caller_pid\": %lu, "
            "\"caller_name\": \"%s\", "
            "\"recipient_pid\": %lu, \"desired_access\": \"0x%08X\", "
            "\"effective_access\": \"0x%08X\", "
            "\"suppressed\": %lu }",
            ObKindName(kind),
            opName,
            (ULONG)(ULONG_PTR)targetPid,
            (ULONG)(ULONG_PTR)targetTid,
            (ULONG)(ULONG_PTR)callerPid,
            callerName,
            (ULONG)(ULONG_PTR)recipientPid,
            desiredAccess,
            effective,
            decision.Suppressed);
        ComsSendToUser(json, (ULONG)strlen(json));
    }

    return OB_PREOP_SUCCESS;
}

/* ------------------------------------------------------------------ */
/*  Registration                                                       */
/* ------------------------------------------------------------------ */

VOID unregisterRegistration(void) {
    if (g_ObRegistration != NULL) {
        ObUnRegisterCallbacks(g_ObRegistration);
        g_ObRegistration = NULL;
    }
    if (g_ObLsassProcess != NULL) {
        /* Order matters: no callback runs once ObUnRegisterCallbacks returns. */
        ObDereferenceObject(g_ObLsassProcess);
        g_ObLsassProcess = NULL;
    }
}

NTSTATUS createRegistration(void) {
    OB_CALLBACK_REGISTRATION registrationInfo;
    OB_OPERATION_REGISTRATION operations[2];

    RtlZeroMemory(&registrationInfo, sizeof(registrationInfo));
    RtlZeroMemory(operations, sizeof(operations));
    RtlZeroMemory(g_ObRl, sizeof(g_ObRl));
    KeInitializeSpinLock(&g_ObRlLock);

    operations[0].ObjectType = PsProcessType;
    operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[0].PreOperation = ObPreOperation;

    operations[1].ObjectType = PsThreadType;
    operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[1].PreOperation = ObPreOperation;

    registrationInfo.Version = OB_FLT_REGISTRATION_VERSION;
    registrationInfo.OperationRegistrationCount = ARRAYSIZE(operations);
    registrationInfo.RegistrationContext = NULL;
    registrationInfo.OperationRegistration = operations;
    RtlInitUnicodeString(&registrationInfo.Altitude, L"362249.1234");

    NTSTATUS status = ObRegisterCallbacks(&registrationInfo, &g_ObRegistration);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "ObRegisterCallbacks failed 0x%08X\n", status);
        return status;
    }

    /* Anchor lsass only once the callbacks are live, so the held reference always has a
       matching release in unregisterRegistration (DriverEntry's later failure paths call it
       too). PASSIVE_LEVEL here: DriverEntry is the only caller. The walk opens processes, so
       it runs with the PROTECTED set empty - nothing of ours fires during it. */
    const OB_ANCHOR_RESULT anchor = ObAnchorLsassProcess();
    ObReportExemptStatus(anchor);
    return status;
}
