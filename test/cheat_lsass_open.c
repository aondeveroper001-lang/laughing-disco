/*
 * Does lsass ever open a process handle, and if so does the ObCallerIsExempt anchor let it through?
 *
 * The narrowed exemption (obCallback.c / ObCallerIsExempt) exempts exactly one EPROCESS: the lsass
 * resolved at registration. Everything else - including a LocalSystem service - is stripped on a
 * PROTECTED pid (measured 11:02: 4/12 ops survive). The untested direction is lsass AS THE CALLER
 * opening a protected process: the exemption exists for that case and has never been observed.
 *
 * So this tool is the target, not the attacker: it gets its OWN pid into the PROTECTED set (the
 * harness does that) and then runs every credential/SSPI/LSA path that plausibly makes lsass open
 * the calling process, holding long enough for the [Handle Access] rows to be read.
 *
 * Run it as LocalSystem: LsaRegisterLogonProcess needs SeTcbPrivilege, and a registered logon
 * process is the one case where lsass is documented to keep a handle on the caller.
 *
 * usage: cheat_lsass_open <pre-ms> <hold-ms> <outfile>
 *   <pre-ms>  idle at the start, so the harness can put THIS pid in the PROTECTED set before any
 *             LSA call happens (the callback only reports opens against a protected target)
 *   <hold-ms> idle at the end, so the harness can read the [Handle Access] rows
 *   <outfile> the service launcher appends this as the last argument
 */
#define SECURITY_WIN32
#include <windows.h>
#include <ntsecapi.h>
#include <sspi.h>
#include <wincred.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "credui.lib")
#pragma comment(lib, "crypt32.lib")

static void Line(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

static void Fail(const char *op, NTSTATUS st)
{
    Line("[LSA] %-26s -> FAILED LSA status 0x%08X (win32=%lu)", op, (unsigned)st, GetLastError());
}

static void WinFail(const char *op)
{
    DWORD e = GetLastError();
    WCHAR *w = NULL;
    if (FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM, NULL, e, 0,
                       (LPWSTR)&w, 0, NULL) && w) {
        Line("[LSA] %-26s -> FAILED err=%lu: %S", op, e, w);
        LocalFree(w);
    } else {
        Line("[LSA] %-26s -> FAILED err=%lu", op, e);
    }
}

static BOOL EnablePrivs(void)
{
    /* Wide literals, not the SE_*_NAME macros: those expand to char* without a UNICODE build. */
    static const wchar_t *names[] = { L"SeTcbPrivilege", L"SeDebugPrivilege", L"SeImpersonatePrivilege",
                                      L"SeAssignPrimaryTokenPrivilege", L"SeIncreaseQuotaPrivilege" };
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        WinFail("OpenProcessToken");
        return FALSE;
    }
    int got = 0;
    for (unsigned i = 0; i < ARRAYSIZE(names); i++) {
        LUID luid;
        if (!LookupPrivilegeValueW(NULL, names[i], &luid)) {
            Line("[LSA] priv %-24ls -> not in token", names[i]);
            continue;
        }
        TOKEN_PRIVILEGES tp;
        ZeroMemory(&tp, sizeof(tp));
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL) &&
            GetLastError() == ERROR_SUCCESS) {
            Line("[LSA] priv %-24ls -> ENABLED", names[i]);
            got++;
        } else {
            Line("[LSA] priv %-24ls -> adjust failed err=%lu", names[i], GetLastError());
        }
    }
    CloseHandle(tok);
    return got > 0;
}

static LSA_HANDLE g_lsa = NULL;

/* LsaRegisterLogonProcess takes an LSA_STRING and the SDK import lib only carries the
   unsuffixed export, so resolve it at runtime instead of fighting the UNICODE macro. */
/* SDK signature (ntsecapi.h:1660): PLSA_STRING, PHANDLE, PLSA_OPERATIONAL_MODE. */
typedef NTSTATUS(NTAPI *PFN_LSA_REGISTER)(PLSA_STRING, PHANDLE, PLSA_OPERATIONAL_MODE);

static void TryLsaRegister(void)
{
    HMODULE m = LoadLibraryExW(L"secur32.dll", NULL, 0);
    if (!m) m = LoadLibraryExW(L"advapi32.dll", NULL, 0);
    PFN_LSA_REGISTER reg = m ? (PFN_LSA_REGISTER)(void *)GetProcAddress(m, "LsaRegisterLogonProcess") : NULL;
    if (!reg) { Line("[LSA] LsaRegisterLogonProcess      -> NOT-EXPORTED (module=%p)", (void *)m); return; }
    LSA_STRING name;
    CHAR nm[] = "PeregrineBench";
    name.Buffer = nm;
    name.Length = (USHORT)(sizeof(nm) - 1);
    name.MaximumLength = sizeof(nm);
    ULONG negotiate = 0;
    NTSTATUS st = reg(&name, (PHANDLE)&g_lsa, &negotiate);
    if (st) { Fail("LsaRegisterLogonProcess", st); return; }
    /* Held for the whole run: a registered logon process is the case where lsass is expected to keep
       a reference on the caller, and the harness needs that window to overlap the protection. */
    Line("[LSA] LsaRegisterLogonProcess      -> OK negotiate=0x%X handle=%p (held until exit)",
         negotiate, (void *)g_lsa);
}

static void TryLsaUntrusted(void)
{
    LSA_HANDLE h = NULL;
    NTSTATUS st = LsaConnectUntrusted(&h);
    if (st) { Fail("LsaConnectUntrusted", st); return; }
    Line("[LSA] LsaConnectUntrusted        -> OK");
    PLUID sess = NULL;
    ULONG count = 0;
    st = LsaEnumerateLogonSessions(&count, &sess);
    if (st) { Fail("LsaEnumerateLogonSessions", st); }
    else {
        ULONG walk = count < 8 ? count : 8;
        Line("[LSA] LsaEnumerateLogonSessions  -> OK sessions=%lu (walking %lu)", count, walk);
        for (ULONG i = 0; i < walk; i++) {
            PSECURITY_LOGON_SESSION_DATA d = NULL;
            NTSTATUS s2 = LsaGetLogonSessionData(&sess[i], &d);
            if (!s2 && d) {
                Line("[LSA]   session[%lu] user=%.*s dom=%.*s pkg=%.*s type=%u", i,
                     (int)d->UserName.Length, d->UserName.Buffer,
                     (int)d->LogonDomain.Length, d->LogonDomain.Buffer,
                     (int)d->AuthenticationPackage.Length, d->AuthenticationPackage.Buffer,
                     (unsigned)d->LogonType);
                LsaFreeReturnBuffer(d);
            } else if (i < 3) {
                Fail("LsaGetLogonSessionData", s2);
            }
        }
        LsaFreeReturnBuffer(sess);
    }
    LsaClose(h);
}

static void TrySspi(const wchar_t *pkg, const wchar_t *spn)
{
    SEC_WINNT_AUTH_IDENTITY_W id;
    ZeroMemory(&id, sizeof(id));
    id.User = (PWSTR)L"peregrine_bench_nouser";
    id.UserLength = (ULONG)wcslen(id.User);
    id.Domain = (PWSTR)L".";
    id.DomainLength = 1;
    id.Password = (PWSTR)L"Zz-bogus-1";
    id.PasswordLength = (ULONG)wcslen(id.Password);
    id.Flags = SEC_WINNT_AUTH_IDENTITY_UNICODE;

    CredHandle cred;
    TimeStamp tsch;
    SECURITY_STATUS ss = AcquireCredentialsHandleW(NULL, (PWSTR)pkg, SECPKG_CRED_OUTBOUND, NULL,
                                                  &id, NULL, NULL, &cred, &tsch);
    if (ss) {
        Line("[LSA] AcquireCredentialsHandle %S -> FAILED 0x%08X", pkg, (unsigned)ss);
        return;
    }
    SecHandle ctx;
    SecBufferDesc inb, outb;
    SecBuffer outv[1];
    inb.ulVersion = SECBUFFER_VERSION; inb.cBuffers = 0; inb.pBuffers = NULL;
    outb.ulVersion = SECBUFFER_VERSION; outb.cBuffers = 1; outb.pBuffers = outv;
    outv[0].BufferType = SECBUFFER_TOKEN; outv[0].cbBuffer = 0; outv[0].pvBuffer = NULL;
    ULONG attrs = 0;
    ss = InitializeSecurityContextW(&cred, NULL, (PWSTR)spn,
                                    ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MUTUAL_AUTH, 0,
                                    SECURITY_NATIVE_DREP, &inb, 0, &ctx, &outb, &attrs, &tsch);
    Line("[LSA] InitializeSecurityContext %S -> %s 0x%08X token=%lu", pkg,
         (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED) ? "OK" : "FAILED", (unsigned)ss,
         outv[0].cbBuffer);
    if (outv[0].pvBuffer) FreeContextBuffer(outv[0].pvBuffer);
    if (ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_OK) DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);
}

static void TryLogonUser(void)
{
    HANDLE tok = NULL;
    BOOL ok = LogonUserW(L"peregrine_bench_nouser", L".", L"Zz-bogus-1",
                         LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &tok);
    if (ok) { Line("[LSA] LogonUserW(NETWORK)        -> UNEXPECTED OK"); CloseHandle(tok); }
    else WinFail("LogonUserW(NETWORK)");
    ok = LogonUserW(L"peregrine_bench_nouser", L".", L"Zz-bogus-1",
                    LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &tok);
    if (ok) { Line("[LSA] LogonUserW(INTERACTIVE)      -> UNEXPECTED OK"); CloseHandle(tok); }
    else WinFail("LogonUserW(INTERACTIVE)");
}

static void TrySidLookup(void)
{
    BYTE sidBuf[SECURITY_MAX_SID_SIZE];
    DWORD sidLen = sizeof(sidBuf);
    WCHAR dom[256], name[256];
    DWORD domLen = ARRAYSIZE(dom), nameLen = ARRAYSIZE(name);
    SID_NAME_USE use;
    if (!LookupAccountNameW(L"localhost", L"SYSTEM", (PSID)sidBuf, &sidLen, dom, &domLen, &use)) {
        WinFail("LookupAccountNameW(SYSTEM)");
        return;
    }
    Line("[LSA] LookupAccountNameW(SYSTEM) -> OK dom=%S", dom);
    domLen = ARRAYSIZE(dom); nameLen = ARRAYSIZE(name);
    if (LookupAccountSidW(L"localhost", (PSID)sidBuf, name, &nameLen, dom, &domLen, &use)) {
        Line("[LSA] LookupAccountSidW(self)   -> OK name=%S", name);
    } else {
        WinFail("LookupAccountSidW");
    }
}

static void TryCredMan(void)
{
    CREDENTIALW c;
    ZeroMemory(&c, sizeof(c));
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = (PWSTR)L"PeregrineBench/lsass-open";
    c.CredentialBlobSize = 8;
    c.CredentialBlob = (LPBYTE)"benchben";
    c.Persist = CRED_PERSIST_LOCAL_MACHINE;
    c.UserName = (PWSTR)L"peregrine_bench_nouser";
    if (!CredWriteW(&c, 0)) { WinFail("CredWriteW"); }
    else {
        Line("[LSA] CredWriteW               -> OK");
        PCREDENTIALW got = NULL;
        if (CredReadW(c.TargetName, CRED_TYPE_GENERIC, 0, &got)) {
            Line("[LSA] CredReadW                -> OK user=%S", got->UserName);
            CredFree(got);
        } else WinFail("CredReadW");
        if (!CredDeleteW(c.TargetName, CRED_TYPE_GENERIC, 0)) WinFail("CredDeleteW");
        else Line("[LSA] CredDeleteW              -> OK");
    }
}

/* Control leg: while this pid is the PROTECTED target, a self-open is the mildest case the callback can
   touch. If the strip reaches here, it breaks the protected process itself, not only an outside reader. */
static void TrySelfOpen(void)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    Line("[LSA] self open(QUERY_LIMITED)  -> %s", h ? "OK" : "FAILED");
    if (h) CloseHandle(h);
    h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    if (!h) { WinFail("self open(VM_READ|QUERY)"); return; }
    BYTE b[8];
    SIZE_T got = 0;
    SetLastError(0);
    BOOL ok = ReadProcessMemory(h, (LPCVOID)b, b, sizeof(b), &got);
    DWORD e = GetLastError();
    Line("[LSA] self open(VM_READ|QUERY)  -> handle OK, RPM(self) %s err=%lu", ok ? "OK" : "FAILED", e);
    CloseHandle(h);
}

int main(int argc, char **argv)
{
    if (argc < 4) { printf("usage: %s <pre-ms> <hold-ms> <outfile>\n", argv[0]); return 2; }
    if (!freopen(argv[3], "w", stdout)) { printf("freopen failed\n"); return 3; }
    setvbuf(stdout, NULL, _IONBF, 0);
    DWORD pre = (DWORD)strtoul(argv[1], NULL, 10);
    DWORD hold = (DWORD)strtoul(argv[2], NULL, 10);

    Line("[LSA] self=%lu pre=%lu hold=%lu", (DWORD)GetCurrentProcessId(), pre, hold);
    EnablePrivs();
    if (pre) {
        Line("[LSA] PROTECT THIS PID NOW (%lu) - idle %lu ms", (DWORD)GetCurrentProcessId(), pre);
        Sleep(pre);
    }
    TrySelfOpen();

    TryLsaRegister();
    Sleep(400);
    TryLsaUntrusted();
    Sleep(400);
    TrySspi(L"NTLM", NULL);
    TrySspi(L"Kerberos", L"HTTP/perigrine-bench.invalid");
    TrySspi(L"Negotiate", L"HTTP/perigrine-bench.invalid");
    TryLogonUser();
    TrySidLookup();
    TryCredMan();

    Line("[LSA] holding %lu ms so the harness can read the rows", hold);
    if (hold) Sleep(hold);
    if (g_lsa) { LsaDeregisterLogonProcess(g_lsa); Line("[LSA] LsaDeregisterLogonProcess    -> done"); }
    Line("[LSA] done");
    return 0;
}
