/* Discriminator for the ETW-TI remote lane. Every tool in this folder allocates remote memory
 * PAGE_READWRITE and only later VirtualProtectEx to executable, and none of those runs ever produced
 * an ALLOCVM_REMOTE record -- while third-party rows on this box all carry prot=0x40 (RWX at alloc
 * time). So: allocate executable up front, then write. Prints the handle rights that were granted.
 */
#include <windows.h>
#include <stdio.h>

#pragma comment(lib, "advapi32.lib")

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: cheat_etwti_rwx <pid>\n"); return 1; }
    DWORD pid = (DWORD)strtoul(argv[1], NULL, 10);
    printf("[RWX] self PID = %lu\n", GetCurrentProcessId());
    printf("[RWX] target PID = %lu\n", pid);

    HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!h) {
        DWORD e = GetLastError();
        printf("[RWX] OpenProcess ALL_ACCESS failed: %lu\n", e);
        h = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, pid);
        if (!h) { printf("[RWX] limited open failed: %lu\n", GetLastError()); return 2; }
        printf("[RWX] retried with VM_OPERATION|VM_WRITE|VM_READ\n");
    }
    printf("[RWX] handle acquired\n");

    /* 1. ALLOCVM_REMOTE with the page protection already executable. */
    LPVOID m = VirtualAllocEx(h, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    printf("[RWX] 1/3 VirtualAllocEx RWX ... %s\n", m ? "OK" : "FAILED");
    if (!m) { printf("      err=%lu\n", GetLastError()); return 3; }
    Sleep(400);

    /* 2. WRITEVM_REMOTE */
    unsigned char sc[] = { 0xB8, 0x65, 0x00, 0x00, 0x00, 0xC3 };
    SIZE_T w = 0;
    BOOL ok = WriteProcessMemory(h, m, sc, sizeof(sc), &w);
    printf("[RWX] 2/3 WriteProcessMemory ... %s (%lu bytes)\n", ok ? "OK" : "FAILED", ok ? (DWORD)w : 0);
    Sleep(400);

    /* 3. READVM_REMOTE */
    unsigned char rb[8] = { 0 };
    SIZE_T r = 0;
    ok = ReadProcessMemory(h, m, rb, sizeof(rb), &r);
    printf("[RWX] 3/3 ReadProcessMemory ... %s (%lu bytes)\n", ok ? "OK" : "FAILED", ok ? (DWORD)r : 0);

    CloseHandle(h);
    printf("[RWX] done\n");
    return 0;
}
