// Sensor-hook probe: stays alive long enough for kernel APC inject of the
// Sensor DLL, then exercises every hooked ntdll external op against the
// protected target (and optionally a non-protected noise target).
#include <stdio.h>
#include <stdlib.h>
#include <windows.h>

typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } CLIENT_ID_P;
typedef LONG (NTAPI *NtReadVM_t)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef LONG (NTAPI *NtWriteVM_t)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef LONG (NTAPI *NtAllocVM_t)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef LONG (NTAPI *NtProtectVM_t)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
typedef LONG (NTAPI *NtCreateThreadEx_t)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID,
                                         ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);

int main(int argc, char* argv[])
{
    if (argc < 2) { printf("Usage: cheat_sensor.exe <protected_pid> [noise_pid]\n"); return 1; }
    DWORD pid = (DWORD)atoi(argv[1]);
    DWORD noise = argc > 2 ? (DWORD)atoi(argv[2]) : 0;
    printf("[SENSOR] target=%lu noise=%lu — waiting 4s for sensor injection\n", pid, noise);
    fflush(stdout);
    Sleep(4000);

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NtReadVM_t pNtRead = (NtReadVM_t)GetProcAddress(nt, "NtReadVirtualMemory");
    NtWriteVM_t pNtWrite = (NtWriteVM_t)GetProcAddress(nt, "NtWriteVirtualMemory");
    NtAllocVM_t pNtAlloc = (NtAllocVM_t)GetProcAddress(nt, "NtAllocateVirtualMemory");
    NtProtectVM_t pNtProtect = (NtProtectVM_t)GetProcAddress(nt, "NtProtectVirtualMemory");
    NtCreateThreadEx_t pNtCreateThreadEx = (NtCreateThreadEx_t)GetProcAddress(nt, "NtCreateThreadEx");
    LPTHREAD_START_ROUTINE sleepAddr = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Sleep");

    HANDLE hq = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    printf("[SENSOR] QUERY_LIMITED handle=%p err=%lu\n", hq, GetLastError());
    fflush(stdout);

    for (int i = 0; i < 10; i++) {
        printf("[SENSOR] round %d\n", i + 1); fflush(stdout);
        HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
        if (h) CloseHandle(h);
        h = OpenProcess(PROCESS_VM_READ, FALSE, pid);
        if (h) CloseHandle(h);
        if (hq) {
            char buf[16]; SIZE_T got = 0; ULONG old = 0; PVOID base = NULL;
            SIZE_T sz = 4096;
            pNtRead(hq, (PVOID)0x140000000ULL, buf, sizeof(buf), &got);
            pNtWrite(hq, (PVOID)0x140000000ULL, buf, sizeof(buf), &got);
            pNtAlloc(hq, &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            base = (PVOID)0x140000000ULL; sz = 4096;
            pNtProtect(hq, &base, &sz, PAGE_READWRITE, &old);
            HANDLE th = NULL;
            pNtCreateThreadEx(&th, 0x1FFFFF, NULL, hq, (PVOID)sleepAddr, (PVOID)1, 0, 0, 0, 0, NULL);
            if (th) CloseHandle(th);
        }
        if (noise) {
            HANDLE hn = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, noise);
            if (hn) {
                char buf[16]; SIZE_T got = 0;
                pNtRead(hn, (PVOID)0x140000000ULL, buf, sizeof(buf), &got);
                pNtWrite(hn, (PVOID)0x140000000ULL, buf, sizeof(buf), &got);
                CloseHandle(hn);
            }
        }
        Sleep(800);
    }
    if (hq) CloseHandle(hq);
    printf("[SENSOR] done\n");
    return 0;
}
