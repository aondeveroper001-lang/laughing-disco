#pragma once
#include <fltKernel.h>

// Set a process to Protected Process Light (PPL) status.
// Audit stamps bit 3 of the protection byte. On 26200 that bit changes nothing in the access-check
// path: ntoskrnl!RtlTestProtectedAccess reads the byte only as &7 (type) and >>4 (signer), and every
// consumer of EPROCESS+0x5FA tests &7 - the stamped process stays unopenable. Kept because it is one
// word wide and lets a test build prove the inertness instead of trusting the disassembly.
NTSTATUS ProtectionSetProcessPPL(_In_ HANDLE ProcessId, _In_ BOOLEAN Audit);

// Remove the protection stamped above (Level 0). Only this driver can do it from user mode's
// point of view: a PPL process cannot be closed, killed or messaged by anyone else.
NTSTATUS ProtectionClearProcessPPL(_In_ HANDLE ProcessId);
