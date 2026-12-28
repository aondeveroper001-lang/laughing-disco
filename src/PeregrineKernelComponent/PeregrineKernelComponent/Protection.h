#pragma once
#include <fltKernel.h>

// Set a process to Protected Process Light (PPL) status.
// Audit = TRUE stamps the PsProtectedType*Audit* variant: the kernel logs the accesses it would
// have blocked instead of blocking them, which is how a target stays reachable while still being
// "protected" for the purposes of the ETW-TI emit gate.
NTSTATUS ProtectionSetProcessPPL(_In_ HANDLE ProcessId, _In_ BOOLEAN Audit);

// Remove the protection stamped above (Level 0). Only this driver can do it from user mode's
// point of view: a PPL process cannot be closed, killed or messaged by anyone else.
NTSTATUS ProtectionClearProcessPPL(_In_ HANDLE ProcessId);
