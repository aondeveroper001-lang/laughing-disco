#pragma once
#include <fltKernel.h>

// Set a process to Protected Process Light (PPL) status
NTSTATUS ProtectionSetProcessPPL(_In_ HANDLE ProcessId);

// Remove the protection stamped above (Level 0). Only this driver can do it from user mode's
// point of view: a PPL process cannot be closed, killed or messaged by anyone else.
NTSTATUS ProtectionClearProcessPPL(_In_ HANDLE ProcessId);
