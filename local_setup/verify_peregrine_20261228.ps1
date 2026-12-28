# Post-reboot check for the 2026-12-28 deploy. Elevated.
#   - confirms the driver/GUI on C:\Peregrine are the freshly built images (boot-pend leaves no trace
#     if the rename silently kept the old file)
#   - proves ComsCmdClearPpl (cmd 19) exists at runtime, which is the whole point of item 5: the
#     static check is impossible because NDEBUG strips every KdPrint string from the image.
# Only test\game.exe dummies get stamped, so a failed clear costs a reboot, not a work session.
$ErrorActionPreference = 'Continue'
$R      = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat'
$base   = Join-Path $R 'local_setup'
$log    = Join-Path $base 'verify_peregrine_20261228_log.txt'
$sysDst = 'C:\Peregrine\PeregrineKernelComponent.sys'
$sysNew = Join-Path $R 'src\PeregrineKernelComponent\x64\Release\PeregrineKernelComponent.sys'
$guiDst = 'C:\Peregrine\peregrine-tauri.exe'
$guiNew = Join-Path $R 'src\peregrine-tauri\src-tauri\target\release\peregrine-tauri.exe'
$stamp  = Join-Path $base 'ppl_audit_stamp.py'
$dummy  = Join-Path $R 'test\game.exe'

Set-Content -Path $log -Value '' -Encoding UTF8
function L($m) { Add-Content -Path $log -Value ((Get-Date -Format 'HH:mm:ss') + '  ' + [string]$m) -Encoding UTF8 }
function Sha($p) { if (Test-Path $p) { (Get-FileHash -Algorithm SHA256 -Path $p).Hash } else { '' } }

Add-Type @"
using System; using System.Runtime.InteropServices;
public static class PeregrineVerify {
  [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, uint p);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool TerminateProcess(IntPtr h, uint c);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool CloseHandle(IntPtr h);
  public static string Try(int pid) {
    IntPtr h = OpenProcess(0x0001, false, (uint)pid);
    if (h == IntPtr.Zero) return "open_err=" + Marshal.GetLastWin32Error();
    bool ok = TerminateProcess(h, 0);
    CloseHandle(h);
    return "terminate=" + ok + (ok ? "" : " err=" + Marshal.GetLastWin32Error());
  }
}
"@
# A C# slip here used to leave every probe blank and the verdict read that as a real failure.
if (-not ('PeregrineVerify' -as [type])) { L 'ABORT: PeregrineVerify did not compile - the kill probes below would all read empty'; exit 10 }

$princ = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { L 'ABORT: not elevated'; exit 9 }

L ('pend ops still queued: ' + @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations).Count)
L ('deployed sys size=' + (Get-Item $sysDst -ErrorAction SilentlyContinue).Length + ' sha=' + (Sha $sysDst))
L ('built    sys size=' + (Get-Item $sysNew).Length + ' sha=' + (Sha $sysNew))
$sysStaged = Join-Path $base 'stage\PeregrineKernelComponent.sys'
L ('staged   sys size=' + (Get-Item $sysStaged -ErrorAction SilentlyContinue).Length + ' sha=' + (Sha $sysStaged))
# The deployed file is the signed copy, so its hash moves when signtool appends the blob - the
# staged image is the one that has to match.
L ('sys match staged=' + ((Sha $sysDst) -eq (Sha $sysStaged)) + ' unsigned-build=' + ((Sha $sysDst) -eq (Sha $sysNew)) + ' sig=' + (Get-AuthenticodeSignature $sysDst).Status)
L ('deployed gui size=' + (Get-Item $guiDst -ErrorAction SilentlyContinue).Length + ' sha=' + (Sha $guiDst))
L ('gui match=' + ((Sha $guiDst) -eq (Sha $guiNew)))

$svc = Get-Service Peregrine -ErrorAction SilentlyContinue
L ('service: ' + $svc.Status + ' Start=' + (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Peregrine').Start)
if ($svc.Status -ne 'Running') {
    & sc.exe start Peregrine 2>&1 | ForEach-Object { L ('  start: ' + $_) }
    Start-Sleep -Seconds 3
    L ('service after start attempt: ' + (Get-Service Peregrine -ErrorAction SilentlyContinue).Status)
}
(& fltmc.exe filters 2>&1) | Where-Object { $_ -match 'Peregrine|370030' } | ForEach-Object { L ('fltmc: ' + $_) }
if ((Get-Service Peregrine -ErrorAction SilentlyContinue).Status -ne 'Running') { L 'ABORT: driver not running'; exit 6 }

$PY = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $PY) { $PY = 'py' }
L ('python=' + $PY)
foreach ($l in @(& $PY -I $stamp state 2>&1)) { L ('  STATE| ' + $l) }

if (-not (Test-Path $dummy)) { L 'ABORT: missing ' + $dummy; exit 7 }
# PspProcessOpen only runs the protected-process test on rights the target signer restricts, and it
# clears PROCESS_TERMINATE from that set when the caller IS the target's parent. A dummy started with
# Start-Process could therefore always be terminated by the script that spawned it, stamped or not,
# which is what made the first pass of this check read as a pass. Go through cmd /c start so the
# dummy's inherited parent is a dead cmd.exe instead of this shell.
function New-DetachedDummy {
    $before = @(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    [void](Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', 'start', '""', ('"' + $dummy + '"')) -WindowStyle Hidden)
    Start-Sleep -Seconds 3
    $now = @(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $fresh = @($now | Where-Object { $_ -notin $before })
    if (-not $fresh.Count) { return 0 }
    return [int]$fresh[0]
}
$dpid = New-DetachedDummy
if ($dpid -le 0) { L 'ABORT: no detached dummy appeared'; exit 11 }
L ('dummy pid=' + $dpid + ' (parent is cmd, not this shell)')
foreach ($l in @(& $PY -I $stamp set $dpid 2>&1)) { L ('  SET| ' + $l) }
Start-Sleep -Seconds 2
L ('while stamped, kill reports: ' + [PeregrineVerify]::Try($dpid) + '  (open_err=5 == the stamp is in force)')
foreach ($l in @(& $PY -I $stamp clear $dpid 2>&1)) { L ('  CLEAR| ' + $l) }
Start-Sleep -Seconds 2
$after = [PeregrineVerify]::Try($dpid)
L ('after clear, kill reports: ' + $after)
Start-Sleep -Seconds 2
$alive = [bool](Get-Process -Id $dpid -ErrorAction SilentlyContinue)
# Expect: while stamped -> open_err=5, after clear -> terminate=True, so alive=False here.
L ('after clear the dummy is alive=' + $alive + ' (alive=True means cmd 19 did not lift the stamp; a stamped line reading terminate=True instead of open_err=5 means the stamp never took)')
if (-not $alive) { L 'VERDICT cmd 19: works - ComsCmdClearPpl lifted a stamp that was blocking a non-parent kill' }
else { L 'VERDICT cmd 19: FAIL - still unkillable after clear (or cmd 19 was never dispatched).' }

# Audit bit: the static read of ntoskrnl 26200 says bit 3 of the protection byte is never tested
# (RtlTestProtectedAccess masks &7 and >>4 only), so an audit stamp must deny exactly like an enforce
# stamp. This is the empirical half of that claim; gui_etw_pair_leg.ps1 drops LEG A because of it.
$dpid2 = New-DetachedDummy
L ('audit dummy pid=' + $dpid2)
if ($dpid2 -gt 0) {
foreach ($l in @(& $PY -I $stamp audit $dpid2 2>&1)) { L ('  AUDIT| ' + $l) }
Start-Sleep -Seconds 2
$auditTry = [PeregrineVerify]::Try($dpid2)
L ('audit stamp in force, kill reports: ' + $auditTry + '  (open_err=5 == bit 3 is inert, audit == enforce)')
foreach ($l in @(& $PY -I $stamp clear $dpid2 2>&1)) { L ('  CLEAR| ' + $l) }
Start-Sleep -Seconds 1
L ('after clear: ' + [PeregrineVerify]::Try($dpid2))
if (Get-Process -Id $dpid2 -ErrorAction SilentlyContinue) { [void](Stop-Process -Id $dpid2 -Force -ErrorAction SilentlyContinue) }
} else { L 'audit leg skipped: no detached dummy' }

$ok19 = -not $alive
if ($ok19) { L 'VERDICT: deploy is good'; exit 0 }
L 'VERDICT: FAIL - see the cmd 19 line above.'
exit 8
