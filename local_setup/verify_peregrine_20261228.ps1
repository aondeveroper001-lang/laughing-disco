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
    if (h == IntPtr.Zero) return 'open_err=' + Marshal.GetLastWin32Error();
    bool ok = TerminateProcess(h, 0);
    CloseHandle(h);
    return 'terminate=' + ok + (ok ? '' : ' err=' + Marshal.GetLastWin32Error());
  }
}
"@

$princ = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { L 'ABORT: not elevated'; exit 9 }

L ('pend ops still queued: ' + @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations).Count)
L ('deployed sys size=' + (Get-Item $sysDst -ErrorAction SilentlyContinue).Length + ' sha=' + (Sha $sysDst))
L ('built    sys size=' + (Get-Item $sysNew).Length + ' sha=' + (Sha $sysNew))
L ('sys match=' + ((Sha $sysDst) -eq (Sha $sysNew)) + ' sig=' + (Get-AuthenticodeSignature $sysDst).Status)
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
$d = Start-Process -FilePath $dummy -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 3
L ('dummy pid=' + $d.Id)
foreach ($l in @(& $PY -I $stamp set $d.Id 2>&1)) { L ('  SET| ' + $l) }
Start-Sleep -Seconds 2
L ('while stamped, kill reports: ' + [PeregrineVerify]::Try($d.Id) + '  (open_err=5 == the stamp is in force)')
foreach ($l in @(& $PY -I $stamp clear $d.Id 2>&1)) { L ('  CLEAR| ' + $l) }
Start-Sleep -Seconds 2
$after = [PeregrineVerify]::Try($d.Id)
L ('after clear, kill reports: ' + $after)
$exited = $false
try { $exited = $d.WaitForExit(5000) } catch {}
L ('exited=' + $exited + ' alive=' + [bool](Get-Process -Id $d.Id -ErrorAction SilentlyContinue))
if ($exited) { L 'VERDICT cmd 19: works - ComsCmdClearPpl is live in the deployed image' }
else { L 'VERDICT cmd 19: FAIL - the process is still unkillable. Deployed image predates cmd 19 (or the stamp landed elsewhere).' }

# Audit bit: the static read of ntoskrnl 26200 says bit 3 of the protection byte is never tested
# (RtlTestProtectedAccess masks &7 and >>4 only), so an audit stamp must deny exactly like an enforce
# stamp. This is the empirical half of that claim; gui_etw_pair_leg.ps1 drops LEG A because of it.
$d2 = Start-Process -FilePath $dummy -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 3
L ('audit dummy pid=' + $d2.Id)
foreach ($l in @(& $PY -I $stamp audit $d2.Id 2>&1)) { L ('  AUDIT| ' + $l) }
Start-Sleep -Seconds 2
$auditTry = [PeregrineVerify]::Try($d2.Id)
L ('audit stamp in force, kill reports: ' + $auditTry + '  (open_err=5 == bit 3 is inert, audit == enforce)')
foreach ($l in @(& $PY -I $stamp clear $d2.Id 2>&1)) { L ('  CLEAR| ' + $l) }
Start-Sleep -Seconds 1
L ('after clear: ' + [PeregrineVerify]::Try($d2.Id))
try { if (-not $d2.WaitForExit(5000)) { [void]$d2.Kill() } } catch {}

if ($exited) { L 'VERDICT: deploy is good'; exit 0 }
L 'VERDICT: FAIL - see the cmd 19 line above.'
exit 8
