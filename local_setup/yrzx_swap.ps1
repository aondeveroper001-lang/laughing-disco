# Bring the YRZX lane back: swap in the GUI that reads inject_dlls.json + restore the sidecar.
# Both names sit in g_AcFileNames (MiniFilter.c:117,123), so they can only be written while the
# filter is down, and a runtime sc start of the test-signed image is refused (577) -> this script
# ends with a reboot, not a start.
# The live .sys (d4af6807, Valid CN=KimiK3 Test Signing) is NOT touched: it already carries the
# 12-26 kernel fixes, and the YRZX slot needs nothing from the 12-24 image.
$ErrorActionPreference = 'Continue'
$base    = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup'
$srcExe  = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\src\peregrine-tauri\src-tauri\target\release\peregrine-tauri.exe'
$srcJson = 'C:\Users\Admin\Desktop\KimiK3\_backup_peregrine_custom_20261226\bin_custom_build\inject_dlls.json.yrzx_bak'
$dstExe  = 'C:\Peregrine\peregrine-tauri.exe'
$dstJson = 'C:\Peregrine\inject_dlls.json'
$out     = Join-Path $base 'yrzx_swap_log.txt'
Set-Content -Path $out -Value '' -Encoding UTF8
function L($m) { Add-Content -Path $out -Value ((Get-Date -Format 'HH:mm:ss') + '  ' + [string]$m) -Encoding UTF8 }
function Sha($p) { (Get-FileHash -Algorithm SHA256 -Path $p).Hash }

$princ = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$PSCommandPath) | Out-Null
    exit 0
}

# 0 · a stale or non-override build would swap the slot away silently
if (-not (Select-String -Path $srcExe -Pattern 'slot overrides active' -SimpleMatch -Quiet)) {
    L 'ABORT: staged exe has no override support - the build did not pick up lib.rs'
    exit 1
}
L ('staged exe sha=' + (Sha $srcExe) + ' size=' + (Get-Item $srcExe).Length)
L ('sidecar src: ' + (Get-Content $srcJson -Raw))

# 1 · games hold the injected DLL; stopping under them wedges the filter
foreach ($n in @('client', 'YiRenZhiXia')) {
    foreach ($p in @(Get-Process $n -ErrorAction SilentlyContinue)) { L ('ABORT: ' + $n + ' pid=' + $p.Id + ' is running - close it first') }
    if (@(Get-Process $n -ErrorAction SilentlyContinue).Count -gt 0) { exit 2 }
}

# 2 · release the trust slot politely
Add-Type @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class WinClose9 {
  public delegate bool EnumWindowsProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr l);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);
  public static List<IntPtr> ForPid(uint t) {
    List<IntPtr> l = new List<IntPtr>();
    EnumWindows((h, p) => { uint q; GetWindowThreadProcessId(h, out q);
      if (q == t && IsWindowVisible(h)) l.Add(h); return true; }, IntPtr.Zero);
    return l;
  }
}
"@
foreach ($g in @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue)) {
    foreach ($h in [WinClose9]::ForPid([uint32]$g.Id)) { [WinClose9]::PostMessageW($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
    L ('  WM_CLOSE ' + $g.Id)
}
$t = Get-Date
while (@(Get-Process peregrine-tauri -ErrorAction SilentlyContinue).Count -gt 0 -and ((Get-Date) - $t).TotalSeconds -lt 12) { Start-Sleep -Milliseconds 300 }
if (@(Get-Process peregrine-tauri -ErrorAction SilentlyContinue).Count -gt 0) { L 'ABORT: gui still up; not forcing the trust holder down.' ; exit 3 }

# 3 · drop the filter, bounded
& sc.exe stop Peregrine 2>&1 | ForEach-Object { L ('  stop: ' + $_) }
$t = Get-Date
while ((Get-Service Peregrine).Status -ne 'Stopped' -and ((Get-Date) - $t).TotalSeconds -lt 30) { Start-Sleep -Milliseconds 200 }
$st = (Get-Service Peregrine).Status
L ('  state=' + $st + ' after ' + [math]::Round(((Get-Date) - $t).TotalMilliseconds) + ' ms')
if ($st -ne 'Stopped') { L 'ABORT: stop wedged; running driver left alone.' ; exit 4 }

# 4 · backup + swap + verify
$bak = "$dstExe.bak_20261226_" + (Sha $dstExe).Substring(0, 8)
Copy-Item -Force $dstExe $bak; L ('  backup -> ' + $bak)
Remove-Item -Force $dstExe -ErrorAction Continue
Copy-Item -Force $srcExe $dstExe
L ('  exe swapped sha=' + (Sha $dstExe) + ' match=' + ((Sha $dstExe) -eq (Sha $srcExe)))
if ((Sha $dstExe) -ne (Sha $srcExe)) { L 'ABORT: exe mismatch, restoring backup.' ; Copy-Item -Force $bak $dstExe ; exit 5 }
if (Test-Path $dstJson) { Remove-Item -Force $dstJson }
Copy-Item -Force $srcJson $dstJson
L ('  json sha=' + (Sha $dstJson) + ' match=' + ((Sha $dstJson) -eq (Sha $srcJson)) + ' content=' + (Get-Content $dstJson -Raw))

# 5 · runtime start is refused on this host, so the AC returns on the next boot
& sc.exe start Peregrine 2>&1 | ForEach-Object { L ('  start attempt: ' + $_) }
$t = Get-Date
while ((Get-Service Peregrine).Status -ne 'Running' -and ((Get-Date) - $t).TotalSeconds -lt 12) { Start-Sleep -Milliseconds 300 }
L ('  state=' + (Get-Service Peregrine).Status)
L 'NEXT: reboot, then  powershell -File yrzx_after_boot.ps1'
L 'AC IS DOWN until then (no file self-defense, no injection).'
L '== swap done =='
