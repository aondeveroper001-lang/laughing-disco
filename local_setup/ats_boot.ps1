# Bring the stock lane up: the filter first, then the arm while the trust slot is free, then the
# GUI last - it re-sends the slot paths on every connect, so it must not be running during the arm.
$ErrorActionPreference = 'Continue'
$base = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup'
$py   = 'C:\Users\Admin\AppData\Local\Programs\Python\Python312\python.exe'
$out  = Join-Path $base 'ats_boot_log.txt'
Set-Content -Path $out -Value '' -Encoding UTF8
function L($m) { Add-Content -Path $out -Value ((Get-Date -Format 'HH:mm:ss') + '  ' + [string]$m) -Encoding UTF8 }

$princ = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$PSCommandPath) | Out-Null
    exit 0
}
Add-Type @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class BootClose {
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
    foreach ($h in [BootClose]::ForPid([uint32]$g.Id)) { [BootClose]::PostMessageW($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
    L ('  WM_CLOSE ' + $g.Id)
}
$t = Get-Date
while (@(Get-Process peregrine-tauri -ErrorAction SilentlyContinue).Count -gt 0 -and ((Get-Date) - $t).TotalSeconds -lt 12) { Start-Sleep -Milliseconds 300 }
L ('  gui still up: ' + (@(Get-Process peregrine-tauri -ErrorAction SilentlyContinue).Count -gt 0))

& sc.exe start Peregrine 2>&1 | ForEach-Object { L ('  start: ' + $_) }
$t = Get-Date
while ((Get-Service Peregrine).Status -ne 'Running' -and ((Get-Date) - $t).TotalSeconds -lt 25) { Start-Sleep -Milliseconds 400 }
L ('  state=' + (Get-Service Peregrine).Status)
(& fltmc.exe filters 2>&1) | Where-Object { $_ -match 'Peregrine|370030' } | ForEach-Object { L ('  fltmc: ' + $_) }
if ((Get-Service Peregrine).Status -ne 'Running') { L 'ABORT: driver did not come up' ; L '== boot done ==' ; exit 1 }

$out2 = & $py -X utf8 (Join-Path $base 'peregrine_arm.py') --lane ats 2>&1
foreach ($l in ($out2 -split "`r?`n")) { if ([string]$l.Trim() -ne '') { L ('arm| ' + $l) } }
L ('  arm exit: ' + $LASTEXITCODE)

Start-Process -FilePath 'C:\Peregrine\peregrine-tauri.exe' -WorkingDirectory 'C:\Peregrine'
Start-Sleep -Seconds 9
$p = @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue) | Select-Object -First 1
L ('  gui pid=' + $(if ($p) { $p.Id } else { 'none' }))
if ($p) {
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    try {
        $root = [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
        $all = $root.FindAll([System.Windows.Automation.TreeScope]::Subtree, [System.Windows.Automation.Condition]::TrueCondition)
        foreach ($e in $all) {
            $txt = ''
            try { $txt = $e.Current.Name } catch {}
            if ($txt -and $txt -match 'override|connected|disconnected|game-x64|PeregrineGame') { L ('  ui| ' + $txt.Trim()) }
        }
    } catch { L ('  UIA error: ' + $_.Exception.Message) }
}
L '== boot done =='
