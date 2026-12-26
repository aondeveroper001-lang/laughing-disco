# Proof that the stock lane actually injected the Avatar Star client. The kernel's own inject
# bookkeeping (IOCTL_QUERY_INJECTED, ctl 0x803) is the only source of truth, and it needs the
# trust slot - so read the GUI panel first, then release the GUI, ask the driver, put the GUI back.
$ErrorActionPreference = 'Continue'
$base = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup'
$py   = 'C:\Users\Admin\AppData\Local\Programs\Python\Python312\python.exe'
$out  = Join-Path $base 'ats_verify_log.txt'
Set-Content -Path $out -Value '' -Encoding UTF8
function L($m) { Add-Content -Path $out -Value ((Get-Date -Format 'HH:mm:ss') + '  ' + [string]$m) -Encoding UTF8 }

$princ = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$PSCommandPath) | Out-Null
    exit 0
}

$g = @(Get-Process client -ErrorAction SilentlyContinue)
if ($g.Count -eq 0) { L 'no client process - the game is not running' ; L '== verify done ==' ; exit 1 }
foreach ($p in $g) { L ('client pid=' + $p.Id + ' start=' + $p.StartTime.ToString('HH:mm:ss') + ' bits=' + $(if ($p.Path -match 'x86|SysWOW') { '32' } else { '64' })) }
L ('service: ' + (Get-Service Peregrine).Status)
(& fltmc.exe filters 2>&1) | Where-Object { $_ -match 'Peregrine|370030' } | ForEach-Object { L ('  fltmc: ' + $_) }

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$gp = @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue) | Select-Object -First 1
if ($gp) {
    L ('gui pid=' + $gp.Id)
    try {
        $root = [System.Windows.Automation.AutomationElement]::FromHandle($gp.MainWindowHandle)
        $all = $root.FindAll([System.Windows.Automation.TreeScope]::Subtree, [System.Windows.Automation.Condition]::TrueCondition)
        L ('  ui nodes: ' + $all.Count)
        foreach ($e in $all) {
            $txt = ''
            try { $txt = $e.Current.Name } catch {}
            if ($txt -and $txt -match 'inject|game|sensor|client|guard|blocked|protected|Image Load') { L ('  ui| ' + $txt.Trim()) }
        }
    } catch { L ('  UIA error: ' + $_.Exception.Message) }
} else { L 'gui not running' }

# release the trust holder so the driver query can take the slot
Add-Type @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class VerClose {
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
foreach ($x in @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue)) {
    foreach ($h in [VerClose]::ForPid([uint32]$x.Id)) { [VerClose]::PostMessageW($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
    L ('  WM_CLOSE ' + $x.Id)
}
$t = Get-Date
while (@(Get-Process peregrine-tauri -ErrorAction SilentlyContinue).Count -gt 0 -and ((Get-Date) - $t).TotalSeconds -lt 12) { Start-Sleep -Milliseconds 300 }

$all = @($g) + @(Get-Process YiRenZhiXia -ErrorAction SilentlyContinue)
$pids = @($all | ForEach-Object { [string]$_.Id })
if ($pids.Count -gt 0) {
    $q = & $py -X utf8 (Join-Path $base 'query_injected.py') @pids 2>&1
    foreach ($l in ($q -split "`r?`n")) { if ([string]$l.Trim() -ne '') { L ('  qsi| ' + $l) } }
} else { L '  no game process to query' }

Start-Process -FilePath 'C:\Peregrine\peregrine-tauri.exe' -WorkingDirectory 'C:\Peregrine'
Start-Sleep -Seconds 8
$gp2 = @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue) | Select-Object -First 1
L ('  gui back pid=' + $(if ($gp2) { $gp2.Id } else { 'none' }))
L '== verify done =='
