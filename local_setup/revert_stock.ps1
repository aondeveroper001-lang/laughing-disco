# Back to the stock lane: game-x64 must stop pointing at YrzxMenu_x64.dll. The sidecar that
# re-points it is in g_AcFileNames (MiniFilter.c:123), so first find out whether the running
# filter actually blocks the rename - if it does, this needs the stop+reboot cycle instead.
$ErrorActionPreference = 'Continue'
$base = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup'
$py   = 'C:\Users\Admin\AppData\Local\Programs\Python\Python312\python.exe'
$out  = Join-Path $base 'revert_stock_log.txt'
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
public static class RevClose {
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

L ('service: ' + (Get-Service Peregrine -ErrorAction SilentlyContinue).Status)
$ats = 'D:\AvatarStar_Full_4.11.2026\AvatarStar_Full_4.11.2026\AvatarStar\Client.exe'
L ('ats client exists: ' + (Test-Path -LiteralPath $ats))
L ('game-x64 payload exists: ' + (Test-Path -LiteralPath 'C:\Peregrine\PeregrineGame_x64.dll'))

# trust holder has to go first: it re-sends the override on every connect and the arm needs the slot
foreach ($g in @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue)) {
    foreach ($h in [RevClose]::ForPid([uint32]$g.Id)) { [RevClose]::PostMessageW($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
    L ('  WM_CLOSE ' + $g.Id)
}
$t = Get-Date
while (@(Get-Process peregrine-tauri -ErrorAction SilentlyContinue).Count -gt 0 -and ((Get-Date) - $t).TotalSeconds -lt 12) { Start-Sleep -Milliseconds 300 }
L ('  gui still up: ' + (@(Get-Process peregrine-tauri -ErrorAction SilentlyContinue).Count -gt 0))

$src = 'C:\Peregrine\inject_dlls.json'
$dst = 'C:\Peregrine\inject_dlls.json.yrzx_off'
if (Test-Path -LiteralPath $src) {
    try {
        Move-Item -LiteralPath $src -Destination $dst -ErrorAction Stop
        L ('renamed sidecar -> ' + $dst)
    } catch {
        L ('RENAME BLOCKED: ' + $_.Exception.Message)
        L 'the filter guards inject_dlls.json, so this needs yrzx_unswap (stop + reboot) instead.'
        L '== revert blocked =='
        exit 6
    }
} else { L 'no sidecar present' }

$out2 = & $py -X utf8 (Join-Path $base 'peregrine_arm.py') --lane ats 2>&1
foreach ($l in ($out2 -split "`r?`n")) { if ([string]$l.Trim() -ne '') { L ('arm| ' + $l) } }
L ('  arm exit: ' + $LASTEXITCODE)

Start-Process -FilePath 'C:\Peregrine\peregrine-tauri.exe' -WorkingDirectory 'C:\Peregrine'
Start-Sleep -Seconds 8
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
            if ($txt -and $txt -match 'override|game-x64|connected|PeregrineGame') { L ('  ui| ' + $txt.Trim()) }
        }
    } catch { L ('  UIA error: ' + $_.Exception.Message) }
}
L '== revert done =='
