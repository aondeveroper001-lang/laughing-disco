# One elevated shot: drop the game that holds the injected DLL, then run the guarded swap.
$ErrorActionPreference = 'Continue'
$base = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup'
$out  = Join-Path $base 'yrzx_round_log.txt'
Set-Content -Path $out -Value '' -Encoding UTF8
function L($m) { Add-Content -Path $out -Value ((Get-Date -Format 'HH:mm:ss') + '  ' + [string]$m) -Encoding UTF8 }

$princ = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$PSCommandPath) | Out-Null
    exit 0
}
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class Term9 {
  [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint a, bool i, uint p);
  [DllImport("kernel32.dll")] public static extern bool TerminateProcess(IntPtr h, uint c);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
  public static bool Kill(uint pid) {
    IntPtr h = OpenProcess(0x0001, false, pid);
    if (h == IntPtr.Zero) return false;
    bool r = TerminateProcess(h, 0); CloseHandle(h); return r;
  }
}
"@
foreach ($n in @('client', 'YiRenZhiXia')) {
    foreach ($p in @(Get-Process $n -ErrorAction SilentlyContinue)) {
        L ('kill ' + $n + ' pid=' + $p.Id + ' -> ' + [Term9]::Kill([uint32]$p.Id))
    }
}
$t = Get-Date
while (@(Get-Process client, YiRenZhiXia -ErrorAction SilentlyContinue).Count -gt 0 -and ((Get-Date) - $t).TotalSeconds -lt 15) { Start-Sleep -Milliseconds 400 }
L ('games down: ' + (@(Get-Process client, YiRenZhiXia -ErrorAction SilentlyContinue).Count -eq 0))

$r = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $base 'yrzx_swap.ps1') 2>&1
L ('yrzx_swap exit: ' + $LASTEXITCODE)
foreach ($l in (Get-Content (Join-Path $base 'yrzx_swap_log.txt') -ErrorAction SilentlyContinue)) { L ('swap| ' + $l) }
L '== round done =='
