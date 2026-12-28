# Deploy the 2026-12-28 driver (ComsCmdClearPpl + audit-mode stamp flag) plus the instrumented GUI.
# Elevated. Refuses while the real client is up.
#
# Two routes, chosen at run time:
#   FAST  - the loaded minifilter stops, so C:\Peregrine is written directly. Needs every Peregrine
#           device handle gone: a PPL-stamped GUI cannot be closed (UIPI drops WM_CLOSE, OpenProcess
#           PROCESS_TERMINATE is denied), so if one is alive this route is unreachable.
#   PEND  - MoveFileExW(DELAY_UNTIL_REBOOT) for driver + GUI. Boot applies the renames before the
#           minifilter registers, so a wedged stamped GUI and an un-stoppable service are both fine.
#           This script never reboots itself; it prints REBOOT_REQUIRED and exits 8.
$ErrorActionPreference = 'Continue'
$R      = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat'
$base   = Join-Path $R 'local_setup'
$log    = Join-Path $base 'deploy_peregrine_20261228_log.txt'
$dest   = 'C:\Peregrine'
$stage  = Join-Path $base 'stage'
$bak    = Join-Path $base ('_bak_peregrine_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
$signtool = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
$thumb    = '15EE67CCF442F128D890F26746071E98A2F79682'
$sysNew = Join-Path $R 'src\PeregrineKernelComponent\x64\Release\PeregrineKernelComponent.sys'
$guiNew = Join-Path $R 'src\peregrine-tauri\src-tauri\target\release\peregrine-tauri.exe'
$inf    = Join-Path $R 'src\PeregrineKernelComponent\PeregrineKernelComponent\PeregrineKernelComponent.inf'

Set-Content -Path $log -Value '' -Encoding UTF8
function L($m) { Add-Content -Path $log -Value ((Get-Date -Format 'HH:mm:ss') + '  ' + [string]$m) -Encoding UTF8 }
function Sha($p) { if (Test-Path $p) { (Get-FileHash -Algorithm SHA256 -Path $p).Hash } else { '' } }

Add-Type @"
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class PeregrineDeploy {
  [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, uint p);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool TerminateProcess(IntPtr h, uint c);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool CloseHandle(IntPtr h);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr l);
  public delegate bool EnumWindowsProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern bool MoveFileExW(string src, string dst, uint flags);
  public const uint DELAY_UNTIL_REBOOT = 0x00000004;
  public const uint REPLACE_EXISTING   = 0x00000001;
  public static List<IntPtr> Windows(uint target) {
    List<IntPtr> list = new List<IntPtr>();
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p);
      if (p == target && IsWindowVisible(h)) list.Add(h); return true; }, IntPtr.Zero);
    return list;
  }
  // 0 = closed, 1 = WM_CLOSE refused/dropped, 2 = OpenProcess(PROCESS_TERMINATE) denied.
  // A PPL-stamped process lands in state 2 even for an elevated caller.
  public static int Close(int pid) {
    int r = 0;
    foreach (IntPtr h in Windows((uint)pid)) { PostMessageW(h, 0x0010, IntPtr.Zero, IntPtr.Zero); r = 1; }
    return r;
  }
  public static bool HardKill(int pid) {
    IntPtr h = OpenProcess(0x0001, false, (uint)pid);
    if (h == IntPtr.Zero) return false;
    bool ok = TerminateProcess(h, 0);
    CloseHandle(h);
    return ok;
  }
}
"@

$princ = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { L 'ABORT: not elevated'; exit 9 }
L ('== deploy 2026-12-28 start, bootopts: ' + (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control').SystemStartOptions)

foreach ($name in @('ZenlessZoneZero', 'client')) {
    if (Get-Process -Name $name -ErrorAction SilentlyContinue) { L ('ABORT: ' + $name + ' is running - close the game first'); exit 1 }
}
L ('dummy targets still up: ' + ((@(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })) -join ','))
L ('installed sys: size=' + (Get-Item (Join-Path $dest 'PeregrineKernelComponent.sys')).Length + ' sha=' + (Sha (Join-Path $dest 'PeregrineKernelComponent.sys')))
L ('built     sys: size=' + (Get-Item $sysNew).Length + ' sha=' + (Sha $sysNew))
L ('built     gui: size=' + (Get-Item $guiNew).Length + ' sha=' + (Sha $guiNew))

# 1. sign a staged copy of the new driver (the deployed one carries a store cert, keep parity)
New-Item -ItemType Directory -Force -Path $stage | Out-Null
$sysStaged = Join-Path $stage 'PeregrineKernelComponent.sys'
Copy-Item -Force $sysNew $sysStaged
& $signtool sign /v /sm /fd sha256 /sha1 $thumb $sysStaged 2>&1 | Out-Null
$sig = Get-AuthenticodeSignature $sysStaged
L ('staged sys sha=' + (Sha $sysStaged) + ' sig=' + $sig.Status)
if ($sig.Status -ne 'Valid') { L 'ABORT: driver signature not valid'; exit 2 }

# 2. try to release every Peregrine device handle
foreach ($g in @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue)) {
    $state = [PeregrineDeploy]::Close($g.Id)
    L ('gui pid=' + $g.Id + ' path=' + $g.Path + ' wm_close_posted=' + [bool]$state)
}
$t0 = Get-Date
while (@(Get-Process peregrine-tauri -ErrorAction SilentlyContinue).Count -gt 0 -and ((Get-Date) - $t0).TotalSeconds -lt 8) {
    Start-Sleep -Milliseconds 300
}
foreach ($g in @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue)) {
    $ok = [PeregrineDeploy]::HardKill($g.Id)
    L ('gui pid=' + $g.Id + ' TerminateProcess=' + $ok + ' (false + a stamp in the gui log == PPL, needs the PEND route)')
}
Start-Sleep -Seconds 2
$alive = @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue)
L ('gui still alive after close attempts: ' + @($alive).Count)

# 3. can the minifilter be stopped?
$stopped = $false
$svc = Get-Service Peregrine -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') {
    & sc.exe stop Peregrine 2>&1 | ForEach-Object { L ('  stop: ' + $_) }
    $t1 = Get-Date
    while ((Get-Service Peregrine -ErrorAction SilentlyContinue).Status -ne 'Stopped' -and ((Get-Date) - $t1).TotalSeconds -lt 30) {
        Start-Sleep -Milliseconds 400
    }
    $stopped = ((Get-Service Peregrine -ErrorAction SilentlyContinue).Status -eq 'Stopped')
} else { $stopped = $true }
L ('driver stopped cleanly: ' + $stopped)
if ($stopped) { & fltmc.exe unload Peregrine 2>&1 | ForEach-Object { L ('  unload: ' + $_) } }

New-Item -ItemType Directory -Force -Path $bak | Out-Null
$sysDst = Join-Path $dest 'PeregrineKernelComponent.sys'
$guiDst = Join-Path $dest 'peregrine-tauri.exe'
foreach ($p in @($sysDst, $guiDst, 'C:\Windows\System32\drivers\PeregrineKernelComponent.sys')) {
    if (Test-Path $p) {
        $leaf = ($p -replace '[:\\]', '_')
        Copy-Item -Force $p (Join-Path $bak ($leaf + '.bak_' + (Sha $p).Substring(0, 8)))
        L ('backup ' + $p)
    }
}

if (-not $stopped) {
    # 4a. PEND: boot-time replacement, applied before the minifilter registers.
    foreach ($pair in @(@($sysStaged, $sysDst), @($sysStaged, 'C:\Windows\System32\drivers\PeregrineKernelComponent.sys'), @($guiNew, $guiDst))) {
        $r = [PeregrineDeploy]::MoveFileExW($pair[0], $pair[1], 5)   # REPLACE_EXISTING | DELAY_UNTIL_REBOOT
        L ('pend ' + $pair[1] + ' from ' + $pair[0] + ' ok=' + $r + ' err=' + [Runtime.InteropServices.Marshal]::GetLastWin32Error())
        if (-not $r) { L 'ABORT: MoveFileEx refused'; exit 3 }
    }
    $pend = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations
    L ('PendingFileRenameOperations entries=' + @($pend).Count)
    foreach ($e in @($pend)) { if ($e) { L ('  ' + $e) } }
    L 'REBOOT_REQUIRED: no user-mode route to the wedged GUI; after reboot run verify_peregrine_20261228.ps1'
    L '== deploy staged for reboot, driver still running =='
    exit 8
}

# 4b. FAST: write both artifacts, re-register from the INF, start.
& sc.exe delete Peregrine 2>&1 | Out-Null
Start-Sleep -Milliseconds 1200
foreach ($pair in @(@($sysStaged, $sysDst), @($guiNew, $guiDst))) {
    Copy-Item -Force $pair[0] $pair[1]
    $ok = ((Sha $pair[1]) -eq (Sha $pair[0]))
    L ('wrote ' + $pair[1] + ' sha=' + (Sha $pair[1]) + ' match=' + $ok)
    if (-not $ok) { L 'ABORT: hash mismatch after copy'; exit 4 }
}
Copy-Item -Force $sysStaged 'C:\Windows\System32\drivers\PeregrineKernelComponent.sys'
& rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 132 $inf
Start-Sleep -Seconds 2
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\Peregrine'
if (-not (Test-Path $k)) {
    L 'INF did not create the service; sc create fallback'
    & sc.exe create Peregrine type= kernel start= demand error= normal group= "FSFilter Activity Monitor" binPath= "C:\Peregrine\PeregrineKernelComponent.sys" DisplayName= "Peregrine" 2>&1 | Out-Null
    New-Item -Force -Path "$k\Instances" | Out-Null
    New-ItemProperty -Force -Path "$k\Instances" -Name DefaultInstance -PropertyType String -Value 'Peregrine Instance' | Out-Null
    New-Item -Force -Path "$k\Instances\Peregrine Instance" | Out-Null
    New-ItemProperty -Force -Path "$k\Instances\Peregrine Instance" -Name Altitude -PropertyType String -Value '370030' | Out-Null
    New-ItemProperty -Force -Path "$k\Instances\Peregrine Instance" -Name Flags -PropertyType DWord -Value 0 | Out-Null
}
$p = Get-ItemProperty $k
L ('service: ImagePath=' + $p.ImagePath + ' Start=' + $p.Start + ' Group=' + $p.Group)
& sc.exe start Peregrine 2>&1 | ForEach-Object { L ('  start: ' + $_) }
$t2 = Get-Date
while ((Get-Service Peregrine -ErrorAction SilentlyContinue).Status -ne 'Running' -and ((Get-Date) - $t2).TotalSeconds -lt 20) { Start-Sleep -Milliseconds 400 }
$final = (Get-Service Peregrine -ErrorAction SilentlyContinue).Status
L ('final state: ' + $final)
(& fltmc.exe filters 2>&1) | Where-Object { $_ -match 'Peregrine|370030' } | ForEach-Object { L ('fltmc: ' + $_) }
if ($final -eq 'Running') {
    L 'deployed live - now prove cmd 19 exists: python -I ppl_audit_stamp.py state, then clear <pid>'
    $g = Start-Process -FilePath $guiDst -WorkingDirectory $dest -PassThru
    Start-Sleep -Seconds 5
    $gg = Get-Process -Id $g.Id -ErrorAction SilentlyContinue
    L ('gui launched pid=' + $g.Id + ' window=' + [bool]($gg -and $gg.MainWindowHandle -ne 0) + ' alive=' + [bool]$gg)
    L '== deploy done, driver running =='
    exit 0
}
L 'NEXT: reboot needed (runtime start refused); after reboot start Peregrine and launch the GUI.'
L '== deploy done, driver STOPPED =='
exit 7
