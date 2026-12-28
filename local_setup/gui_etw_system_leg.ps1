# Third leg of the ETW-TI remote-visibility question. The hist pass proved a full successful cheat run
# (VirtualAllocEx/WPM/RPM/VirtualProtectEx, all OK) from an ELEVATED admin caller against a plain target
# produced zero remote-scope records, while unrelated traffic on this box arrives as
# ALLOCVM_REMOTE caller=svchost/explorer -> other processes. The one difference left between our cheat
# and those callers is the caller's privilege shape: they are SYSTEM service processes, ours is an
# elevated interactive admin. This leg runs the same tool as SYSTEM through a one-shot scheduled task
# and reports whether remote records appear for it.
param([string]$ErrLog = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup\test2_stderr.txt', [string]$GuiPid = '21544')
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$log = Join-Path $PSScriptRoot 'etw_sys_leg_log.txt'
Set-Content -Path $log -Value '' -Encoding UTF8
function W($m) { Add-Content -Path $log -Value ([string]$m) -Encoding UTF8 }

$princ0 = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ0.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    W 'not elevated — relaunching elevated'
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-GuiPid', $GuiPid, '-ErrLog', $ErrLog) | Out-Null
    exit 0
}

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type @"
using System; using System.Runtime.InteropServices; using System.Text;
public static class GwSys {
  public delegate bool EnumWindowsProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr l);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern int GetWindowTextW(IntPtr h, StringBuilder sb, int n);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  public struct RECT { public int L, T, R, B; }
  public static IntPtr Pick(uint target) {
    IntPtr best = IntPtr.Zero; int bestArea = 0;
    EnumWindows((h, l) => {
      uint p; GetWindowThreadProcessId(h, out p);
      if (p == target && IsWindowVisible(h)) {
        StringBuilder sb = new StringBuilder(256); GetWindowTextW(h, sb, 256);
        RECT r; GetWindowRect(h, out r);
        int area = (r.R - r.L) * (r.B - r.T);
        if (sb.Length > 0 && area > bestArea) { bestArea = area; best = h; }
      }
      return true;
    }, IntPtr.Zero);
    return best;
  }
}
"@
$AE = [System.Windows.Automation.AutomationElement]
$TS = [System.Windows.Automation.TreeScope]
$CT = [System.Windows.Automation.ControlType]
$IP = [System.Windows.Automation.InvokePattern]::Pattern
$LIP = [System.Windows.Automation.LegacyIAccessiblePattern]::Pattern
$VP = [System.Windows.Automation.ValuePattern]::Pattern

$REPO = Split-Path $PSScriptRoot -Parent
$TEST = Join-Path $REPO 'test'
$GAME = Join-Path $TEST 'game.exe'
$TOOL = Join-Path $TEST 'cheat_etwti.exe'
$OUTDIR = Join-Path $env:TEMP 'peregrine_gui_check'
New-Item -ItemType Directory -Force -Path $OUTDIR | Out-Null

$proc = Get-Process -Id ([int]$GuiPid) -ErrorAction SilentlyContinue
if (-not $proc) { W ('FATAL gui pid ' + $GuiPid + ' gone'); exit 1 }
$script:guiPid = $proc.Id
$hw = [GwSys]::Pick([uint32]$script:guiPid)
if ($hw -eq [IntPtr]::Zero) { W 'FATAL no gui window'; exit 2 }
$script:win = $AE::FromHandle($hw)
W ('start ' + (Get-Date -Format 'HH:mm:ss') + ' gui=' + $script:guiPid)

function BtnNames {
    $n = @()
    foreach ($b in @($script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button))))) { try { $n += [string]$b.Current.Name } catch {} }
    return $n
}
function Invoke-Button([string]$name) {
    foreach ($b in @($script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button))))) {
        try { if ($b.Current.Name -eq $name) {
            try { ([System.Windows.Automation.InvokePattern]$b.GetCurrentPattern($IP)).Invoke() } catch { ([System.Windows.Automation.LegacyIAccessiblePattern]$b.GetCurrentPattern($LIP)).DoDefault() }
            W ('CLICK ' + $name); return $true } } catch {}
    }
    W ("CLICK-FAIL missing '" + $name + "' AVAILABLE [" + ((BtnNames) -join ' | ') + ']')
    return $false
}
function Set-PidEdit([string]$v) {
    $list = @()
    foreach ($e in @($script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Edit))))) {
        try { $list += @{ el = $e; x = $e.Current.BoundingRectangle.X } } catch {}
    }
    $pick = @($list | Sort-Object { $_.x } | Select-Object -First 1)
    if ($pick.Count -eq 0) { W 'SET-EDIT-FAIL no edit'; return $false }
    try {
        ([System.Windows.Automation.ValuePattern]$pick[0].el.GetCurrentPattern($VP)).SetValue($v)
        Start-Sleep -Milliseconds 300
        $rb = ([System.Windows.Automation.ValuePattern]$pick[0].el.GetCurrentPattern($VP)).Current.Value
        W ("SET-EDIT readback='" + $rb + "'"); return ($rb -eq $v)
    } catch { W ('SET-EDIT-FAIL: ' + $_.Exception.Message); return $false }
}
function Get-LogEntries {
    $names = @()
    foreach ($t in @($script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Text))))) {
        try { $names += (([string]$t.Current.Name) -replace "`r?`n", ' ') } catch { $names += '' }
    }
    $out = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $names.Count; $i++) { if ($names[$i] -match '^\d{1,2}:\d{2}:\d{2}$' -and ($i + 1) -lt $names.Count) { $out.Add(('{0} {1}' -f $names[$i], $names[$i + 1].Trim())) } }
    return ,$out
}
$script:cursor = 0
$script:pending = @()
function Sync-Pending {
    $e = Get-LogEntries
    if ($e.Count -lt $script:cursor) { $script:cursor = 0 }
    if ($e.Count -gt $script:cursor) { for ($i = $script:cursor; $i -lt $e.Count; $i++) { $script:pending = $script:pending + $e[$i] }; $script:cursor = $e.Count }
}
function Wait-Log([string]$label, [int]$sec) {
    $t0 = Get-Date
    do { Sync-Pending; Start-Sleep -Milliseconds 500 } while ($script:pending.Count -eq 0 -and ((Get-Date) - $t0).TotalSeconds -lt $sec)
    Start-Sleep -Milliseconds 700; Sync-Pending
    $r = $script:pending; $script:pending = @()
    W ('[' + $label + '] ' + $r.Count + ' new log line(s)')
    foreach ($l in @($r | Select-Object -First 25)) { W ('   LOG| ' + $l) }
    return ,$r
}
function Etw-Err([string]$re, [int]$last) {
    return @(Get-Content $ErrLog -ErrorAction SilentlyContinue | Where-Object { $_ -match $re } | Select-Object -Last $last)
}

# --- make sure a trace is running (a leftover PPL'd instance may already hold one) ---
if (@(BtnNames) -contains 'ETW stop' -and -not (@(BtnNames) -contains 'ETW-TI')) {
    W 'trace already live — stopping it first for a clean session'
    Invoke-Button 'ETW stop' | Out-Null
    Wait-Log 'sys-prestop' 25 | Out-Null
    Start-Sleep -Seconds 3
}
Invoke-Button 'ETW-TI' | Out-Null
$s = Wait-Log 'sys-start' 25
if (-not @($s | Where-Object { $_ -match 'ETW-TI started' }).Count) { W 'ABORT trace did not start'; exit 4 }
$baseLines = @(Get-Content $ErrLog -ErrorAction SilentlyContinue).Count
W ('stderr baseline lines=' + $baseLines)

# --- plain target, NOT added to the protected set ---
$tgt = @(Get-Process game -ErrorAction SilentlyContinue | Select-Object -First 1)
if ($tgt.Count -eq 0) {
    $o = Join-Path $OUTDIR 'sys-game.txt'
    Start-Process -FilePath $GAME -WorkingDirectory $TEST -WindowStyle Hidden -RedirectStandardOutput $o | Out-Null
    Start-Sleep -Seconds 8
    $tgt = @(Get-Process game -ErrorAction SilentlyContinue | Select-Object -First 1)
}
if ($tgt.Count -eq 0) { W 'ABORT no dummy game.exe'; exit 5 }
$dpid = [int]$tgt[0].Id
W ('plain target pid=' + $dpid)

# --- same cheat, but as SYSTEM ---
$cmd = '"' + $TOOL + '" ' + $dpid + ' > "' + (Join-Path $OUTDIR 'sys-tool.txt') + '" 2>&1'
$old = @(Get-ScheduledTask -TaskName 'PeregrineTiSys' -ErrorAction SilentlyContinue)
if ($old.Count) { Unregister-ScheduledTask -TaskName 'PeregrineTiSys' -Confirm:$false }
$act = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c ' + $cmd
$prn = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Set-ScheduledTask -TaskName 'PeregrineTiSys' -Action $act -Principal $prn -Description 'ETW-TI SYSTEM-caller control' -Force | Out-Null
Start-ScheduledTask -TaskName 'PeregrineTiSys'
W 'task PeregrineTiSys started as SYSTEM'
Start-Sleep -Seconds 20
$txt = @((@(Get-Content (Join-Path $OUTDIR 'sys-tool.txt') -ErrorAction SilentlyContinue) | ForEach-Object { ($_ -replace "`r", '').Trim() }) -ne '')
W ('  T| ' + ($txt -join ' / '))
$sysPid = 0
foreach ($l in @(Get-Content (Join-Path $OUTDIR 'sys-tool.txt') -ErrorAction SilentlyContinue)) { if ($l -match 'PID = (\d+)') { $sysPid = [int]$Matches[1]; break } }
W ('SYSTEM cheat pid=' + $sysPid + ' target=' + $dpid)

$new = @(Get-Content $ErrLog -ErrorAction SilentlyContinue | Select-Object -Skip $baseLines)
W ('new stderr rows=' + $new.Count)
foreach ($l in @($new | Where-Object { $_ -match 'new key|REMOTE|rate-dropped' } | Select-Object -First 25)) { W ('  REM| ' + $l) }
$mine = @($new | Where-Object { $_ -match ('caller=' + $sysPid) -or $_ -match ('target=' + $dpid) })
W ('rows naming the SYSTEM pair=' + $mine.Count)
foreach ($l in @($mine | Select-Object -First 10)) { W ('  MINE| ' + $l) }

Invoke-Button 'ETW stop' | Out-Null
Wait-Log 'sys-stop' 25 | Out-Null
foreach ($l in @(Etw-Err 'ProcessTrace returned' 1)) { W ('  ERR| ' + $l) }
foreach ($l in @(Etw-Err '^\[EtwTi\] key ' 30)) { W ('  HIST| ' + $l) }
Unregister-ScheduledTask -TaskName 'PeregrineTiSys' -Confirm:$false -ErrorAction SilentlyContinue
W ('task removed=' + (@(Get-ScheduledTask -TaskName 'PeregrineTiSys' -ErrorAction SilentlyContinue).Count -eq 0))
W ('VERDICT SYSTEM-caller remote rows=' + $mine.Count)
W 'sys leg done'
