$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$log = Join-Path $PSScriptRoot 'etw_diag_log.txt'
Set-Content -Path $log -Value '' -Encoding UTF8
function W($m) { Add-Content -Path $log -Value ([string]$m) -Encoding UTF8 }

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type @"
using System; using System.Runtime.InteropServices; using System.Text;
public static class GwCheck {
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
        if (sb.ToString().Length > 0 && area > bestArea) { bestArea = area; best = h; }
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
$VP = [System.Windows.Automation.ValuePattern]::Pattern
$LIP = [System.Windows.Automation.LegacyIAccessiblePattern]::Pattern

$REPO = Split-Path $PSScriptRoot -Parent
$TEST = Join-Path $REPO 'test'
$GAME = Join-Path $TEST 'game.exe'
$PAYLOAD = Join-Path $TEST 'payload.dll'
$ZZZ = 'D:\SteamLibrary\steamapps\common\Zenless Zone Zero\games\ZenlessZoneZero Game\ZenlessZoneZero.exe'
$OUTDIR = Join-Path $env:TEMP 'peregrine_gui_check'
New-Item -ItemType Directory -Force -Path $OUTDIR | Out-Null

W ('start ' + (Get-Date -Format 'HH:mm:ss'))
$proc = Get-Process peregrine-tauri -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $proc) { W 'FATAL no peregrine-tauri process'; exit 1 }
$script:guiPid = $proc.Id
$hw = [GwCheck]::Pick([uint32]$proc.Id)
if ($hw -eq [IntPtr]::Zero) { W ('FATAL no visible tauri window for pid=' + $proc.Id); exit 2 }
$script:win = [System.Windows.Automation.AutomationElement]::FromHandle($hw)
if (-not $script:win) { W 'FATAL FromHandle null'; exit 2 }
W ('gui pid=' + $script:guiPid + ' hwnd=0x' + $hw.ToInt64().ToString('X'))

function Find-Button([string]$name) {
    $all = @()
    try { $all = $script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button))) } catch { W ('FIND-BUTTON-ERR ' + $_.Exception.Message); return $null }
    foreach ($b in $all) { try { if ($b.Current.Name -eq $name) { return $b } } catch {} }
    return $null
}
function Get-ButtonNames {
    $all = @(); $names = @()
    try { $all = $script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button))) } catch {}
    foreach ($x in $all) { try { $names += ([string]$x.Current.Name) } catch {} }
    return $names
}
function Invoke-Button([string]$name) {
    $b = Find-Button $name
    if (-not $b) {
        W ("CLICK-FAIL missing '" + $name + "'")
        W ('   AVAILABLE BUTTONS [' + ((Get-ButtonNames) -join ' | ') + ']')
        return $false
    }
    try { ([System.Windows.Automation.InvokePattern]$b.GetCurrentPattern($IP)).Invoke(); W ('CLICK ' + $name); return $true }
    catch {
        try { ([System.Windows.Automation.LegacyIAccessiblePattern]$b.GetCurrentPattern($LIP)).DoDefault(); W ('CLICK ' + $name + ' (legacy)'); return $true }
        catch { W ("CLICK-FAIL '" + $name + "': " + $_.Exception.Message); return $false }
    }
}
function Get-Edits {
    $all = @()
    try { $all = $script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Edit))) } catch {}
    $list = @()
    foreach ($e in $all) { try { $list += $e } catch {} }
    return ,@($list | Sort-Object { $_.Current.BoundingRectangle.X })
}
function Set-EditValue($e, [string]$v) {
    if (-not $e) { W ("SET-EDIT-FAIL no element for '" + $v + "'"); return $false }
    try {
        ([System.Windows.Automation.ValuePattern]$e.GetCurrentPattern($VP)).SetValue($v)
        Start-Sleep -Milliseconds 300
        $rb = ''
        try { $rb = ([System.Windows.Automation.ValuePattern]$e.GetCurrentPattern($VP)).Current.Value } catch {}
        W ('SET-EDIT len=' + $v.Length + " readback='" + $rb + "'"); return $true
    } catch { W ("SET-EDIT-FAIL '" + $v + "': " + $_.Exception.Message); return $false }
}
function Set-PidEdit([string]$v) { $e = Get-Edits; return (Set-EditValue (@($e)[0]) $v) }
function Set-PathEdit([string]$v) { $e = Get-Edits; return (Set-EditValue (@($e)[1]) $v) }

function Get-TextNames {
    $all = $script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Text)))
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($t in $all) { try { $out.Add(([string]$t.Current.Name -replace "`r?`n", ' ')) } catch { $out.Add('') } }
    return ,$out
}
function Get-LogEntries {
    $names = Get-TextNames
    $out = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $names.Count; $i++) {
        if ($names[$i] -match '^\d{1,2}:\d{2}:\d{2}$' -and ($i + 1) -lt $names.Count) {
            $out.Add(('{0} {1}' -f $names[$i], $names[$i + 1].Trim()))
        }
    }
    return ,$out
}
function Get-Static {
    $names = Get-TextNames
    $i = 0
    $out = New-Object System.Collections.Generic.List[string]
    while ($i -lt $names.Count) {
        if ($names[$i] -match '^\d{1,2}:\d{2}:\d{2}$') { $i += 2; continue }
        $t = $names[$i].Trim()
        if ($t -ne '') { $out.Add($t) }
        $i++
    }
    return ,$out
}

$script:cursor = 0
$script:pending = @()
function Sync-Pending {
    $e = Get-LogEntries
    if ($e.Count -lt $script:cursor) { $script:cursor = 0 }
    if ($e.Count -gt $script:cursor) {
        for ($i = $script:cursor; $i -lt $e.Count; $i++) { $script:pending = $script:pending + $e[$i] }
        $script:cursor = $e.Count
    }
}
function Mark { Sync-Pending; $script:pending = @() }
function Wait-Log([string]$re, [int]$sec, [string]$label) {
    $t0 = Get-Date
    while ($true) {
        Sync-Pending
        $hit = $false
        foreach ($l in $script:pending) { if ($l -match $re) { $hit = $true; break } }
        if ($hit) { break }
        if (((Get-Date) - $t0).TotalSeconds -ge $sec) { break }
        Start-Sleep -Milliseconds 500
    }
    Start-Sleep -Milliseconds 600
    Sync-Pending
    $r = $script:pending
    $script:pending = @()
    W ('[' + $label + '] ' + $r.Count + ' new log line(s)')
    $show = [Math]::Min($r.Count, 40)
    for ($i = 0; $i -lt $show; $i++) { W ('   LOG| ' + $r[$i]) }
    if ($r.Count -gt $show) { W ('   LOG| ... ' + ($r.Count - $show) + ' more') }
    return ,$r
}
function Count-Hit($lines, [string]$re) {
    $n = 0
    foreach ($l in $lines) { if ($l -match $re) { $n++ } }
    return $n
}
$script:PASS = 0
$script:FAIL = 0
function Check([string]$name, $lines, [string]$re) {
    $n = Count-Hit $lines $re
    if ($n -gt 0) { $script:PASS++; W ('PASS ' + $name + ' (' + $n + ' hit)') }
    else { $script:FAIL++; W ('FAIL ' + $name + ' (expected /' + $re + '/)') }
    return $n
}
function CheckZero([string]$name, $lines, [string]$re) {
    $n = Count-Hit $lines $re
    if ($n -eq 0) { $script:PASS++; W ('PASS ' + $name + ' (0 hits, as required)') }
    else { $script:FAIL++; W ('FAIL ' + $name + ' (' + $n + ' forbidden hits /' + $re + '/)') }
    return $n
}
function CheckIf([string]$name, [bool]$cond, [string]$note) {
    if ($cond) { $script:PASS++; W ('PASS ' + $name + ' ' + $note) }
    else { $script:FAIL++; W ('FAIL ' + $name + ' ' + $note) }
}
function Note($t) { W ('NOTE ' + $t) }

$script:tools = @()
function Start-Tool([string]$exe, [string]$argline, [string]$tag) {
    $outf = Join-Path $OUTDIR ($tag + '.txt')
    if (Test-Path $outf) { Remove-Item $outf -Force }
    $p = $null
    if ($argline -eq '') {
        $p = Start-Process -FilePath $exe -WorkingDirectory (Split-Path $exe) -WindowStyle Hidden -RedirectStandardOutput $outf -RedirectStandardError ($outf + '.err') -PassThru
    } else {
        $p = Start-Process -FilePath $exe -ArgumentList $argline -WorkingDirectory (Split-Path $exe) -WindowStyle Hidden -RedirectStandardOutput $outf -RedirectStandardError ($outf + '.err') -PassThru
    }
    $script:tools += $p
    W ('TOOL ' + [IO.Path]::GetFileName($exe) + ' pid=' + $p.Id + " args='" + $argline + "' tag=" + $tag)
    return $p
}
function Stop-Tool($p) {
    if (-not $p) { return }
    try { if (-not $p.HasExited) { [void]$p.Kill(); [void]$p.WaitForExit(4000); W ('KILLED ' + $p.ProcessName + ' ' + $p.Id) } } catch {}
}
function Kill-Pid([int]$targetPid) {
    if ($targetPid -le 0) { return }
    try { $pp = Get-Process -Id $targetPid -ErrorAction SilentlyContinue; if ($pp) { [void]$pp.Kill(); [void]$pp.WaitForExit(3000); W ('KILLED pid=' + $targetPid) } } catch {}
}
function Wait-GameInfo([string]$tag, [int]$sec) {
    $outf = Join-Path $OUTDIR ($tag + '.txt')
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt $sec) {
        if (Test-Path $outf) {
            $txt = Get-Content $outf -Raw -ErrorAction SilentlyContinue
            if ($txt -match '\[GAME\] PID = (\d+)') {
                $gp = [int]$Matches[1]
                $ha = ''
                if ($txt -match 'health address = 0x([0-9A-Fa-f]+)') { $ha = $Matches[1] }
                return @{ pid = $gp; health = $ha }
            }
        }
        Start-Sleep -Milliseconds 200
    }
    return @{ pid = 0; health = '' }
}
function Out-Text([string]$tag) {
    $outf = Join-Path $OUTDIR ($tag + '.txt')
    if (Test-Path $outf) { return (Get-Content $outf -Raw -ErrorAction SilentlyContinue) }
    return ''
}


$REPO = Split-Path $PSScriptRoot -Parent
$TEST = Join-Path $REPO 'test'
$GAME = Join-Path $TEST 'game.exe'
function Dump-Sess([string]$tag) {
    try {
        $s = Get-EtwTraceSession -Name 'PeregrineETWThreatIntel' -ErrorAction Stop
        W ('SESS(' + $tag + '): name=' + $s.Name + ' state=' + $s.State + ' buffers=' + $s.BuffersWritten + ' eventsLost=' + $s.EventsLost + ' realtimeLost=' + $s.RealTimeBuffersLost + ' logmode=' + $s.LogFileMode)
    } catch { W ('SESS(' + $tag + '): none (' + $_.Exception.Message + ')') }
}
W ('OS: ' + (Get-CimInstance Win32_OperatingSystem).Caption + ' build=' + (Get-CimInstance Win32_OperatingSystem).BuildNumber + '.' + (Get-CimInstance Win32_OperatingSystem).Version)
$ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue)
W ('UBR=' + $ubr.UBR + ' DisplayVersion=' + $ubr.DisplayVersion)

Mark
$gp = Start-Tool $GAME '' 'diag'
$gi = Wait-GameInfo 'diag' 6
$p = [int]$gi.pid
W ('target pid=' + $p)
Set-PidEdit ([string]$p) | Out-Null
Mark; Invoke-Button 'Add' | Out-Null
$l = Wait-Log ('added PID ' + $p + '$') 10 'add'
Dump-Sess 'before-start'
Mark; Invoke-Button 'ETW-TI' | Out-Null
$l = Wait-Log '\[ETW-TI\] ETW-TI started|\[ETW-TI\] failed' 25 'etw-on'
Check 'ETW started' $l '\[ETW-TI\] ETW-TI started'
Start-Sleep -Milliseconds 500
Dump-Sess 'after-start'

$cmd = Join-Path $env:TEMP 'per_etw_sys.cmd'
$out = Join-Path $env:TEMP 'per_etw_sys.out.txt'
Set-Content -Path $cmd -Encoding ASCII -Value (@('@echo off', ('"' + (Join-Path $TEST 'cheat_etwti.exe') + '" ' + $p + ' < nul > "' + $out + '" 2>&1')))
Remove-Item $out -Force -ErrorAction SilentlyContinue
schtasks /create /tn 'per_etw_sys' /tr "`"$cmd`"" /sc once /st 23:59 /ru SYSTEM /f | Out-Null
Mark
schtasks /run /tn 'per_etw_sys' | Out-Null
Start-Sleep -Seconds 8
Dump-Sess 'mid-run'
$l = Wait-Log 'never-matches-here' 10 'etw-events'
W ('etw log lines=' + $l.Count)
foreach ($x in $l) { W ('   LINE| ' + $x) }
Start-Sleep -Seconds 2
Dump-Sess 'late'
schtasks /delete /tn 'per_etw_sys' /f | Out-Null
if (Test-Path $out) { W '--- tool out ---'; Get-Content $out | Select-Object -First 20 | ForEach-Object { W ('   SYS| ' + $_) } }

Mark; Invoke-Button 'ETW stop' | Out-Null
$l = Wait-Log '\[ETW-TI\] ETW-TI stopped' 15 'etw-off'
Check 'ETW stopped' $l '\[ETW-TI\] ETW-TI stopped'
Mark; Invoke-Button 'Remove' | Out-Null
$l = Wait-Log ('removed PID ' + $p) 10 'rm'
foreach ($q in @(Get-Process cheat_etwti -ErrorAction SilentlyContinue)) { Kill-Pid $q.Id }
Stop-Tool $gp
Kill-Pid $p
W 'diag done'
exit 0
