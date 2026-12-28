# Start-Process -Verb RunAs hands the child the target user's environment, not the caller's block, so
# the stderr path rides as a switch — an env var set here silently vanishes across the elevation.
param([string]$ErrLog, [string]$GuiPid)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$log = Join-Path $PSScriptRoot 'etw_hist_log.txt'
Set-Content -Path $log -Value '' -Encoding UTF8
function W($m) { Add-Content -Path $log -Value ([string]$m) -Encoding UTF8 }

# UIA only exposes the WebView2 control tree to an equal-or-higher IL client, and the driver ops
# need the elevated token; a medium-IL run sees zero buttons and reports false failures.
$princ0 = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ0.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    W 'not elevated — relaunching elevated'
    $fwd = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($ErrLog) { $fwd += @('-ErrLog', $ErrLog) }
    if ($GuiPid) { $fwd += @('-GuiPid', $GuiPid) }
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $fwd | Out-Null
    exit 0
}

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
# Resolved before the process pick: the capture file names the GUI it belongs to, which is the
# instance worth driving — the newest pid can be an unredirected leftover from a hot update.
if (-not $ErrLog) {
    foreach ($c in @((Join-Path $PSScriptRoot 'gui_stderr.txt'), (Join-Path $PSScriptRoot 'stage_stderr.txt'))) {
        if (Test-Path $c) { $ErrLog = $c; break }
    }
}
$ERRLOG = $ErrLog
# NB: no $script:guiPid here — PowerShell names are case-insensitive, so that is the -GuiPid parameter.
W ('errlog-for-pick=' + $ERRLOG)
if (-not $GuiPid -and -not $env:PEREGRINE_GUI_PID) {
    $o = @(Get-Content $ERRLOG -ErrorAction SilentlyContinue | Where-Object { $_ -match 'Running elevated, PID=(\d+)' } | Select-Object -Last 1)
    W ('owner rows=' + $o.Count + ' [' + ($o -join ' / ') + '] envPEREGRINE_GUI_PID=[' + $env:PEREGRINE_GUI_PID + ']')
    if ($o.Count -and $o[0] -match 'PID=(\d+)') {
        $cand = [int]$Matches[1]
        $cp = @(Get-Process -Id $cand -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -eq 'peregrine-tauri' })
        if ($cp.Count) { $GuiPid = [string]$cand }
    }
}
$TEST = Join-Path $REPO 'test'
$GAME = Join-Path $TEST 'game.exe'
$PAYLOAD = Join-Path $TEST 'payload.dll'
$ZZZ = 'D:\SteamLibrary\steamapps\common\Zenless Zone Zero\games\ZenlessZoneZero Game\ZenlessZoneZero.exe'
$OUTDIR = Join-Path $env:TEMP 'peregrine_gui_check'
New-Item -ItemType Directory -Force -Path $OUTDIR | Out-Null

W ('start ' + (Get-Date -Format 'HH:mm:ss'))
# A PPL'd instance from an earlier run cannot be closed from here, so the newest pid wins unless
# the caller names one.
$proc = if ($GuiPid) { Get-Process -Id ([int]$GuiPid) -ErrorAction SilentlyContinue } elseif ($env:PEREGRINE_GUI_PID) { Get-Process -Id ([int]$env:PEREGRINE_GUI_PID) -ErrorAction SilentlyContinue } else { Get-Process peregrine-tauri -ErrorAction SilentlyContinue | Sort-Object Id -Descending | Select-Object -First 1 }
if (-not $proc) { W 'FATAL no peregrine-tauri process'; exit 1 }
$script:guiPid = $proc.Id
W ('pick GuiPid=[' + $GuiPid + '] proc.Id=' + $proc.Id + ' name=' + $proc.ProcessName)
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

function Get-NumFrom($lines, [string]$re) {
    foreach ($l in $lines) { if ($l -match $re) { return [int]$Matches[1] } }
    return -1
}
# Second ETW-TI pass with the (keyword,id,task) histogram plus the protected-target leg. The first
# pass proved the consumer lives (870 records, ProcessTrace returned 0 only at stop) but every
# sampled row was kw=0x1, and the sample window is only the head of the stream — local allocations
# dominate there. This pass answers the two questions that remain: do REMOTE TI keywords arrive at
# all, and does the UI stay silent because of the frontend filter rather than the trace lane.
#
# Run against a GUI whose stderr is redirected, or the histogram has nowhere to land:
#   -ErrLog names that file (default: the launched instance's gui_stderr.txt, then the staged one).
# The file must belong to the GUI being driven — a stale capture from a dead instance reads as an
# empty histogram and looks identical to "the trace delivered nothing", which is the whole question.
W ('errlog=' + $ERRLOG)
function Etw-Err([string]$re, [int]$last) {
    return @(Get-Content $ERRLOG -ErrorAction SilentlyContinue | Where-Object { $_ -match $re } | Select-Object -Last $last)
}
function Key-Rows() { return @(Etw-Err '^\[EtwTi\] key ' 200) }
function New-Key-Rows() { return @(Etw-Err 'EtwTi. new key' 200) }
# No tail cap: a box running steamwebhelper puts ~65 SUSPEND/RESUME rows through the TI callback in
# minutes, and a 90-line window silently drops the rows this check is about.
function Remote-Rows() { return @(Etw-Err '^\[EtwTi\] (REMOTE|rate-dropped) ' 100000) }

W ('gui pid=' + $script:guiPid + '  stderr lines=' + @(Get-Content $ERRLOG -ErrorAction SilentlyContinue).Count)
# The capture file names its own owner in the first line the GUI writes. If it disagrees with the
# window being clicked, every histogram number below is from some other process's session.
# The console is the only place the frontend renders a TI row. Mark-then-sleep loses rows that land
# during the cheat run, so every UI-side check scans the whole visible log and diffs the counts.
function Ui-TargetRows([int]$targetPid) {
    return @(Get-LogEntries | Where-Object { $_ -match ('\[ETW-TI\].*(\(' + $targetPid + '\)|PID ' + $targetPid + '$|PID ' + $targetPid + ' )') })
}
$owner = @(Etw-Err 'Running elevated, PID=(\d+)' 1)
$owned = ($owner.Count -gt 0 -and $owner[0] -match ('PID=' + $script:guiPid))
CheckIf 'the stderr capture belongs to the driven GUI' $owned $(if ($owner.Count) { "(file says '$($owner[0])', window is pid $($script:guiPid))" } else { '(no [DBG] PID line in it)' })
if (-not $owned) { W 'ABORT relaunch with gui_relaunch.ps1 (redirects stderr) before reading the histogram'; exit 4 }
W '=== step G: start the trace ==='
Mark
Invoke-Button 'ETW-TI' | Out-Null
$g1 = Wait-Log 'ETW-TI started|ETW-TI failed|already running' 40 'e2-start'
foreach ($m in ($g1 | Select-Object -First 4)) { W ('   LOG| ' + $m) }
Start-Sleep -Seconds 2
foreach ($m in @(New-Key-Rows)) { W ('  ERR| ' + $m) }
foreach ($m in @(Etw-Err 'EtwTi. record #1 |EtwTi. ProcessTrace returned' 3)) { W ('  ERR| ' + $m) }

W '=== step H: bare target, no protection (remote rows render as info whatever the target) ==='
foreach ($n in @('game', 'cheat_hwbp', 'cheat_etwti', 'cheat_shellcode')) { foreach ($q in @(Get-Process $n -ErrorAction SilentlyContinue)) { Kill-Pid $q.Id } }
$gm = Start-Tool $GAME '' 'e2-game'
$gi = Wait-GameInfo 'e2-game' 45
$g0 = $gi.pid
# The dummy's stdout is block-buffered, so the PID line can sit in the CRT buffer past the wait. The
# process this script started IS the dummy (no shell in between), so its pid is a valid fallback.
if ($g0 -eq 0 -and $gm -and -not $gm.HasExited) { $g0 = $gm.Id; W ('game pid from Start-Process (stdout not flushed): ' + $g0) }
W ('dummy game.exe pid=' + $g0)
if ($g0 -eq 0) { W 'FATAL no game pid'; exit 3 }
$TE = Join-Path $TEST 'cheat_etwti.exe'
# Mark BEFORE the run: the TI rows land in the console while the tool is working, and a Mark after the
# sleep discards exactly them.
Mark
$base0 = @(Ui-TargetRows $g0).Count
$th1 = Start-Tool $TE ([string]$g0) 'e2-titool'
Start-Sleep -Seconds 10
foreach ($l in @(((Out-Text 'e2-titool') -split "`r?`n") | Where-Object { $_ -match '/8' } | Select-Object -First 9)) { W ('  T| ' + $l) }
$h1 = Wait-Log '\[ETW-TI\]' 10 'e2-ui-bare'
$u1 = @(@(Ui-TargetRows $g0) | Select-Object -Skip $base0)
W ('UI [ETW-TI] rows with an UNPROTECTED target=' + $u1.Count)
for ($z = 0; $z -lt [Math]::Min(12, $u1.Count); $z++) { W ('   ETW|[' + $z + '] ' + [string]$u1[$z]) }
W '--- distinct record keys seen so far ---'
foreach ($m in @(New-Key-Rows)) { W ('  KEY| ' + $m) }
# Caller pid is the cheat, not the game: this is the row that proves whether the OS raised a
# remote-scope record for these specific operations at all.
W ('--- remote-scope records (bare leg, cheat pid=' + $th1.Id + ' target pid=' + $g0 + ') ---')
$bare = @()
foreach ($m in @(Remote-Rows)) {
    $mine = ($m -match ('caller=' + $th1.Id + ' target=' + $g0 + ' '))
    if ($mine) { $bare += $m }
    W ('  REM| ' + $(if ($mine) { 'OUR-CHEAT ' } else { 'other     ' }) + $m)
}
$script:ourRemBare = $bare.Count

W '=== step I: protect the target, repeat the same cheat ==='
Set-PidEdit ([string]$g0) | Out-Null
Mark
Invoke-Button 'Add' | Out-Null
$g2 = Wait-Log 'added PID|add_pid failed' 25 'e2-add'
foreach ($m in ($g2 | Select-Object -First 3)) { W ('   LOG| ' + $m) }
$st = @(Get-Static)
foreach ($s in ($st | Where-Object { $_ -match 'Protected' } | Select-Object -First 2)) { W ('  STA| ' + $s) }
CheckIf 'target is in the protected set' (@($st | Where-Object { $_ -match ('Protected:.*' + $g0) }).Count -gt 0) "(pid $g0)"
Mark
$base1 = @(Ui-TargetRows $g0).Count
# Start-Tool already hands back the process it started. Sorting Get-Process by descending pid picked
# the bare leg's still-running tool (25524 > 20664) and attributed its row to the protected leg.
$th2 = Start-Tool $TE ([string]$g0) 'e2-titool2'
Start-Sleep -Seconds 10
foreach ($l in @(((Out-Text 'e2-titool2') -split "`r?`n") | Where-Object { $_ -match '/8' } | Select-Object -First 9)) { W ('  T| ' + $l) }
$h2 = Wait-Log '\[ETW-TI\]' 15 'e2-ui-prot'
$u2 = @(@(Ui-TargetRows $g0) | Select-Object -Skip $base1)
W ('UI [ETW-TI] rows with a PROTECTED target=' + $u2.Count)
foreach ($m in ($u2 | Select-Object -First 12)) { W ('   ETW2| ' + $m) }
$rem = @($u2 | Where-Object { $_ -match 'REMOTE|SUSPEND|SETCTX|WriteVirtualMemory|SetThreadContext' })
W ('remote-flavoured UI rows=' + $rem.Count)
W ('--- remote-scope records (protected leg, cheat pid=' + $(if ($th2) { $th2.Id } else { '?' }) + ' target pid=' + $g0 + ') ---')
$ours = @()
foreach ($m in @(Remote-Rows)) {
    # Caller only: the bare leg's rows name the SAME target pid, so a target match would count them here.
    $mine = ($th2 -and ($m -match ('caller=' + $th2.Id + ' ')))
    if ($mine) { $ours += $m }
    W ('  REM| ' + $(if ($mine) { 'OUR-CHEAT ' } else { 'other     ' }) + $m)
}
$script:ourRem = $ours.Count

W '=== step J: stop, then read the full per-key histogram ==='
Mark
Invoke-Button 'ETW stop' | Out-Null
$g3 = Wait-Log 'ETW-TI stopped|stop failed' 25 'e2-stop'
foreach ($m in ($g3 | Select-Object -First 3)) { W ('   LOG| ' + $m) }
Start-Sleep -Seconds 4
foreach ($m in @(Etw-Err 'ProcessTrace returned' 2)) { W ('  ERR| ' + $m) }
$keys = Key-Rows
W ('histogram rows=' + $keys.Count)
foreach ($m in $keys) { W ('  HIST| ' + $m) }
$remKw = @($keys | Where-Object { $_ -match 'kw=0x(4|8|40|80|400|800|1000|2000|4000|8000|20000|80000|100000|200000|400000|800000) ' })
W ('remote/suspend keyword rows=' + $remKw.Count)
foreach ($m in $remKw) { W ('  REM| ' + $m) }
$tot = @(Etw-Err 'ProcessTrace returned' 1)
$recTot = 0
if ($tot.Count -and $tot[0] -match 'records=(\d+)') { $recTot = [int]$Matches[1] }
$remTot = 0
if ($tot.Count -and $tot[0] -match 'remote=(\d+)') { $remTot = [int]$Matches[1] }
W ('records delivered to the callback this session=' + $recTot + ' remote-scope=' + $remTot)
CheckIf 'the callback received TI records' ($recTot -gt 0) "(total $recTot)"
# The strict one: a remote record naming OUR cheat as caller and OUR target as target. The keyword
# rows above can be satisfied by unrelated system traffic, which proves nothing about this lane.
CheckIf 'our remote operations reached the TI callback' ($script:ourRemBare -gt 0) "(bare rows $script:ourRemBare, remote total $remTot)"
Note ('protected-leg rows naming our second cheat=' + $script:ourRem + ' (0 is the handle strip working: no handle, no remote record)')
# The UI lane is proven on the REACHABLE target: once the PID is in the protected set the driver
# strips the caller's rights, so the cheat never gets a handle and no remote record can exist for it.
# Asserting rows for the protected target would be asserting the strip failed.
CheckIf 'UI surfaced ETW-TI rows for our remote ops (bare target)' ($u1.Count -gt 0) "(rows $($u1.Count))"
Note ('protected-target UI rows=' + $u2.Count + ' (0 == the handle strip worked; a non-zero count here means the protected set is not blocking OpenProcess)')

foreach ($n in @('cheat_etwti', 'cheat_hwbp', 'cheat_shellcode', 'game')) { foreach ($q in @(Get-Process $n -ErrorAction SilentlyContinue)) { Kill-Pid $q.Id } }
Mark
Invoke-Button 'Remove' | Out-Null
Start-Sleep -Seconds 2
$gp = @(Get-Process ZenlessZoneZero -ErrorAction SilentlyContinue)
if ($gp.Count) { W ('live client: pid=' + [int]$gp[0].Id + ' responding=' + $gp[0].Responding) }
W ('ETW HIST CHECK: ' + $script:PASS + ' passed, ' + $script:FAIL + ' failed; keys=' + $keys.Count + ' records=' + $recTot)
W 'etw hist done'
exit 0
