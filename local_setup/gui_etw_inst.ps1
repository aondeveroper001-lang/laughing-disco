$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$log = Join-Path $PSScriptRoot 'etw_inst_log.txt'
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

function Get-NumFrom($lines, [string]$re) {
    foreach ($l in $lines) { if ($l -match $re) { return [int]$Matches[1] } }
    return -1
}
# The instrumented ETW-TI lane was built to answer one question the UI cannot: a consumer whose
# ProcessTrace returns immediately looks identical to a working one. The new build logs every
# raw record it classifies plus the ProcessTrace return code and record count, so this run says
# which side of that line the GUI session is on while a real cheat performs the operations.
function Etw-Sessions2() {
    $o = @(logman query -ets 2>&1 | Select-String -Pattern 'Peregrine' -SimpleMatch)
    return (($o | ForEach-Object { $_.ToString().Trim() }) -join ' ;; ')
}
$ERRLOG = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup\stage_stderr.txt'
function Etw-Err([string]$re, [int]$last) {
    return @(Get-Content $ERRLOG -ErrorAction SilentlyContinue | Where-Object { $_ -match $re } | Select-Object -Last $last)
}
$before = @(Etw-Err 'EtwTi' 100000).Count
W ('stderr EtwTi lines before=' + $before)

W '=== step G: start the trace ==='
Mark
Invoke-Button 'ETW-TI' | Out-Null
$g1 = Wait-Log 'ETW-TI started|ETW-TI needs|etw' 40 'etw-start'
foreach ($m in ($g1 | Select-Object -First 6)) { W ('   LOG| ' + $m) }
foreach ($m in @(Etw-Err 'EtwTi' 8)) { W ('  ERR| ' + $m) }
W ('logman: ' + (Etw-Sessions2))

W '=== step H: cheat against a fresh target while the trace runs ==='
foreach ($n in @('game', 'cheat_hwbp', 'cheat_etwti', 'cheat_shellcode')) { foreach ($q in @(Get-Process $n -ErrorAction SilentlyContinue)) { Kill-Pid $q.Id } }
Start-Tool $GAME '' 'etw-game' | Out-Null
$gi = Wait-GameInfo 'etw-game' 30
$g0 = $gi.pid
W ('game.exe pid=' + $g0)
if ($g0 -eq 0) { W 'FATAL no game pid'; exit 3 }
$HW = Join-Path $TEST 'cheat_hwbp.exe'
$hp = Start-Tool $HW ([string]$g0) 'etw-hwbp'
$SH = Join-Path $TEST 'cheat_shellcode.exe'
if (Test-Path $SH) { Start-Tool $SH ([string]$g0) 'etw-shell' | Out-Null }
# cheat_etwti.exe is the purpose-built pressure tool: alloc/write/read/protect/suspend/resume/
# set-thread-context/image-load, so one run touches nearly every TI keyword class at once.
$TE = Join-Path $TEST 'cheat_etwti.exe'
if (Test-Path $TE) { Start-Tool $TE ([string]$g0) 'etw-titool' | Out-Null }
Start-Sleep -Seconds 14
foreach ($l in @(((Out-Text 'etw-hwbp') -split "`r?`n") | Where-Object { $_ -match 'OK|FAIL|set|breakpoint' } | Select-Object -First 6)) { W ('  T| ' + $l) }
W ('--- raw records seen by the trace callback ---')
foreach ($m in @(Etw-Err 'EtwTi. record' 14)) { W ('  ERR| ' + $m) }
$recs = @(Etw-Err 'EtwTi. record' 100000)
W ('stderr record rows=' + ($recs.Count))
$kwsum = @{}
foreach ($r in $recs) { if ($r -match 'kw=0x([0-9a-f]+)') { $k = [Convert]::ToInt64($Matches[1], 16) -band 0x7FFFFFFFFFFFFFFF; if ($kwsum.ContainsKey($k)) { $kwsum[$k] = $kwsum[$k] + 1 } else { $kwsum[$k] = 1 } } }
foreach ($k in ($kwsum.Keys | Sort-Object)) { W ('  KW| 0x' + ('{0:x}' -f $k) + ' = ' + $kwsum[$k] + ' row(s)') }
Mark
$g2 = Wait-Log '\[ETW-TI\]' 12 'etw-uirows'
$uirows = @($g2 | Where-Object { $_ -match '\[ETW-TI\]' })
W ('UI [ETW-TI] rows in a 12s window=' + $uirows.Count)
foreach ($m in ($uirows | Select-Object -First 8)) { W ('   LOG| ' + $m) }
CheckIf 'the trace callback received raw TI records' ($recs.Count -gt 0) "(rows=$($recs.Count))"
CheckIf 'ProcessTrace is still running (no early return)' (@(Etw-Err 'ProcessTrace returned' 4).Count -eq 0) ''

W '=== step I: stop and check the session is gone ==='
Mark
Invoke-Button 'ETW stop' | Out-Null
$g3 = Wait-Log 'ETW-TI stopped|ETW-TI' 25 'etw-stop'
foreach ($m in ($g3 | Select-Object -First 5)) { W ('   LOG| ' + $m) }
Start-Sleep -Seconds 3
foreach ($m in @(Etw-Err 'ProcessTrace returned|EtwTi' 6)) { W ('  ERR| ' + $m) }
W ('logman after stop: ' + (Etw-Sessions2))
$pt = @(Etw-Err 'ProcessTrace returned' 3)
foreach ($q in @(Get-Process cheat_hwbp -ErrorAction SilentlyContinue)) { Kill-Pid $q.Id }
foreach ($q in @(Get-Process cheat_shellcode -ErrorAction SilentlyContinue)) { Kill-Pid $q.Id }
foreach ($q in @(Get-Process game -ErrorAction SilentlyContinue)) { Kill-Pid $q.Id }
$gp = @(Get-Process ZenlessZoneZero -ErrorAction SilentlyContinue)
if ($gp.Count) { W ('live client: pid=' + [int]$gp[0].Id + ' responding=' + $gp[0].Responding) }
W ('ETW INSTRUMENT CHECK: ' + $script:PASS + ' passed, ' + $script:FAIL + ' failed; pt_lines=' + $pt.Count)
W 'etw instrument done'
exit 0
