# ETW-TI item 8 leg: is a PPL-stamped target that is *reachable* any more interesting to the TI
# provider than a plain one? Three legs in one trace window - caller and target both stamped (pair),
# target stamped alone (the old control, unreachable), and nothing stamped (baseline). Drives the GUI
# over UIA, so it needs the instrumented GUI and a driver with cmd 19; a preflight stamps one dummy
# and clears it first. Log: local_setup/etw_pair_leg_log.txt. Elevated, self-relaunching.
param([string]$ErrLog = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup\test2_stderr.txt', [string]$GuiPid)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
# Two overlapping instances of this script corrupt each other's log and drive the same GUI at once:
# measured 08:51 — one instance logged the whole preflight, another truncated the file and left five
# lines. One at a time. Local\ because a Global\ handle needs SeCreateGlobalPrivilege, which the
# medium-IL pre-launch pass does not have (measured: New-Object threw and the script died before
# writing anything, exit 0 with a five-minute-old log).
try {
    $script:mtx = New-Object System.Threading.Mutex($false, 'Local\PeregrinePairLeg')
    if (-not $script:mtx.WaitOne(0)) { Write-Host 'another gui_etw_pair_leg instance holds the mutex - exiting'; exit 9 }
} catch { Write-Host ('mutex guard unavailable, continuing: ' + $_.Exception.Message) }
$log = Join-Path $PSScriptRoot 'etw_pair_leg_log.txt'
# A Git Bash `tail -f` opens the log without write sharing, so every write below fails and the run
# finishes blind (measured 08:58: exit 0, log frozen at the 08:51 run's five lines). Refuse to run
# without a writable log; a blind leg is worse than no leg.
try { Set-Content -Path $log -Value '' -Encoding UTF8 -ErrorAction Stop } catch {
    Write-Host ('FATAL log not writable: ' + $_.Exception.Message)
    exit 8
}
function W($m) {
    try { Add-Content -Path $log -Value ([string]$m) -Encoding UTF8 -ErrorAction Stop }
    catch { Write-Host ('W-FAIL: ' + $_.Exception.Message + ' | ' + [string]$m) }
}

$princ0 = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ0.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    W 'not elevated — relaunching elevated'
    $fwd = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-ErrLog', $ErrLog)
    if ($GuiPid) { $fwd += @('-GuiPid', $GuiPid) }
    # Hand the slot to the elevated child instead of making it fail the single-instance check.
    try { if ($script:mtx) { [void]$script:mtx.ReleaseMutex() } } catch {}
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $fwd | Out-Null
    exit 0
}

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type @"
using System; using System.Runtime.InteropServices; using System.Text;
public static class GwPc {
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
$OUTDIR = Join-Path $env:TEMP 'peregrine_gui_check'
New-Item -ItemType Directory -Force -Path $OUTDIR | Out-Null

if (-not $GuiPid) {
    $o = @(Get-Content $ErrLog -ErrorAction SilentlyContinue | Where-Object { $_ -match 'Running elevated, PID=(\d+)' } | Select-Object -Last 1)
    if ($o.Count -and $o[0] -match 'PID=(\d+)') { $GuiPid = $Matches[1] }
}
$proc = Get-Process -Id ([int]$GuiPid) -ErrorAction SilentlyContinue
if (-not $proc -or $proc.ProcessName -ne 'peregrine-tauri') { W ('FATAL gui pid unusable: [' + $GuiPid + ']'); exit 1 }
$script:guiPid = $proc.Id
$hw = [GwPc]::Pick([uint32]$script:guiPid)
if ($hw -eq [IntPtr]::Zero) { W ('FATAL no window for ' + $script:guiPid); exit 2 }
$script:win = $AE::FromHandle($hw)
W ('start ' + (Get-Date -Format 'HH:mm:ss') + ' gui=' + $script:guiPid + ' errlog=' + (Split-Path $ErrLog -Leaf))

function Find-Button([string]$name) {
    $all = @($script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button))))
    foreach ($b in $all) { try { if ($b.Current.Name -eq $name) { return $b } } catch {} }
    return $null
}
function Invoke-Button([string]$name) {
    $b = Find-Button $name
    if (-not $b) {
        $names = @()
        foreach ($x in @($script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button))))) { try { $names += [string]$x.Current.Name } catch {} }
        W ("CLICK-FAIL missing '" + $name + "' AVAILABLE [" + ($names -join ' | ') + ']')
        return $false
    }
    try { ([System.Windows.Automation.InvokePattern]$b.GetCurrentPattern($IP)).Invoke(); W ('CLICK ' + $name); return $true }
    catch {
        try { ([System.Windows.Automation.LegacyIAccessiblePattern]$b.GetCurrentPattern($LIP)).DoDefault(); W ('CLICK ' + $name + ' (legacy)'); return $true }
        catch { W ("CLICK-FAIL '" + $name + "': " + $_.Exception.Message); return $false }
    }
}
function Set-PidEdit([string]$v) {
    $all = @($script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Edit))))
    $list = @()
    foreach ($e in $all) { try { $list += @{ el = $e; x = $e.Current.BoundingRectangle.X } } catch {} }
    $pick = @($list | Sort-Object { $_.x } | Select-Object -First 1)
    if ($pick.Count -eq 0) { W ('SET-EDIT-FAIL no edit for ' + $v); return $false }
    try {
        ([System.Windows.Automation.ValuePattern]$pick[0].el.GetCurrentPattern($VP)).SetValue($v)
        Start-Sleep -Milliseconds 300
        $rb = ([System.Windows.Automation.ValuePattern]$pick[0].el.GetCurrentPattern($VP)).Current.Value
        W ("SET-EDIT pid readback='" + $rb + "'"); return ($rb -eq $v)
    } catch { W ('SET-EDIT-FAIL: ' + $_.Exception.Message); return $false }
}
function Get-TextNames {
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($t in @($script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Text))))) {
        try { $out.Add(([string]$t.Current.Name -replace "`r?`n", ' ')) } catch { $out.Add('') }
    }
    return ,$out
}
function Get-LogEntries {
    $names = Get-TextNames
    $out = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $names.Count; $i++) {
        if ($names[$i] -match '^\d{1,2}:\d{2}:\d{2}$' -and ($i + 1) -lt $names.Count) { $out.Add(('{0} {1}' -f $names[$i], $names[$i + 1].Trim())) }
    }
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
    Start-Sleep -Milliseconds 700
    Sync-Pending
    $r = $script:pending
    $script:pending = @()
    W ('[' + $label + '] ' + $r.Count + ' new log line(s)')
    foreach ($l in @($r | Select-Object -First 30)) { W ('   LOG| ' + $l) }
    return ,$r
}
function Out-Text([string]$tag) {
    $f = Join-Path $OUTDIR ($tag + '.txt')
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt 20 -and -not (Test-Path $f)) { Start-Sleep -Milliseconds 300 }
    return @((Get-Content $f -ErrorAction SilentlyContinue) | ForEach-Object { ($_ -replace "`r", '').Trim() } | Where-Object { $_ -ne '' })
}
$script:tools = @()
function Start-Tool([string]$exe, [string]$argline, [string]$tag) {
    $outf = Join-Path $OUTDIR ($tag + '.txt')
    if (Test-Path $outf) { Remove-Item $outf -Force }
    # Splatting an ARRAY passes values positionally, so -FilePath landed on -LiteralPath and the
    # process object came back null. A hashtable binds the switches.
    $h = @{ FilePath = $exe; WorkingDirectory = (Split-Path $exe); WindowStyle = 'Hidden'; PassThru = $true;
           RedirectStandardOutput = $outf; RedirectStandardError = ($outf + '.err') }
    if ($argline -ne '') { $h.ArgumentList = $argline }
    $p = Start-Process @h
    $script:tools += $p
    W ('TOOL ' + [IO.Path]::GetFileName($exe) + ' pid=' + $p.Id + " args='" + $argline + "' tag=" + $tag)
    return $p
}
function Etw-Err([string]$re, [int]$last) {
    return @(Get-Content $ErrLog -ErrorAction SilentlyContinue | Where-Object { $_ -match $re } | Select-Object -Last $last)
}
function Dump-Remote([string]$label, [int]$caller, [int]$target) {
    $rows = @(Etw-Err '^\[EtwTi\] (REMOTE|rate-dropped|new key) ' 400)
    $mine = @($rows | Where-Object { $_ -match ('caller=' + $caller + ' target=' + $target) })
    W ('--- ' + $label + ' caller=' + $caller + ' target=' + $target + ': rows naming this pair=' + $mine.Count + ' (all remote/keys seen=' + $rows.Count + ')')
    foreach ($l in @($mine | Select-Object -First 12)) { W ('  MINE| ' + $l) }
    foreach ($l in @(Etw-Err 'EtwTi. new key' 20)) { W ('  KEY| ' + $l) }
    foreach ($l in @(Etw-Err '^\[EtwTi\] REMOTE ' 12)) { W ('  REM| ' + $l) }
    return $mine.Count
}

$owner = @(Etw-Err 'Running elevated, PID=(\d+)' 1)
if (-not $owner.Count -or $owner[0] -notmatch ('PID=' + $script:guiPid)) {
    W ('ABORT capture ' + (Split-Path $ErrLog -Leaf) + ' does not name the driven gui: ' + ($owner -join '/')); exit 3
}

# A leftover live session (PPL'd instance from the earlier legs) hides the ETW-TI button, so stop
# whatever is running first and measure a clean window.
function BtnNames {
    $n = @()
    foreach ($b in @($script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button))))) { try { $n += [string]$b.Current.Name } catch {} }
    return $n
}


if ((@(BtnNames) -contains 'ETW stop') -and (@(BtnNames) -notcontains 'ETW-TI')) {
    W 'live session found — stopping it'
    Invoke-Button 'ETW stop' | Out-Null
    Wait-Log 'pair-prestop' 25 | Out-Null
    Start-Sleep -Seconds 3
}

# --- item 8: does stamping a target PPL give the TI lane anything the handle strip does not
# already? The audit-mode idea is closed without an experiment: on 26200 RtlTestProtectedAccess
# reads the protection byte only as &7 (type) and >>4 (signer), so bit 3 never enters the decision,
# and the one bypass in the deny path (qword_140F04D18) has three Data_Read xrefs and no writer
# inside ntoskrnl. An audit stamp is an enforce stamp. The prior control leg already showed the
# enforce stamp alone is worthless for this question - cheat_etwti got OpenProcess failed: 5.
#
# What is reachable is a PAIR. From the kernel tables read out of ntoskrnl 26200:
# RtlProtectedAccess[callerSigner].dword0 is a signer bitmask, entry 3 (Antimalware) = 0x108 = bits
# 3|8, so an Antimalware caller is compatible with an Antimalware target; the neighbouring access
# word 0x000FC7FE keeps VM_OPERATION|VM_READ|VM_WRITE and drops TERMINATE(0x1),
# QUERY_INFORMATION(0x400) and SUSPEND_RESUME(0x800).
# So this leg stamps the tool AND the dummy as Antimalware-PPL-Light through the UI, probes every
# right on its own so the mask is measured instead of assumed, and counts the TI rows naming the
# pair. Two controls ride along: enforce-stamp-target-only, and no stamp at all.
#
# Needs the 2026-12-28 driver: the preflight below proves cmd 19 lifts a stamp, because if it does
# not, every stamped process in this script - including the GUI itself, which start_etw_ti stamps -
# survives the run and the session ends in a reboot.
$PAIR = Join-Path $TEST 'cheat_etwti_pair.exe'
if (-not (Test-Path $PAIR)) { W ('FATAL missing ' + $PAIR + ' - run test\_build_ti_tools.bat'); exit 4 }
$HOLD = 15000

# ',$rows' on top of an @() array makes the CALLER see a single element that is itself the array, so
# every .Count below reads 1. Return the array plainly and let the call site wrap it.
function Pair-Rows([int]$caller, [int]$target, [int]$skip) {
    $rows = @(Etw-Err ('^\[EtwTi\] REMOTE .*caller=' + $caller + ' target=' + $target) 100000)
    if ($skip -gt 0) { $rows = @($rows | Select-Object -Skip $skip) }
    return $rows
}
function Clear-Stamp([int]$p, [string]$label) {
    Set-PidEdit ([string]$p) | Out-Null
    Invoke-Button 'PPL off' | Out-Null
    Wait-Log $label 15 | Out-Null
}
function Killable([int]$p) {
    $q = Get-Process -Id $p -ErrorAction SilentlyContinue
    if (-not $q) { return 'gone' }
    try { $q.Kill(); $q.WaitForExit(4000) | Out-Null; return 'killed' } catch { return 'REFUSED: ' + $_.Exception.Message.Split("`n")[0] }
}

# --- preflight: prove the deployed driver has ComsCmdClearPpl before the trace stamps anything that
# matters. Worst case here is one unkillable test\game.exe dummy; the GUI only gets stamped below.
# The kill must come from a NON-parent: PspProcessOpen clears PROCESS_TERMINATE from the restricted
# set when the caller is the target's parent, so a Start-Process child is killable even when stamped.
function Start-DetachedDummy {
    $before = @(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    [void](Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', 'start', '""', ('"' + $GAME + '"')) -WindowStyle Hidden)
    Start-Sleep -Seconds 4
    $now = @(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $fresh = @($now | Where-Object { $_ -notin $before })
    if (-not $fresh.Count) { return 0 }
    return [int]$fresh[0]
}
$pfId = Start-DetachedDummy
if ($pfId -le 0) { W 'ABORT preflight: no detached game.exe appeared'; exit 5 }
W ('preflight dummy=' + $pfId + ' (parent is cmd, not this shell)')
Start-Sleep -Seconds 2
Set-PidEdit ([string]$pfId) | Out-Null
Invoke-Button 'PPL' | Out-Null
$w = Wait-Log 'pair-pf-stamp' 20
$stampRows = @($w | Where-Object { $_ -match ('\[PPL\] set PID ' + $pfId) }).Count
W ('preflight stamp rows=' + $stampRows)
if (-not (Get-Process -Id $pfId -ErrorAction SilentlyContinue)) {
    W ('ABORT: the dummy ' + $pfId + ' died around the PPL stamp. Nothing can be measured - a target has to ' +
       'stay alive for its remote rows to mean anything. Check whether the stamp path terminates the target ' +
       '(Light PPL turns on strict CFG; test\game.exe is built without /guard:cf).')
    exit 7
}
$whileStamped = Killable $pfId
W ('preflight while stamped: ' + $whileStamped + '  (killed here would mean the stamp is not enforcing)')
Clear-Stamp ([int]$pfId) 'pair-pf-clear'
Start-Sleep -Seconds 1
$pfKill = Killable $pfId
W ('preflight after clear: ' + $pfKill)
if ($pfKill -eq 'gone') {
    W 'ABORT: the stamped dummy exited on its own before the kill probe - the stamp path is killing the target, not shielding it.'
    exit 7
}
if ($pfKill -ne 'killed') {
    W ('ABORT: the deployed driver cannot lift a stamp (no cmd 19), probe said: ' + $pfKill + '. Run deploy_peregrine_20261228.ps1 first - this leg would leave an unkillable GUI.')
    exit 5
}
if ($whileStamped -eq 'killed') { W 'ABORT: a stamped process was killable by a non-parent - the stamp is not in force, nothing here can be trusted.'; exit 5 }
W 'preflight OK - cmd 19 works, stamps are reversible'

# --- start the trace (this also stamps the GUI itself, which is what the TI provider wants)
Invoke-Button 'ETW-TI' | Out-Null
$s = Wait-Log 'pair-start' 25
if (-not @($s | Where-Object { $_ -match 'ETW-TI started' }).Count) { W 'ABORT trace did not start'; exit 6 }

function Run-Leg([string]$tag, [bool]$stampTarget, [bool]$stampTool) {
    $gm = Start-Tool $GAME '' ($tag + '-game')
    Start-Sleep -Seconds 6
    $dpid = 0
    foreach ($l in @(Out-Text ($tag + '-game'))) { if ($l -match '\[GAME\] PID = (\d+)') { $dpid = [int]$Matches[1] } }
    if ($dpid -le 0) { $dpid = $gm.Id }
    $dtid = 0
    try { $dtid = [int](@((Get-Process -Id $dpid -ErrorAction SilentlyContinue).Threads)[0].Id) } catch {}
    W ($tag + ' dummy pid=' + $dpid + ' tid=' + $dtid + ' stampTarget=' + $stampTarget + ' stampTool=' + $stampTool)
    if ($stampTarget) {
        Set-PidEdit ([string]$dpid) | Out-Null
        Invoke-Button 'PPL' | Out-Null
        Wait-Log ($tag + '-stampT') 20 | Out-Null
        W ($tag + ' target alive after stamp=' + [bool](Get-Process -Id $dpid -ErrorAction SilentlyContinue))
    }
    $tl = Start-Tool $PAIR ("$dpid $HOLD $dtid") ($tag + '-tool')
    if ($stampTool) {
        Start-Sleep -Milliseconds 500
        Set-PidEdit ([string]$tl.Id) | Out-Null
        Invoke-Button 'PPL' | Out-Null
        Wait-Log ($tag + '-stampC') 20 | Out-Null
        W ($tag + ' caller alive after stamp=' + [bool](Get-Process -Id $tl.Id -ErrorAction SilentlyContinue))
    }
    $mark = @(Pair-Rows $tl.Id $dpid 0).Count
    # WaitForExit(ms) on a Start-Process -PassThru object with redirected stdout returns false at once
    # here (measured 08:47:31-08:47:45: all three legs raced ahead while their tool was still holding),
    # which made every leg read as a timeout and the tool output as empty. Poll instead.
    $gone = $false
    $deadline = (Get-Date).AddSeconds([int](($HOLD / 1000) + 45))
    while ((Get-Date) -lt $deadline) {
        try { if ($tl.HasExited) { $gone = $true; break } } catch { $gone = $true; break }
        Start-Sleep -Milliseconds 500
    }
    # The TI record reaches stderr a beat after the tool's own 'done' line, so one fixed sleep loses
    # rows (measured 09:05:42: the C leg's ALLOCVM_REMOTE/SETTHREADCONTEXT_REMOTE landed after the read
    # and the leg reported 0 for ops that ran). Poll until the pair's row count stops growing.
    $rows = @(Pair-Rows $tl.Id $dpid $mark)
    $t1 = Get-Date
    while (((Get-Date) - $t1).TotalSeconds -lt 15) {
        Start-Sleep -Seconds 1
        $r = @(Pair-Rows $tl.Id $dpid $mark)
        if ($r.Count -gt 0 -and $r.Count -eq $rows.Count) { break }
        $rows = $r
    }
    $tout = @(Out-Text ($tag + '-tool'))
    $okOpens = @($tout | Where-Object { $_ -match 'open .*-> OK' }).Count
    $allocOk = @($tout | Where-Object { $_ -match 'VirtualAllocEx RWX -> OK' }).Count
    $ctxOk = @($tout | Where-Object { $_ -match 'SetThreadContext -> OK' }).Count
    W ($tag + ' toolExited=' + $gone + ' opensOK=' + $okOpens + ' allocOK=' + $allocOk + ' setctxOK=' + $ctxOk + ' TI_PAIR_ROWS=' + $rows.Count + ' matcher caller=' + $tl.Id + ' target=' + $dpid + ' skip=' + $mark)
    foreach ($l in $tout) { W ('  T| ' + $l) }
    foreach ($l in $rows) { W ('  MINE| ' + $l) }
    return @{ dpid = $dpid; tl = $tl; gm = $gm; rows = $rows.Count; opens = $okOpens }
}

$P = Run-Leg 'pair-P' $true  $true
$E = Run-Leg 'pair-E' $true  $false
$C = Run-Leg 'pair-C' $false $false

# --- stop the trace; the stop path clears the GUI's own stamp through cmd 19
Invoke-Button 'ETW stop' | Out-Null
$st = Wait-Log 'pair-stop' 25
foreach ($l in @($st | Where-Object { $_ -match 'ETW-TI' })) { W ('  STOP| ' + $l) }
foreach ($l in @(Etw-Err 'ProcessTrace returned' 3)) { W ('  ERR| ' + $l) }
foreach ($l in @(Etw-Err '^\[EtwTi\] key ' 40)) { W ('  HIST| ' + $l) }

# --- release every stamp, then take the processes down
foreach ($leg in @($P, $E, $C)) {
    if ($leg.dpid -gt 0) { Clear-Stamp ([int]$leg.dpid) ('pair-clear-' + $leg.dpid) }
}
foreach ($leg in @($P, $E, $C)) {
    W ([string]$leg.dpid + ' dummy -> ' + (Killable $leg.dpid))
    try { if (-not $leg.tl.HasExited) { $leg.tl.Kill(); W ('tool ' + $leg.tl.Id + ' killed') } } catch { W ('tool stuck ' + $leg.tl.Id) }
}
# The tracked-pid sweep above only knows the dummies whose pid it parsed. Any game.exe still alive is
# one of ours (the real client is client.exe) and may still carry a stamp, so clear and take it down
# regardless — an orphan stamped process is the one failure mode that ends in a reboot.
foreach ($q in @(Get-Process game -ErrorAction SilentlyContinue)) {
    Clear-Stamp ([int]$q.Id) ('pair-sweep-' + $q.Id)
    W ('sweep ' + $q.Id + ' -> ' + (Killable $q.Id))
}
$left = @(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
W ('game.exe left after cleanup: ' + (@($left) -join ','))

W ('VERDICT P pair rows=' + $P.rows + ' opens=' + $P.opens + ' | E target-only rows=' + $E.rows + ' opens=' + $E.opens + ' | C plain rows=' + $C.rows + ' opens=' + $C.opens)
# rows>0 alone proves nothing about the question. Item 8 asks whether the STAMP buys the TI lane
# something, so the pair leg has to be compared against the identical operations on an unstamped
# target (C). Measured 09:06: P rows=2 opens=10, C rows=2 opens=10, E rows=0 opens=2.
if ($P.opens -eq 0) {
    W 'ANSWER: the pair never opened - the Antimalware pairing table read from ntoskrnl does not survive the real access check; item 8 stays closed.'
} elseif ($P.rows -eq 0) {
    W ('ANSWER: no. The pair opened ' + $P.opens + ' of 10 and ran its ops, yet emitted zero TI records where the same ops against an unstamped target emitted ' + $C.rows + ' - protection suppresses the lane instead of feeding it.')
} elseif ($P.rows -eq $C.rows -and $P.opens -eq $C.opens) {
    W ('ANSWER: no. A reachable PPL-stamped target emits exactly what an unstamped one does (P rows=' + $P.rows + ' opens=' + $P.opens + ' == C rows=' + $C.rows + ' opens=' + $C.opens + '). The stamp is invisible to the TI lane; what decides whether records exist at all is reachability, which the ObCallback handle strip already owns (E: ' + $E.opens + ' of 10 opens, 0 rows).')
    W 'NOTE: the pair leg also shows the cost - a PPL caller keeps 10/10 opens on a stamped target, so the stamp does not stop a cheat that can reach PPL, it only fails to hide it.'
} else {
    W ('ANSWER: yes, partially - the stamped pair emitted ' + $P.rows + ' rows against ' + $C.rows + ' for the same ops unstamped, so protection changes the record set.')
}
W 'pair leg done'
