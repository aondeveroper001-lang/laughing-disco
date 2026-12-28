# Does Peregrine's handle strip actually bite a PPL caller?
#
# v1 of this probe (09:28) came back with 0 [Handle Access] rows in every pass, including the plain-caller
# control, and the reason is in the driver: obCallback.c step 3 scopes enforcement to
# StateIsPidProtected(targetPid) - membership of the PROTECTED pid set (cmd 1 / the GUI's Add button).
# A PsSetProcessProtectionLevel-style stamp (cmd 4 / the PPL button) is not that set. So every pass below
# adds the target to the protected set; the PPL stamp is a separate variable, which is what makes the
# matrix readable:
#
#   strip-CN  protected set, no PPL, plain caller    -> control. Must show [Handle Access] rows with
#                                                       [enforced: ...]. Proven shape at 08:45:55.
#   strip-PN  protected set, no PPL, PPL caller      -> the decisive pass. With the target unstamped the
#                                                       kernel PPL gate cannot deny anything, so every
#                                                       right the caller keeps was granted over our strip.
#   strip-PP  protected set, PPL target, PPL caller  -> the production shape (game protected + stamped).
#
# Leg P of the item-8 run (09:06) measured 10/10 opens for a PPL caller but never put the target in the
# protected set, so that number was the kernel pairing table with our strip out of the picture entirely -
# not evidence about the strip. This script is what should have been measured then.
#
# Log: local_setup/ppl_strip_probe_log.txt. Elevated, self-relaunching, UIA plumbing as in
# gui_etw_pair_leg.ps1. The cmd 19 preflight is copied on purpose: an unreleasable stamp means a reboot.
param([string]$ErrLog = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup\gui_stderr.txt', [string]$GuiPid)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
try {
    $script:mtx = New-Object System.Threading.Mutex($false, 'Local\PeregrineStripProbe')
    if (-not $script:mtx.WaitOne(0)) { Write-Host 'another ppl_strip_probe instance holds the mutex - exiting'; exit 9 }
} catch { Write-Host ('mutex guard unavailable, continuing: ' + $_.Exception.Message) }
$log = Join-Path $PSScriptRoot 'ppl_strip_probe_log.txt'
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
    W 'not elevated - relaunching elevated'
    $fwd = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-ErrLog', $ErrLog)
    if ($GuiPid) { $fwd += @('-GuiPid', $GuiPid) }
    try { if ($script:mtx) { [void]$script:mtx.ReleaseMutex() } } catch {}
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $fwd | Out-Null
    exit 0
}

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type @"
using System; using System.Runtime.InteropServices; using System.Text;
public static class GwPc3 {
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
$PAIR = Join-Path $TEST 'cheat_etwti_pair.exe'
$OUTDIR = Join-Path $env:TEMP 'peregrine_gui_check'
New-Item -ItemType Directory -Force -Path $OUTDIR | Out-Null
if (-not (Test-Path $PAIR)) { W ('FATAL missing ' + $PAIR + ' - run test\_build_ti_tools.bat'); exit 4 }
$HOLD = 12000

if (-not $GuiPid) {
    $o = @(Get-Content $ErrLog -ErrorAction SilentlyContinue | Where-Object { $_ -match 'Running elevated, PID=(\d+)' } | Select-Object -Last 1)
    if ($o.Count -and $o[0] -match 'PID=(\d+)') { $GuiPid = $Matches[1] }
}
$proc = Get-Process -Id ([int]$GuiPid) -ErrorAction SilentlyContinue
if (-not $proc -or $proc.ProcessName -ne 'peregrine-tauri') { W ('FATAL gui pid unusable: [' + $GuiPid + ']'); exit 1 }
$script:guiPid = $proc.Id
$hw = [GwPc3]::Pick([uint32]$script:guiPid)
if ($hw -eq [IntPtr]::Zero) { W ('FATAL no window for ' + $script:guiPid); exit 2 }
$script:win = $AE::FromHandle($hw)
W ('start ' + (Get-Date -Format 'HH:mm:ss') + ' gui=' + $script:guiPid + ' hold=' + $HOLD)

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
        return ($rb -eq $v)
    } catch { W ('SET-EDIT-FAIL: ' + $_.Exception.Message); return $false }
}
function Get-TextNames {
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($t in @($script:win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Text))))) {
        try { $out.Add(([string]$t.Current.Name -replace "`r?`n", ' ')) } catch { $out.Add('') }
    }
    return ,$out
}
# One tree walk -> every rendered log row ("HH:MM:SS <text>"). The row text and its timestamp are separate
# text nodes, and the walk has to happen AFTER the GUI has appended the row: the 09:28 run stamped and
# scanned in the same breath and so logged 0 rows for actions that demonstrably worked.
function Read-Rows {
    $names = Get-TextNames
    $out = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $names.Count; $i++) {
        if ($names[$i] -match '^\d{1,2}:\d{2}:\d{2}$' -and ($i + 1) -lt $names.Count) {
            $out.Add(($names[$i] + ' ' + $names[$i + 1].Trim()))
        }
    }
    return ,$out
}
# Waits for a row matching $re to appear and consumes rows seen so far, so a later call cannot re-match
# an older row with the same pid in it (pids get reused by the OS).
$script:seen = @{}
function Wait-Match([string]$re, [int]$sec, [string]$label) {
    $t0 = Get-Date
    $hit = @()
    while ((Get-Date) -lt $t0.AddSeconds($sec)) {
        $rows = Read-Rows
        foreach ($r in $rows) { $script:seen[$r] = 1 }
        $hit = @($rows | Where-Object { $_ -match $re })
        if ($hit.Count) { break }
        Start-Sleep -Milliseconds 600
    }
    W ($label + ' matched=' + $hit.Count + ' after ' + [int]((Get-Date) - $t0).TotalSeconds + 's' +
       $(if ($hit.Count) { ' :: ' + $hit[-1] } else { ' :: NOTHING (rows in panel=' + @(Read-Rows).Count + ')' }))
    return ,$hit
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
    $h = @{ FilePath = $exe; WorkingDirectory = (Split-Path $exe); WindowStyle = 'Hidden'; PassThru = $true;
           RedirectStandardOutput = $outf; RedirectStandardError = ($outf + '.err') }
    if ($argline -ne '') { $h.ArgumentList = $argline }
    $p = Start-Process @h
    $script:tools += $p
    W ('TOOL ' + [IO.Path]::GetFileName($exe) + ' pid=' + $p.Id + " args='" + $argline + "' tag=" + $tag)
    return $p
}
function Start-DetachedTool([string]$exe, [string]$argline, [string]$tag) {
    # Must be a NON-parent launch: PspProcessOpen lets the parent terminate its own stamped child, so a
    # Start-Process tool would read killable (and get killed by the caller guard) even with PPL in force.
    $outf = Join-Path $OUTDIR ($tag + '.txt')
    if (Test-Path $outf) { Remove-Item $outf -Force }
    $name = [IO.Path]::GetFileNameWithoutExtension($exe)
    $before = @(Get-Process $name -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $inner = '@echo off' + "`r`n" + '"' + $exe + '" ' + $argline + ' > "' + $outf + '" 2>&1' + "`r`n"
    $bat = Join-Path $OUTDIR ($tag + '.bat')
    Set-Content -Path $bat -Value $inner -Encoding ASCII -Force
    [void](Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', 'start', '""', '/min', $bat) -WindowStyle Hidden)
    $found = 0
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt 20) {
        $now = @(Get-Process $name -ErrorAction SilentlyContinue | ForEach-Object { $_.Id } | Where-Object { $before -notcontains $_ })
        if ($now.Count) { $found = [int]$now[0]; break }
        Start-Sleep -Milliseconds 300
    }
    if ($found -le 0) { W ('TOOL(detached) ' + $name + ' DID NOT APPEAR args=' + $argline); return $null }
    $p = Get-Process -Id $found -ErrorAction SilentlyContinue
    $script:tools += $p
    W ('TOOL(detached) ' + $name + ' pid=' + $found + " args='" + $argline + "' tag=" + $tag)
    return $p
}
function Protect([int]$p) {
    Set-PidEdit ([string]$p) | Out-Null
    Invoke-Button 'Add' | Out-Null
    return @(Wait-Match ('added PID ' + $p + '(?!\d)') 20 'protect-' + $p).Count
}
function Unprotect([int]$p) {
    Set-PidEdit ([string]$p) | Out-Null
    Invoke-Button 'Remove' | Out-Null
    return @(Wait-Match ('removed PID ' + $p + '(?!\d)') 20 'unprotect-' + $p).Count
}
function Stamp([int]$p, [string]$label) {
    Set-PidEdit ([string]$p) | Out-Null
    Invoke-Button 'PPL' | Out-Null
    return @(Wait-Match ('\[PPL\] set PID ' + $p + '(?!\d)') 25 $label).Count
}
function Clear-Stamp([int]$p, [string]$label) {
    Set-PidEdit ([string]$p) | Out-Null
    Invoke-Button 'PPL off' | Out-Null
    @(Wait-Match ('\[PPL\] cleared PID ' + $p + '(?!\d)') 25 $label).Count | Out-Null
}
function Killable([int]$p) {
    $q = Get-Process -Id $p -ErrorAction SilentlyContinue
    if (-not $q) { return 'gone' }
    try { $q.Kill(); $q.WaitForExit(4000) | Out-Null; return 'killed' } catch { return 'REFUSED: ' + $_.Exception.Message.Split("`n")[0] }
}
# Stamped from a NON-parent: PspProcessOpen clears PROCESS_TERMINATE from the restricted set when the
# caller is the target's parent, so a Start-Process child is killable even when stamped and that would
# fake every "the stamp is not in force" reading below.
function Start-DetachedDummy {
    $before = @(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    [void](Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', 'start', '""', ('"' + $GAME + '"')) -WindowStyle Hidden)
    Start-Sleep -Seconds 4
    $now = @(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $fresh = @($now | Where-Object { $_ -notin $before })
    if (-not $fresh.Count) { return 0 }
    return [int]$fresh[0]
}

# --- preflight: cmd 19 must lift a stamp, and a stamp must refuse a non-parent kill
$pfId = Start-DetachedDummy
if ($pfId -le 0) { W 'ABORT preflight: no detached game.exe appeared'; exit 5 }
Start-Sleep -Seconds 2
$pfRows = Stamp ([int]$pfId) 'pf-stamp'
if (-not (Get-Process -Id $pfId -ErrorAction SilentlyContinue)) {
    W ('ABORT: the dummy ' + $pfId + ' died around the PPL stamp - nothing can be measured.'); exit 7
}
$whileStamped = Killable $pfId
W ('preflight while stamped: ' + $whileStamped + ' (killed = the stamp is not enforcing) [stamp row seen=' + $pfRows + ']')
Clear-Stamp ([int]$pfId) 'pf-clear'
Start-Sleep -Seconds 1
$pfKill = Killable $pfId
W ('preflight after clear: ' + $pfKill)
if ($pfKill -ne 'killed' -and $pfKill -ne 'gone') {
    W ('ABORT: the deployed driver cannot lift a stamp (no cmd 19): ' + $pfKill + '. Run deploy_peregrine_20261228.ps1 first.'); exit 5
}
if ($whileStamped -eq 'killed') { W 'ABORT: a stamped process was killable by a non-parent - the stamp is not in force.'; exit 5 }
if ($pfRows -eq 0) { W 'ABORT: the UIA row sink cannot see [PPL] rows, so [Handle Access] rows would be unreadable too.'; exit 3 }
W 'preflight OK - cmd 19 works, stamps enforce, the UI row sink works'

function Ha-Rows([int]$caller, [int]$target) {
    $rows = Read-Rows
    $h = @($rows | Where-Object { $_ -match '\[Handle Access\]' -and $_ -match (' PID ' + $caller + '(?!\d)') -and $_ -match ('PID=' + $target + '(?!\d)') })
    $t = @($rows | Where-Object { $_ -match '\[Handle Access\]' -and $_ -match ('PID=' + $target + '(?!\d)') })
    return @{ pair = $h; targetAny = $t }
}

function Run-Pass([string]$tag, [bool]$protectTarget, [bool]$stampTarget, [bool]$stampTool) {
    $gm = Start-Tool $GAME '' ($tag + '-game')
    Start-Sleep -Seconds 6
    $dpid = 0
    foreach ($l in @(Out-Text ($tag + '-game'))) { if ($l -match '\[GAME\] PID = (\d+)') { $dpid = [int]$Matches[1] } }
    if ($dpid -le 0) { $dpid = $gm.Id }
    $dtid = 0
    try { $dtid = [int](@((Get-Process -Id $dpid -ErrorAction SilentlyContinue).Threads)[0].Id) } catch {}
    W ($tag + ' dummy=' + $dpid + ' tid=' + $dtid + ' protected=' + $protectTarget + ' pplTarget=' + $stampTarget + ' pplCaller=' + $stampTool)
    $prot = 0
    if ($protectTarget) { $prot = Protect ([int]$dpid) }
    if ($stampTarget) {
        $st = Stamp ([int]$dpid) ($tag + '-stampT')
        W ($tag + ' target alive after stamp=' + [bool](Get-Process -Id $dpid -ErrorAction SilentlyContinue))
    }
    $tl = Start-DetachedTool $PAIR ("$dpid $HOLD $dtid") ($tag + '-tool')
    if (-not $tl) { W ($tag + ' ABORT-LEG: the detached pair tool never appeared'); return @{ dpid = $dpid; tl = $gm; gm = $gm; rows = 0; enf = 0; enfAny = 0; opsBlocked = $false; opens = 0; refused = 0; tool = 0; stampTool = $false; stampTarget = $stampTarget; callerPpl = $false; protect = $protectTarget; anyTarget = 0 } }
    $callerPplVerified = $false
    if ($stampTool) {
        Start-Sleep -Milliseconds 800
        $sc = Stamp ([int]$tl.Id) ($tag + '-stampC')
        W ($tag + ' caller alive after stamp=' + [bool](Get-Process -Id $tl.Id -ErrorAction SilentlyContinue))
        # The caller is NOT in the PROTECTED set, so a refusal here cannot come from the ObCallback strip -
        # it can only come from the kernel PPL gate, which proves the stamp actually landed. A parent gets no
        # terminate loophole over a protected child, so a "killed" answer means the caller was never PPL and
        # this leg says nothing about protected callers.
        $cg = Killable ([int]$tl.Id)
        $callerPplVerified = ($cg -like 'REFUSED*')
        W ($tag + ' caller guard while stamped: ' + $cg + ' [stamp row seen=' + $sc + ']')
    }
    # Baseline: everything already in the panel naming this target, so the delta is this pass only.
    $base = @(Ha-Rows $tl.Id $dpid)
    $baseRows = $base.targetAny.Count
    $deadline = (Get-Date).AddSeconds([int](($HOLD / 1000) + 60))
    $gone = $false
    $rows = @()
    while ((Get-Date) -lt $deadline) {
        $rows = @(Ha-Rows $tl.Id $dpid).pair
        try { if ($tl.HasExited) { $gone = $true } } catch { $gone = $true }
        if ($gone -and $rows.Count -ge 1) { break }
        Start-Sleep -Milliseconds 800
    }
    Start-Sleep -Seconds 2
    $rows = @(Ha-Rows $tl.Id $dpid).pair
    $anyTarget = @(Ha-Rows $tl.Id $dpid).targetAny
    $tout = @(Out-Text ($tag + '-tool'))
    $okOpens = @($tout | Where-Object { $_ -match 'open .*-> OK' }).Count
    $refOpens = @($tout | Where-Object { $_ -match 'open .*-> err=' }).Count
    # A pre-op strip does NOT fail OpenProcess - it clears bits from the handle that comes back, so the
    # discriminating signal is the first call that needs a stripped right (VirtualAllocEx wants VM_OPERATION).
    $vmFail = @( $tout | Where-Object { $_ -match 'VirtualAllocEx RWX -> FAILED' } ).Count -gt 0
    $allocOk = @( $tout | Where-Object { $_ -match 'VirtualAllocEx RWX -> OK' } ).Count -gt 0
    $opsBlocked = ($vmFail -and -not $allocOk)
    $enf = @($rows | Where-Object { $_ -match 'enforced' }).Count
    $enfAny = @($anyTarget | Where-Object { $_ -match 'enforced' }).Count
    W ($tag + ' toolExited=' + $gone + ' protectedRow=' + $prot + ' openProcReturned=' + $okOpens + ' openProcErr=' + $refOpens +
       ' OPS_BLOCKED=' + $opsBlocked + ' (VirtualAllocEx ' + $(if ($opsBlocked) { 'denied' } elseif ($allocOk) { 'granted' } else { 'not-reached' }) + ')' +
       ' HA_PAIR_ROWS=' + $rows.Count + ' HA_enforced=' + $enf + ' HA_ANY_ON_TARGET=' + $anyTarget.Count + ' (baseline ' + $baseRows + ') HA_ANY_ENFORCED=' + $enfAny +
       ' matcher caller=' + $tl.Id + ' target=' + $dpid)
    foreach ($l in $tout) { W ('  T| ' + $l) }
    foreach ($l in @($anyTarget | Select-Object -First 24)) { W ('  HA| ' + $l) }
    return @{ dpid = $dpid; tl = $tl; gm = $gm; rows = $rows.Count; enf = $enf; enfAny = $enfAny; opsBlocked = $opsBlocked;
              opens = $okOpens; refused = $refOpens; tool = $tl.Id; stampTool = $stampTool; stampTarget = $stampTarget;
              callerPpl = $callerPplVerified; protect = $protectTarget; anyTarget = $anyTarget.Count }
}

# Clear any leftover protected set first: a stale entry from another run would put the strip in scope for
# rows this script did not cause.
Set-PidEdit '0' | Out-Null
Invoke-Button 'Clear' | Out-Null
Wait-Match 'cleared all PIDs' 20 'pre-clear' | Out-Null

$CN = Run-Pass 'strip-CN' $true $false $false
$PN = Run-Pass 'strip-PN' $true $false $true
$PP = Run-Pass 'strip-PP' $true $true  $true

# --- release everything, then take the processes down (an orphan stamp is a reboot)
foreach ($pass in @($CN, $PN, $PP)) {
    if ($pass.dpid -gt 0) { Unprotect ([int]$pass.dpid) | Out-Null }
    if ($pass.stampTarget) { Clear-Stamp ([int]$pass.dpid) ('clearT-' + $pass.dpid) }
    if ($pass.stampTool) { Clear-Stamp ([int]$pass.tool) ('clearC-' + $pass.tool) }
}
foreach ($pass in @($CN, $PN, $PP)) {
    W ([string]$pass.dpid + ' dummy -> ' + (Killable $pass.dpid))
    try { if (-not $pass.tl.HasExited) { if ($pass.stampTool) { Clear-Stamp ([int]$pass.tl.Id) 'clear-kill-path' }; $pass.tl.Kill(); W ('tool ' + $pass.tl.Id + ' killed') } } catch { W ('tool stuck ' + $pass.tl.Id) }
}
foreach ($q in @(Get-Process game -ErrorAction SilentlyContinue)) {
    Unprotect ([int]$q.Id) | Out-Null
    Clear-Stamp ([int]$q.Id) ('sweep-' + $q.Id)
    W ('sweep ' + $q.Id + ' -> ' + (Killable $q.Id))
}
Set-PidEdit '0' | Out-Null
Invoke-Button 'Clear' | Out-Null
Wait-Match 'cleared all PIDs' 20 'final-clear' | Out-Null
W ('game.exe left after cleanup: ' + (@(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }) -join ','))

$tot = 10
W ('VERDICT CN(control,plain) rows=' + $CN.rows + ' enforced=' + $CN.enf + ' openProcReturned=' + $CN.opens + '/' + $tot + ' opsBlocked=' + $CN.opsBlocked +
   ' | PN(PPL caller,target unstamped) rows=' + $PN.rows + ' enforced=' + $PN.enf + ' openProcReturned=' + $PN.opens + '/' + $tot + ' opsBlocked=' + $PN.opsBlocked + ' callerReallyPpl=' + $PN.callerPpl +
   ' | PP(PPL caller,PPL target) rows=' + $PP.rows + ' enforced=' + $PP.enf + ' openProcReturned=' + $PP.opens + '/' + $tot + ' opsBlocked=' + $PP.opsBlocked + ' callerReallyPpl=' + $PP.callerPpl)
if (-not $PN.callerPpl) {
    W 'ANSWER: inconclusive - the PPL caller was killable by this harness while stamped, so the stamp never landed on the tool process and that leg measured a plain caller. Nothing can be concluded about protected callers until the caller guard refuses.'
} elseif ($CN.rows -eq 0 -and $CN.anyTarget -eq 0) {
    W 'ANSWER: inconclusive - the plain-caller control produced no [Handle Access] rows even though the target is in the protected set, so the strip or the event lane is not running in the deployed driver. Check KdPrint for "ObRegisterCallbacks failed" and that the GUI still holds TRUSTED.'
} elseif ($PN.rows -eq 0 -and $PN.anyTarget -eq 0) {
    W ('ANSWER: (A) the pre-op callback never runs for a PPL caller. Control: ' + $CN.rows + ' rows, opsBlocked=' + $CN.opsBlocked + '. A verified-PPL caller produced 0 rows against an UNSTAMPED protected target and VirtualAllocEx ' + $(if ($PN.opsBlocked) { 'was denied anyway (kernel gate, not our strip)' } else { 'was granted' }) + ' - Peregrine neither sees nor limits a protected caller, so the callback cannot be the choke point there.')
} elseif (-not $PN.opsBlocked -and $CN.opsBlocked) {
    W ('ANSWER: (B) the callback runs for the verified-PPL caller (' + $PN.rows + ' rows, ' + $PN.enfAny + ' marked enforced) but the dangerous rights survived: ' + $PN.opens + ' of ' + $tot + ' OpenProcess calls returned AND VirtualAllocEx worked, while the plain control was stopped (' + $CN.opens + ' returned, VirtualAllocEx denied). The edited ACCESS_MASK is ignored on the protected-caller open path - detection holds, enforcement does not, and the fix belongs in the stamp class / kernel pairing table, not in the strip.')
} elseif ($PN.opsBlocked) {
    W ('ANSWER: (C) the strip bites a PPL caller: the verified-PPL caller got ' + $PN.opens + ' of ' + $tot + ' handles back exactly like the plain control (' + $CN.opens + '), yet VirtualAllocEx was denied in both - the callback edited the mask and the OS honored it. Leg P 10/10 was OpenProcess succeeding (which the strip never blocks) against a target that was never added to the PROTECTED pid set.')
} else {
    W ('ANSWER: (D) neither leg reached a dangerous op - CN opsBlocked=' + $CN.opsBlocked + ' PN opsBlocked=' + $PN.opsBlocked + ' with ' + $PN.rows + ' rows; the tool output has no VirtualAllocEx line, so the comparison is unreadable. Check the pair tool ran its probe stage (T| lines above).')
}
