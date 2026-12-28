# lsass-only caller exemption bench (obCallback.c / ObCallerIsExempt)
#
# The deployed driver exempts the whole service SID class from the handle strip:
# ObCallerIsService() returns TRUE for any caller whose primary-token user SID is
# LocalSystem / LocalService / NetworkService, so a cheat that runs as a service, or is hosted
# by svchost, keeps VM_WRITE / CREATE_THREAD / SUSPEND_RESUME over every PROTECTED pid. The
# change under test anchors lsass once at registration and exempts only that PEPROCESS.
#
# Legs - the target is ALWAYS in the PROTECTED set, because obCallback.c step 3 scopes
# enforcement to StateIsPidProtected(targetPid), so a pass against an unlisted target says
# nothing about the strip (that was the item-8 leg-P mistake):
#
#   bm-plain  detached Administrator caller  -> must stay stripped: [enforced: ...] rows plus
#                                               VirtualAllocEx denied. Regression guard.
#   bm-sys    detached LocalSystem SERVICE   -> the differential. Old driver: exempt, so the
#                                               pair rows carry NO [enforced] note and
#                                               VirtualAllocEx is granted. New driver: stripped
#                                               like any other caller.
#   bm-tls    lsass opens a PROTECTED caller -> must stay EXEMPT (no [enforced] note) and the
#                                               request must still succeed. Meaningful only
#                                               after the new .sys is deployed; -SkipTls for the
#                                               pre-deploy run.
#
# Row semantics: an exempt open renders WITHOUT the [enforced: granted ...] note (enforceNote in
# app/src/lib/pages/+page.svelte fires only when effective != desired). A pre-op strip never
# makes OpenProcess fail - it clears bits on the handle that comes back - so opsBlocked
# (VirtualAllocEx denied) is the metric, not the open count.
#
# A parent may always TERMINATE its own stamped child (PspProcessOpen clears bit 0 when
# PspIsParentProcess), which is why every caller here is launched detached: through
# cmd /c start, or through the SCM for the service leg.
#
# Log: local_setup/ob_exempt_bench_log.txt. Elevated, self-relaunching, UIA plumbing as in
# ppl_strip_probe.ps1. The cmd 19 preflight is kept on purpose: an unreleasable stamp means a reboot.
param([string]$ErrLog = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup\gui_stderr.txt', [string]$GuiPid, [switch]$SkipTls, [switch]$SkipColl, [switch]$CollOnly, [switch]$TrustOnly, [switch]$Hij, [switch]$HijSwap, [switch]$Lsa)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
try {
    $script:mtx = New-Object System.Threading.Mutex($false, 'Local\PeregrineObExemptBench')
    if (-not $script:mtx.WaitOne(0)) { Write-Host 'another ob_exempt_bench instance holds the mutex - exiting'; exit 9 }
} catch { Write-Host ('mutex guard unavailable, continuing: ' + $_.Exception.Message) }
$log = Join-Path $PSScriptRoot 'ob_exempt_bench_log.txt'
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
    if ($SkipTls) { $fwd += '-SkipTls' }
    if ($SkipColl) { $fwd += '-SkipColl' }
    if ($CollOnly) { $fwd += '-CollOnly' }
    if ($TrustOnly) { $fwd += '-TrustOnly' }
    if ($Hij) { $fwd += '-Hij' }
    if ($HijSwap) { $fwd += '-HijSwap' }
    if ($Lsa) { $fwd += '-Lsa' }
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
$COLL = Join-Path $TEST 'cheat_sys_collateral.exe'
$HIJEXE = Join-Path $TEST 'cheat_trust_hijack.exe'
$LSAEXE = Join-Path $TEST 'cheat_lsass_open.exe'
$OUTDIR = Join-Path $env:TEMP 'peregrine_gui_check'
New-Item -ItemType Directory -Force -Path $OUTDIR | Out-Null
if (-not (Test-Path $PAIR)) { W ('FATAL missing ' + $PAIR + ' - run test\_build_ti_tools.bat'); exit 4 }
if (-not $SkipColl -and -not (Test-Path $COLL)) { W ('FATAL missing ' + $COLL + ' - run test\_build_ti_tools.bat'); exit 4 }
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
W ('start ' + (Get-Date -Format 'HH:mm:ss') + ' gui=' + $script:guiPid + ' hold=' + $HOLD + $(if ($SkipTls) { ' skipTls' } else { '' }))

# Which build is loaded decides what every number below means, so record both images up front. Size and hash
# alone cannot answer it: the deploy signs a staged copy, so the installed image is ~1.4 KB larger than the raw
# build output with a different hash. The narrowed build's "lsass.exe" literals are the discriminator.
$SYSINST = 'C:\Peregrine\PeregrineKernelComponent.sys'
$SYSBUILD = Join-Path $REPO 'src\PeregrineKernelComponent\x64\Release\PeregrineKernelComponent.sys'
function LsassHits([string]$f) {
    return @(([regex]::Matches([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($f)), 'lsass'))).Count
}
foreach ($s in @(@('installed', $SYSINST), @('built', $SYSBUILD))) {
    if (Test-Path $s[1]) {
        $fi = Get-Item $s[1]
        $hh = (Get-FileHash $s[1] -Algorithm SHA256).Hash.Substring(0, 12)
        W ('DRIVER ' + $s[0] + ' ' + $fi.Length + 'B ' + $hh + ' lsassStr=' + (LsassHits $s[1]) +
            ' mtime=' + $fi.LastWriteTime.ToString('MM-dd HH:mm:ss'))
    } else {
        W ('DRIVER ' + $s[0] + ' MISSING: ' + $s[1])
    }
}
W 'NOTE the LOADED image is the one installed when the service started. lsassStr=0 means the whole-SID-class exemption build; lsassStr>=1 means the per-lsass anchor build. installed != built in size/hash is only the deploy signature.'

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
    # WebView2 sometimes hands the whole log panel over as ONE Text node, so a single element can carry
    # many rows. Without a split, a substring match lands on the wrong row: the 10:36 run read
    # "lsass_rows=1 lsass_enforced=1" from the [ObExempt] lsass line sitting in the same blob.
    $many = '(?=\d{1,2}:\d{2}:\d{2}\s)'
    $done = @{}
    for ($i = 0; $i -lt $names.Count; $i++) {
        $t = ([string]$names[$i]).Trim()
        if ($t -match '^\d{1,2}:\d{2}:\d{2}$' -and ($i + 1) -lt $names.Count) {
            $t = $t + ' ' + ([string]$names[$i + 1]).Trim()
        }
        if ($t -notmatch '^\d{1,2}:\d{2}:\d{2}\s') { continue }
        foreach ($p in @([regex]::Split($t, $many))) {
            $p = ([string]$p).Trim()
            # A blob node and its timestamp node describe the same rows, so emit each once.
            if ($p -match '^\d{1,2}:\d{2}:\d{2}\s' -and -not $done.ContainsKey($p)) {
                $done[$p] = 1
                $out.Add($p)
            }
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
       $(if ($hit.Count) { ' :: ' + $hit[-1] } else { ' :: NOTHING (rows in panel=' + $rows.Count + ')' }))
    return ,$hit
}
# The panel keeps rows from earlier legs, and Wait-Match happily matches a stale row that carries the same
# text (two runs of the Modules lane both end with "Done. 4 modules checked"). Snapshot before the click and
# only accept rows that were not there, so a leg can never read another leg's answer.
function Snapshot-Rows {
    $s = @{}
    foreach ($r in (Read-Rows)) { $s[$r] = 1 }
    return $s
}
function Wait-NewMatch([string]$re, [int]$sec, [string]$label, $before) {
    if ($before -isnot [hashtable]) { $before = @{} }
    $t0 = Get-Date
    $hit = @()
    while ((Get-Date) -lt $t0.AddSeconds($sec)) {
        $rows = @(Read-Rows | Where-Object { $_ -match $re -and -not $before.ContainsKey($_) })
        if ($rows.Count) { $hit = $rows; break }
        Start-Sleep -Milliseconds 600
    }
    W ($label + ' new_matched=' + $hit.Count + ' after ' + [int]((Get-Date) - $t0).TotalSeconds + 's' +
       $(if ($hit.Count) { ' :: ' + [string]$hit[-1] } else { ' :: NOTHING' }))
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

# The driver states its own exempt rule at registration. Echo it so every leg below is read against the
# rule that was actually in force, and so a lsass row can be tied to the pid the anchor named.
$axRow = @((Read-Rows) | Where-Object { $_ -match '\[ObExempt\]' } | Select-Object -Last 1)
if ($axRow.Count) {
    W ('DRIVER exempt row: ' + [string]$axRow[0])
} else {
    W 'DRIVER exempt row: NOT-IN-PANEL - either the loaded image predates the report build or the row aged out'
}

function Ha-Rows([int]$caller, [int]$target) {
    $rows = Read-Rows
    # The caller renders as "(PID 9416)" in every [Handle Access] row the panel actually shows (measured
    # 17:34:59 rows), so a bare " PID <n>" predicate matched nothing and the late drain reported 0 rows
    # for an event that was on screen. Accept either the parenthesised or the spaced shape.
    $cp = '(?:\(| )PID ' + $caller + '(?!\d)'
    $h = @($rows | Where-Object { $_ -match '\[Handle Access\]' -and $_ -match $cp -and $_ -match ('PID=' + $target + '(?!\d)') })
    $t = @($rows | Where-Object { $_ -match '\[Handle Access\]' -and $_ -match ('PID=' + $target + '(?!\d)') })
    return @{ pair = $h; targetAny = $t }
}


# --- a LocalSystem caller without touching the exemption code ------------------
# The SCM starts the service as S-1-5-18, which is exactly the SID class the old
# ObCallerIsService() matched. Nothing here is named lsass, so the narrowed exemption
# must refuse it and the old one must accept it - that is the whole differential.
$script:svcName = 'PeregrineObBench'
function Start-SystemTool([string]$exe, [string]$argline, [string]$tag) {
    $outf = Join-Path $OUTDIR ($tag + '.txt')
    if (Test-Path $outf) { Remove-Item $outf -Force }
    $name = [IO.Path]::GetFileNameWithoutExtension($exe)
    $before = @(Get-Process $name -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $bat = Join-Path $OUTDIR ($tag + '_svc.bat')
    # No redirection here: in a service-started cmd the child's stdout disappears (probe at 10:09 - only the
    # builtin echo line survived), so the tool writes its own file through argv[4].
    $body = '@echo off' + "`r`n" + '"' + $exe + '" ' + $argline + ' "' + $outf + '"' + "`r`n"
    Set-Content -Path $bat -Value $body -Encoding ASCII -Force
    [void] @(sc.exe delete $script:svcName 2>&1)
    $bin = 'cmd.exe /c "' + $bat + '"'
    $c = @(sc.exe create $script:svcName binPath= $bin start= demand type= own obj= LocalSystem 2>&1)
    W ('SC create: ' + ($c -join ' | '))
    if (-not ($c -match 'SUCCESS')) { W 'SC-CREATE-FAILED - the system leg is void'; return $null }
    # sc start is fired in its own process on purpose: a service that never reports RUNNING makes
    # sc.exe block ~30 s (error 1053) and the tool would be gone before the pid diff ran.
    [void](Start-Process -FilePath 'sc.exe' -ArgumentList @('start', $script:svcName) -WindowStyle Hidden -PassThru)
    W ('SC start dispatched for ' + $script:svcName)
    $found = 0
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt 40) {
        $now = @(Get-Process $name -ErrorAction SilentlyContinue | ForEach-Object { $_.Id } | Where-Object { $before -notcontains $_ })
        if ($now.Count) { $found = [int]$now[0]; break }
        Start-Sleep -Milliseconds 300
    }
    [void] @(sc.exe delete $script:svcName 2>&1)
    if ($found -le 0) { W ('SYSTEM tool DID NOT APPEAR args=' + $argline); return $null }
    $p = Get-Process -Id $found -ErrorAction SilentlyContinue
    $script:tools += $p
    W ('TOOL(system-service) ' + $name + ' pid=' + [string]$found + " args='" + $argline + "' tag=" + $tag)
    # Out-of-band LocalSystem proof, because the caller is the whole measurement: a leftover process from an
    # earlier leg with a recycled pid would otherwise pass as "the service caller".
    $ci = @(Get-CimInstance Win32_Process -Filter ('ProcessId=' + $found) -ErrorAction SilentlyContinue)
    if ($ci.Count) {
        $own = 'unknown'
        try { $o = $ci[0].GetOwner(); $own = ($o.Domain + '\' + $o.User) } catch {}
        $par = 'unknown'
        try {
            $pp = @(Get-CimInstance Win32_Process -Filter ('ProcessId=' + $ci[0].ParentProcessId) -ErrorAction SilentlyContinue)
            if ($pp.Count) { $par = ($pp[0].Name + ':' + [string]$pp[0].ProcessId) }
        } catch {}
        W ('SYSTEM caller identity session=' + $ci[0].SessionId + ' owner=' + $own + ' parent=' + $par +
           ' started=' + ([string]$ci[0].CreationDate))
    } else { W 'SYSTEM caller identity: no CIM row for the discovered pid' }
    return $p
}

function Run-Pass([string]$tag, [bool]$protectTarget, [bool]$stampTarget, [bool]$stampTool, [bool]$sysCaller) {
    $gm = Start-Tool $GAME '' ($tag + '-game')
    Start-Sleep -Seconds 6
    $dpid = 0
    foreach ($l in @(Out-Text ($tag + '-game'))) { if ($l -match '\[GAME\] PID = (\d+)') { $dpid = [int]$Matches[1] } }
    if ($dpid -le 0) { $dpid = $gm.Id }
    $dtid = 0
    try { $dtid = [int](@((Get-Process -Id $dpid -ErrorAction SilentlyContinue).Threads)[0].Id) } catch {}
    W ($tag + ' target=' + $dpid + ' tid=' + $dtid + ' protected=' + $protectTarget +
       ' pplTarget=' + $stampTarget + ' pplCaller=' + $stampTool + ' systemCaller=' + $sysCaller)
    $prot = 0
    if ($protectTarget) { $prot = Protect ([int]$dpid) }
    if ($stampTarget) {
        $st = Stamp ([int]$dpid) ($tag + '-stampT')
        W ($tag + ' target alive after stamp=' + [bool](Get-Process -Id $dpid -ErrorAction SilentlyContinue))
    }
    $args_ = "$dpid $HOLD $dtid"
    if ($sysCaller) { $tl = Start-SystemTool $PAIR $args_ ($tag + '-tool') }
    else { $tl = Start-DetachedTool $PAIR $args_ ($tag + '-tool') }
    if (-not $tl) {
        W ($tag + ' ABORT-LEG: no pair tool process')
        return @{ dpid = $dpid; tl = $gm; rows = 0; enf = 0; enfAny = 0; opsBlocked = $false; opens = 0;
                  refused = 0; tool = 0; callerPpl = $false; protect = $protectTarget; anyTarget = 0; sys = $sysCaller }
    }
    $callerPplVerified = $false
    if ($stampTool) {
        Start-Sleep -Milliseconds 800
        $sc = Stamp ([int]$tl.Id) ($tag + '-stampC')
        $cg = Killable ([int]$tl.Id)
        $callerPplVerified = ($cg -like 'REFUSED*')
        W ($tag + ' caller guard while stamped: ' + $cg + ' [stamp row seen=' + $sc + ']')
    }
    # Every Ha-Rows call site must be bare-assigned: @(hashtable).emptyArrayProperty reads back as $null and
    # @($null).Count is 1, so a zero-row caller reports as one row.
    $base = Ha-Rows $tl.Id $dpid
    $baseRows = @($base.targetAny).Count
    $deadline = (Get-Date).AddSeconds([int](($HOLD / 1000) + 60))
    $gone = $false
    $rows = @()
    while ((Get-Date) -lt $deadline) {
        $hb = Ha-Rows $tl.Id $dpid
        $rows = @($hb.pair)
        try { if ($tl.HasExited) { $gone = $true } } catch { $gone = $true }
        if ($gone -and $rows.Count -ge 1) { break }
        Start-Sleep -Milliseconds 800
    }
    Start-Sleep -Seconds 2
    $h = Ha-Rows $tl.Id $dpid
    $rows = @($h.pair)
    $anyTarget = @($h.targetAny)
    $tout = @(Out-Text ($tag + '-tool'))
    $okOpens = @($tout | Where-Object { $_ -match 'open .*-> OK' }).Count
    $refOpens = @($tout | Where-Object { $_ -match 'open .*-> err=' }).Count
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
    return @{ dpid = $dpid; tl = $tl; rows = $rows.Count; enf = $enf; enfAny = $enfAny; opsBlocked = $opsBlocked;
              opens = $okOpens; refused = $refOpens; tool = $tl.Id; callerPpl = $callerPplVerified;
              protect = $protectTarget; anyTarget = $anyTarget.Count; sys = $sysCaller }
}

# --- item 2: functional collateral of the narrowed exemption ---------------------
# cheat_etwti_pair answers "does the open hand back a handle" (always yes - the pre-op callback clears the
# bits after the open). This leg asks what a LocalSystem service can still DO: query, enumerate modules,
# read memory, attach, suspend, terminate. Two passes, same caller class, the protected set is the only
# difference, so a capability that flips OK -> FAILED was lost to the strip and not to the toolchain.
function Coll-Leg([bool]$protectTarget, [string]$tag, [int]$pid0 = 0) {
    $dpid = 0
    if ($pid0 -gt 0) {
        # Trust-Leg hands in its own protected pid so the untrusted service caller and the TRUSTED GUI caller are
        # measured against the same target, not two dummies that merely look alike.
        $dpid = $pid0
    } else {
        $gm = Start-Tool $GAME '' ($tag + '-game')
        Start-Sleep -Seconds 6
        foreach ($l in @(Out-Text ($tag + '-game'))) { if ($l -match '\[GAME\] PID = (\d+)') { $dpid = [int]$Matches[1] } }
        if ($dpid -le 0) { $dpid = $gm.Id }
    }
    if ($dpid -le 0) { W ($tag + ' ABORT-LEG: no target pid'); return $null }
    $prot = 0
    if ($protectTarget) { $prot = Protect ([int]$dpid) }
    # 1500 ms pre-delay: the collateral tool finishes in well under a second, so with delay 0 the 300 ms pid
    # diff below loses the race and the leg aborts even though the run is perfect.
    $tl = Start-SystemTool $COLL ([string]$dpid + ' 1500 0') $tag
    $tout = @()
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt 45) {
        $tout = @(Out-Text $tag)
        if (@($tout | Where-Object { $_ -match '\[COLL\] done' }).Count) { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $tl -and -not $tout.Count) { W ($tag + ' ABORT-LEG: no collateral tool process and no output'); return $null }
    # The tool header carries the caller pid, which is all the row filter needs - the pid diff is a convenience,
    # not the measurement, so an aborted diff must not void a leg that produced its rows.
    $cpid = 0
    if ($tl) { $cpid = [int]$tl.Id }
    foreach ($l in $tout) { if ($l -match '^\[COLL\] self=(\d+)') { $cpid = [int]$Matches[1]; break } }
    if ($cpid -le 0) { W ($tag + ' ABORT-LEG: collateral caller pid unknown'); return $null }
    if (-not $tl) { W ($tag + ' NOTE pid diff missed the tool - caller pid ' + $cpid + ' taken from the tool header') }
    $map = @{}
    foreach ($l in $tout) {
        if ($l -match '^\[COLL\] (.+?) -> (OK|FAILED|OPENED_BUT[A-Z_]*|SKIPPED)') { $map[$Matches[1]] = $Matches[2] }
    }
    $h = Ha-Rows $cpid ([int]$dpid)
    $anyTarget = @($h.targetAny)
    $enfAny = @($anyTarget | Where-Object { $_ -match 'enforced' }).Count
    $ok = @($map.Values | Where-Object { $_ -eq 'OK' }).Count
    $bad = @($map.Values | Where-Object { $_ -ne 'OK' }).Count
    W ($tag + ' target=' + $dpid + ' protected=' + $protectTarget + ' protectedRow=' + $prot +
       ' ops_ok=' + $ok + ' ops_not_ok=' + $bad + ' HA_ON_TARGET=' + $anyTarget.Count + ' HA_ENFORCED=' + $enfAny)
    foreach ($k in @($map.Keys | Sort-Object)) { W ('  OP| ' + $k + ' = ' + $map[$k]) }
    foreach ($l in $tout) { W ('  C| ' + $l) }
    foreach ($l in @($anyTarget | Select-Object -First 20)) { W ('  HA| ' + $l) }
    if ($prot) { Unprotect ([int]$dpid) | Out-Null }
    return @{ pid = $dpid; map = $map; ok = $ok; bad = $bad; rows = $anyTarget.Count; enf = $enfAny;
              lines = $tout; prot = $prot }
}

# --- item 2b: is TRUSTED really the carve-out? -----------------------------------
# StateTrustPid (AppState.c:114) hands one slot to the first claimant, and ObPreOperation returns at step 6 for
# it, so the GUI should never show up as an enforced caller. Measure it through the GUI's own Modules lane on a
# PROTECTED target: no [Handle Access] row for the GUI pid AND a non-zero module count is the carve-out working.
# Enforced rows or "module check failed: ... err=5" means the scanner is blind on the process it defends.
function Trust-Leg {
    $tag = 'bm-trust'
    $gm = Start-Tool $GAME '' ($tag + '-game')
    Start-Sleep -Seconds 6
    $dpid = 0
    foreach ($l in @(Out-Text ($tag + '-game'))) { if ($l -match '\[GAME\] PID = (\d+)') { $dpid = [int]$Matches[1] } }
    if ($dpid -le 0) { $dpid = $gm.Id }
    if ($dpid -le 0) { W ($tag + ' ABORT-LEG: no target pid'); return $null }
    $prot = Protect ([int]$dpid)
    $un = Coll-Leg $false ($tag + '-untrusted') ([int]$dpid)
    Set-PidEdit ([string]$dpid) | Out-Null
    Invoke-Button 'Modules' | Out-Null
    # Up to 8 MB is hashed per module, so this waits for the closing line rather than a fixed sleep.
    # A snapshot diff is useless here: WebView2 hands the panel over as ONE Text node for a moment and
    # Read-Rows cannot split every shape (a timestamp glued to its text with no space stays merged), so
    # the merged row reads as "new" and every number scraped out of it is garbage - the 11:22 run printed
    # modules_checked=9608 off a pid that had 4 modules. Anchor on this leg's pid-scoped marker row instead
    # and count only the well-shaped rows AFTER it; poll so a transient blob resolves on the next read.
    $marker = 'Checking modules for PID ' + [string]$dpid + '(?!\d)'
    $close = 'Module Check\] Done\.|module check failed'
    # Bare assignment: Read-Rows returns a List and @() around it yields ONE opaque element whose .Count is
    # 1 and whose indexing hands the whole List back (the same defect that produced max_row_len=<40 ints>).
    $rows = Read-Rows
    $mi = -1
    $rowCount = 0
    $blob = $false
    $maxLen = 0
    $t0 = Get-Date
    while ((Get-Date) -lt $t0.AddSeconds(150)) {
        $rows = Read-Rows
        $idx = -1
        $n = 0
        foreach ($r in $rows) {
            $s = [string]$r
            if ($s -match $marker) { $idx = $n }
            $n++
        }
        $rowCount = $n
        # Only the rows this leg reads matter, so a stale merged row from an earlier leg cannot block it.
        $wide = $false
        $tail = @()
        $k = 0
        foreach ($r in $rows) {
            $s = [string]$r
            if ($idx -ge 0 -and $k -ge $idx) {
                if ($s.Length -gt 300) { $wide = $true }
                if ($k -gt $idx) { $tail += $s }
            }
            $k++
        }
        if ($idx -ge 0 -and -not $wide) {
            if (@($tail | Where-Object { $_ -match $close }).Count) { $mi = $idx; break }
        }
        elseif (@($rows | Where-Object { $_ -match $marker }).Count) { $blob = $true }
        Start-Sleep -Milliseconds 700
    }
    $after = @()
    $mine = @()
    if ($mi -ge 0) {
        $k = 0
        foreach ($r in $rows) {
            $s = [string]$r
            if ($s.Length -gt $maxLen) { $maxLen = $s.Length }
            if ($k -gt $mi) { $after += $s }
            elseif ($k -eq $mi) { $mine += $s }
            $k++
        }
        $mine = @($mine + @($after | Where-Object { $_ -match 'Module Check|module check failed' }))
    }
    $modRows = @($after | Where-Object { $_ -match 'matched=(true|false)' })
    $anyT = @($after | Where-Object { $_ -match '\[Handle Access\]' -and $_ -match ('PID=' + $dpid + '(?!\d)') })
    $guiRows = @($anyT | Where-Object { $_ -match (' PID ' + [string]$script:guiPid + '(?!\d)') })
    $guiEnf = @($guiRows | Where-Object { $_ -match 'enforced' }).Count
    $modCount = -1
    $fail = ''
    foreach ($l in $mine) {
        if ($l -match 'Done\. (\d+) modules checked') { $modCount = [int]$Matches[1] }
        if ($l -match 'module check failed') { $fail = $l }
    }
    W ($tag + ' target=' + $dpid + ' protectedRow=' + $prot + ' modules_checked=' + $modCount +
       ' module_rows=' + $modRows.Count + ' fail=' + $(if ($fail) { 'YES' } else { 'no' }) +
       ' gui_ha_rows=' + $guiRows.Count + ' gui_ha_enforced=' + $guiEnf +
       ' marker_idx=' + $mi + '/' + $rowCount + ' max_row_len=' + $maxLen +
       $(if ($mi -lt 0) { $(if ($blob) { ' BLOB-PANEL' } else { ' NO-MARKER' }) } else { '' }) +
       ' | untrusted_same_pid ops_ok=' + $(if ($un) { [string]$un.ok + '/' + [string]$un.map.Count + ' enforced=' + [string]$un.enf } else { 'leg-failed' }))
    foreach ($l in @($mine | Select-Object -Last 5)) { W ('  S| ' + $l) }
    foreach ($l in @($modRows | Select-Object -First 6)) { W ('  M| ' + $l) }
    foreach ($l in @($guiRows | Select-Object -First 8)) { W ('  P| ' + $l) }
    if (-not $guiRows.Count) { W '  P| (no [Handle Access] row on this target names the GUI caller)' }
    foreach ($l in @($anyT | Select-Object -First 14)) { W ('  HA| ' + $l) }
    if ($mi -lt 0) {
        foreach ($l in @($rows | Select-Object -Last 4)) { W ('  L| ' + $l) }
    }
    Unprotect ([int]$dpid) | Out-Null
    return @{ pid = $dpid; modCount = $modCount; rows = $modRows.Count; fail = $fail; gui = $guiRows.Count;
              guiEnf = $guiEnf; un = $un; blob = ($mi -lt 0) }
}

# --- who can hold the driver's trust slot, and what holding it buys ---------------
# Source says: the device SDDL admits every administrator (Coms.c:16 "D:P(A;;GA;;;SY)(A;;GA;;;BA)"), the
# ioctl gate waves exactly one byte through for a NON-trusted caller (Coms.c:339-343, ComsCmdTrustCaller),
# and StateTrustPid is first-claimant-wins on a single slot (AppState.c:114). If all three hold, an
# elevated process that claims the slot before the GUI gets the whole control surface AND the
# ObPreOperation step-6 exemption - full dangerous rights on a PROTECTED pid with no report row at all.
# -Hij measures the defensive half while the GUI still holds the slot. -HijSwap additionally kills the
# GUI, lets the hijacker win the race, and reads the relaunched GUI's refusal.
function Rebind-Gui([int]$newPid) {
    if ($newPid -eq [int]$script:guiPid) { return $true }
    $h2 = [GwPc3]::Pick([uint32]$newPid)
    if ($h2 -eq [IntPtr]::Zero) { return $false }
    $script:guiPid = $newPid
    $script:win = $AE::FromHandle($h2)
    W ('REBIND gui=' + $newPid + ' hwnd=0x' + $h2.ToInt64().ToString('X'))
    return $true
}
function Hij-WaitExit($p, [int]$sec) {
    $t0 = Get-Date
    while (-not $p.HasExited -and ((Get-Date) - $t0).TotalSeconds -lt $sec) { Start-Sleep -Milliseconds 400 }
    return $p.HasExited
}
function Read-HijFile([string]$f) {
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt 20 -and -not (Test-Path $f)) { Start-Sleep -Milliseconds 300 }
    return @((Get-Content $f -ErrorAction SilentlyContinue) | ForEach-Object { ($_ -replace "`r", '').Trim() } | Where-Object { $_ -ne '' })
}
# Read-Rows keeps only timestamped log rows. The trust refusal is NOT a log row: lib.rs hands the
# open_trusted() error to set_channel_status (the driver-channel banner), so a row-only scan can never see
# it (measured 12:02, gui_refusal=NOT-SEEN with the hijacker demonstrably holding the slot).
function Read-AllText { return @((Get-TextNames) | ForEach-Object { ([string]$_) }) }
function Hij-Leg([bool]$swap) {
    $tag = 'bm-hij'
    $res = @{ gate = $null; claim = $null; atk = $null; refusal = ''; prot = 0; dpid = 0 }
    $gm = Start-Tool $GAME '' ($tag + '-game')
    Start-Sleep -Seconds 6
    $dpid = 0
    foreach ($l in @(Out-Text ($tag + '-game'))) { if ($l -match '\[GAME\] PID = (\d+)') { $dpid = [int]$Matches[1] } }
    if ($dpid -le 0) { $dpid = $gm.Id }
    if ($dpid -le 0) { W 'bm-hij ABORT: no target pid'; return $null }
    $res.dpid = $dpid
    $res.prot = Protect ([int]$dpid)

    # Start-Tool's RedirectStandardOutput owns $tag.txt, and freopen on the same path fails with a sharing
    # violation, so the tool writes a separate .out file and this reads that one.
    $gf = Join-Path $OUTDIR ($tag + '-gate.out.txt')
    $cf = Join-Path $OUTDIR ($tag + '-claim.out.txt')
    $af = Join-Path $OUTDIR ($tag + '-atk.out.txt')
    foreach ($f in @($gf, $cf, $af)) { if (Test-Path $f) { Remove-Item $f -Force } }
    # The un-gated holder query, asked by a caller with NO trust: on the deployed pre-fix image this is
    # err=5 (measured 14:25:04), on the fixed driver it must answer and name the GUI's pid.
    $hf = Join-Path $OUTDIR ($tag + '-holder.out.txt')
    if (Test-Path $hf) { Remove-Item $hf -Force }
    $h0 = Start-Tool $HIJEXE ('holder ' + $dpid + ' ' + $hf + ' 0') ($tag + '-holder')
    [void](Hij-WaitExit $h0 60)
    $hl = @(Read-HijFile $hf)
    foreach ($l in $hl) { W ('  H| ' + $l) }
    $res.holder = (@($hl | Where-Object { $_ -match 'holder\(without-trust\) -> OK' }).Count) -gt 0
    $res.holderPid = 0
    foreach ($l in $hl) { if ($l -match '"trusted_pid": (\d+)') { $res.holderPid = [int]$Matches[1]; break } }
    $res.namesGui = (@($hl | Where-Object { $_ -match ('"trusted_pid": ' + [string]$script:guiPid + '(?!\d)') }).Count) -gt 0
    W ('bm-hij holder_query_ok=' + $res.holder + ' names_the_gui=' + $res.namesGui +
       ' (err=5 above = the loaded driver predates the holder ioctl)')

    $g = Start-Tool $HIJEXE ('gate ' + $dpid + ' ' + $gf + ' 0') ($tag + '-gate')
    [void](Hij-WaitExit $g 90)
    $res.gate = @(Read-HijFile $gf)
    foreach ($l in $res.gate) { W ('  G| ' + $l) }
    $c = Start-Tool $HIJEXE ('claim ' + $dpid + ' ' + $cf + ' 0') ($tag + '-claim')
    [void](Hij-WaitExit $c 90)
    $res.claim = @(Read-HijFile $cf)
    foreach ($l in $res.claim) { W ('  C| ' + $l) }
    $hg = Ha-Rows $g.Id ([int]$dpid)
    $hc = Ha-Rows $c.Id ([int]$dpid)
    $res.gateEnf = @($hg.targetAny | Where-Object { $_ -match 'enforced' }).Count
    $res.claimEnf = @($hc.targetAny | Where-Object { $_ -match 'enforced' }).Count
    W ('bm-hij target=' + $dpid + ' protectedRow=' + $res.prot +
       ' gate_state_denied=' + (@($res.gate | Where-Object { $_ -match 'state\(before-claim\) -> FAILED' }).Count) +
       ' gate_batt=' + (@($res.gate | Where-Object { $_ -match '^\[HIJ\] battery' }) -join '') +
       ' claim_while_gui_holds=' + (@($res.claim | Where-Object { $_ -match 'send cmd=18' }) -join '') +
       ' gate_ha_rows=' + $hg.targetAny.Count + ' gate_ha_enforced=' + $res.gateEnf +
       ' claim_ha_rows=' + $hc.targetAny.Count + ' claim_ha_enforced=' + $res.claimEnf)

    if ($swap) {
        # Trust is released by StateOnProcessExit, so the slot is free the moment the GUI dies.
        try { Stop-Process -Id ([int]$script:guiPid) -Force -ErrorAction Stop; W ('SWAP killed gui ' + $script:guiPid) }
        catch { W ('SWAP ABORT: cannot kill the gui (' + $_.Exception.Message.Split("`n")[0] + ') - a PPL-stamped instance needs WM_CLOSE, not Kill') ; return $res }
        Start-Sleep -Seconds 3
        # Separate evidence files per instance: the restore relaunch reused the same -RedirectStandardError
        # path and truncated the locked-out instance's log at 12:02:11 before this harness had read it.
        $hijErr = Join-Path $OUTDIR ($tag + '-gui-held-stderr.txt')
        $hijOut = Join-Path $OUTDIR ($tag + '-gui-held-stdout.txt')
        foreach ($f in @($hijErr, $hijOut)) { if (Test-Path $f) { Remove-Item $f -Force } }
        $a = Start-Tool $HIJEXE ('claim ' + $dpid + ' ' + $af + ' 45000') ($tag + '-atk')
        $landed = $false
        $t0 = Get-Date
        while (((Get-Date) - $t0).TotalSeconds -lt 30 -and -not $landed) {
            $al = @(Read-HijFile $af)
            if (@($al | Where-Object { $_ -match 'state\(after-claim\) -> OK' }).Count) { $landed = $true; break }
            if ($a.HasExited) { break }
            Start-Sleep -Milliseconds 500
        }
        W ('SWAP claim_landed=' + $landed + ' atk_pid=' + $a.Id)
        # The victim's remedy, measured in the exact state the locked-out GUI faces: the slot is held by a
        # thief and the asker has NO trust. On the fixed driver this must name the attacker pid + image;
        # on the deployed pre-fix image it is err=5, which is why the GUI can only say "offline".
        $h2f = Join-Path $OUTDIR ($tag + '-holder2.out.txt')
        if (Test-Path $h2f) { Remove-Item $h2f -Force }
        $h2 = Start-Tool $HIJEXE ('holder ' + $dpid + ' ' + $h2f + ' 0') ($tag + '-holder2')
        [void](Hij-WaitExit $h2 60)
        $h2l = @(Read-HijFile $h2f)
        foreach ($l in $h2l) { W ('  H2| ' + $l) }
        $res.holder2 = (@($h2l | Where-Object { $_ -match 'holder\(without-trust\) -> OK' }).Count) -gt 0
        $res.namesAtk = (@($h2l | Where-Object { $_ -match ('"trusted_pid": ' + [string]$a.Id + '(?!\d)') }).Count) -gt 0
        W ('SWAP holder_while_thief_holds=' + $res.holder2 + ' names_the_thief=' + $res.namesAtk)
        $ng = Start-Process -FilePath 'C:\Peregrine\peregrine-tauri.exe' -WorkingDirectory 'C:\Peregrine' -PassThru `
                            -RedirectStandardOutput $hijOut -RedirectStandardError $hijErr
        W ('SWAP relaunched gui=' + $ng.Id)
        $res.newGui = $ng.Id
        $t0 = Get-Date
        $seen = @{}
        $res.all = @()
        while (((Get-Date) - $t0).TotalSeconds -lt 60 -and -not $res.refusal -and -not $res.gotTrust) {
            if (Rebind-Gui $ng.Id) {
                foreach ($r in @(Read-AllText)) {
                    $s = [string]$r
                    if ($s -and -not $seen.ContainsKey($s)) { $seen[$s] = 1; $res.all += $s }
                    if ($s -match 'refused to trust this GUI') { $res.refusal = $s }
                    if ($s -match 'GUI PID ' + $ng.Id + ' trusted') { $res.gotTrust = $true }
                }
                foreach ($r in (Read-Rows)) { if (([string]$r) -match 'refused to trust this GUI') { $res.refusal = [string]$r } }
            }
            if (-not $res.refusal) {
                $f = @(Get-Content $hijErr -ErrorAction SilentlyContinue | Where-Object { $_ -match 'refused to trust' } | Select-Object -Last 1)
                if ($f.Count) { $res.refusal = (([string]$f[0]) -replace "`r", '') }
            }
            if (-not $res.refusal -and -not $res.gotTrust) { Start-Sleep -Milliseconds 700 }
        }
        W ('SWAP gui_refusal=' + $(if ($res.refusal) { $res.refusal } else { 'NOT-SEEN' }))
        # Absence proof of the lockout: a GUI that WON the slot logs "connected (GUI PID n trusted)" within a
        # couple of seconds (seen for the restore instance), so 60 s without it means it never got trust.
        $res.held = (@($res.all | Where-Object { $_ -match 'GUI PID ' + $ng.Id + ' trusted' }).Count) -eq 0
        $res.offline = (@($res.all | Where-Object { $_ -match 'offline|refused|hostile' }).Count)
        W ('SWAP gui_never_trusted=' + $res.held + ' gui_status_hits=' + $res.offline)
        foreach ($l in @($res.all | Where-Object { $_ -match 'offline|refused|hostile|trusted' } | Select-Object -First 6)) {
            W ('  T| ' + $l.Substring(0, [Math]::Min(200, $l.Length)))
        }
        $ha = Ha-Rows $a.Id ([int]$dpid)
        $res.atkRows = $ha.targetAny.Count
        $res.atkEnf = @($ha.targetAny | Where-Object { $_ -match 'enforced' }).Count
        W ('SWAP attacker_ha_rows=' + $res.atkRows + ' attacker_ha_enforced=' + $res.atkEnf)
        [void](Hij-WaitExit $a 90)
        $res.atk = @(Read-HijFile $af)
        foreach ($l in $res.atk) { W ('  A| ' + $l) }
        # restore: the hijacker has exited (its hold ended), so the next GUI wins the slot again
        $t0 = Get-Date
        while (((Get-Date) - $t0).TotalSeconds -lt 60 -and -not $a.HasExited) { Start-Sleep -Milliseconds 500 }
        if (-not $a.HasExited) { W 'SWAP attacker still running - killing it so the slot frees'; try { Stop-Process -Id $a.Id -Force -ErrorAction Stop } catch {} ; Start-Sleep -Seconds 2 }
        $g2 = @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
        foreach ($oid in $g2) { try { Stop-Process -Id ([int]$oid) -Force -ErrorAction Stop } catch {} }
        Start-Sleep -Seconds 3
        $g3 = Start-Process -FilePath 'C:\Peregrine\peregrine-tauri.exe' -WorkingDirectory 'C:\Peregrine' -PassThru `
                            -RedirectStandardOutput (Join-Path $OUTDIR ($tag + '-gui-restore-stdout.txt')) `
                            -RedirectStandardError (Join-Path $OUTDIR ($tag + '-gui-restore-stderr.txt'))
        $recovered = $false
        $t0 = Get-Date
        while (((Get-Date) - $t0).TotalSeconds -lt 60 -and -not $recovered) {
            if (Rebind-Gui $g3.Id) {
                foreach ($r in (Read-Rows)) { if (([string]$r) -match 'GUI PID ' + $g3.Id + ' trusted') { $recovered = $true; break } }
            }
            if (-not $recovered) { Start-Sleep -Milliseconds 700 }
        }
        W ('SWAP gui_recovered=' + $recovered + ' pid=' + $g3.Id)
        if (-not $recovered) { W 'SWAP NOTE the relaunched GUI never got the slot back - check for a leftover trusted process' }
        # Events written WHILE THE THIEF HELD TRUST cannot be read during the hijack: IOCTL_RECV is served
        # only to the trusted caller, and the locked-out GUI is not it. The ring survives (nothing resets
        # head/tail on open or close - that is how the boot-time [ObExempt] row reaches the first GUI), so
        # the GUI that reconnects after the thief exits drains them. This delayed readout is the only way to
        # verify the step-6 change; attacker_ha_rows above is structurally 0 however the driver behaves.
        $res.latePair = 0; $res.lateEnf = 0; $res.lateRows = @(); $res.lateAny = 0; $res.lateReads = 0
        $t0 = Get-Date
        while (((Get-Date) - $t0).TotalSeconds -lt 45 -and $res.latePair -eq 0) {
            if (Rebind-Gui $g3.Id) {
                $res.lateReads++
                $hr = Ha-Rows ([int]$a.Id) ([int]$dpid)
                $res.latePair = $hr.pair.Count
                $res.lateAny = @($hr.targetAny).Count
                $res.lateRows = $hr.pair
                $res.lateEnf = @($hr.pair | Where-Object { $_ -match 'enforced' }).Count
            }
            if ($res.latePair -eq 0) { Start-Sleep -Milliseconds 900 }
        }
        # lateAny/lateReads separate "the driver said nothing" from "this harness read nothing": with reads
        # attempted and no row naming the target at all, the ring really was empty for this pair.
        W ('SWAP late_rows_naming_the_thief=' + $res.latePair + ' late_enforced=' + $res.lateEnf +
           ' late_rows_naming_the_target=' + $res.lateAny + ' late_reads=' + $res.lateReads)
        foreach ($l in @($res.lateRows | Select-Object -First 8)) {
            W ('  L| ' + $l.Substring(0, [Math]::Min(210, $l.Length)))
        }
    }

    $gd = @($res.gate | Where-Object { $_ -match 'state\(before-claim\) -> FAILED' }).Count
    $gc = @($res.claim | Where-Object { $_ -match 'send cmd=18 -> FAILED' }).Count
    if ($gd -gt 0 -and $gc -gt 0) {
        W 'ANSWER hij: GATE HOLDS - an elevated non-trusted process cannot read the driver state and its ComsCmdTrustCaller was refused while the GUI held the slot, so first-claimant-wins is real and the claim is not free. Attribution note: err=5 on cmd 18 comes from StateTrustPid slot occupancy (AppState.c:114), not from the ioctl gate - Coms.c:339-343 deliberately passes that one byte through, and the win32 error code cannot tell the two apart.'
    } elseif ($gd -eq 0) {
        W 'ANSWER hij: FINDING - the untrusted caller read QUERY_STATE, so the gate at Coms.c:339 is not denying what the source says it denies.'
    } else {
        W 'ANSWER hij: FINDING - a SECOND process claimed trust while the GUI held the slot (cmd 18 accepted). The one-slot guard is not enforcing.'
    }
    if ($res.holder -and $res.namesGui) {
        W ('ANSWER holder: WORKS - an UNTRUSTED caller read the holder ioctl while the GUI held the slot and the driver named pid ' + $res.holderPid +
           ' with its image path, so a GUI that loses the race can report who took it instead of only logging "kernel component offline". No secret leaks: the claim itself is unauthenticated.')
    } elseif ($res.holder) {
        W 'ANSWER holder: PARTIAL - the un-gated query answered but trusted_pid is not the running GUI pid. Read the bm-hij holder lines and the holder .out.txt.'
    } else {
        W 'ANSWER holder: PRE-FIX IMAGE - the driver refused the un-gated holder query (err=5), which is what the currently deployed build does. Rebuild + deploy the driver and rerun to test the fix.'
    }
    if ($swap) {
        $took = @($res.atk | Where-Object { $_ -match 'state\(after-claim\) -> OK' }).Count
        $ctrl = @($res.atk | Where-Object { $_ -match 'send cmd=1 -> ACCEPTED' }).Count
        $right = @($res.atk | Where-Object { $_ -match '^\[HIJ\] vm_alloc -> OK' }).Count
        $batt = (@($res.atk | Where-Object { $_ -match '^\[HIJ\] battery' }) -join '')
        if ($took -and $ctrl -and $right -and $res.atkRows -eq 0 -and $res.latePair -gt 0) {
            W ('ANSWER hij-swap: HIJACK STILL OPEN, REPORTED LATE - an ordinary elevated process took the freed slot, read state, protected PID ' +
               $res.dpid + ' itself and kept the dangerous rights (' + $batt.Trim() + '). Live rows=' + [string]$res.atkRows +
               ' but ' + [string]$res.latePair + ' [Handle Access] rows naming the thief drained into the GUI that reconnected after it exited (' +
               [string]$res.lateEnf + ' enforced). So the caller IS logged now; what is missing is real-time visibility, because the event queue is served only to the trusted caller - the thief.' +
               ' Bind the claim to an authenticated caller to close the takeover itself.')
        } elseif ($took -and $ctrl -and $right -and $res.atkRows -eq 0) {
            W ('ANSWER hij-swap: HIJACK CONFIRMED (report-blind) - after the GUI died an ordinary elevated process (no vendor signature, no handshake) sent one byte, took the trust slot, read driver state, protected PID ' +
               $res.dpid + ' itself, reached the dangerous rights on that protected target (' + $batt.Trim() +
               ') and produced ZERO [Handle Access] rows - live or late. NOTE: the live count can only ever be 0 while the thief holds trust (IOCTL_RECV is trust-gated), so the late readout above is the verdict, not this one.')
        } elseif ($took -and $ctrl -and $right -and $res.atkEnf -eq 0) {
            W ('ANSWER hij-swap: HIJACK STILL OPEN, NOW VISIBLE - the hijacker took the slot, controlled the driver and kept the dangerous rights (' + $batt.Trim() +
               '), and the fix worked only on the logging half: ' + [string]$res.atkRows + ' [Handle Access] rows with ' + [string]$res.atkEnf +
               ' enforced. A trusted caller is now reported but not stripped, so the takeover is auditable, not prevented. Bind the claim to an authenticated caller to close it.')
        } elseif ($took -and $res.atkEnf -gt 0) {
            W ('ANSWER hij-swap: FIX PARTLY BACKFIRED - the hijacker held the slot yet was stripped anyway (' + [string]$res.atkEnf +
               ' enforced rows, ' + $batt.Trim() + '), so step 6 no longer exempts the trusted caller. Read the A| lines.')
        } elseif ($took) {
            W ('ANSWER hij-swap: PARTIAL - the slot was taken but the payoff differs: cmd1=' + $ctrl + ' vm_alloc=' + $right +
               ' ha_rows=' + $res.atkRows + ' ' + $batt.Trim() + ' - read the A| lines.')
        } else {
            W ('ANSWER hij-swap: NEGATIVE - the hijacker never got state(after-claim), so the slot did not transfer (read the SWAP claim_landed line and the A| lines). ' + $batt.Trim())
        }
        if ($res.gotTrust) {
            W 'ANSWER hij-swap-victim: FINDING - the relaunched GUI got trusted WHILE the hijacker held the slot, so the one-slot guard is not exclusive.'
        } elseif ($res.held) {
            W ('ANSWER hij-swap-victim: GUI LOCKED OUT - the relaunched GUI never logged "GUI PID ' + $res.newGui + ' trusted" in 60 s while the hijacker held the slot' +
               $(if ($res.refusal) { ', with the refusal row: ' + $res.refusal.Substring(0, [Math]::Min(160, $res.refusal.Length)) } else { ' (refusal row not captured; absence of the trusted row is the evidence)' }) +
               '. It can detect the takeover but never recover while the thief is alive.')
        } else {
            W 'ANSWER hij-swap-victim: UNRESOLVED - the relaunched GUI logged its trusted row, or the window bind failed. Read the T| lines.'
        }
        if ($res.holder2 -and $res.namesAtk) {
            W ('ANSWER hij-swap-holder: DIAGNOSTIC WORKS - while the thief held the slot, an untrusted caller (pid of the holder query, see H2| lines) read who holds it and the driver named the hijacker ' +
               'with its image path. That is the missing half of the lockout story: the GUI can now log "trusted by PID <n> = <path>" instead of only "kernel component offline", so a takeover is attributable, not just deniable.')
        } elseif ($res.holder2) {
            W 'ANSWER hij-swap-holder: PARTIAL - the un-gated query answered during the hijack but did not name the attacker pid. Read the H2| lines (a stale holder row means the claim had already landed on a different pid).'
        } else {
            W 'ANSWER hij-swap-holder: PRE-FIX IMAGE - the query was refused while the thief held the slot, so a locked-out GUI has no way to name the hijacker. Deploy the rebuilt driver and rerun.'
        }
        if ($res.latePair -gt 0 -and $res.lateEnf -eq 0) {
            W ('ANSWER hij-swap-late: STEP 6 REPORT FIX VERIFIED - the trusted thief produced ' + [string]$res.latePair +
               ' [Handle Access] rows and none is [enforced], i.e. the access was GRANTED and still LOGGED (effective_access == desired_access). The AC keeps its exemption and the log is no longer blind to the one caller with unrestricted reach; the rows only surface to the next trusted GUI because the queue itself is trust-gated.')
        } elseif ($res.latePair -gt 0) {
            W ('ANSWER hij-swap-late: FINDING - the trusted caller was stripped: ' + [string]$res.lateEnf + ' of ' + [string]$res.latePair +
               ' thief rows are [enforced], so step 6 no longer exempts the trusted process. That breaks Peregrine scanning its own targets. Read the L| lines.')
        } elseif ($res.lateReads -eq 0) {
            W 'ANSWER hij-swap-late: HARNESS VOID - the drain never read a panel (window lost between the relaunch and the loop), so nothing below it can be concluded. Rerun.'
        } elseif ($res.lateAny -eq 0) {
            W ('ANSWER hij-swap-late: STILL BLIND - ' + [string]$res.lateReads + ' panel reads after the thief exited and NOT ONE [Handle Access] row named the protected target, so the driver really did skip the report for a trusted caller. Read the L| lines.')
        } else {
            W ('ANSWER hij-swap-late: ROWS PRESENT, CALLER ATTRIBUTION FAILED - ' + [string]$res.lateAny +
               ' [Handle Access] row(s) name the protected target but none parsed as the thief pid. Read the L| lines: the row shape changed, not the driver.')
        }
    }
    if (-not $swap) { Unprotect ([int]$dpid) | Out-Null }
    return $res
}

# --- lsass stays exempt: SSPI / Schannel triggers against a PROTECTED caller ----
# --- item 2: the lsass-AS-CALLER direction --------------------------------------
# Every other leg here measures some caller reaching a PROTECTED pid. The exemption exists for the
# opposite edge: lsass opening the process that registered as a logon process (the one documented case
# where lsass keeps a handle on the caller). That edge has never been observed on this rig. Rather than
# wait for the real client, make a LocalSystem process the protected target, protect it BEFORE it talks
# to lsass, and read the rows. The tool's own self-open rides along as the control: if the strip reaches
# a process opening ITSELF, that is a functional bug in the protected game, not a cheat win.
function Lsa-Leg {
    $tag = 'bm-lsa'
    $res = @{ pid = 0; prot = 0; lsassPid = 0; anchor = 0; toolRows = @(); rows = @(); enf = 0
              selfRows = @(); selfEnf = 0; reg = 'not-seen'; selfOpen = ''; out = @() }
    if (-not (Test-Path $LSAEXE)) { W ('FATAL missing ' + $LSAEXE + ' - build test\cheat_lsass_open.c with test\_build_lsass_open.bat'); return $null }
    $lp = @(Get-Process lsass -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    if ($lp.Count) { $res.lsassPid = [int]$lp[0] }
    foreach ($r in (Read-Rows)) { if ($r -match '\[ObExempt\] lsass anchored pid=(\d+)') { $res.anchor = [int]$Matches[1] } }
    W ('LSA live lsass=' + $res.lsassPid + ' driver anchor=' + $res.anchor +
       $(if ($res.anchor -eq $res.lsassPid) { ' MATCH' } else { ' DIFFER (anchor row may have aged out)' }))

    # 9 s of idle at the start = the window to click Add on this pid, then the LSA work, then 22 s to read.
    $tl = Start-SystemTool $LSAEXE '9000 22000' $tag
    if (-not $tl) { W 'LSA leg ABORT: the LocalSystem tool never appeared (read the SC create/start lines above)'; return $null }
    $res.pid = [int]$tl.Id
    $res.prot = Protect ([int]$res.pid)
    $f = Join-Path $OUTDIR ($tag + '.txt')
    $seen = @{}
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt 50) {
        foreach ($r in (Read-Rows)) {
            if ($seen.ContainsKey($r)) { continue }
            $seen[$r] = 1
            if ($r -match '\[Handle Access\]' -and $r -match ('PID=' + $res.pid + '(?!\d)')) {
                $res.toolRows += $r
                W ('  T| ' + $r.Substring(0, [Math]::Min(215, $r.Length)))
            }
        }
        Start-Sleep -Milliseconds 1200
    }
    $res.out = @(Read-HijFile $f)
    foreach ($l in @($res.out | Where-Object { $_ -match 'LsaRegisterLogonProcess|self open|PROTECT THIS' })) { W ('  O| ' + $l) }
    $res.reg = 'FAILED'
    foreach ($l in $res.out) { if ($l -match 'LsaRegisterLogonProcess\s+-> OK') { $res.reg = 'OK'; break } }
    foreach ($l in $res.out) { if ($l -match 'self open\(VM_READ\|QUERY\)\s+-> (.*)') { $res.selfOpen = $Matches[1]; break } }

    $res.rows = @($res.toolRows | Where-Object { $_ -match ('(?:\(| )PID ' + $res.lsassPid + '(?!\d)') })
    $res.enf = @($res.rows | Where-Object { $_ -match 'enforced' }).Count
    $res.selfRows = @($res.toolRows | Where-Object { $_ -match ('(?:\(| )PID ' + $res.pid + '(?!\d)') })
    $res.selfEnf = @($res.selfRows | Where-Object { $_ -match 'enforced' }).Count
    W ('LSA protected_pid=' + $res.pid + ' protect_clicked=' + $res.prot + ' register=' + $res.reg +
       ' rows_naming_this_pid=' + $res.toolRows.Count + ' lsass_as_caller=' + $res.rows.Count +
       ' lsass_enforced=' + $res.enf + ' self_as_caller=' + $res.selfRows.Count +
       ' self_enforced=' + $res.selfEnf + ' self_open_result=' + $res.selfOpen)
    Unprotect ([int]$res.pid) | Out-Null
    return $res
}

function Tls-Leg {
    $tag = 'bm-tls'
    $outf = Join-Path $OUTDIR ($tag + '.txt')
    $pidf = Join-Path $OUTDIR ($tag + '.pid')
    $inner = Join-Path $OUTDIR ($tag + '_inner.ps1')
    foreach ($f in @($outf, $pidf, $inner)) { if (Test-Path $f) { Remove-Item $f -Force } }
    $lines = @(
        '$ErrorActionPreference = ''Continue'''
        ('Set-Content -Path ''' + $pidf + ''' -Value ([string]$PID) -Encoding ascii')
        'Start-Sleep -Seconds 8'
        '$res = @()'
        'try { $r = Invoke-WebRequest -Uri ''https://www.example.com/'' -UseDefaultCredentials -UseBasicParsing -TimeoutSec 25; $res += (''HTTPS-SSPI OK status='' + $r.StatusCode) } catch { $res += (''HTTPS-SSPI FAIL '' + $_.Exception.GetType().Name + '' :: '' + $_.Exception.Message.Split([char]10)[0]) }'
        'try { $r2 = Invoke-WebRequest -Uri ''https://127.0.0.1:5986/'' -UseDefaultCredentials -UseBasicParsing -TimeoutSec 12; $res += (''NTLM-LOOPBACK OK status='' + $r2.StatusCode) } catch { $res += (''NTLM-LOOPBACK FAIL '' + $_.Exception.GetType().Name) }'
        'try { $sec = ConvertTo-SecureString ''Zz-bogus-1'' -AsPlainText -Force; $cr = New-Object Management.Automation.PSCredential(''no_such_local_user'', $sec); Start-Process -FilePath ''cmd.exe'' -ArgumentList ''/c exit'' -Credential $cr -WindowStyle Hidden -ErrorAction Stop; $res += ''LOGONUSER UNEXPECTED-OK'' } catch { $res += (''LOGONUSER FAIL '' + $_.Exception.Message.Split([char]10)[0]) }'
        'Start-Sleep -Seconds 25'
        '$res += (''DONE '' + (Get-Date -Format ''HH:mm:ss''))'
        ('$res | Set-Content -Path ''' + $outf + ''' -Encoding ascii')
    )
    Set-Content -Path $inner -Value ($lines -join "`r`n") -Encoding ASCII -Force
    $bat = Join-Path $OUTDIR ($tag + '.bat')
    Set-Content -Path $bat -Value ('@echo off' + "`r`n" + 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + $inner + '"' + "`r`n") -Encoding ASCII -Force
    [void](Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', 'start', '""', '/min', $bat) -WindowStyle Hidden)
    $dpid = 0
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt 20 -and $dpid -le 0) {
        if (Test-Path $pidf) {
            $v = @(Get-Content $pidf -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($v.Count -and $v[0] -match '^\d+$') { $dpid = [int]$v[0] }
        }
        Start-Sleep -Milliseconds 250
    }
    if ($dpid -le 0) { W 'bm-tls ABORT: the inner script never wrote its pid'; return $null }
    $prot = Protect ([int]$dpid)
    W ('bm-tls caller=' + $dpid + ' protectedRow=' + $prot + ' (8 s window before the SSPI calls)')
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt 75 -and -not (Test-Path $outf)) { Start-Sleep -Milliseconds 500 }
    foreach ($l in @(Out-Text $tag)) { W ('  TLS| ' + $l) }
    # Bare assignment: Read-Rows hands back a List, and wrapping it in @() makes one opaque element whose
    # -match runs against the whole collection - rows counted 1 and $Matches stayed unset (anchored_pid=0).
    $all = Read-Rows
    $rows = @($all | Where-Object { $_ -match '\[Handle Access\]' -and $_ -match ('PID=' + $dpid + '(?!\d)') })
    # The caller has to be lsass itself, not any row that happens to mention it, and the pid is checked
    # against the anchored pid the driver reported at registration - that pair is the exemption proof.
    $ls = @($rows | Where-Object { $_ -match '\[Handle Access\] [^()>]*lsass' })
    $lsEnf = @($ls | Where-Object { $_ -match 'enforced' }).Count
    $anchor = @($all | Where-Object { $_ -match '\[ObExempt\]' } | Select-Object -Last 1)
    $anchoredPid = 0
    if ($anchor.Count -and $anchor[0] -match 'pid=(\d+)') { $anchoredPid = [int]$Matches[1] }
    $lsPidOk = 0
    foreach ($r in $ls) {
        if ($anchoredPid -and $r -match '\(PID (\d+)\)' -and [int]$Matches[1] -eq $anchoredPid) { $lsPidOk++ }
    }
    W ('bm-tls anchor_row=' + $(if ($anchor.Count) { $anchor[0] } else { 'NOT-IN-PANEL' }))
    W ('bm-tls rows_on_caller=' + $rows.Count + ' lsass_rows=' + $ls.Count + ' lsass_enforced=' + $lsEnf +
        ' lsass_pid_eq_anchor=' + $lsPidOk + ' anchored_pid=' + $anchoredPid)
    foreach ($l in @($ls | Select-Object -First 10)) { W ('  LSASS| ' + $l) }
    foreach ($l in @($rows | Select-Object -First 20)) { W ('  HA| ' + $l) }
    Unprotect ([int]$dpid) | Out-Null
    W ('bm-tls cleanup kill: ' + (Killable ([int]$dpid)))
    return @{ pid = $dpid; rows = $rows.Count; lsass = $ls.Count; lsassEnf = $lsEnf; prot = $prot;
              anchoredPid = $anchoredPid; lsPidOk = $lsPidOk }
}

# --- run ------------------------------------------------------------------------
Set-PidEdit '0' | Out-Null
Invoke-Button 'Clear' | Out-Null
@(Wait-Match 'cleared all PIDs' 20 'pre-clear').Count | Out-Null

$bP = $null
$bS = $null
$tls = $null
# Named $hijRes, not $hij: PowerShell variables are case-insensitive, so $hij = $null would clear the
# -Hij switch itself and the leg would silently never run (measured 11:48 — full suite, no MODE line).
$hijRes = $null
if ($Hij -or $HijSwap) {
    # The hijack legs own the GUI (the swap kills and relaunches it), so nothing else runs alongside them.
    if (-not (Test-Path $HIJEXE)) { W ('FATAL missing ' + $HIJEXE + ' - run test\_build_ti_tools.bat') }
    else {
        if ($HijSwap) { W 'MODE hij-swap - the GUI will be KILLED and relaunched during this run' }
        else { W 'MODE hij - defensive half only, the GUI is left running' }
        $hijRes = Hij-Leg ([bool]$HijSwap)
    }
}
if (-not $Hij -and -not $HijSwap -and -not $CollOnly) {
    $bP = Run-Pass 'bm-plain' $true $false $false $false
    if ($bP.dpid -gt 0) { Unprotect ([int]$bP.dpid) | Out-Null }
    $bS = Run-Pass 'bm-sys' $true $false $false $true
    if ($bS.dpid -gt 0) { Unprotect ([int]$bS.dpid) | Out-Null }
    if (-not $SkipTls) { $tls = Tls-Leg }
}
# Control first: the unprotected pass defines which capabilities the tool can reach at all from this
# caller, so a flip in the protected pass is the strip and not a broken probe.
$collC = $null
$collP = $null
$tr = $null
if (-not $Hij -and -not $HijSwap -and -not $SkipColl -and -not $TrustOnly) {
    $collC = Coll-Leg $false 'bm-coll-ctrl'
    $collP = Coll-Leg $true 'bm-coll-prot'
}
if (($CollOnly -or $TrustOnly) -and -not $Hij -and -not $HijSwap) { $tr = Trust-Leg }

# -Lsa is additive on purpose: it needs the trusted GUI channel only, so it can run standalone or ride
# along after a hij-swap leg (whose restore instance owns the trust slot by then).
$lsaRes = $null
if ($Lsa) { $lsaRes = Lsa-Leg; if (-not $lsaRes) { W 'ANSWER lsa: ABORTED - the leg returned no result object; read the FATAL/ABORT lines above.' } }

foreach ($p in @($bP, $bS, $collC, $collP, $tr, $hijRes)) {
    if ($p -and $p.dpid) { W ('target ' + [string]$p.dpid + ' -> ' + (Killable ([int]$p.dpid))) }
}
Set-PidEdit '0' | Out-Null
Invoke-Button 'Clear' | Out-Null
@(Wait-Match 'cleared all PIDs' 20 'final-clear').Count | Out-Null
$left = @(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
foreach ($l in $left) { W ('cleanup orphan game.exe ' + $l + ' -> ' + (Killable ([int]$l))) }
$left = @(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
W ('game.exe left after cleanup: ' + ($left -join ' '))
$svcLeft = @(sc.exe query $script:svcName 2>&1 | Select-Object -First 1)
W ('service state after cleanup: ' + ($svcLeft -join ' '))

# --- verdict --------------------------------------------------------------------
# The row evidence (presence/absence of the [enforced: granted ...] note) is the decision. The tool's own
# stdout only adds the ops-level confirmation (VirtualAllocEx granted vs denied), so a missing stdout must
# not void the verdict - it gets its own note below.
if (-not $CollOnly) {
$plainOk = ($bP.rows -gt 0 -and $bP.opsBlocked -and ($bP.enf -gt 0 -or $bP.enfAny -gt 0))
$sysExempt = ($bS.rows -gt 0 -and $bS.enf -eq 0 -and $bS.enfAny -eq 0)
$sysStripped = ($bS.rows -gt 0 -and ($bS.enf -gt 0 -or $bS.enfAny -gt 0))
W ('VERDICT plain: rows=' + $bP.rows + ' enforced=' + $bP.enf + '/' + $bP.enfAny + ' opens=' + $bP.opens + '/10 opsBlocked=' + $bP.opsBlocked +
   ' | sys: rows=' + $bS.rows + ' enforced=' + $bS.enf + '/' + $bS.enfAny + ' opens=' + $bS.opens + '/10 opsBlocked=' + $bS.opsBlocked +
   $(if ($tls) { ' | tls: rows=' + $tls.rows + ' lsass=' + $tls.lsass + ' lsassEnforced=' + $tls.lsassEnf + ' pidEqAnchor=' + $tls.lsPidOk } else { ' | tls: skipped' }))
}
if ($collC -and $collP) {
    # Anything a SYSTEM monitor needs to still see the process. Everything else in the lost set is a
    # control right, which is exactly what the strip is for.
    $monitorRe = 'query_limited_open|GetProcessTimes|GetProcessWorkingSetSize|Toolhelp32Snapshot|EnumProcessModulesEx|VirtualQueryEx|ReadProcessMemory'
    $lost = @(); $kept = @()
    foreach ($k in @($collC.map.Keys | Sort-Object)) {
        if ($collC.map[$k] -ne 'OK') { continue }
        if ($collP.map[$k] -eq 'OK') { $kept += $k } else { $lost += ($k + '=' + $collP.map[$k]) }
    }
    $monLost = @($lost | Where-Object { $_ -match $monitorRe })
    $ctlLost = @($lost | Where-Object { $_ -notmatch $monitorRe })
    W ('COLL control ops_ok=' + $collC.ok + '/' + $collC.map.Count + ' rows=' + $collC.rows + ' enforced=' + $collC.enf +
       ' | protected ops_ok=' + $collP.ok + '/' + $collP.map.Count + ' rows=' + $collP.rows + ' enforced=' + $collP.enf)
    W ('COLL kept: ' + ($kept -join ' '))
    W ('COLL lost_control_rights: ' + ($ctlLost -join ' '))
    W ('COLL lost_monitoring: ' + $(if ($monLost.Count) { $monLost -join ' ' } else { 'NONE' }))
    if ($collC.ok -lt 10) {
        W 'ANSWER coll: VOID - the unprotected control did not reach 10 OK operations, so the tool itself is the problem, not the strip. Read the bm-coll-ctrl block above.'
    } elseif ($collP.rows -eq 0) {
        W 'ANSWER coll: VOID - no [Handle Access] rows for the protected collateral caller, so the protected pass never opened the target. Check the SC create/start lines for bm-coll-prot.'
    } elseif ($ctlLost.Count -eq 0) {
        W 'ANSWER coll: NO FUNCTIONAL EFFECT - the protected pass kept every operation the control pass could do, so the strip is not reaching this caller. Cross-check the bm-sys strip result above (it must say enforced>0) before trusting this.'
    } elseif ($monLost.Count -gt 0) {
        W ('// FILL collateral CONFIRMED: a LocalSystem service loses monitoring reach on a protected target: ' +
           ($monLost -join ' ') + '. Read the OP| lines for which open failed; the fix is in ObPreOperation step 7b - either keep QUERY_INFORMATION/VM_READ for LocalSystem, or accept that WMI/Task-Manager/AV/WER go blind on protected processes.')
    } else {
        W ('ANSWER coll: CLEAN COLLATERAL - the strip removes control rights only (' + ($ctlLost -join ' ') +
           ') while every query / module / read path a SYSTEM monitor needs still works.')
    }
}
if ($tr) {
    if ($tr.blob) {
        W 'ANSWER trust: VOID - the panel never came back in a splittable shape (no clean "Checking modules for PID" row, or a merged row over 300 chars), so nothing scraped from it is trustworthy. Read the L| lines above; re-run the leg with the GUI window in the foreground.'
    } elseif ($tr.fail) {
        W ('ANSWER trust: BUG - the strip blinds the scanner on the process it defends: ' + $tr.fail + '. The GUI holds no carve-out for VM_READ, so its own module/patch/sigscan lanes go blind once a pid is protected.')
    } elseif ($tr.guiEnf -gt 0) {
        W 'ANSWER trust: BUG - the GUI itself has [enforced] rows on a protected target, so step 6 is not skipping the strip (check whether a second instance claimed the trust slot first). Read the HA| lines above.'
    } elseif (($tr.modCount -gt 0 -or $tr.rows -gt 0) -and $tr.gui -eq 0 -and $tr.un -and $tr.un.enf -gt 0) {
        W ('ANSWER trust: CARVE-OUT CONFIRMED (report-blind shape) - the TRUSTED GUI read ' + $(if ($tr.modCount -gt 0) { $tr.modCount } else { $tr.rows }) +
           ' modules off the same protected pid with zero [Handle Access] rows of its own, while the untrusted LocalSystem caller on that pid reached ' +
           [string]$tr.un.ok + '/' + [string]$tr.un.map.Count + ' ops with ' + [string]$tr.un.enf + ' enforced rows' +
           '. Step 6 (StateIsPidTrusted) governs, not the SID class. NOTE: on the trust-report fix this row is stale - a trusted caller must now appear WITHOUT [enforced].')
    } elseif (($tr.modCount -gt 0 -or $tr.rows -gt 0) -and $tr.gui -gt 0 -and $tr.un -and $tr.un.enf -gt 0) {
        W ('ANSWER trust: CARVE-OUT CONFIRMED (report-visible shape) - the TRUSTED GUI read ' + $(if ($tr.modCount -gt 0) { $tr.modCount } else { $tr.rows }) +
           ' modules off the protected pid and IS logged (' + [string]$tr.gui + ' rows, ' + [string]$tr.guiEnf +
           ' enforced = none stripped) while the untrusted LocalSystem caller on the same pid got ' + [string]$tr.un.enf +
           ' enforced rows. Trust removes the strip, not the record - exactly the fixed posture.')
    } elseif (($tr.modCount -gt 0 -or $tr.rows -gt 0) -and $tr.gui -eq 0) {
        W ('ANSWER trust: PARTIAL - the GUI read ' + $(if ($tr.modCount -gt 0) { $tr.modCount } else { $tr.rows }) +
           ' modules off the protected pid, but the paired untrusted caller did NOT show an enforced row on that same pid (' +
           $(if ($tr.un) { 'ops ' + [string]$tr.un.ok + '/' + [string]$tr.un.map.Count + ' enforced=' + [string]$tr.un.enf } else { 'leg failed' }) +
           ' - so the scan succeeding proves nothing about step 6. Read the COLL lines above.')
    } else {
        W 'ANSWER trust: VOID - the Modules lane produced no module rows and no error line, so the scan never ran (pid field, a missing button, or the panel dropped the rows). Read the S| lines above.'
    }
} else {
    W 'ANSWER trust: NOT RUN - no bm-trust result object.'
}
if ($Hij -or $HijSwap) {
    W 'ANSWER: the plain/sys exemption legs were skipped by the hij mode - see the ANSWER hij line above (the 11:59 run printed a stale INCONCLUSIVE here).'
}
elseif (-not $CollOnly) {
if (-not $plainOk) {
    W 'ANSWER: INCONCLUSIVE - the plain-caller control did not show an enforced strip, so the rig (protected set, row sink, deployed driver) is not measuring what this bench assumes. Nothing can be concluded about the exemption.'
} elseif ($bS.rows -eq 0) {
    W 'ANSWER: bm-sys VOID - no [Handle Access] rows for the service caller. Check the SC create / SC start / TOOL(system-service) lines above: the service either did not start or the tool died before opening the target.'
} elseif ($sysExempt) {
    W 'ANSWER: OLD EXEMPTION IN FORCE - the LocalSystem service caller kept its access (no [enforced] note on any of its rows) while the plain caller of the same target was stripped. The loaded driver still exempts the whole service SID class: deploy the rebuilt .sys and rerun for the narrowed behaviour.'
} elseif ($sysStripped) {
    W 'ANSWER: NARROWED EXEMPTION CONFIRMED - a LocalSystem service caller is stripped like the plain control ([enforced] rows' + $(if ($bS.opsBlocked) { ', VirtualAllocEx denied' } else { '' }) + '), so the exemption is no longer the SID class.'
} else {
    W 'ANSWER: UNEXPECTED bm-sys shape - read the bm-sys block by hand (rows/enf/opens/opsBlocked above).'
}
if ($bS.opens -eq 0) {
    W 'NOTE bm-sys: no [PAIR] lines - the service-started tool did not write its own output file, so the ops-level confirmation is missing and the verdict rests on the [enforced] note only.'
}
}
if ($tls) {
    if ($tls.lsass -eq 0) {
        W '// FILL lsass exemption: no [Handle Access] row named lsass for a protected caller doing Schannel/SSPI/LogonUser. To settle it, log into the real game with the target protected and look for "[Handle Access] lsass ... -> PID=<game>" WITHOUT an [enforced] note; the HTTPS result lines above show whether login-class traffic survived the strip.'
    } elseif ($tls.lsassEnf -eq 0) {
        W ('ANSWER tls: lsass kept its access on a PROTECTED caller (' + $tls.lsass + ' rows, none enforced' +
            $(if ($tls.lsPidOk) { ', pid matches the anchored lsass' } else { ', pid does NOT match the anchor' }) +
            ') - the anchored exemption holds.')
    } elseif ($tls.lsPidOk -gt 0) {
        W '// FILL REGRESSION CONFIRMED: the anchored lsass pid itself got [enforced] on a protected caller, so ObCallerIsExempt missed a caller it must tolerate. Check ObPreOperation step order (exempt test must run before the strip) and ObCallerIsExempt; this is not an anchor-resolution failure - the anchor row is on the panel.'
    } else {
        W ('// FILL REGRESSION UNCORROBORATED: lsass-named rows carry [enforced] but none match the anchored pid=' +
            $tls.anchoredPid + ' (anchor row: ' + $(if ($tls.anchoredPid) { 'present' } else { 'NOT-IN-PANEL' }) +
            '). Either a different process is named lsass, or the anchor row aged out of the panel and the strip really is missing lsass. Read the LSASS| lines above and the anchor path in obCallback.c ObAnchorLsassProcess.')
    }
}
if ($lsaRes) {
    if (-not $lsaRes.pid) {
        W 'ANSWER lsa: VOID - the leg returned no tool pid. Read the SC / LSA lines above.'
    } elseif ($lsaRes.reg -ne 'OK') {
        W ('ANSWER lsa: VOID - LsaRegisterLogonProcess did not succeed as LocalSystem, so there was never a registered-logon-process window in which lsass would open the caller. Read the O| lines (privilege rows) above; the SeTcb leg decides this, not the callback.')
    } elseif (@($lsaRes.rows).Count -gt 0 -and $lsaRes.enf -eq 0) {
        W ('ANSWER lsa: EXEMPTION PROVEN IN THE REAL DIRECTION - lsass (PID ' + $lsaRes.lsassPid + ', anchored ' + $lsaRes.anchor +
           ') opened the PROTECTED pid ' + $lsaRes.pid + ' ' + @($lsaRes.rows).Count + ' time(s) and NONE of those rows carry [enforced]' +
           '. ObCallerIsExempt is a per-EPROCESS carve-out and it holds exactly where it was built to.')
    } elseif (@($lsaRes.rows).Count -gt 0) {
        W ('ANSWER lsa: BUG - lsass opened the protected pid ' + @($lsaRes.rows).Count + ' time(s) and ' + $lsaRes.enf +
           ' row(s) are [enforced], so the anchor missed a live lsass. Compare anchor=' + $lsaRes.anchor + ' with live=' +
           $lsaRes.lsassPid + ' and read ObAnchorLsassProcess / the PsGetCurrentProcess compare in ObCallerIsExempt.')
    } else {
        W ('// FILL lsass-as-caller STILL UNOBSERVED - registration succeeded (' + $lsaRes.reg + ') and the panel held ' +
           @($lsaRes.toolRows).Count + ' [Handle Access] row(s) naming the protected pid, but none from lsass (PID ' + $lsaRes.lsassPid +
           '). This build of lsass did not open the caller through any path this probe reached, so the exemption stays untested in the caller direction. Remaining route: log into the real client with the target protected and grep the panel for "[Handle Access] lsass" + "PID=<game>" without [enforced].')
    }
    if (@($lsaRes.selfRows).Count -gt 0) {
        W ('NOTE lsa-self: a protected process opening ITSELF is reported (' + @($lsaRes.selfRows).Count + ' row(s), ' +
           $lsaRes.selfEnf + ' enforced) and its ReadProcessMemory(self) said: ' + $lsaRes.selfOpen +
           '. If that says FAILED the strip reaches the protected process own reads, not just outside readers.')
    } else {
        # Measured 17:41: pid 20040 opened itself with VM_READ|QUERY_INFORMATION and got no row at all,
        # because step 5 returns before the report for caller == target. Silence here is the self-access
        # skip working, not a lost row - and RPM(self) succeeding shows the strip does not break the
        # protected process on itself.
        W ('NOTE lsa-self: the protected pid produced NO [Handle Access] row for its OWN opens (step 5 self-access skip)' +
           ', and its ReadProcessMemory(self) said: ' + $lsaRes.selfOpen +
           '. So the strip cannot break a protected process on its own reads; only outside callers are in scope.')
    }
} else {
    W 'ANSWER lsa: NOT RUN - pass -Lsa.'
}
