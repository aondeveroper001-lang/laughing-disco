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
param([string]$ErrLog = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup\gui_stderr.txt', [string]$GuiPid, [switch]$SkipTls)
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
    $h = @(Ha-Rows $tl.Id $dpid)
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

# --- lsass stays exempt: SSPI / Schannel triggers against a PROTECTED caller ----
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
    $rows = @(Read-Rows | Where-Object { $_ -match '\[Handle Access\]' -and $_ -match ('PID=' + $dpid + '(?!\d)') })
    $ls = @($rows | Where-Object { $_ -match 'lsass' })
    $lsEnf = @($ls | Where-Object { $_ -match 'enforced' }).Count
    W ('bm-tls rows_on_caller=' + $rows.Count + ' lsass_rows=' + $ls.Count + ' lsass_enforced=' + $lsEnf)
    foreach ($l in @($rows | Select-Object -First 20)) { W ('  HA| ' + $l) }
    Unprotect ([int]$dpid) | Out-Null
    W ('bm-tls cleanup kill: ' + (Killable ([int]$dpid)))
    return @{ pid = $dpid; rows = $rows.Count; lsass = $ls.Count; lsassEnf = $lsEnf; prot = $prot }
}

# --- run ------------------------------------------------------------------------
Set-PidEdit '0' | Out-Null
Invoke-Button 'Clear' | Out-Null
@(Wait-Match 'cleared all PIDs' 20 'pre-clear').Count | Out-Null

$bP = Run-Pass 'bm-plain' $true $false $false $false
$bS = $null
if ($bP.dpid -gt 0) { Unprotect ([int]$bP.dpid) | Out-Null }
$bS = Run-Pass 'bm-sys' $true $false $false $true
if ($bS.dpid -gt 0) { Unprotect ([int]$bS.dpid) | Out-Null }
$tls = $null
if (-not $SkipTls) { $tls = Tls-Leg }

foreach ($p in @($bP, $bS)) {
    if ($p -and $p.dpid) { W ('target ' + [string]$p.dpid + ' -> ' + (Killable ([int]$p.dpid))) }
}
Set-PidEdit '0' | Out-Null
Invoke-Button 'Clear' | Out-Null
@(Wait-Match 'cleared all PIDs' 20 'final-clear').Count | Out-Null
$left = @(Get-Process game -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
W ('game.exe left after cleanup: ' + ($left -join ' '))
$svcLeft = @(sc.exe query $script:svcName 2>&1 | Select-Object -First 1)
W ('service state after cleanup: ' + ($svcLeft -join ' '))

# --- verdict --------------------------------------------------------------------
# The row evidence (presence/absence of the [enforced: granted ...] note) is the decision. The tool's own
# stdout only adds the ops-level confirmation (VirtualAllocEx granted vs denied), so a missing stdout must
# not void the verdict - it gets its own note below.
$plainOk = ($bP.rows -gt 0 -and $bP.opsBlocked -and ($bP.enf -gt 0 -or $bP.enfAny -gt 0))
$sysExempt = ($bS.rows -gt 0 -and $bS.enf -eq 0 -and $bS.enfAny -eq 0)
$sysStripped = ($bS.rows -gt 0 -and ($bS.enf -gt 0 -or $bS.enfAny -gt 0))
W ('VERDICT plain: rows=' + $bP.rows + ' enforced=' + $bP.enf + '/' + $bP.enfAny + ' opens=' + $bP.opens + '/10 opsBlocked=' + $bP.opsBlocked +
   ' | sys: rows=' + $bS.rows + ' enforced=' + $bS.enf + '/' + $bS.enfAny + ' opens=' + $bS.opens + '/10 opsBlocked=' + $bS.opsBlocked +
   $(if ($tls) { ' | tls: rows=' + $tls.rows + ' lsass=' + $tls.lsass + ' lsassEnforced=' + $tls.lsassEnf } else { ' | tls: skipped' }))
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
if ($tls) {
    if ($tls.lsass -eq 0) {
        W '// FILL lsass exemption: no [Handle Access] row named lsass for a protected caller doing Schannel/SSPI/LogonUser. To settle it, log into the real game with the target protected and look for "[Handle Access] lsass ... -> PID=<game>" WITHOUT an [enforced] note; the HTTPS result lines above show whether login-class traffic survived the strip.'
    } elseif ($tls.lsassEnf -gt 0) {
        W '// FILL REGRESSION: lsass rows on the protected caller carry [enforced] - the exemption missed the real lsass (anchor unresolved and the LocalSystem+name fallback outvoted?). Read the lsass rows above and the anchor path in obCallback.c ObAnchorLsassProcess.'
    } else {
        W 'ANSWER tls: lsass kept its access on a PROTECTED caller (' + $tls.lsass + ' rows, none enforced) - the anchored exemption holds.'
    }
}
