# Control experiment for the ETW-TI lane. The hist pass proved that a full external cheat run
# (VirtualAllocEx/WriteProcessMemory/ReadProcessMemory/VirtualProtectEx/Suspend/Resume) against a
# plain target produced ZERO remote-scope TI records, while the consumer was healthy (2361 records,
# ProcessTrace returned 0) and unrelated system traffic DID arrive as QUEUEAPC_REMOTE. The standing
# explanation is that the kernel only instruments cross-process TI operations against a target that
# is a real Windows protected process. This script tests that directly: two targets that are PPL
# (the GUI's own pid, already stamped by start_etw_ti, and a fresh dummy stamped through the UI) and
# reports whether any REMOTE/SUSPEND keyword names them.
param([string]$ErrLog = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup\test2_stderr.txt', [string]$GuiPid)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$log = Join-Path $PSScriptRoot 'etw_ppl_control_log.txt'
Set-Content -Path $log -Value '' -Encoding UTF8
function W($m) { Add-Content -Path $log -Value ([string]$m) -Encoding UTF8 }

$princ0 = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ0.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    W 'not elevated — relaunching elevated'
    $fwd = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-ErrLog', $ErrLog)
    if ($GuiPid) { $fwd += @('-GuiPid', $GuiPid) }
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

# --- start the trace ---
Invoke-Button 'ETW-TI' | Out-Null
$s = Wait-Log 'pc-start' 20
if (-not @($s | Where-Object { $_ -match 'ETW-TI started' }).Count) { W 'ABORT trace did not start'; exit 4 }

# --- leg 1: the GUI itself, which start_etw_ti already put into PPL ---
$g1 = Start-Tool (Join-Path $TEST 'cheat_etwti.exe') ([string]$script:guiPid) 'pc-self'
Start-Sleep -Seconds 14
W ('  T| ' + ((Out-Text 'pc-self') -join ' / '))
$n1 = Dump-Remote 'LEG1 self-PPL' $g1.Id $script:guiPid
Wait-Log 'pc-leg1-ui' 3 | Out-Null

# --- leg 2: a bare dummy stamped PPL through the UI, NOT added to the protected set ---
$gm = Start-Tool $GAME '' 'pc-game'
Start-Sleep -Seconds 8
$dpid = 0
foreach ($l in @(Out-Text 'pc-game')) { if ($l -match '\[GAME\] PID = (\d+)') { $dpid = [int]$Matches[1] } }
if ($dpid -le 0) { $dpid = $gm.Id }
W ('dummy game.exe pid=' + $dpid)
Set-PidEdit ([string]$dpid) | Out-Null
Invoke-Button 'PPL' | Out-Null
$p = Wait-Log 'pc-ppl' 20
$stamped = @($p | Where-Object { $_ -match ('\[PPL\] set PID ' + $dpid) }).Count -gt 0
W ('dummy ' + $dpid + ' stamped PPL=' + $stamped)
$g2 = Start-Tool (Join-Path $TEST 'cheat_etwti.exe') ([string]$dpid) 'pc-dummy'
Start-Sleep -Seconds 14
W ('  T| ' + ((Out-Text 'pc-dummy') -join ' / '))
$n2 = Dump-Remote 'LEG2 dummy-PPL' $g2.Id $dpid

# --- stop and read the tail ---
Invoke-Button 'ETW stop' | Out-Null
Wait-Log 'pc-stop' 20 | Out-Null
foreach ($l in @(Etw-Err 'ProcessTrace returned' 2)) { W ('  ERR| ' + $l) }
foreach ($l in @(Etw-Err '^\[EtwTi\] key ' 40)) { W ('  HIST| ' + $l) }
W ('RESULT leg1 self-PPL rows=' + $n1 + ' leg2 dummy-PPL rows=' + $n2)
foreach ($t in @($g1, $g2)) { try { if (-not $t.HasExited) { [void]$t.Kill(); W ('killed cheat tool ' + $t.Id) } } catch { W ('tool stuck ' + $t.Id) } }
try { [void]$gm.Kill(); W ('dummy killed ' + $gm.Id) } catch { W ('dummy unkillable (PPL, expected): ' + $gm.Id) }
W 'ppl control done'
