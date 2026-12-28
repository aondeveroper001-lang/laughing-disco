$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$log = Join-Path $PSScriptRoot 'etw_raw_run2_log.txt'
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

W ('=== raw matrix run ' + (Get-Date -Format 'HH:mm:ss') + ' ps=' + $PID + ' ===')
Mark
$btns = Get-ButtonNames
$etwBtn = if ($btns -contains 'ETW stop') { 'ETW stop' } else { 'ETW-TI' }
if ($etwBtn -eq 'ETW stop') { Invoke-Button 'ETW stop' | Out-Null; Start-Sleep -Seconds 2; Mark }
$probeExe = Join-Path $REPO 'src\peregrine-tauri\src-tauri\target\release\examples\etw_raw.exe'
$plog = Join-Path $OUTDIR 'etw_raw2_stdio.txt'
if (Test-Path $plog) { Remove-Item $plog -Force }
$go = Join-Path $env:TEMP 'etwprobe.go'
$ready = Join-Path $env:TEMP 'etwprobe.ready'
if (Test-Path $go) { Remove-Item $go -Force }
if (Test-Path $ready) { Remove-Item $ready -Force }
$pp = Start-Process -FilePath $probeExe -ArgumentList '32' -WorkingDirectory (Split-Path $probeExe) -WindowStyle Hidden -RedirectStandardOutput $plog -RedirectStandardError ($plog + '.err') -PassThru
W ('raw probe pid=' + $pp.Id)
Start-Sleep -Milliseconds 700
Set-PidEdit ([string]$pp.Id) | Out-Null
Mark
Invoke-Button 'PPL' | Out-Null
$r = Wait-Log '\[PPL\] set PID|PPL.*fail|failed' 8 'ppl'
Check ('PPL set on raw probe pid ' + $pp.Id) $r ('\[PPL\] set PID ' + $pp.Id)
Set-PidEdit '' | Out-Null

Add-Type @"
using System; using System.Runtime.InteropServices;
public static class WpmTest2 {
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint a, bool i, int pid);
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr a, int s, uint t, uint p);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool WriteProcessMemory(IntPtr h, IntPtr a, byte[] b, int s, out IntPtr wr);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr a, byte[] b, int s, out IntPtr rd);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool VirtualProtectEx(IntPtr h, IntPtr a, int s, uint p, out uint op);
  public static string Run(int pid) {
    string o = "";
    IntPtr h = OpenProcess(0x1F0FFF, false, pid);
    o += "h=0x" + h.ToInt64().ToString("x") + " err=" + Marshal.GetLastWin32Error() + "; ";
    if (h == IntPtr.Zero) return o;
    IntPtr a = VirtualAllocEx(h, IntPtr.Zero, 0x1000, 0x3000, 0x04);
    o += "alloc=0x" + a.ToInt64().ToString("x") + "; ";
    byte[] b = {1,2,3,4}; IntPtr wr;
    bool w = WriteProcessMemory(h, a, b, 4, out wr);
    o += "wpm=" + w + " wr=" + wr.ToInt64() + "; ";
    byte[] rb = new byte[4]; IntPtr rd;
    bool r = ReadProcessMemory(h, a, rb, 4, out rd);
    o += "rpm=" + r + "; ";
    uint op;
    bool p = VirtualProtectEx(h, a, 0x1000, 0x40, out op);
    o += "vpe=" + p + " old=0x" + op.ToString("x") + "; ";
    return o;
  }
}
"@

Set-Content -Path $go -Value 'go'
$t0 = Get-Date
while (-not (Test-Path $ready) -and ((Get-Date) - $t0).TotalSeconds -lt 10) { Start-Sleep -Milliseconds 100 }
W ('raw session ready=' + (Test-Path $ready) + ' at ' + (Get-Date -Format 'HH:mm:ss.fff'))

$g = Start-Tool $GAME '' 'probe_game'
$gi = Wait-GameInfo 'probe_game' 8
$gpid = [int]$gi.pid
W ('[A] target game pid=' + $gpid + ' at ' + (Get-Date -Format 'HH:mm:ss.fff'))
Start-Sleep -Milliseconds 1500
try { W ('[A] ps-elevated -> game at ' + (Get-Date -Format 'HH:mm:ss.fff') + ': ' + [WpmTest2]::Run($gpid)) } catch { W ('[A] err: ' + $_) }

$t2 = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/c ping -n 30 127.0.0.1 > nul' -WindowStyle Hidden -PassThru
W ('[B] target cmd pid=' + $t2.Id + ' at ' + (Get-Date -Format 'HH:mm:ss.fff'))
Start-Sleep -Milliseconds 1500
try { W ('[B] ps-elevated -> cmd at ' + (Get-Date -Format 'HH:mm:ss.fff') + ': ' + [WpmTest2]::Run([int]$t2.Id)) } catch { W ('[B] err: ' + $_) }

$nul = Join-Path $env:TEMP 'wpm_med_nul.txt'
if (-not (Test-Path $nul)) { Set-Content -Path $nul -Value '' }
$cheat = Join-Path $TEST 'cheat_etwti.exe'
$cout = Join-Path $OUTDIR 'probe_cheat2_out.txt'
if (Test-Path $cout) { Remove-Item $cout -Force }
$c2 = Start-Process -FilePath $cheat -ArgumentList ([string]$gpid) -WindowStyle Hidden -RedirectStandardInput $nul -RedirectStandardOutput $cout -RedirectStandardError ($cout + '.err') -PassThru
W ('[C] cheat direct on game pid=' + $c2.Id + ' at ' + (Get-Date -Format 'HH:mm:ss.fff'))
[void]$c2.WaitForExit(15000)
W ('[C] cheat direct done at ' + (Get-Date -Format 'HH:mm:ss.fff') + ' exit=' + $c2.ExitCode)

$mout = Join-Path $env:TEMP 'wpm_med_out.txt'
if (Test-Path $mout) { Remove-Item $mout -Force }
$helper = Join-Path $PSScriptRoot 'wpm_med_helper.ps1'
Start-Process -FilePath 'runas.exe' -ArgumentList ('/trustlevel:0x20000 "powershell.exe -NoProfile -ExecutionPolicy Bypass -File {0}"' -f $helper) -WindowStyle Hidden | Out-Null
$tm = Get-Date
while (-not (Test-Path $mout) -and ((Get-Date) - $tm).TotalSeconds -lt 6) { Start-Sleep -Milliseconds 200 }
if (Test-Path $mout) { $tm0 = Get-Date; while (((Get-Date) - $tm0).TotalSeconds -lt 12) { Start-Sleep -Milliseconds 300; $txt = Get-Content $mout -Raw -ErrorAction SilentlyContinue; if ($txt -match 'med-helper done') { break } } }
W '--- med helper out ---'
if (Test-Path $mout) { foreach ($l in (Get-Content $mout -ErrorAction SilentlyContinue)) { W ('   MED| ' + $l) } } else { W '   MED| (no file)' }

$t1 = Get-Date
while (-not $pp.HasExited -and ((Get-Date) - $t1).TotalSeconds -lt 40) { Start-Sleep -Milliseconds 500 }
W ('raw probe exited=' + $pp.HasExited + ' at ' + (Get-Date -Format 'HH:mm:ss.fff'))
if (-not $pp.HasExited) { try { $pp.Kill() } catch {} }
if ($gpid -gt 0) { Kill-Pid $gpid }
try { $t2.Kill() } catch {}
$d = Wait-Log 'never-matches' 2 'gui-drain'
W '--- raw probe stdio ---'
if (Test-Path $plog) { foreach ($l in (Get-Content $plog -ErrorAction SilentlyContinue)) { W ('   RAW| ' + $l) } }
if (Test-Path ($plog + '.err')) { foreach ($l in (Get-Content ($plog + '.err') -ErrorAction SilentlyContinue)) { W ('   RAW-ERR| ' + $l) } }
W '--- cheat direct out ---'
if (Test-Path $cout) { foreach ($l in (Get-Content $cout -ErrorAction SilentlyContinue)) { W ('   CHEAT| ' + $l) } }
$btns2 = Get-ButtonNames
if ($btns2 -contains 'ETW stop') { Invoke-Button 'ETW stop' | Out-Null; Start-Sleep -Seconds 2 }
Get-Process game,cheat_etwti -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill() } catch {} }
$st = Get-Static
foreach ($s in $st) { if ($s -match '^Protected:|^Game inject:') { W ('STATIC| ' + $s) } }
W ('matrix log done ' + (Get-Date -Format 'HH:mm:ss'))
