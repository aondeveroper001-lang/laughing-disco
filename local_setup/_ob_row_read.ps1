# Read the live GUI log rows without clicking anything, to catch the boot-time [ObExempt] row that the
# deploy-relaunched GUI drains on its first poll. Rows are Text nodes in pairs (timestamp, then row text).
$ErrorActionPreference = 'Continue'
$base = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup'
$log  = Join-Path $base '_ob_row_read_log.txt'
Set-Content -Path $log -Value '' -Encoding UTF8
function L($m) { $s = (Get-Date -Format 'HH:mm:ss') + '  ' + [string]$m; Add-Content -Path $log -Value $s -Encoding UTF8; Write-Output $s }

$princ = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    L 'not elevated - relaunching'
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    exit $LASTEXITCODE
}

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type @"
using System; using System.Text; using System.Runtime.InteropServices;
public static class GwRows {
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
      uint pp; GetWindowThreadProcessId(h, out pp);
      if (pp == target && IsWindowVisible(h)) {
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

$guis = @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue | Sort-Object StartTime -Descending)
if (-not $guis.Count) { L 'FATAL no peregrine-tauri running'; exit 1 }
foreach ($g in $guis) { L ('gui candidate pid=' + $g.Id + ' started=' + $g.StartTime.ToString('HH:mm:ss')) }
$gui = $guis[0]
$hwnd = [GwRows]::Pick([uint32]$gui.Id)
if ($hwnd -eq [IntPtr]::Zero) { L ('FATAL no window for ' + $gui.Id); exit 2 }
$win = $AE::FromHandle($hwnd)
L ('reading window hwnd=0x' + $hwnd.ToInt64().ToString('X'))

$all = @($win.FindAll($TS::Descendants, (New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Text))))
$names = @()
foreach ($t in $all) { try { $names += (([string]$t.Current.Name) -replace "`r?`n", ' ') } catch { $names += '' } }
L ('text nodes=' + $names.Count)

# State lines first, then the rows that answer the question.
foreach ($s in @($names | Where-Object { $_ -match 'Protected|Driver|IPC|connected|TRUSTED' } | Select-Object -First 8)) {
    L ('STATE| ' + $s)
}
$hits = @($names | Where-Object { $_ -match 'ObExempt|exempt' })
L ('ObExempt hits=' + $hits.Count)
foreach ($h in $hits) { L ('EXEMPT| ' + $h) }

# Rows are (timestamp, text) pairs; dump the whole panel so a miss is provable rather than assumed.
$pairs = @()
for ($i = 0; $i -lt $names.Count - 1; $i++) {
    if ($names[$i] -match '^\d{2}:\d{2}:\d{2}$') { $pairs += ($names[$i] + ' ' + $names[$i + 1]) }
}
L ('row pairs=' + $pairs.Count + ' - first 30:')
foreach ($p in @($pairs | Select-Object -First 30)) { L ('  R| ' + $p) }
L 'row read done'
