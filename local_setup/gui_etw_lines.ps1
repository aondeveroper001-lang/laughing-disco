# Read the GUI log panel through UI Automation, filtered to ETW lines. Tells a reported
# teardown error apart from a silently failed ControlTraceW. Needs elevation: the GUI runs
# elevated and UIPI hides the tree otherwise.
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$ErrorActionPreference = 'Continue'
$out = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup\gui_etw_lines.txt'
function L($m) { Add-Content -Path $out -Value ([string]$m) -Encoding UTF8 }
Set-Content -Path $out -Value '' -Encoding UTF8
$p = @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue) | Select-Object -First 1
if (-not $p) { L 'no gui'; exit 1 }
L ('pid=' + $p.Id + ' hwnd=' + $p.MainWindowHandle)
L ('admin=' + ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)))
try {
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
    L ('root: ' + $(if ($root) { 'ok' } else { 'null' }))
    $cond = [System.Windows.Automation.Condition]::TrueCondition
    $all = $root.FindAll([System.Windows.Automation.TreeScope]::Subtree, $cond)
    L ('nodes: ' + $all.Count)
    $n = 0
    foreach ($e in $all) {
        $n++
        if ($n -gt 4000) { L 'node cap hit'; break }
        $t = ''
        try { $t = $e.Current.Name } catch {}
        if (-not $t) {
            try {
                $pat = $null
                if ($e.TryGetCurrentPattern([System.Windows.Automation.TextPatternIdentifiers]::Pattern, [ref]$pat)) {
                    $tp = $pat -as [System.Windows.Automation.TextPattern]
                    $t = $tp.DocumentRange.GetText(-1)
                }
            } catch {}
        }
        if ($t -and $t -match 'ETW') {
            L ('  [' + $e.Current.ControlType.ProgrammaticName + '] ' + $t)
        }
    }
} catch {
    L ('UIA error: ' + $_.Exception.Message)
}
L '== done =='
