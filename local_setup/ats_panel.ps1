# Read-only look at the AC console plus the exit evidence for the client. No WM_CLOSE this time:
# pulling the GUI out from under an injected client is what took the game down last run.
$ErrorActionPreference = 'Continue'
$base = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup'
$out  = Join-Path $base 'ats_panel_log.txt'
Set-Content -Path $out -Value '' -Encoding UTF8
function L($m) { Add-Content -Path $out -Value ((Get-Date -Format 'HH:mm:ss') + '  ' + [string]$m) -Encoding UTF8 }
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

L ('service: ' + (Get-Service Peregrine).Status)
L ('client procs: ' + ((@(Get-Process client -ErrorAction SilentlyContinue) | ForEach-Object { $_.Id }) -join ','))
L ('yrzx procs: ' + ((@(Get-Process YiRenZhiXia -ErrorAction SilentlyContinue) | ForEach-Object { $_.Id }) -join ','))
$gp = @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue) | Select-Object -First 1
if (-not $gp) { L 'gui not running' } else {
    L ('gui pid=' + $gp.Id)
    try {
        $root = [System.Windows.Automation.AutomationElement]::FromHandle($gp.MainWindowHandle)
        $all = $root.FindAll([System.Windows.Automation.TreeScope]::Subtree, [System.Windows.Automation.Condition]::TrueCondition)
        foreach ($e in $all) {
            $txt = ''
            try { $txt = $e.Current.Name } catch {}
            if ($txt -and $txt -match 'inject|target|protected|guard|blocked|connected|client|YIREN|AVATAR') { L ('  ui| ' + $txt.Trim()) }
        }
    } catch { L ('  UIA error: ' + $_.Exception.Message) }
}
L '--- client exit evidence ---'
Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddMinutes(-8)} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'client' -or $_.ProviderName -match 'Application Error|Windows Error Reporting|Application Hang' } |
    Select-Object -First 8 | ForEach-Object {
        $m = ($_.Message -split "`r?`n" | Select-Object -First 6) -join ' | '
        L ('  ' + $_.TimeCreated.ToString('HH:mm:ss') + ' [' + $_.ProviderName + '] ' + $m)
    }
L '--- system 6006/6013 nearby ---'
Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddMinutes(-8); Level=1,2,3} -ErrorAction SilentlyContinue |
    Select-Object -First 6 | ForEach-Object { L ('  ' + $_.TimeCreated.ToString('HH:mm:ss') + ' [' + $_.ProviderName + '] ' + (($_.Message -split "`r?`n")[0])) }
L '== panel done =='
