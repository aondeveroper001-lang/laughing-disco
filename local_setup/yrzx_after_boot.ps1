# Post-reboot finish for the YRZX lane: headless arm first (the trust slot must be free),
# then the GUI, then read its log panel to confirm the sidecar actually moved the slot.
$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$base = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup'
$out  = Join-Path $base 'yrzx_after_boot_log.txt'
$py   = 'C:\Users\Admin\AppData\Local\Programs\Python\Python312\python.exe'
Set-Content -Path $out -Value '' -Encoding UTF8
function L($m) { Add-Content -Path $out -Value ((Get-Date -Format 'HH:mm:ss') + '  ' + [string]$m) -Encoding UTF8 }

$princ = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $princ.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$PSCommandPath) | Out-Null
    exit 0
}
L ('gate: ' + ((& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $base 'ci_probe.ps1')) -join ' '))
& sc.exe start Peregrine 2>&1 | ForEach-Object { L ('  start: ' + $_) }
$t = Get-Date
while ((Get-Service Peregrine -ErrorAction SilentlyContinue).Status -ne 'Running' -and ((Get-Date) - $t).TotalSeconds -lt 20) { Start-Sleep -Milliseconds 400 }
L ('  service: ' + (Get-Service Peregrine -ErrorAction SilentlyContinue).Status)
(& fltmc.exe filters 2>&1) | Where-Object { $_ -match 'Peregrine|370030' } | ForEach-Object { L ('  fltmc: ' + $_) }
if ((Get-Service Peregrine -ErrorAction SilentlyContinue).Status -ne 'Running') { L 'ABORT: driver not running' ; exit 1 }

$out2 = & $py -X utf8 (Join-Path $base 'peregrine_arm.py') --lane yrzx 2>&1
foreach ($l in ($out2 -split "`r?`n")) { if ([string]$l.Trim() -ne '') { L ('arm| ' + $l) } }
L ('  arm exit: ' + $LASTEXITCODE)

Start-Process -FilePath 'C:\Peregrine\peregrine-tauri.exe' -WorkingDirectory 'C:\Peregrine'
Start-Sleep -Seconds 7
$p = @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue) | Select-Object -First 1
if (-not $p) { L 'ABORT: gui did not come up' ; exit 2 }
L ('  gui pid=' + $p.Id)
try {
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
    $all = $root.FindAll([System.Windows.Automation.TreeScope]::Subtree, [System.Windows.Automation.Condition]::TrueCondition)
    foreach ($e in $all) {
        $txt = ''
        try { $txt = $e.Current.Name } catch {}
        if ($txt -and $txt -match 'override|game-x64|Yrzx|sensor-x64') { L ('  ui| ' + $txt.Trim()) }
    }
} catch { L ('  UIA error: ' + $_.Exception.Message) }
L 'launch the game after this; the arm is what binds YiRenZhiXia to YrzxMenu_x64.dll'
L '== after boot done =='
