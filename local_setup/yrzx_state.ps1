# YRZX lane state probe: is the game still installed, what is live on disk, who holds the slot.
$ErrorActionPreference = 'Continue'
$out = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup\yrzx_state.txt'
function L($m) { Add-Content -Path $out -Value ([string]$m) -Encoding UTF8 }
Set-Content -Path $out -Value '' -Encoding UTF8
$princ = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
L ('admin=' + $princ.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))
$svc = Get-Service Peregrine -ErrorAction SilentlyContinue
L ('service: ' + $(if ($svc) { $svc.Status } else { 'missing' }))
foreach ($n in @('peregrine-tauri', 'Client', 'YiRenZhiXia')) {
    foreach ($p in @(Get-Process $n -ErrorAction SilentlyContinue)) { L ('proc: ' + $p.Name + ' ' + $p.Id) }
}
function Sha($p) { if (Test-Path $p) { (Get-FileHash $p -Algorithm SHA256).Hash.Substring(0, 16) } else { 'missing' } }
foreach ($f in @('C:\Peregrine\peregrine-tauri.exe', 'C:\Peregrine\PeregrineKernelComponent.sys',
                 'C:\Windows\System32\drivers\PeregrineKernelComponent.sys',
                 'C:\Peregrine\inject_dlls.json', 'C:\Peregrine\YrzxMenu_x64.dll')) {
    L ('sha ' + (Sha $f) + '  ' + $f)
}
L ('fltmc: ' + (((& fltmc.exe filters 2>&1) | Where-Object { $_ -match 'Peregrine|370030' }) -join ' | '))
L '--- YiRenZhiXia install ---'
foreach ($d in @(Get-ChildItem 'C:\Program Files' -Directory -ErrorAction SilentlyContinue)) {
    if ($d.Name -match '2001933' -or $d.Name -match 'YiRen' -or $d.Name -match [regex]::Escape([char]0x5F02 + [string][char]0x4EBA)) {
        $exe = Join-Path $d.FullName 'YiRenZhiXia.exe'
        L ('  dir: ' + $d.FullName + '  exe=' + (Test-Path $exe))
        if (Test-Path $exe) { L ('    exe sha=' + (Sha $exe)) }
    }
}
L ('launchers: ' + (((@(Get-ChildItem 'C:\Program Files' -Filter '*launcher*' -ErrorAction SilentlyContinue) | ForEach-Object { $_.FullName })) -join ', '))
L '== state done =='
