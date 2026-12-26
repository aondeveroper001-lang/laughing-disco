# Locate the YRZX install + who is holding the rig right now.
$ErrorActionPreference = 'Continue'
$out = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup\yrzx_find.txt'
function L($m) { Add-Content -Path $out -Value ([string]$m) -Encoding UTF8 }
Set-Content -Path $out -Value '' -Encoding UTF8
foreach ($p in @(Get-Process client -ErrorAction SilentlyContinue)) {
    L ('client pid=' + $p.Id + ' path=' + $p.Path)
}
foreach ($p in @(Get-Process peregrine-tauri -ErrorAction SilentlyContinue)) {
    L ('gui pid=' + $p.Id + ' started=' + $p.StartTime.ToString('MM-dd HH:mm:ss'))
}
L '--- drives ---'
foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) { L ('  ' + $d.DeviceID + ' ' + [math]::Round($d.Size/1GB) + 'GB free ' + [math]::Round($d.FreeSpace/1GB)) }
L '--- YiRenZhiXia.exe search (depth 3 on program dirs) ---'
$hits = 0
foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
    $root = $d.DeviceID.TrimEnd('\')
    foreach ($pf in @("$root\Program Files", "$root\Program Files (x86)", "$root\ProgramData", $root)) {
        if (-not (Test-Path $pf)) { continue }
        foreach ($f in @(Get-ChildItem -Path $pf -Filter 'YiRenZhiXia.exe' -File -Recurse -Depth 3 -ErrorAction SilentlyContinue)) {
            L ('  FOUND ' + $f.FullName + '  ' + $f.Length + ' B  ' + $f.LastWriteTime.ToString('MM-dd HH:mm'))
            $hits++
        }
    }
}
L ('hits: ' + $hits)
L '--- 2001933 dirs ---'
foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
    $root = $d.DeviceID.TrimEnd('\')
    foreach ($f in @(Get-ChildItem -Path "$root\Program Files*" -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '2001933' })) {
        L ('  dir ' + $f.FullName)
    }
}
L '--- launchers in local_setup referenced by old logs ---'
foreach ($f in @(Get-ChildItem 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\local_setup' -Filter '*launch*')) { L ('  ' + $f.Name) }
L '== find done =='
