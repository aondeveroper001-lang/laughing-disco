$dir = 'C:\Users\Admin\Desktop\KimiK3\PeregrineAntiCheat\test'
foreach ($f in @('cheat_etwti.exe', 'game.exe', 'cheat_inject.exe', 'cheat_shellcode.exe', 'payload.dll')) {
    $p = Join-Path $dir $f
    if (-not (Test-Path $p)) { Write-Output "$f MISSING"; continue }
    $b = [IO.File]::ReadAllBytes($p)
    $pe = [BitConverter]::ToInt32($b, 60)
    $m = [BitConverter]::ToUInt16($b, $pe + 4)
    $name = switch ($m) { 0x14c { 'x86' } 0x8664 { 'x64' } 0xAA64 { 'arm64' } default { ('0x{0:X}' -f $m) } }
    Write-Output ("$f machine=0x{0:X} -> {1}" -f $m, $name)
}
