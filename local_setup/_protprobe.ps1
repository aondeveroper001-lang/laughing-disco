# Finds the info class that reports PS_PROTECTION by sweeping sizes, then prints the decoded protection
# for the PPL-bricked GUI (positive control: the driver wrote EPROCESS.Protection directly) next to
# ordinary processes and the third-party endpoints seen in the remote TI rows.
param([switch]$Elev)
$script:OF = Join-Path $env:TEMP 'protprobe_out.txt'
if (-not $Elev) {
    $pr = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        if (Test-Path $script:OF) { Remove-Item $script:OF -Force }
        Start-Process powershell -Verb RunAs -Wait -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Elev')
        Get-Content $script:OF -ErrorAction SilentlyContinue
        exit 0
    }
}
function O($m) { [Console]::Out.WriteLine([string]$m); Add-Content -Path $script:OF -Value ([string]$m) }
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class ProtQ {
  [DllImport("ntdll.dll")] public static extern int NtQueryInformationProcess(IntPtr h, int cls, byte[] buf, int len, out int ret);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(int a, bool i, int pid);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
  public static IntPtr H(int pid) {
    IntPtr h = OpenProcess(0x1000, false, pid);
    if (h == IntPtr.Zero) { h = OpenProcess(0x0400 | 0x1000, false, pid); }
    return h;
  }
  public static void Close(IntPtr h) { CloseHandle(h); }
  public static int Q(IntPtr h, int cls, byte[] buf) { int r; return NtQueryInformationProcess(h, cls, buf, buf.Length, out r); }
}
"@
function Dec([byte[]]$b) {
    $v = $b[0]; $type = $v -band 7; $signer = ($v -shr 3) -band 7; $audit = ($v -shr 7) -band 1
    $tn = @{ 0 = 'None'; 1 = 'ProtLight'; 2 = 'Prot' }[[int]$type]; if (-not $tn) { $tn = "type$type" }
    $sn = @{ 0 = 'Authenticode'; 1 = 'Antimalware'; 2 = 'Lsa'; 3 = 'WinSystem'; 4 = 'App'; 5 = 'WinDriver' }[[int]$signer]; if (-not $sn) { $sn = "signer$signer" }
    return ('0x' + $v.ToString('X2') + ' ' + $tn + '/' + $sn + $(if ($audit) { ' AUDIT' } else { '' }))
}
$h = [ProtQ]::H(21544)
if ($h -eq [IntPtr]::Zero) { O ('no handle for 21544 gle=' + [Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
$hits = @()
foreach ($cls in @(83, 81, 82, 78, 79, 80, 84, 85, 88, 92, 95, 101)) {
    foreach ($len in @(1, 2, 4, 8, 12, 16, 24, 32)) {
        $b = New-Object byte[] $len
        $st = 0xC0000003
        if ($h -ne [IntPtr]::Zero) { $st = [ProtQ]::Q($h, $cls, $b) }
        if ($st -eq 0) { $hits += ('class=' + $cls + ' len=' + $len + ' bytes=' + (($b | ForEach-Object { $_.ToString('X2') }) -join ' ')) }
    }
}
if ($h -ne [IntPtr]::Zero) { [ProtQ]::Close($h) }
O ('21544 successful queries: ' + $(if ($hits.Count) { $hits -join ' | ' } else { 'none' }))
$good = @($hits | ForEach-Object { if ($_ -match 'class=(\d+) len=(\d+) bytes=(.*)') { [pscustomobject]@{ c = [int]$Matches[1]; l = [int]$Matches[2]; b = $Matches[3] } } } | Where-Object { $_.b -notmatch '^00' } | Select-Object -First 1)
if (-not $good) { O 'BLANK: no protection class in the swept set — read phnt PROCESSINFOCLASS for this build'; exit 1 }
O ('using class=' + $good.c + ' len=' + $good.l)
foreach ($p in @(21544, 1852, 6564, 3920, 25160, 26092, 1748, 3832, 8356, 8824, 4)) {
    $n = try { (Get-Process -Id $p -ErrorAction Stop).ProcessName } catch { 'gone' }
    $hh = [ProtQ]::H($p)
    if ($hh -eq [IntPtr]::Zero) {
        $r = 'open-fail gle=' + [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    } else {
        $b = New-Object byte[] $good.l
        $st = [ProtQ]::Q($hh, $good.c, $b)
        $r = $(if ($st -eq 0) { Dec $b } else { 'status=0x' + $st.ToString('X8') })
        [ProtQ]::Close($hh)
    }
    O ('{0,-7} {1,-16} {2}' -f $p, $n, $r)
}
