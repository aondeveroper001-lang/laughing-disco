# Reads the PS_PROTECTION the kernel reports for each PID so the remote TI rows in test2_stderr.txt can
# be attributed: is the emit gate on the caller being protected, the target, or neither? Info class 83
# (ProcessProtectionInformation) answered STATUS_INFO_LENGTH_MISMATCH with a 1-byte buffer, which proves
# the class exists and wants more, so the query uses a 4-byte buffer and reports the low byte.
param([switch]$Elev, [string]$Out)
if (-not $Elev) {
    $pr = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $tmp = Join-Path $env:TEMP 'pplprobe_out.txt'
        if (Test-Path $tmp) { Remove-Item $tmp -Force }
        $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Elev', '-Out', $tmp) + @($args)
        Start-Process powershell -Verb RunAs -Wait -ArgumentList $a
        Get-Content $tmp -ErrorAction SilentlyContinue
        exit 0
    }
}
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class PplQ {
  [DllImport("ntdll.dll")] public static extern int NtQueryInformationProcess(IntPtr h, int cls, byte[] buf, int len, out int ret);
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(int a, bool i, int pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  public static string Query(int pid) {
    IntPtr h = OpenProcess(0x1000, false, pid);
    if (h == IntPtr.Zero) { h = OpenProcess(0x0400, false, pid); }
    if (h == IntPtr.Zero) { return "open-fail gle=" + Marshal.GetLastWin32Error(); }
    try {
      byte[] b = new byte[4]; int r = 0;
      int st = NtQueryInformationProcess(h, 83, b, 4, out r);
      if (st != 0) { return "class83 status=0x" + st.ToString("X8"); }
      int v = b[0]; int type = v & 7; int signer = (v >> 3) & 7; int audit = (v >> 7) & 1;
      string tn = type == 0 ? "None" : (type == 1 ? "ProtLight" : (type == 2 ? "Prot" : "type" + type));
      string sn = signer == 0 ? "Authenticode" : (signer == 1 ? "Antimalware" : (signer == 2 ? "Lsa" : (signer == 3 ? "WinSystem" : (signer == 4 ? "App" : "signer" + signer))));
      return "byte=0x" + v.ToString("X2") + " " + tn + "/" + sn + (audit == 1 ? " AUDIT" : "") + " (ret=" + r + ")";
    } finally { CloseHandle(h); }
  }
}
"@
$lines = @()
foreach ($p in @($args)) {
    if ($p -notmatch '^\d+$') { continue }
    $n = try { (Get-Process -Id ([int]$p) -ErrorAction Stop).ProcessName } catch { 'gone' }
    $lines += ("{0,-7} {1,-16} {2}" -f $p, $n, [PplQ]::Query([int]$p))
}
foreach ($l in $lines) { Write-Output $l }
if ($Out) { Set-Content -Path $Out -Value $lines -Encoding UTF8 }
