"""Arm the Peregrine kernel for one game lane, then release trust by exiting.

Run BEFORE the GUI: the driver trusts exactly one process and clears it on
process exit (AppState.c StateTrustPid / StateOnProcessExit), so a short-lived
arm pass cannot steal the GUI's slot.
"""
import ctypes, ctypes.wintypes as wt, json, os, sys, time
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x80
INVALID = ctypes.c_void_p(-1).value
DEVICE = r'\\.\Peregrine'
DEST = r'C:\Peregrine'
# Lanes on one rig: ats = stock payloads on Avatar Star, yrzx = the YrzxMenu
# payload on 异人之下, zzz = the loader probe on Zenless Zone Zero (HoYo Play /
# Steam build; mhypbase + HoYoKProtect own the kernel, so zzz runs
# ZzzProbe_x64.dll to log module loads from inside before the AC driver is up).
# Default stays ats.
LANES = {
    'ats': (r'D:\AvatarStar_Full_4.11.2026\AvatarStar_Full_4.11.2026\AvatarStar\Client.exe',
            'PeregrineGame_x64.dll'),
    'yrzx': (r'C:\Program Files (x86)\异人之下(2001933)\YiRenZhiXia.exe',
             'YrzxMenu_x64.dll'),
    'zzz': (r'D:\SteamLibrary\steamapps\common\Zenless Zone Zero\games\ZenlessZoneZero Game\ZenlessZoneZero.exe',
            'ZzzClient_x64.dll'),
    'zzzhook': (r'D:\SteamLibrary\steamapps\common\Zenless Zone Zero\games\ZenlessZoneZero Game\ZenlessZoneZero.exe',
                'PeregrineGame_x64.dll'),
}
_lane = sys.argv[sys.argv.index('--lane') + 1] if '--lane' in sys.argv else 'ats'
if _lane not in LANES:
    raise SystemExit('unknown lane: %s' % _lane)
CLIENT, GAME_X64 = LANES[_lane]

k32.CreateFileW.restype = ctypes.c_void_p
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
k32.CloseHandle.restype = wt.BOOL
k32.CloseHandle.argtypes = [ctypes.c_void_p]
k32.GetFinalPathNameByHandleW.restype = wt.DWORD
k32.GetFinalPathNameByHandleW.argtypes = [ctypes.c_void_p, wt.LPWSTR, wt.DWORD, wt.DWORD]


def ctl(func):
    return (0x22 << 16) | (func << 2)


IOCTL_SEND = ctl(0x801)
IOCTL_QUERY_STATE = ctl(0x804)


def open_device():
    h = k32.CreateFileW(DEVICE, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
    if h in (None, INVALID, 0):
        raise OSError(ctypes.get_last_error(), 'CreateFileW(\\\\.\\Peregrine) failed')
    return h


def send(h, data):
    buf = ctypes.create_string_buffer(data, len(data))
    ret = wt.DWORD(0)
    ok = k32.DeviceIoControl(h, IOCTL_SEND, buf, len(data), None, 0, ctypes.byref(ret), None)
    return 0 if ok else ctypes.get_last_error()


def query_state(h):
    buf = ctypes.create_string_buffer(32768)
    ret = wt.DWORD(0)
    if not k32.DeviceIoControl(h, IOCTL_QUERY_STATE, None, 0, buf, 32768, ctypes.byref(ret), None):
        raise OSError(ctypes.get_last_error(), 'QUERY_STATE failed')
    return json.loads(buf.raw[:ret.value].decode('utf-8'))


def nt_path(path):
    h = k32.CreateFileW(path, 0x80, 7, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
    if h in (None, INVALID, 0):
        raise OSError(ctypes.get_last_error(), 'cannot open %s' % path)
    buf = ctypes.create_unicode_buffer(1024)
    n = k32.GetFinalPathNameByHandleW(h, buf, 1024, 2)
    k32.CloseHandle(h)
    if n == 0 or n >= 1024:
        raise OSError('GetFinalPathNameByHandleW failed for %s' % path)
    return buf.value


def main():
    print('lane %s -> %s | game-x64 %s' % (_lane, CLIENT, GAME_X64), flush=True)
    if not os.path.exists(CLIENT):
        print('FAIL client not found: %s' % CLIENT, flush=True)
        return 1
    try:
        h = open_device()
    except OSError as e:
        print('FAIL device: %s (driver not running?)' % e, flush=True)
        return 1
    try:
        err = send(h, bytes([18]))  # TRUST_CALLER
        if err != 0:
            print('FAIL trust unavailable (err=%d) — another process holds the trust slot; '
                  'close peregrine-tauri (the GUI owns it while running) and re-run' % err, flush=True)
            return 1
        st = query_state(h)
        print('STATE-BEFORE ' + json.dumps(st), flush=True)
        # cmd 14 clears both role target lists (a leftover Yrzx target would otherwise stay armed)
        # and turns injection off; the flag is turned back on below.
        e = send(h, bytes([14]))
        print('%s clear targets (err=%d)' % ('PASS' if e == 0 else 'FAIL', e), flush=True)
        for cmd, name in ((8, GAME_X64), (9, 'PeregrineGame_x86.dll'),
                          (15, 'PeregrineSensor_x64.dll'), (16, 'PeregrineSensor_x86.dll')):
            p = os.path.join(DEST, name)
            e = send(h, bytes([cmd]) + p.encode('utf-16-le'))
            print('%s set dll %s (err=%d)' % ('PASS' if e == 0 else 'FAIL', name, e), flush=True)

        tcli = nt_path(CLIENT)
        e = send(h, bytes([10]) + tcli.encode('utf-16-le'))  # ADD_GAME_TARGET
        print('%s add game target %s (err=%d)' % ('PASS' if e == 0 else 'FAIL', tcli, e), flush=True)
        if '--sensor' in sys.argv:
            sensor = sys.argv[sys.argv.index('--sensor') + 1]
            tsen = nt_path(sensor)
            e = send(h, bytes([17]) + tsen.encode('utf-16-le'))  # ADD_SENSOR_TARGET
            print('%s add sensor target %s (err=%d)' % ('PASS' if e == 0 else 'FAIL', tsen, e), flush=True)
        e = send(h, bytes([11, 1]))  # SET_INJECTION_ENABLED
        print('%s enable injection (err=%d)' % ('PASS' if e == 0 else 'FAIL', e), flush=True)
        print('STATE-AFTER ' + json.dumps(query_state(h)), flush=True)
        return 0
    finally:
        k32.CloseHandle(h)


if __name__ == '__main__':
    sys.exit(main())
