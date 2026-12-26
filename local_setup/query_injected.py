"""Ask the kernel whether it injected a given PID, and print the armed state.

IOCTL_QUERY_INJECTED is the only trusted answer - the driver records what it
APC-injected itself, so this survives the target hiding its module list. Both
this and QUERY_STATE are refused unless the caller holds TRUSTED, and there is
one trust slot, so the GUI has to be closed first.

usage: query_injected.py <pid> [<pid> ...]
"""
import ctypes
import ctypes.wintypes as wt
import json
import struct
import sys

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateFileW.restype = ctypes.c_void_p
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                            wt.DWORD, wt.DWORD, ctypes.c_void_p]
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD,
                                ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD),
                                ctypes.c_void_p]
k32.CloseHandle.argtypes = [ctypes.c_void_p]

GENERIC_RW = 0xC0000000
OPEN_EXISTING = 3
def ctl(func): return (0x22 << 16) | (func << 2)
IOCTL_SEND = ctl(0x801)
IOCTL_QUERY_INJECTED = ctl(0x803)
IOCTL_QUERY_STATE = ctl(0x804)
ROLES = {0: 'not injected', 1: 'game', 2: 'sensor'}

def send(h, data):
    buf = ctypes.create_string_buffer(data, len(data))
    ret = wt.DWORD(0)
    return 0 if k32.DeviceIoControl(h, IOCTL_SEND, buf, len(data), None, 0,
                                    ctypes.byref(ret), None) else ctypes.get_last_error()

def state(h):
    buf = ctypes.create_string_buffer(32768)
    ret = wt.DWORD(0)
    if not k32.DeviceIoControl(h, IOCTL_QUERY_STATE, None, 0, buf, 32768, ctypes.byref(ret), None):
        return 'QUERY_STATE failed, win32 %d' % ctypes.get_last_error()
    return json.dumps(json.loads(buf.raw[:ret.value].decode('utf-8')), ensure_ascii=False)

h = k32.CreateFileW(r'\\.\Peregrine', GENERIC_RW, 0, None, OPEN_EXISTING, 0, None)
if h in (None, ctypes.c_void_p(-1).value):
    raise SystemExit('CreateFileW(\\\\.\\Peregrine) failed: %d (driver down)'
                     % ctypes.get_last_error())
try:
    err = send(h, bytes([18]))  # TRUST_CALLER
    if err:
        raise SystemExit('TRUST_CALLER err=%d (trust slot held by another process)' % err)
    print('STATE %s' % state(h))
    for arg in sys.argv[1:]:
        pid = int(arg)
        inp = ctypes.create_string_buffer(struct.pack('<I', pid), 4)
        outb = ctypes.create_string_buffer(4)
        ret = wt.DWORD(0)
        if not k32.DeviceIoControl(h, IOCTL_QUERY_INJECTED, inp, 4, outb, 4, ctypes.byref(ret), None):
            print('pid %d: QUERY_INJECTED failed, win32 %d' % (pid, ctypes.get_last_error()))
            continue
        if ret.value != 4:
            print('pid %d: QUERY_INJECTED returned %d bytes' % (pid, ret.value))
            continue
        role = struct.unpack('<I', outb.raw[:4])[0]
        print('pid %d: role %d (%s)' % (pid, role, ROLES.get(role, 'unknown role')))
finally:
    k32.CloseHandle(h)
