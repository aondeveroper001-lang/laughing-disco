# Drives the PPL stamp commands straight at the device so the audit-mode question gets answered
# without a GUI button: cmd 4 = SetPpl with an optional flag word after the HANDLE-sized PID
# (bit0 -> PS_PROTECTION bit 3, the "audit" flag), cmd 19 = ClearPpl.
# On 26200 that bit is inert in the access check (RtlTestProtectedAccess masks the byte &7 and >>4),
# so `audit` and `set` deny identically - this script is how that is shown rather than asserted.
# An old deployed driver that has no cmd 19 shows it as a non-zero err here, not as a wrong answer.
import ctypes, ctypes.wintypes as wt, json, sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
GENERIC_READ = 0x80000000; GENERIC_WRITE = 0x40000000; OPEN_EXISTING = 3; FILE_ATTRIBUTE_NORMAL = 0x80
INVALID = ctypes.c_void_p(-1).value
DEVICE = r'\\.\Peregrine'
k32.CreateFileW.restype = ctypes.c_void_p
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.DWORD.__class__]
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
k32.CloseHandle.argtypes = [ctypes.c_void_p]
def ctl(f): return (0x22 << 16) | (f << 2)
IOCTL_SEND = ctl(0x801); IOCTL_QUERY_STATE = ctl(0x804)
CMD_SET_PPL = 4
CMD_CLEAR_PPL = 19
CMD_TRUST_CALLER = 18

def open_device():
    h = k32.CreateFileW(DEVICE, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
    if h in (None, INVALID, 0): raise OSError(ctypes.get_last_error(), 'CreateFileW device failed')
    return h

def send(h, data):
    buf = ctypes.create_string_buffer(data, len(data)); ret = wt.DWORD(0)
    return 0 if k32.DeviceIoControl(h, IOCTL_SEND, buf, len(data), None, 0, ctypes.byref(ret), None) else ctypes.get_last_error()

def query_state(h):
    buf = ctypes.create_string_buffer(32768); ret = wt.DWORD(0)
    if not k32.DeviceIoControl(h, IOCTL_QUERY_STATE, None, 0, buf, 32768, ctypes.byref(ret), None):
        raise OSError(ctypes.get_last_error(), 'QUERY_STATE failed')
    return json.loads(buf.raw[:ret.value].decode('utf-8'))

def main():
    if len(sys.argv) < 2:
        print('usage: ppl_audit_stamp.py state | set <pid> | audit <pid> | clear <pid>'); return 1
    mode = sys.argv[1]
    pid = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    try:
        h = open_device()
    except OSError as e:
        print('ABORT CreateFileW %s err=%d (device SDDL is SYSTEM+Administrators: run elevated)' % (DEVICE, e.errno))
        return 2
    try:
        trust = send(h, bytes([CMD_TRUST_CALLER]))
        print('trust err=%d%s' % (trust, '' if trust == 0 else '  <- another pid owns the single TRUST slot; it is only released on that process exit, so every command below reports err=5 too'))
        if mode == 'state':
            print('STATE ' + json.dumps(query_state(h))); return 0
        if mode == 'clear':
            print('clear-ppl pid=%d err=%d%s' % (pid, send(h, bytes([CMD_CLEAR_PPL]) + pid.to_bytes(8, 'little')),
                  '' if trust == 0 else ' (unreliable: no trust)'))
        else:
            audit = 1 if mode == 'audit' else 0
            payload = bytes([CMD_SET_PPL]) + pid.to_bytes(8, 'little') + audit.to_bytes(4, 'little')
            print('set-ppl pid=%d audit=%d err=%d' % (pid, audit, send(h, payload)))
        print('STATE ' + json.dumps(query_state(h)))
        return 0
    finally:
        k32.CloseHandle(h)

if __name__ == '__main__':
    sys.exit(main())
