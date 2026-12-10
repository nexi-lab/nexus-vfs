"""Create and verify owner-private Node discovery paths with Windows security descriptors."""
import ctypes as c
from ctypes import wintypes as w
import msvcrt
import os


adv = c.WinDLL('advapi32', use_last_error=True)
kernel = c.WinDLL('kernel32', use_last_error=True)
ptr = c.c_void_p
out_ptr = c.POINTER(ptr)


def prototype(fn, result, *args):
    fn.restype = result
    fn.argtypes = args
    return fn


def checked(ok):
    if not ok:
        raise c.WinError(c.get_last_error())


class AclSizeInformation(c.Structure):
    _fields_ = [('ace_count', w.DWORD), ('bytes_in_use', w.DWORD), ('bytes_free', w.DWORD)]


class Trustee(c.Structure):
    _fields_ = [('multiple', ptr), ('operation', w.DWORD), ('form', w.DWORD),
                ('type', w.DWORD), ('name', ptr)]


class AccessEntry(c.Structure):
    _fields_ = [('rights', w.DWORD), ('mode', w.DWORD), ('inheritance', w.DWORD),
                ('trustee', Trustee)]


class ObjectsAndSid(c.Structure):
    _fields_ = [('present', w.DWORD), ('object_type', c.c_byte * 16),
                ('inherited_type', c.c_byte * 16), ('sid', ptr)]


class Attributes(c.Structure):
    _fields_ = [('length', w.DWORD), ('descriptor', ptr), ('inherit', w.BOOL)]


local_free = prototype(kernel.LocalFree, ptr, ptr)
token_info = prototype(adv.GetTokenInformation, w.BOOL, w.HANDLE, w.DWORD, ptr, w.DWORD, c.POINTER(w.DWORD))
close_handle = prototype(kernel.CloseHandle, w.BOOL, w.HANDLE)
sid_to_text = prototype(adv.ConvertSidToStringSidW, w.BOOL, ptr, out_ptr)
descriptor_from_text = prototype(adv.ConvertStringSecurityDescriptorToSecurityDescriptorW,
                                 w.BOOL, w.LPCWSTR, w.DWORD, out_ptr, ptr)
named_security = prototype(adv.GetNamedSecurityInfoW, w.DWORD, w.LPCWSTR, w.DWORD, w.DWORD,
                           out_ptr, ptr, out_ptr, ptr, out_ptr)
control_bits = prototype(adv.GetSecurityDescriptorControl, w.BOOL, ptr, c.POINTER(w.WORD), c.POINTER(w.DWORD))
acl_information = prototype(adv.GetAclInformation, w.BOOL, ptr, c.POINTER(AclSizeInformation),
                            w.DWORD, w.DWORD)
entries_from_acl = prototype(adv.GetExplicitEntriesFromAclW, w.DWORD, ptr, c.POINTER(w.ULONG),
                             c.POINTER(c.POINTER(AccessEntry)))
create_directory = prototype(kernel.CreateDirectoryW, w.BOOL, w.LPCWSTR, c.POINTER(Attributes))
create_file = prototype(kernel.CreateFileW, w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD,
                        c.POINTER(Attributes), w.DWORD, w.DWORD, w.HANDLE)


def sid_text(sid):
    value = ptr()
    checked(sid_to_text(sid, c.byref(value)))
    try:
        return c.wstring_at(value)
    finally:
        local_free(value)


def current_sid():
    # GetCurrentThreadEffectiveToken() is a Windows SDK inline pseudo-handle.
    # It follows impersonation and requires no handle allocation or close.
    token = w.HANDLE(-6)
    size = w.DWORD()
    token_info(token, 1, None, 0, c.byref(size))  # TokenUser
    if c.get_last_error() != 122 or not size.value:  # ERROR_INSUFFICIENT_BUFFER
        raise c.WinError(c.get_last_error())
    data = c.create_string_buffer(size.value)
    checked(token_info(token, 1, data, size, c.byref(size)))
    # TOKEN_USER begins with SID_AND_ATTRIBUTES.Sid, owned by data.
    return sid_text(ptr.from_buffer(data).value)


def owner_only(path):
    owner, dacl, descriptor = ptr(), ptr(), ptr()
    # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
    result = named_security(str(path), 1, 5, c.byref(owner), None, c.byref(dacl),
                            None, c.byref(descriptor))
    if result:
        raise c.WinError(result)
    try:
        control, revision = w.WORD(), w.DWORD()
        checked(control_bits(descriptor, c.byref(control), c.byref(revision)))
        if not (owner and dacl and control.value & 0x1000):  # SE_DACL_PROTECTED
            return False
        sid = current_sid()
        if sid_text(owner) != sid:
            return False
        size = AclSizeInformation()
        checked(acl_information(dacl, c.byref(size), c.sizeof(size), 2))  # AclSizeInformation
        count, entries = w.ULONG(), c.POINTER(AccessEntry)()
        result = entries_from_acl(dacl, c.byref(count), c.byref(entries))
        if result:
            raise c.WinError(result)
        try:
            if not count.value or count.value != size.ace_count:
                return False
            for i in range(count.value):
                entry = entries[i]
                if entry.mode != 1 or entry.trustee.multiple:  # GRANT_ACCESS
                    return False
                if entry.trustee.form == 0:  # TRUSTEE_IS_SID
                    rule_sid = entry.trustee.name
                elif entry.trustee.form == 3:  # TRUSTEE_IS_OBJECTS_AND_SID
                    rule_sid = c.cast(entry.trustee.name, c.POINTER(ObjectsAndSid)).contents.sid
                else:
                    return False
                if not rule_sid or sid_text(rule_sid) != sid:
                    return False
            return True
        finally:
            local_free(entries)
    finally:
        local_free(descriptor)


def create(path, *, directory=False, payload=None):
    sid = current_sid()
    descriptor = ptr()
    inherit = 'OICI' if directory else ''
    checked(descriptor_from_text(f'O:{sid}D:P(A;{inherit};FA;;;{sid})', 1,
                                 c.byref(descriptor), None))
    attributes = Attributes(c.sizeof(Attributes), descriptor, False)
    try:
        if directory:
            checked(create_directory(str(path), c.byref(attributes)))
        else:
            handle = create_file(str(path), 0x40000000, 0, c.byref(attributes), 1, 0x80, None)
            if handle == ptr(-1).value:
                raise c.WinError(c.get_last_error())
            try:
                fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
            except OSError:
                close_handle(handle)
                raise
            with os.fdopen(fd, 'wb') as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
    finally:
        local_free(descriptor)
