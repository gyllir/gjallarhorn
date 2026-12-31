# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""File ownership, locks, terminal input and named pipes on Windows."""

import ctypes
import os
import stat
import sys
import time
from ctypes import wintypes
from multiprocessing.connection import Client, Listener
from pathlib import Path

assert sys.platform == "win32"

import msvcrt

_ADVAPI = ctypes.WinDLL("advapi32", use_last_error=True)
_KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
_P = ctypes.c_void_p
_KERNEL.GetCurrentProcess.restype = wintypes.HANDLE
_KERNEL.CloseHandle.argtypes = [wintypes.HANDLE]
_KERNEL.LocalFree.argtypes = [_P]
_KERNEL.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
_KERNEL.CreateFileW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    _P,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.HANDLE,
]
_KERNEL.CreateFileW.restype = wintypes.HANDLE
_KERNEL.SetFileInformationByHandle.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    _P,
    wintypes.DWORD,
]
_ADVAPI.OpenProcessToken.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.HANDLE),
]
_ADVAPI.GetTokenInformation.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    _P,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_ADVAPI.ConvertSidToStringSidW.argtypes = [_P, ctypes.POINTER(_P)]
_ADVAPI.GetNamedSecurityInfoW.argtypes = [
    wintypes.LPCWSTR,
    ctypes.c_int,
    wintypes.DWORD,
    *([ctypes.POINTER(_P)] * 5),
]
_ADVAPI.GetSecurityInfo.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    wintypes.DWORD,
    *([ctypes.POINTER(_P)] * 5),
]
_ADVAPI.GetAce.argtypes = [_P, wintypes.DWORD, ctypes.POINTER(_P)]

# SYSTEM, Administrators and TrustedInstaller. They can change every file anyway.
_ADMIN = {
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
}
# Create, append, extended attributes, delete child, attributes, delete, DACL, owner and generic.
_WRITE = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x50000000
_INHERIT_ONLY = 0x8


def _sid(pointer) -> str:
    text = _P()
    if not _ADVAPI.ConvertSidToStringSidW(pointer, ctypes.byref(text)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.wstring_at(text.value)
    finally:
        _KERNEL.LocalFree(text)


def _user() -> str:
    token = wintypes.HANDLE()
    if not _ADVAPI.OpenProcessToken(_KERNEL.GetCurrentProcess(), 0x8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD()
        buffer = ctypes.create_string_buffer(256)
        # TokenUser starts with a pointer to the SID.
        if not _ADVAPI.GetTokenInformation(token, 1, buffer, len(buffer), ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return _sid(ctypes.cast(buffer, ctypes.POINTER(_P))[0])
    finally:
        _KERNEL.CloseHandle(token)


def _only_trusted(target: Path | int, denied: int) -> bool:
    """Whether the owner and everyone holding a `denied` right is this user or an administrator."""
    owner, acl, descriptor = _P(), _P(), _P()
    out = (ctypes.byref(owner), None, ctypes.byref(acl), None, ctypes.byref(descriptor))
    if isinstance(target, int):
        code = _ADVAPI.GetSecurityInfo(msvcrt.get_osfhandle(target), 1, 0x5, *out)
    else:
        code = _ADVAPI.GetNamedSecurityInfoW(str(target), 1, 0x5, *out)
    if code:
        raise ctypes.WinError(code)
    try:
        trusted = _ADMIN | {_user()}
        # Without an access list everyone has full access.
        if _sid(owner) not in trusted or not acl.value:
            return False
        for index in range(ctypes.cast(acl.value + 4, ctypes.POINTER(wintypes.WORD))[0]):
            ace = _P()
            if not _ADVAPI.GetAce(acl, index, ctypes.byref(ace)) or not ace.value:
                raise ctypes.WinError(ctypes.get_last_error())
            kind, flags = ctypes.cast(ace.value, ctypes.POINTER(wintypes.BYTE))[0:2]
            mask = ctypes.cast(ace.value + 4, ctypes.POINTER(wintypes.DWORD))[0]
            # A deny entry only removes rights, so ignoring it errs on the safe side.
            if kind == 1 or flags & _INHERIT_ONLY or not mask & denied:
                continue
            # Refuse conditional and object entries. OWNER RIGHTS applies to the checked owner.
            if kind != 0 or _sid(ace.value + 8) not in trusted | {"S-1-3-4"}:
                return False
        return True
    finally:
        _KERNEL.LocalFree(descriptor)


def trusted_directory(path: Path) -> bool:
    info = path.lstat()
    return (
        stat.S_ISDIR(info.st_mode)
        and not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        and _only_trusted(path, _WRITE)
    )


def trusted_file(path: Path, fd: int, *, private: bool) -> bool:
    """Check the open file. A private one cannot even be read by other accounts."""
    link, info = path.lstat(), os.fstat(fd)
    return (
        stat.S_ISREG(info.st_mode)
        and not link.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        and (link.st_dev, link.st_ino) == (info.st_dev, info.st_ino)
        and info.st_nlink == 1
        and _only_trusted(fd, 0xFFFFFFFF if private else _WRITE)
    )


def _create(path: Path, access: int, disposition: int) -> int:
    # Share everything, so that a reader never prevents a replacement. Open a link itself.
    handle = _KERNEL.CreateFileW(str(path), access, 0x7, None, disposition, 0x200080, None)
    if handle in (None, wintypes.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


def open_shared(path: Path, flags: int) -> int:
    """Like `os.open`, but another process can still replace the file."""
    access = {os.O_RDONLY: 0x80000000, os.O_WRONLY: 0x40000000, os.O_RDWR: 0xC0000000}[flags & 3]
    # CREATE_NEW, OPEN_ALWAYS or OPEN_EXISTING.
    disposition = 1 if flags & os.O_EXCL else 4 if flags & os.O_CREAT else 3
    handle = _create(path, access | 0x100000, disposition)
    try:
        return msvcrt.open_osfhandle(handle, flags & os.O_APPEND)
    except BaseException:
        _KERNEL.CloseHandle(handle)
        raise


def replace(source: Path, target: Path) -> None:
    """Replace a file even while others read it. They keep the previous content."""
    name = str(target.absolute()).encode("utf-16-le")

    class Rename(ctypes.Structure):
        _fields_ = [
            ("flags", wintypes.DWORD),
            ("root", wintypes.HANDLE),
            ("length", wintypes.DWORD),
            ("name", ctypes.c_char * (len(name) + 2)),
        ]

    # Replace the target, with POSIX semantics.
    info = Rename(flags=0x1 | 0x2, root=None, length=len(name))
    ctypes.memmove(ctypes.addressof(info) + Rename.name.offset, name, len(name))
    # DELETE and SYNCHRONIZE. 22 is FileRenameInfoEx.
    handle = _create(source, 0x110000, 3)
    try:
        if not _KERNEL.SetFileInformationByHandle(
            handle, 22, ctypes.byref(info), ctypes.sizeof(info)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        _KERNEL.CloseHandle(handle)


def lock(fd: int) -> None:
    """Lock until the descriptor closes. The locked byte lies beyond any content."""
    position = os.lseek(fd, 0, os.SEEK_CUR)
    os.lseek(fd, 0x7FFFFFFE, os.SEEK_SET)
    try:
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    except OSError as exc:
        raise BlockingIOError from exc
    finally:
        os.lseek(fd, position, os.SEEK_SET)


def system_program(name: str) -> str:
    """Resolve below the system directory without trusting the environment."""
    buffer = ctypes.create_unicode_buffer(260)
    # Usually C:\\Windows\\System32, whatever the environment claims.
    if not 0 < _KERNEL.GetSystemDirectoryW(buffer, len(buffer)) < len(buffer):
        raise OSError("Missing system directory")
    return str(Path(buffer.value) / name)


def discard_input() -> None:
    while msvcrt.kbhit():
        msvcrt.getwch()


def read_line(deadline: float, *, echo: bool = True) -> str:
    """Read one line from the console, or raise at the deadline."""
    line = ""
    while time.monotonic() < deadline:
        if not msvcrt.kbhit():
            time.sleep(0.02)
            continue
        key = msvcrt.getwch()
        if key in "\r\n":
            print(file=sys.stderr, flush=True)
            return line
        if key == "\x03":
            raise KeyboardInterrupt
        if key == "\x1a":
            raise EOFError
        if key in "\0\xe0":
            # The second half of a function or arrow key.
            msvcrt.getwch()
        elif key == "\b":
            if line:
                line = line[:-1]
                if echo:
                    print("\b \b", end="", file=sys.stderr, flush=True)
        elif key.isprintable():
            line += key
            if echo:
                print(key, end="", file=sys.stderr, flush=True)
    raise TimeoutError


class Pipe:
    """The few socket operations of the reviewer protocol on a named pipe.

    The default access list of a pipe lets only this user and administrators write to it.
    """

    def __init__(self, connection):
        self._connection = connection
        self._timeout: float | None = None
        self._rest = b""

    @classmethod
    def connect(cls, address: str, timeout: float) -> "Pipe":
        from .client import _within

        # The library waits up to 20 seconds while other requests occupy the pipe.
        found: list = []
        _within(time.monotonic() + timeout, lambda: found.append(Client(address, "AF_PIPE")))
        channel = cls(found[0])
        channel.settimeout(timeout)
        return channel

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._connection.close()

    def settimeout(self, seconds: float | None) -> None:
        self._timeout = seconds

    def _send(self, *messages: bytes) -> None:
        def send():
            for message in messages:
                self._connection.send_bytes(message)

        if self._timeout is None:
            return send()
        from .client import _within

        # A write waits without a limit until the other side reads.
        _within(time.monotonic() + self._timeout, send)

    def sendall(self, data: bytes) -> None:
        self._send(*(data[start : start + 65536] for start in range(0, len(data), 65536)))

    def shutdown(self, _how: int) -> None:
        # An empty message ends the request, since a pipe cannot be closed in one direction.
        self._send(b"")

    def recv(self, limit: int) -> bytes:
        if not self._rest:
            try:
                if not self._connection.poll(self._timeout):
                    raise TimeoutError
                self._rest = self._connection.recv_bytes(65536)
            except (EOFError, BrokenPipeError):
                return b""
        data, self._rest = self._rest[:limit], self._rest[limit:]
        return data


class PipeListener:
    """Accept reviewer connections. Creation fails if another process already serves the name."""

    def __init__(self, address: str):
        self._listener = Listener(address, "AF_PIPE")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._listener.close()

    def accept(self) -> tuple[Pipe, None]:
        return Pipe(self._listener.accept()), None
