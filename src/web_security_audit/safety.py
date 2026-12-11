"""Bounded, no-follow filesystem access and exclusive report creation.

POSIX traversal is anchored to directory descriptors. Windows traversal pins
ancestor directories without delete sharing and rejects reparse-point handles.
Neither this module nor the built-in audit engine opens network connections.
"""

from __future__ import annotations

import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from .common import AuditError


def local_path(value) -> Path:
    value = os.fspath(value)
    if "://" in value or value.startswith(("\\\\", "//")):
        raise AuditError("NONLOCAL_PATH", "Only local filesystem paths are supported.")
    result = Path(os.path.abspath(os.path.expanduser(value)))
    if os.name == "nt":
        import ctypes

        get_type = ctypes.windll.kernel32.GetDriveTypeW
        if get_type(str(result.anchor)) == 4:
            raise AuditError("NONLOCAL_PATH", "Mapped network drives are not supported.")
    return result


def parts(relative: str):
    if not relative:
        return ()
    p = PurePosixPath(relative)
    if (
        p.is_absolute()
        or "\\" in relative
        or ":" in relative
        or any(item in ("", ".", "..") or re.search(r"[\x00-\x1f\x7f]", item) for item in relative.split("/"))
    ):
        raise AuditError("UNSAFE_PATH", "Paths must be bounded relative file names.")
    return p.parts


def _windows_api():
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.GetFileInformationByHandleEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    return kernel


def _win_open(path: Path, directory=True):
    import ctypes
    from ctypes import wintypes

    class AttributeTag(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]

    kernel = _windows_api()
    handle = kernel.CreateFileW(
        str(path),
        0 if directory else 0x80000000,
        3 if directory else 1,
        None,
        3,
        0x00200000 | 0x02000000,
        None,
    )
    if handle == ctypes.c_void_p(-1).value:
        raise AuditError("UNREADABLE_PATH", "Path is unavailable, locked, or cannot be read safely.")
    info = AttributeTag()
    if not kernel.GetFileInformationByHandleEx(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
        kernel.CloseHandle(handle)
        raise AuditError("UNREADABLE_PATH", "File metadata could not be checked.")
    if info.attributes & 0x400 or bool(info.attributes & 0x10) != directory:
        kernel.CloseHandle(handle)
        raise AuditError("UNSAFE_PATH", "Reparse points and unexpected file types are rejected.")
    return handle


class SafeRoot:
    def __init__(self, root):
        self.path = local_path(root)
        self.fd = None
        self.handles = []

    def __enter__(self):
        try:
            if os.name == "nt":
                current = Path(self.path.anchor)
                self.handles.append(_win_open(current))
                for component in self.path.parts[1:]:
                    current = current / component
                    self.handles.append(_win_open(current))
            else:
                self.fd = os.open(self.path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                for component in self.path.parts[1:]:
                    new = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self.fd)
                    os.close(self.fd)
                    self.fd = new
            return self
        except (OSError, AuditError):
            self.__exit__(None, None, None)
            raise AuditError("UNSAFE_ROOT", "Root must be an accessible physical local directory.") from None

    def __exit__(self, *_):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        for handle in reversed(self.handles):
            _windows_api().CloseHandle(handle)
        self.handles.clear()

    @contextmanager
    def directory(self, relative=""):
        components = parts(relative)
        handles = []
        fd = None
        try:
            if os.name == "nt":
                current = self.path
                for component in components:
                    current = current / component
                    handles.append(_win_open(current))
                yield str(current)
            else:
                fd = os.dup(self.fd)
                for component in components:
                    new = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    os.close(fd)
                    fd = new
                yield fd
        except OSError:
            raise AuditError("UNREADABLE_PATH", "Directory changed or cannot be read safely.") from None
        finally:
            if fd is not None:
                os.close(fd)
            for handle in reversed(handles):
                _windows_api().CloseHandle(handle)

    def read(self, relative: str, limit: int) -> bytes:
        components = parts(relative)
        if not components:
            raise AuditError("UNSAFE_PATH", "A file name is required.")
        parent = "/".join(components[:-1])
        try:
            with self.directory(parent) as anchor:
                if os.name == "nt":
                    import msvcrt

                    handle = _win_open(Path(anchor) / components[-1], directory=False)
                    try:
                        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
                    except OSError:
                        _windows_api().CloseHandle(handle)
                        raise
                else:
                    fd = os.open(components[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=anchor)
                with os.fdopen(fd, "rb") as source:
                    before = os.fstat(source.fileno())
                    if not stat.S_ISREG(before.st_mode) or before.st_nlink > 1:
                        raise AuditError("UNSAFE_FILE", "Only regular, non-hardlinked files may be read.")
                    if before.st_size > limit:
                        raise AuditError("FILE_LIMIT", "File exceeds the configured limit.")
                    data = source.read(limit + 1)
                    after = os.fstat(source.fileno())
                    if len(data) > limit:
                        raise AuditError("FILE_LIMIT", "File exceeds the configured limit.")
                    if (before.st_ino, before.st_size, before.st_mtime_ns) != (
                        after.st_ino,
                        after.st_size,
                        after.st_mtime_ns,
                    ):
                        raise AuditError("FILE_CHANGED", "File changed while being read.")
                    return data
        except OSError:
            raise AuditError("UNREADABLE_FILE", "File changed or cannot be read safely.") from None


def read_local(value, limit=8_388_608):
    path = local_path(value)
    with SafeRoot(path.parent) as root:
        return root.read(path.name, limit)


def deny_dynamic(target=None, dynamic=False):
    if dynamic or target:
        raise AuditError("DYNAMIC_UNSUPPORTED", "Active network testing is not implemented and is refused.")


def write_new_directory(output, contents: dict[str, str], target_root=None):
    """Never overwrite, follow links, or write inside the audited project."""
    destination = local_path(output)
    if target_root:
        target = local_path(target_root)
        if destination == target or target in destination.parents:
            raise AuditError("OUTPUT_IN_TARGET", "Reports must be written outside the audited project.")
    if destination == destination.parent:
        raise AuditError("INVALID_OUTPUT", "An explicit new output directory is required.")
    for name in contents:
        if len(parts(name)) != 1:
            raise AuditError("INVALID_OUTPUT", "Output names must be fixed file names.")
    try:
        with SafeRoot(destination.parent) as parent:
            with parent.directory() as anchor:
                if os.name == "nt":
                    os.mkdir(destination, 0o700)
                else:
                    os.mkdir(destination.name, 0o700, dir_fd=anchor)
            with SafeRoot(destination) as created:
                with created.directory() as anchor:
                    for name, text in contents.items():
                        if os.name == "nt":
                            fd = os.open(str(destination / name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        else:
                            fd = os.open(
                                name,
                                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                0o600,
                                dir_fd=anchor,
                            )
                        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as output_file:
                            output_file.write(text)
        return destination
    except OSError:
        raise AuditError(
            "OUTPUT_WRITE_FAILED",
            "Output must be a new directory under an existing safe parent; partial output may remain.",
        ) from None
