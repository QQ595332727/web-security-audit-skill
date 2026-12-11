"""Bounded external processes with clean environments and process-tree cleanup."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .common import AuditError
from .safety import SafeRoot, local_path


@dataclass(frozen=True)
class ProcessResult:
    returncode: int | None
    stdout: bytes
    error: str | None


def clean_environment(home: Path, target: Path | None = None):
    result = {}
    for name in ("SYSTEMROOT", "WINDIR", "LANG", "LC_ALL"):
        if name in os.environ:
            result[name] = os.environ[name]
    paths = []
    for raw in os.environ.get("PATH", "").split(os.pathsep):
        if not raw or not Path(raw).is_absolute():
            continue
        try:
            path = local_path(raw).resolve()
        except (AuditError, OSError):
            continue
        if target and (path == target or target in path.parents):
            continue
        if path == Path.cwd().resolve():
            continue
        paths.append(str(path))
    result.update(
        {
            "PATH": os.pathsep.join(paths),
            "HOME": str(home),
            "USERPROFILE": str(home),
            "APPDATA": str(home),
            "LOCALAPPDATA": str(home),
            "XDG_CONFIG_HOME": str(home),
            "XDG_CACHE_HOME": str(home),
            "TMPDIR": str(home),
            "TMP": str(home),
            "TEMP": str(home),
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
            "PYTHONUTF8": "1",
            "NO_COLOR": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return result


def executable(name: str, target: Path, override=None):
    if name not in ("gitleaks", "semgrep"):
        raise AuditError("UNKNOWN_TOOL", "Unsupported tool.")
    with SafeRoot(target) as scoped_root:
        target = scoped_root.path
    env = clean_environment(Path.cwd().resolve(), target)
    candidate = override
    if not candidate:
        # Never let Windows implicitly search the current working directory.
        filename = name + ".exe" if os.name == "nt" else name
        for directory in env["PATH"].split(os.pathsep):
            if not directory:
                continue
            possible = Path(directory) / filename
            if possible.is_file() and (os.name == "nt" or os.access(possible, os.X_OK)):
                candidate = str(possible)
                break
    if not candidate:
        return None
    raw = Path(candidate)
    if not raw.is_absolute():
        raise AuditError("UNTRUSTED_TOOL", "Tool executables must use absolute paths.")
    resolved = raw.resolve()
    if not resolved.is_file() or resolved == target or target in resolved.parents:
        raise AuditError("UNTRUSTED_TOOL", "Tool executables cannot come from the audited project.")
    if resolved.suffix.lower() in (".cmd", ".bat", ".ps1"):
        raise AuditError("UNTRUSTED_TOOL", "Shell command wrappers are not accepted as scanner executables.")
    return str(resolved)


def _windows_job(process):
    """Assign a suspended process to a kill-on-close, bounded Windows Job."""
    import ctypes
    from ctypes import wintypes

    class IoCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_ulonglong)
            for name in ("read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes")
        ]

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("process_time", ctypes.c_longlong),
            ("job_time", ctypes.c_longlong),
            ("flags", wintypes.DWORD),
            ("min_working", ctypes.c_size_t),
            ("max_working", ctypes.c_size_t),
            ("active_processes", wintypes.DWORD),
            ("affinity", ctypes.c_size_t),
            ("priority", wintypes.DWORD),
            ("scheduling", wintypes.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("basic", BasicLimits),
            ("io", IoCounters),
            ("process_memory", ctypes.c_size_t),
            ("job_memory", ctypes.c_size_t),
            ("peak_process", ctypes.c_size_t),
            ("peak_job", ctypes.c_size_t),
        ]

    class ThreadEntry(ctypes.Structure):
        _fields_ = [
            ("size", wintypes.DWORD),
            ("usage", wintypes.DWORD),
            ("thread", wintypes.DWORD),
            ("owner", wintypes.DWORD),
            ("base_priority", wintypes.LONG),
            ("delta_priority", wintypes.LONG),
            ("flags", wintypes.DWORD),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(ThreadEntry)]
    kernel.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(ThreadEntry)]
    kernel.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenThread.restype = wintypes.HANDLE
    kernel.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel.ResumeThread.restype = wintypes.DWORD
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise OSError("job creation failed")
    try:
        limits = ExtendedLimits()
        limits.basic.flags = 0x2000 | 0x200 | 0x8  # kill on close, job memory, active-process limit
        limits.basic.active_processes = 16
        limits.job_memory = 1_073_741_824
        if not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise OSError("job limits failed")
        if not kernel.AssignProcessToJobObject(job, wintypes.HANDLE(int(process._handle))):
            raise OSError("job assignment failed")
        snapshot = kernel.CreateToolhelp32Snapshot(0x4, 0)
        if snapshot == ctypes.c_void_p(-1).value:
            raise OSError("thread enumeration failed")
        resumed = False
        try:
            item = ThreadEntry()
            item.size = ctypes.sizeof(item)
            ok = kernel.Thread32First(snapshot, ctypes.byref(item))
            while ok:
                if item.owner == process.pid:
                    thread = kernel.OpenThread(0x2, False, item.thread)
                    if thread:
                        try:
                            resumed = kernel.ResumeThread(thread) != 0xFFFFFFFF
                        finally:
                            kernel.CloseHandle(thread)
                    break
                ok = kernel.Thread32Next(snapshot, ctypes.byref(item))
        finally:
            kernel.CloseHandle(snapshot)
        if not resumed:
            raise OSError("process could not be resumed")
        return lambda: kernel.CloseHandle(job)
    except BaseException:
        kernel.CloseHandle(job)
        raise


def run_bounded(argv: list[str], *, cwd: Path, env: dict, timeout: float, output_limit: int):
    if not argv or timeout <= 0 or output_limit < 1:
        raise AuditError("INVALID_PROCESS", "Invalid bounded process configuration.")
    process = None
    close_job = None
    streams = []
    try:
        flags = (0x4 | subprocess.CREATE_NO_WINDOW) if os.name == "nt" else 0
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            bufsize=0,
            start_new_session=os.name != "nt",
            creationflags=flags,
        )
        if os.name == "nt":
            close_job = _windows_job(process)
        captured = bytearray()
        total = 0
        lock = threading.Lock()
        exceeded = threading.Event()
        failed = threading.Event()

        def drain(stream, keep):
            nonlocal total
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    with lock:
                        total += len(chunk)
                        if total > output_limit:
                            exceeded.set()
                        elif keep:
                            captured.extend(chunk)
            except OSError:
                failed.set()
            finally:
                stream.close()

        for stream, keep in ((process.stdout, True), (process.stderr, False)):
            thread = threading.Thread(target=drain, args=(stream, keep), daemon=True)
            streams.append(thread)
            thread.start()
        deadline = time.monotonic() + timeout
        error = None
        while process.poll() is None or any(thread.is_alive() for thread in streams):
            if exceeded.is_set():
                error = "OUTPUT_LIMIT"
                break
            if time.monotonic() >= deadline:
                error = "TIMEOUT"
                break
            time.sleep(0.01)
        if exceeded.is_set():
            error = "OUTPUT_LIMIT"
        if failed.is_set():
            error = "OUTPUT_READ_ERROR"
        # Always stop lingering descendants, including children of an exited parent.
        if os.name == "nt":
            close_job()
            close_job = None
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.wait(timeout=5)
        for thread in streams:
            thread.join(timeout=2)
        if any(thread.is_alive() for thread in streams):
            error = "PROCESS_CLEANUP_ERROR"
        return ProcessResult(process.returncode, bytes(captured) if not error else b"", error)
    except (OSError, subprocess.SubprocessError):
        return ProcessResult(None, b"", "PROCESS_START_ERROR")
    finally:
        if close_job:
            close_job()
        if process and process.poll() is None:
            if os.name != "nt":
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.kill()
            process.wait(timeout=5)
        if process:
            for stream in (process.stdout, process.stderr):
                if stream and not stream.closed:
                    stream.close()


def version_from_output(data: bytes):
    match = re.search(rb"\b(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)\b", data[:8192])
    return match.group(1).decode("ascii") if match else None
