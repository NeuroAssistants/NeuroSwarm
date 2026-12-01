"""Passive, non-intrusive cross-platform auto-detector for AI agent harnesses.

Supports:
- Linux & WSL (`/proc/meminfo`, `ps`, `systemctl`, `/proc/<pid>/cwd`)
- macOS (`sysctl hw.memsize`, `vm_stat`, `ps`, `launchctl`, `lsof -a -p <pid> -d cwd`)
- Windows (`ctypes.windll.kernel32.GlobalMemoryStatusEx`, `tasklist /FO CSV /NH`)

Security & zero-interference guarantees:
- Read-only inspection only; never kills, signals, or modifies agent processes.
- Never reads command-line flags, environment variables, .env files, or secret vaults.
- Uses process basenames, verified executables, and configurable workspace labels (no hardcoded team names).
"""

from __future__ import annotations

import csv
import ctypes
import io
import os
import platform
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any


HARNESS_SPECS = [
    {
        "id": "openbot",
        "name": "OpenBot",
        "bins": ["openbot"],
        "proc_names": ["openbot", "openbot.exe", "cua-driver", "cua-driver.exe"],
        "dirs": ["/opt/OpenBot", "~/.config/OpenBot", "~/OpenBot"],
        "runtime_keys": [],
        "systemd_prefixes": ["openbot.service"],
        "launchd_labels": ["ai.openbot", "com.openbot"],
    },
    {
        "id": "codex",
        "name": "Codex CLI",
        "bins": ["codex"],
        "proc_names": ["codex", "codex.exe", "codex-code-mode"],
        "dirs": ["~/.codex"],
        "runtime_keys": ["codex"],
        "systemd_prefixes": [],
        "launchd_labels": [],
    },
    {
        "id": "claude-code",
        "name": "Claude Code CLI",
        "bins": ["claude"],
        "proc_names": ["claude", "claude.exe"],
        "dirs": ["~/.claude"],
        "runtime_keys": ["claude", "claude-code"],
        "systemd_prefixes": [],
        "launchd_labels": [],
    },
    {
        "id": "opencode",
        "name": "OpenCode",
        "bins": ["opencode"],
        "proc_names": ["opencode", "opencode.exe"],
        "dirs": ["~/.opencode", "~/.local/share/opencode"],
        "runtime_keys": ["opencode"],
        "systemd_prefixes": ["openbot-opencode"],
        "launchd_labels": [],
    },
    {
        "id": "antigravity-gemini",
        "name": "Gemini / Antigravity",
        "bins": ["gemini", "agy"],
        "proc_names": ["gemini", "gemini.exe", "antigravity", "antigravity.exe"],
        "dirs": ["~/.gemini"],
        "runtime_keys": ["antigravity", "gemini"],
        "systemd_prefixes": [],
        "launchd_labels": [],
    },
    {
        "id": "openclaw",
        "name": "OpenClaw",
        "bins": ["openclaw"],
        "proc_names": ["openclaw", "openclaw.exe"],
        "dirs": ["~/.openclaw"],
        "runtime_keys": ["openclaw"],
        "systemd_prefixes": ["openclaw"],
        "launchd_labels": [],
    },
    {
        "id": "paperclip",
        "name": "Paperclip",
        "bins": ["paperclip"],
        "proc_names": ["paperclip", "paperclip.exe"],
        "dirs": ["~/.paperclip"],
        "runtime_keys": ["paperclip"],
        "systemd_prefixes": ["paperclip"],
        "launchd_labels": [],
    },
    {
        "id": "pi",
        "name": "Pi Coding Agent",
        "bins": [],
        "proc_names": [],
        "dirs": [],
        "runtime_keys": ["pi"],
        "systemd_prefixes": [],
        "profile": ("PI_CODING_AGENT_DIR", "~/.pi/agent", "sessions", "directory", "pi"),
    },
    {
        "id": "hermes",
        "name": "Hermes Agent",
        "bins": [],
        "proc_names": [],
        "dirs": [],
        "runtime_keys": [],
        "systemd_prefixes": [],
        "profile": ("HERMES_HOME", "~/.hermes", "state.db", "file", "hermes"),
        "systemd_unit": "hermes-gateway.service",
    },
    {
        "id": "cursor",
        "name": "Cursor Agent",
        "bins": ["cursor", "cursor-agent"],
        "proc_names": ["cursor", "cursor.exe", "cursor-agent", "cursor-agent.exe"],
        "dirs": ["~/.cursor"],
        "runtime_keys": ["cursor"],
        "systemd_prefixes": [],
        "launchd_labels": [],
    },
    {
        "id": "ollama",
        "name": "Ollama Local LLM",
        "bins": ["ollama"],
        "proc_names": ["ollama", "ollama.exe"],
        "dirs": ["~/.ollama"],
        "runtime_keys": [],
        "systemd_prefixes": ["ollama.service"],
        "launchd_labels": ["com.ollama.ollama"],
    },
]


def _safe_expand(path_str: str) -> Path:
    return Path(os.path.expanduser(path_str))


def detect_os_platform() -> str:
    """Return normalized OS label: 'linux', 'wsl', 'darwin', or 'windows'."""
    sys_name = platform.system().lower()
    if sys_name == "linux":
        try:
            rel = platform.release().lower()
            if "microsoft" in rel or "wsl" in rel or Path("/proc/sys/fs/binfmt_misc/WSLInterop").exists():
                return "wsl"
        except Exception:
            pass
        return "linux"
    if sys_name == "darwin":
        return "darwin"
    if sys_name.startswith("win"):
        return "windows"
    return sys_name or "unknown"


def _read_linux_mem_mb() -> tuple[float, float]:
    meminfo = Path("/proc/meminfo")
    if not meminfo.exists():
        return 0.0, 0.0
    vals: dict[str, int] = {}
    for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            try:
                vals[parts[0][:-1]] = int(parts[1])
            except ValueError:
                pass
    total_kb = vals.get("MemTotal", 0)
    avail_kb = vals.get("MemAvailable", vals.get("MemFree", 0))
    total_mb = total_kb / 1024.0
    used_mb = max(0.0, (total_kb - avail_kb) / 1024.0)
    return round(total_mb, 1), round(used_mb, 1)


def _read_macos_mem_mb() -> tuple[float, float]:
    total_mb = 0.0
    used_mb = 0.0
    try:
        out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=2, stderr=subprocess.DEVNULL)
        total_mb = int(out.strip()) / (1024.0 * 1024.0)
    except Exception:
        return 0.0, 0.0
    try:
        vm = subprocess.check_output(["vm_stat"], text=True, timeout=2, stderr=subprocess.DEVNULL)
        page_size = 4096
        m_ps = re.search(r"page size of (\d+) bytes", vm)
        if m_ps:
            page_size = int(m_ps.group(1))
        pages: dict[str, int] = {}
        for line in vm.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                num_str = v.strip().rstrip(".")
                if num_str.isdigit():
                    pages[k.strip().lower()] = int(num_str)
        active = (
            pages.get("pages active", 0)
            + pages.get("pages wired down", 0)
            + pages.get("pages occupied by compressor", 0)
        )
        used_mb = min(total_mb, (active * page_size) / (1024.0 * 1024.0))
    except Exception:
        pass
    return round(total_mb, 1), round(used_mb, 1)


def _read_windows_mem_mb() -> tuple[float, float]:
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    try:
        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
            total_mb = stat.ullTotalPhys / (1024.0 * 1024.0)
            avail_mb = stat.ullAvailPhys / (1024.0 * 1024.0)
            return round(total_mb, 1), round(max(0.0, total_mb - avail_mb), 1)
    except Exception:
        pass
    return 0.0, 0.0


def _read_host_mem_mb() -> tuple[float, float]:
    sys_name = platform.system().lower()
    if sys_name == "linux":
        return _read_linux_mem_mb()
    if sys_name == "darwin":
        return _read_macos_mem_mb()
    if sys_name.startswith("win"):
        return _read_windows_mem_mb()
    return 0.0, 0.0


_WIN_EPOCH_100NS = 116_444_736_000_000_000  # 100-ns intervals between 1601-01-01 and 1970-01-01 UTC
_WIN_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WIN_CPU_PREV: dict[int, tuple[int, float]] = {}
_WIN_SYS_PREV: tuple[int, int] | None = None


class _WIN_FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_ulong), ("dwHighDateTime", ctypes.c_ulong)]


class _WIN_PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _filetime_100ns(ft: _WIN_FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def _read_windows_self_rss_mb() -> float:
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        counters = _WIN_PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(_WIN_PROCESS_MEMORY_COUNTERS)
        handle = kernel32.GetCurrentProcess()
        fn = getattr(kernel32, "K32GetProcessMemoryInfo", None)
        if fn is None:
            fn = ctypes.windll.psapi.GetProcessMemoryInfo  # type: ignore[attr-defined]
        if fn(ctypes.c_void_p(handle), ctypes.byref(counters), counters.cb):
            return round(counters.WorkingSetSize / (1024.0 * 1024.0), 2)
    except Exception:
        pass
    return 0.0


def _read_windows_load(cpu_count: int) -> float:
    """Estimate active-core load on Windows from GetSystemTimes busy/total delta across scans."""
    global _WIN_SYS_PREV
    try:
        idle, kernel, user = _WIN_FILETIME(), _WIN_FILETIME(), _WIN_FILETIME()
        if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):  # type: ignore[attr-defined]
            return 0.0
        idle_t = _filetime_100ns(idle)
        total_t = _filetime_100ns(kernel) + _filetime_100ns(user)
        prev = _WIN_SYS_PREV
        _WIN_SYS_PREV = (idle_t, total_t)
        if prev is None:
            return 0.0
        d_total = total_t - prev[1]
        d_idle = idle_t - prev[0]
        if d_total <= 0:
            return 0.0
        busy_ratio = max(0.0, min(1.0, (d_total - d_idle) / float(d_total)))
        return round(busy_ratio * max(1, cpu_count), 2)
    except Exception:
        return 0.0


def _windows_process_metrics(pid: int, now_epoch: float, now_mono: float, cpu_count: int) -> tuple[float, int]:
    """Read-only process uptime_sec and delta cpu_pct via Win32 GetProcessTimes."""
    if pid <= 4:
        return 0.0, 0
    handle = 0
    try:
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        try:
            kernel32.OpenProcess.restype = ctypes.c_void_p
        except AttributeError:
            pass
        handle = kernel32.OpenProcess(_WIN_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return 0.0, 0
        creation, exit_t, kernel, user = _WIN_FILETIME(), _WIN_FILETIME(), _WIN_FILETIME(), _WIN_FILETIME()
        ok = kernel32.GetProcessTimes(
            ctypes.c_void_p(handle),
            ctypes.byref(creation),
            ctypes.byref(exit_t),
            ctypes.byref(kernel),
            ctypes.byref(user),
        )
        if not ok:
            return 0.0, 0
        created_100ns = _filetime_100ns(creation)
        uptime_sec = 0
        if created_100ns > _WIN_EPOCH_100NS:
            started_epoch = (created_100ns - _WIN_EPOCH_100NS) / 10_000_000.0
            uptime_sec = max(0, int(now_epoch - started_epoch))
        proc_100ns = _filetime_100ns(kernel) + _filetime_100ns(user)
        prev = _WIN_CPU_PREV.get(pid)
        _WIN_CPU_PREV[pid] = (proc_100ns, now_mono)
        cpu_pct = 0.0
        if prev is not None:
            dt = now_mono - prev[1]
            d_proc_sec = (proc_100ns - prev[0]) / 10_000_000.0
            if dt >= 0.05 and d_proc_sec >= 0.0:
                cpu_pct = round(min(100.0 * max(1, cpu_count), (d_proc_sec / dt) * 100.0), 1)
        return cpu_pct, uptime_sec
    except Exception:
        return 0.0, 0
    finally:
        if handle:
            try:
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))  # type: ignore[attr-defined]
            except Exception:
                pass


def _read_self_rss_mb() -> float:
    if platform.system().lower().startswith("win"):
        return _read_windows_self_rss_mb()
    status_file = Path("/proc/self/status")
    if status_file.exists():
        for line in status_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2:
                    return round(int(parts[1]) / 1024.0, 2)
    try:
        import resource

        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if platform.system().lower() == "darwin":
            return round(rss / (1024.0 * 1024.0), 2)
        return round(rss / 1024.0, 2)
    except Exception:
        return 0.0


def _parse_etime(etime_str: str) -> int:
    """Parse POSIX ps etime ([dd-]hh:mm:ss or mm:ss) into seconds."""
    s = etime_str.strip()
    if s.isdigit():
        return int(s)
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        days = int(d_part) if d_part.isdigit() else 0
    parts = [int(p) for p in s.split(":") if p.isdigit()]
    if len(parts) == 3:
        return days * 86400 + parts[0] * 3600 + parts[1] * 60 + parts[2]
    if len(parts) == 2:
        return days * 86400 + parts[0] * 60 + parts[1]
    return 0


def _list_windows_processes() -> list[dict[str, Any]]:
    try:
        out = subprocess.check_output(
            ["tasklist", "/FO", "CSV", "/NH"],
            text=True,
            timeout=4,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        return []
    watched = {n.lower() for spec in HARNESS_SPECS for n in spec.get("proc_names", ())}
    now_epoch = time.time()
    now_mono = time.monotonic()
    cpu_count = os.cpu_count() or 1
    live_pids: set[int] = set()
    procs: list[dict[str, Any]] = []
    reader = csv.reader(io.StringIO(out))
    for row in reader:
        if len(row) < 5:
            continue
        try:
            comm = Path(row[0].strip()).name
            pid = int(row[1].strip())
            mem_digits = re.sub(r"[^0-9]", "", row[4])
            rss_mb = round(int(mem_digits) / 1024.0, 1) if mem_digits else 0.0
            cpu_pct, uptime_sec = 0.0, 0
            if not watched or comm.lower() in watched:
                live_pids.add(pid)
                cpu_pct, uptime_sec = _windows_process_metrics(pid, now_epoch, now_mono, cpu_count)
            procs.append(
                {
                    "pid": pid,
                    "user": os.environ.get("USERNAME", "windows"),
                    "comm": comm,
                    "cpu_pct": cpu_pct,
                    "rss_mb": rss_mb,
                    "uptime_sec": uptime_sec,
                }
            )
        except ValueError:
            continue
    for stale_pid in list(_WIN_CPU_PREV):
        if stale_pid not in live_pids:
            _WIN_CPU_PREV.pop(stale_pid, None)
    return procs


def _list_safe_processes() -> list[dict[str, Any]]:
    """Read process basenames and resource metrics across Linux, macOS, and Windows."""
    if platform.system().lower().startswith("win"):
        return _list_windows_processes()

    # Try Linux `etimes=` first, fallback to POSIX/macOS `etime=`
    out = ""
    for fmt in ("pid=,user=,comm=,pcpu=,rss=,etimes=", "pid=,user=,comm=,pcpu=,rss=,etime="):
        try:
            out = subprocess.check_output(
                ["ps", "-eo", fmt],
                text=True,
                timeout=3,
                stderr=subprocess.DEVNULL,
            )
            if out:
                break
        except Exception:
            continue
    if not out:
        return []

    procs: list[dict[str, Any]] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        try:
            pid = int(parts[0])
            user = parts[1]
            # On macOS `comm` can be a full path `/usr/local/bin/codex`; take basename only
            comm = Path(parts[2]).name
            cpu_pct = float(parts[3])
            rss_mb = round(int(parts[4]) / 1024.0, 1)
            uptime_sec = _parse_etime(parts[5])
        except ValueError:
            continue
        procs.append(
            {
                "pid": pid,
                "user": user,
                "comm": comm,
                "cpu_pct": cpu_pct,
                "rss_mb": rss_mb,
                "uptime_sec": uptime_sec,
            }
        )
    return procs


def _list_running_systemd_units() -> list[str]:
    if shutil.which("systemctl"):
        try:
            out = subprocess.check_output(
                ["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"],
                text=True,
                timeout=3,
                stderr=subprocess.DEVNULL,
            )
            return [line.split()[0] for line in out.splitlines() if line.split()]
        except Exception:
            return []
    return []


def _list_running_launchd_labels() -> list[str]:
    if platform.system().lower() == "darwin" and shutil.which("launchctl"):
        try:
            out = subprocess.check_output(
                ["launchctl", "list"],
                text=True,
                timeout=3,
                stderr=subprocess.DEVNULL,
            )
            labels = []
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 3 and parts[0].isdigit():
                    labels.append(parts[2])
            return labels
        except Exception:
            return []
    return []


def _openbot_config_dirs() -> list[Path]:
    explicit = os.environ.get("SWARMCONTROL_OPENBOT_CONFIG", "").strip()
    if explicit:
        return [Path(explicit)]
    dirs: list[Path] = [Path.home() / ".config/OpenBot"]
    for env_var in ("APPDATA", "LOCALAPPDATA"):
        val = os.environ.get(env_var, "").strip()
        if val:
            cand = Path(val) / "OpenBot"
            if cand not in dirs:
                dirs.append(cand)
    return dirs


def _managed_installations(root: Path) -> dict[str, list[str]]:
    """Record executable versions across POSIX and Windows layouts, never from an empty folder."""
    found: dict[str, list[str]] = {}
    if not root.is_dir():
        return found
    for spec in HARNESS_SPECS:
        for provider in spec["runtime_keys"]:
            for binary_name in dict.fromkeys([provider, *spec["bins"]]):
                stem = binary_name.removesuffix(".exe").removesuffix(".cmd")
                for sub_tpl, depth in (("{p}/*/*/bin/{b}{ext}", 1), ("{p}/*/*/{b}{ext}", 0)):
                    for ext in ("", ".exe", ".cmd"):
                        pattern = sub_tpl.format(p=provider, b=stem, ext=ext)
                        for exe in root.glob(pattern):
                            version = exe.parents[depth].name
                            arch = exe.parents[depth + 1].name
                            is_win_bin = ext in (".exe", ".cmd")
                            executable_ok = (os.name != "nt" and os.access(exe, os.X_OK)) if not is_win_bin else True
                            if (
                                re.fullmatch(r"[0-9][A-Za-z0-9.+_-]{0,39}", version)
                                and re.fullmatch(r"[A-Za-z0-9_-]{1,40}", arch)
                                and exe.is_file()
                                and executable_ok
                            ):
                                tag = f"managed:{exe.relative_to(root).as_posix()}"
                                bucket = found.setdefault(spec["id"], [])
                                if tag not in bucket:
                                    bucket.append(tag)
    return found


def _configured_workspace_roots() -> tuple[Path, ...]:
    """Return configured activity/workspace roots plus optional OpenBot roots if present."""
    roots: list[Path] = []
    env_roots = os.environ.get("SWARMCONTROL_ACTIVITY_ROOTS", "").strip()
    if env_roots:
        sep = os.pathsep
        for item in env_roots.split(sep):
            for sub in item.split(","):
                s = sub.strip()
                if s:
                    roots.append(_safe_expand(s))

    unique: list[Path] = []
    seen: set[str] = set()
    for r in roots:
        key = str(r)
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return tuple(unique)


def _workspace_label(cwd: Path, root: Path) -> str | None:
    """Emit a portable workspace label, supporting both OpenBot and generic project folders."""
    try:
        parts = cwd.relative_to(root).parts
    except ValueError:
        return None
    if ".." in parts:
        return None
    if len(parts) >= 2 and parts[0] == "Agents" and re.fullmatch(
        r"agent-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", parts[1]
    ):
        return "/".join(parts[:2])
    if len(parts) >= 2 and parts[0] == "Shared":
        return "/".join(parts[:2])
    # Generic customer project root configured via SWARMCONTROL_ACTIVITY_ROOTS
    if root.name not in {"OpenBot", "/"} and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", root.name):
        if len(parts) >= 1 and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", parts[0]):
            return f"{root.name}/{parts[0]}"
        return root.name
    return None


def _process_workspace(pid: int, roots: tuple[Path, ...]) -> str | None:
    cwd: Path | None = None
    try:
        if Path("/proc").is_dir():
            cwd = Path(os.readlink(f"/proc/{pid}/cwd"))
        elif platform.system().lower() == "darwin" and shutil.which("lsof"):
            out = subprocess.check_output(
                ["lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
                text=True,
                timeout=1.5,
                stderr=subprocess.DEVNULL,
            )
            for ln in out.splitlines():
                if ln.startswith("n/"):
                    cwd = Path(ln[1:])
                    break
    except (OSError, subprocess.SubprocessError):
        cwd = None
    if cwd is None:
        return None
    for root in roots:
        label = _workspace_label(cwd, root)
        if label:
            return label
    return None


def _count_openbot_workspaces() -> int:
    for base in [Path(os.environ.get("SWARMCONTROL_OPENBOT_ROOT") or Path.home() / "OpenBot") / "Agents"]:
        if base.is_dir():
            try:
                return sum(1 for e in base.iterdir() if e.is_dir() and e.name.startswith("agent-"))
            except PermissionError:
                pass
    return 0


def collect_host_snapshot(agent_version: str = "0.3.0", host_id: str | None = None) -> dict[str, Any]:
    """Collect a low-overhead, read-only cross-platform host and harness telemetry snapshot."""
    t0 = time.perf_counter()
    hostname = socket.gethostname()
    resolved_host_id = host_id or hostname
    all_procs = _list_safe_processes()
    running_units = _list_running_systemd_units()
    launchd_labels = _list_running_launchd_labels()
    managed: dict[str, list[str]] = {}
    for cfg_dir in _openbot_config_dirs():
        for hid, items in _managed_installations(cfg_dir / "provider-runtimes").items():
            bucket = managed.setdefault(hid, [])
            for item in items:
                if item not in bucket:
                    bucket.append(item)
    workspace_roots = _configured_workspace_roots()
    openbot_agents_count = _count_openbot_workspaces()

    detected_harnesses: list[dict[str, Any]] = []
    matched_procs: list[dict[str, Any]] = []
    seen_pids: set[int] = set()

    for spec in HARNESS_SPECS:
        evidence: list[str] = sorted(set(managed.get(spec["id"], ())), reverse=True)[:4]
        if "profile" in spec:
            env_name, default_root, marker, kind, command = spec["profile"]
            root = _safe_expand(os.environ.get(env_name) or default_root)
            path = root / marker
            present = path.is_dir() if kind == "directory" else path.is_file()
            if present:
                evidence.append(f"profile:{marker}")
                if shutil.which(command):
                    evidence.append(f"bin:{command}")
        if spec.get("systemd_unit") in running_units:
            evidence.append(f"service:{spec['systemd_unit']}")
        for b in spec["bins"]:
            found = shutil.which(b)
            if found:
                evidence.append(f"bin:{found}")
        for d in spec["dirs"]:
            p = _safe_expand(d)
            if p.exists():
                evidence.append(f"dir:{p}")
        for pref in spec["systemd_prefixes"]:
            for u in running_units:
                if u.startswith(pref):
                    evidence.append(f"service:{u}")
        for lbl in spec.get("launchd_labels", []):
            for active_lbl in launchd_labels:
                if active_lbl.startswith(lbl):
                    evidence.append(f"service:{active_lbl}")

        spec_proc_names = {n.lower() for n in spec["proc_names"]}
        h_procs = [p for p in all_procs if p["comm"].lower() in spec_proc_names]
        for p in h_procs:
            if p["pid"] not in seen_pids:
                seen_pids.add(p["pid"])
                match = {**p, "harness": spec["id"]}
                workspace = _process_workspace(p["pid"], workspace_roots)
                if workspace:
                    match["workspace"] = workspace
                matched_procs.append(match)

        if evidence or h_procs:
            total_cpu = round(sum(p["cpu_pct"] for p in h_procs), 2)
            total_rss = round(sum(p["rss_mb"] for p in h_procs), 1)
            status = "configured"
            if any(e.startswith(("bin:", "managed:")) for e in evidence):
                status = "installed"
            if h_procs or any(e.startswith("service:") for e in evidence):
                status = "running"
            entry: dict[str, Any] = {
                "id": spec["id"],
                "name": spec["name"],
                "status": status,
                "process_count": len(h_procs),
                "cpu_pct": total_cpu,
                "rss_mb": total_rss,
                "evidence": list(dict.fromkeys(evidence))[:8],
            }
            if spec["id"] == "openbot" and openbot_agents_count > 0:
                entry["workspace_agents"] = openbot_agents_count
            detected_harnesses.append(entry)

    cpu_count = os.cpu_count() or 1
    if platform.system().lower().startswith("win"):
        load_1m = _read_windows_load(cpu_count)
    else:
        try:
            load_1m = round(os.getloadavg()[0], 2)
        except (AttributeError, OSError):
            load_1m = 0.0

    mem_total_mb, mem_used_mb = _read_host_mem_mb()
    scan_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "host_id": resolved_host_id,
        "hostname": hostname,
        "os_name": detect_os_platform(),
        "arch": platform.machine() or "unknown",
        "agent_version": agent_version,
        "cpu_count": cpu_count,
        "load_1m": load_1m,
        "mem_total_mb": mem_total_mb,
        "mem_used_mb": mem_used_mb,
        "agent_rss_mb": _read_self_rss_mb(),
        "scan_duration_ms": scan_ms,
        "harnesses": detected_harnesses,
        "processes": sorted(matched_procs, key=lambda x: (-x["cpu_pct"], -x["rss_mb"]))[:50],
        "collected_at": time.time(),
    }


if __name__ == "__main__":
    import json

    print(json.dumps(collect_host_snapshot(), indent=2))
