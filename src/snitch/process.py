"""Spawn the audited command (without root) and track its process tree."""

from __future__ import annotations

import contextlib
import ctypes
import os
import pwd
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

PROC_PPID_ONLY = 6  # sys/proc_info.h
_libproc = None


def sudo_user(env: Mapping[str, str] | None = None, euid: int | None = None
              ) -> tuple[int, int] | None:
    """(uid, gid) of the user who ran sudo, or None if we're not root-via-sudo."""
    env = os.environ if env is None else env
    euid = os.geteuid() if euid is None else euid
    uid, gid = env.get("SUDO_UID"), env.get("SUDO_GID")
    if euid != 0 or not uid or not gid or not uid.isdigit() or not gid.isdigit():
        return None
    return int(uid), int(gid)


def supplementary_groups(name: str, gid: int) -> list[int]:
    """The user's groups, primary gid first, deduped, capped at NGROUPS_MAX.

    macOS admins are often in more than 16 groups and Popen(extra_groups=...) rejects that.
    Dropping the overflow is harmless there: macOS checks group membership dynamically
    through opendirectoryd, not only through the process's setgroups() list.
    """
    try:
        limit = os.sysconf("SC_NGROUPS_MAX")
    except (ValueError, OSError):
        limit = 16
    if limit <= 0:
        limit = 16
    try:
        groups = os.getgrouplist(name, gid)
    except OSError:
        groups = []
    return list(dict.fromkeys([gid, *groups]))[:limit]


def drop_privileges_kwargs(env: Mapping[str, str] | None = None,
                           euid: int | None = None) -> dict:
    """Popen kwargs that run the child as the sudo-invoking user. {} when there is no one
    to drop to (not root, or a real root shell)."""
    env = dict(os.environ if env is None else env)
    who = sudo_user(env, euid)
    if who is None:
        return {}
    uid, gid = who
    pw = pwd.getpwuid(uid)
    env.update(HOME=pw.pw_dir, USER=pw.pw_name, LOGNAME=pw.pw_name)
    return {
        "user": uid,
        "group": gid,
        "extra_groups": supplementary_groups(pw.pw_name, gid),
        "env": env,
    }


def give_to_invoking_user(path: str) -> None:
    """chown an output file back to the sudo user so they can read/delete it without sudo."""
    who = sudo_user()
    if who is not None:
        os.chown(path, *who)


def list_children(pid: int) -> list[int]:
    """Direct children of pid: libproc on macOS, /proc/<pid>/task/*/children on Linux."""
    global _libproc
    if sys.platform.startswith("linux"):
        from snitch.capture.linux_proc import proc_children

        return proc_children(pid)
    if sys.platform != "darwin":
        raise NotImplementedError(f"no child-process listing for {sys.platform}")
    if _libproc is None:
        _libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    buf = (ctypes.c_int * 4096)()
    n = _libproc.proc_listpids(PROC_PPID_ONLY, pid, buf, ctypes.sizeof(buf))
    return [buf[i] for i in range(max(n, 0) // ctypes.sizeof(ctypes.c_int)) if buf[i] > 0]


class PidTree:
    """Every pid that was ever a descendant of root while we were watching.

    Pids are only added, never removed, so a short-lived helper still counts after it exits.
    ponytail: polling misses a child that spawns, talks and exits between two polls (~10ms);
    a kqueue NOTE_FORK watcher would close that gap if it ever matters.
    """

    def __init__(self, root: int, exclude: Iterable[int] = (),
                 children: Callable[[int], Iterable[int]] = list_children):
        self.root = root
        self.exclude = set(exclude)
        self.pids: set[int] = {root}
        self._children = children

    def refresh(self) -> None:
        stack, seen = list(self.pids), set()
        while stack:
            pid = stack.pop()
            if pid in seen:
                continue
            seen.add(pid)
            with contextlib.suppress(OSError):
                stack.extend(self._children(pid))
        self.pids |= seen - self.exclude


@dataclass
class TargetResult:
    returncode: int | None  # None for attach: we don't own the process, so no exit status
    pids: set[int] = field(default_factory=set)
    interrupted: bool = False


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:  # exists, just not ours to signal
        return True
    return True


def _track(tree: PidTree, keep_going: Callable[[], bool],
           on_signal: Callable[[int, int], bool], interval: float,
           on_poll: Callable[[set[int]], None] | None) -> int:
    """Poll the tree (and the capture backend) until keep_going() is False or on_signal()
    says stop. on_signal gets (signum, how many signals so far). Returns that count."""
    interrupts, stop = 0, False

    def handler(signum, _frame):
        nonlocal interrupts, stop
        interrupts += 1
        stop = on_signal(signum, interrupts) or stop

    old = {s: signal.signal(s, handler) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        while not stop and keep_going():
            tree.refresh()
            if on_poll:
                on_poll(tree.pids)
            time.sleep(interval)
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    return interrupts


def run_target(cmd: list[str], exclude: Iterable[int] = (), interval: float = 0.01,
               popen_kwargs: dict | None = None,
               children: Callable[[int], Iterable[int]] = list_children,
               stdout: int | None = None,
               on_poll: Callable[[set[int]], None] | None = None) -> TargetResult:
    """Run cmd to completion while polling its process tree.

    Ctrl+C reaches the target directly (same foreground process group); we just note it.
    A second Ctrl+C kills the target. SIGTERM to snitch is forwarded as SIGTERM.
    """
    kwargs = dict(drop_privileges_kwargs() if popen_kwargs is None else popen_kwargs)
    if stdout is not None:
        kwargs["stdout"] = stdout
    proc = subprocess.Popen(cmd, **kwargs)
    tree = PidTree(proc.pid, {os.getpid(), *exclude}, children)

    def on_signal(signum: int, count: int) -> bool:
        if signum == signal.SIGTERM:
            proc.terminate()
        elif count > 1:
            proc.kill()
        return False  # keep tracking until the target actually exits

    interrupts = _track(tree, lambda: proc.poll() is None, on_signal, interval, on_poll)
    proc.wait()
    return TargetResult(proc.returncode, tree.pids, interrupts > 0)


def watch_pid(pid: int, exclude: Iterable[int] = (), interval: float = 0.01,
              children: Callable[[int], Iterable[int]] = list_children,
              on_poll: Callable[[set[int]], None] | None = None) -> TargetResult:
    """Track an existing process tree until the root exits or snitch gets Ctrl+C/SIGTERM.
    The attached process is never signalled: stopping the audit leaves it running."""
    tree = PidTree(pid, {os.getpid(), *exclude}, children)
    interrupts = _track(tree, lambda: pid_alive(pid), lambda signum, count: True,
                        interval, on_poll)
    return TargetResult(None, tree.pids, interrupts > 0)
