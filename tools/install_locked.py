#!/usr/bin/env python3
"""Build .venv from requirements.lock in one locked transaction (setup.sh, step 2).

    "$PY" -I tools/install_locked.py --venv <repo>/.venv --lock <repo>/requirements.lock

Standard library only, run by the interpreter setup.sh chose (CPython 3.12 to 3.14). It is the
only code that creates, renames or deletes .venv.

Names, next to the venv:
- .venv            the environment;
- .venv.rollback   a directory: the previous environment; a zero-length regular file: the
                   no-prior marker (no environment existed before this run);
- .venv.discard    never restored; deleted by the next step or the next run;
- .venv.lock       the lock file (flock). The kernel releases it when the last process that
                   holds the descriptor ends, so nothing ever deletes a lock by age.

Steps:
1. lock (refuse at once when another setup, or a step it started, holds it);
2. recover from an interrupted run, as the disk says: a rollback entry means "not committed";
3. arm the signal handlers (SIGHUP, SIGINT and SIGTERM are blocked for the whole run, except
   while a child is being waited on; a signal then selects the rollback path);
   then a no-op child must pass the session check, before anything is set aside;
4. set aside: rename .venv to .venv.rollback, or create the no-prior marker;
5. "$PY" -I -m venv .venv (at the final path: virtual environments aren't portable);
6. .venv/bin/python -I -m pip install --require-hashes --only-binary=:all: --no-input
   --disable-pip-version-check -r requirements.lock;
7. .venv/bin/python -I installcheck.py --strict --lock requirements.lock;
8. commit: rename .venv.rollback to .venv.discard (the commit point), then let the signals
   take their default action, delete .venv.discard and print the handoff line;
9. on any failure or signal before the commit: stop the child group, put the previous state
   back (the previous .venv, or none), print the fixed ERROR and exit 1.

Children. Each child (the no-op check, venv, pip, installcheck) starts through a small
bootstrap with posix_spawn(setsid=True): a new session and process group, no controlling
terminal, an empty signal mask and default dispositions. The bootstrap reports its PID, PGID
and SID and waits for the parent's "go" byte. The parent requires all three, and its own
getpgid()/getsid() of the child, to equal the spawn PID before it releases the child; on a
mismatch, or EOF, the bootstrap exits without starting its payload. The payload then runs with
fds 0 to 2 and the lock descriptor (fd 3) only, so the lock stays held while any step that can
write .venv lives, after a parent-only death too. A child's exit is observed without reaping
(waitid WNOWAIT); the whole group is signalled (SIGTERM, then SIGKILL) while the leader's pid is
held, until no other process remains in the group, and the leader is reaped last. No
filesystem step runs while any process of a child group is alive. A group that still has a
member 30 seconds after SIGKILL gets one fixed line, and the installer keeps waiting with the
lock held: it neither exits nor renames anything until the group is empty.

Each installer-owned create, rename and delete is followed by F_FULLFSYNC of the directory that
holds the venv. These syncs order the directory entries; they don't flush every file venv or
pip wrote below .venv, so after a machine power loss setup must simply be run again.

Tests drive the transaction through the Installer class's arguments (its root and names, its
child commands, the spawn attributes, the process-group scanner, the clock and a callback);
the command line exposes none of them.
"""
from __future__ import annotations

import argparse
import fcntl
import importlib.util
import os
import pathlib
import select
import shutil
import signal
import stat
import sys
import time

REPO = pathlib.Path(__file__).resolve().parents[1]
SUPPORTED = ((3, 12), (3, 13), (3, 14))
SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
TERM_GRACE = 5.0           # seconds between the group's SIGTERM and its SIGKILL
STUCK_AFTER = 30.0         # seconds after SIGKILL before the waiting line
REPORT_TIMEOUT = 120.0     # seconds for a bootstrap to report its ids
POLL = 0.02
PHASES = ("venv", "pip", "installcheck")

LOCKED = "Another setup, or a step it started, is still running. Try again when it ends."
WAITING = ("Setup is waiting for a stopped step to exit: it has neither committed nor rolled back, "
           "it still holds its lock, and it must be left running.")
DONE = ("Dependencies installed from requirements.lock. Don't use this server again in the current "
        "session: close it now and start a new session.")
ERROR_RESTORED = ("ERROR: setup stopped before the new environment was complete. Nothing unpinned was "
                  "installed, and the previous environment was restored. The security update is "
                  "incomplete: fix the error shown above, then run ./setup.sh again.")
ERROR_FRESH = ("ERROR: setup stopped before the new environment was complete. Nothing unpinned was "
               "installed, and no environment was left behind, so the server can't run until this step "
               "succeeds. The security update is incomplete: fix the error shown above, then run "
               "./setup.sh again.")
ERROR_BEFORE = ("ERROR: setup stopped before it set the current environment aside. Nothing was installed. "
                "The security update is incomplete: fix the error shown above, then run ./setup.sh again.")
ERROR_INTERRUPTED = ("ERROR: setup was interrupted by an unexpected error. Run ./setup.sh again: it first "
                     "restores the state from before this run.")

# Runs in each child before its payload. fd 4: report pipe; fd 5: "go" pipe; fd 3: the lock.
BOOTSTRAP = r"""
import os, sys
me = (os.getpid(), os.getpgrp(), os.getsid(0))
os.write(4, ("%d %d %d\n" % me).encode())
os.close(4)
try:
    go = os.read(5, 1)
except OSError:
    go = b""
os.close(5)
if go != b"G" or not me[0] == me[1] == me[2]:
    os._exit(125)
try:
    os.execv(sys.argv[1], sys.argv[1:])
except OSError:
    os._exit(127)
"""


class SetupStop(Exception):
    """A failure before the set-aside: nothing was set aside."""


class UnexpectedType(SetupStop):
    """A setup name holds something setup never creates; nothing is changed."""


class StepFailed(Exception):
    def __init__(self, phase: str, detail: str):
        super().__init__(f"{phase}: {detail}")
        self.phase, self.detail = phase, detail


class Interrupted(Exception):
    def __init__(self, signum: int):
        super().__init__(signal.Signals(signum).name)
        self.signum = signum


class Names:
    def __init__(self, venv: str | os.PathLike):
        self.venv = os.path.abspath(os.fspath(venv))
        self.root = os.path.dirname(self.venv)
        self.rollback = self.venv + ".rollback"
        self.discard = self.venv + ".discard"
        self.lock = self.venv + ".lock"


def production_commands(python: str, names: Names, lock: str, installcheck: str) -> dict[str, list[str]]:
    vpy = os.path.join(names.venv, "bin", "python")
    return {
        "venv": [python, "-I", "-m", "venv", names.venv],
        "pip": [vpy, "-I", "-m", "pip", "install", "--require-hashes", "--only-binary=:all:", "--no-input",
                "--disable-pip-version-check", "-r", lock],
        "installcheck": [vpy, "-I", installcheck, "--strict", "--lock", lock],
    }


def _load_group_pids():
    spec = importlib.util.spec_from_file_location("_install_locked_procinfo", REPO / "procinfo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.group_pids


def _inheritable_fds() -> list[int]:
    out = []
    try:
        names = os.listdir("/dev/fd")
    except OSError:
        return out
    for n in names:
        try:
            fd = int(n)
            if fd > 2 and os.get_inheritable(fd):
                out.append(fd)
        except (ValueError, OSError):
            continue
    return out


class Child:
    """A spawned child, its group led by its pid. The leader's exit is observed without
    reaping, so its pid (the group id) can't be reused while the group is signalled."""

    def __init__(self, phase: str, pid: int, scanner):
        self.phase, self.pid, self.pgid = phase, pid, pid
        self.scanner = scanner
        self.returncode: int | None = None
        self.reaped = False

    def poll(self) -> int | None:
        if self.returncode is None and not self.reaped:
            try:
                r = os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                self.returncode, self.reaped = -1, True
                return self.returncode
            if r is not None:
                self.returncode = r.si_status if r.si_code == os.CLD_EXITED else -r.si_status
        return self.returncode

    def others(self) -> list[int]:
        return [p for p in self.scanner(self.pgid) if p != self.pid]

    def alive(self) -> bool:
        return self.poll() is None or bool(self.others())

    def signal_group(self, sig) -> None:
        if self.reaped:
            return
        try:
            os.killpg(self.pgid, sig)
        except (ProcessLookupError, PermissionError):
            pass

    def reap(self) -> None:
        if self.reaped:
            return
        try:
            os.waitpid(self.pid, 0)
        except ChildProcessError:
            pass
        self.reaped = True


class Installer:
    def __init__(self, names: Names, lock: str, commands: dict[str, list[str]], *, python: str = sys.executable,
                 hook=None, spawn_attrs=None, scanner=None, clock=None, out=None, err=None):
        self.names = names
        self.lock_path = lock
        self.commands = commands
        self.python = python
        self.hook = hook or (lambda event, info: None)
        self.spawn_attrs = spawn_attrs or (lambda phase: {"setsid": True})
        self.scanner = scanner or _load_group_pids()
        self.clock = clock or time.monotonic
        self.out = out or (lambda s: print(s, flush=True))
        self.err = err or (lambda s: print(s, file=sys.stderr, flush=True))
        self.lock_fd: int | None = None
        self.signum: int | None = None
        self.armed = False
        self.committed = False
        self.child: Child | None = None
        self.last_child: Child | None = None

    # --- filesystem steps: each followed by F_FULLFSYNC of the root, then the callback -------------
    def _sync(self) -> None:
        fd = os.open(self.names.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
        finally:
            os.close(fd)

    def _rename(self, src: str, dst: str, event: str) -> None:
        if os.path.lexists(dst):
            raise FileExistsError(f"{os.path.basename(dst)} exists")
        os.rename(src, dst)
        self._sync()
        self.hook(event, {})

    def _unlink(self, path: str, event: str) -> None:
        os.unlink(path)
        self._sync()
        self.hook(event, {})

    def _delete(self, path: str, event: str) -> None:
        """Delete a file, symlink or directory tree without following a symlink."""
        st = os.lstat(path)
        if stat.S_ISDIR(st.st_mode):
            shutil.rmtree(path)
        else:
            os.unlink(path)
        self._sync()
        self.hook(event, {})

    def _create_marker(self, path: str, event: str) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        os.close(fd)
        self._sync()
        self.hook(event, {})

    # --- step 1: lock ---------------------------------------------------------------------------
    def _acquire(self) -> bool:
        fd = os.open(self.names.lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        self.lock_fd = fd
        return True

    def _release(self) -> None:
        if self.lock_fd is not None:
            os.close(self.lock_fd)
            self.lock_fd = None

    # --- step 2 and step 9: disk-selected restore -------------------------------------------------
    def _rollback_kind(self) -> str | None:
        try:
            st = os.lstat(self.names.rollback)
        except FileNotFoundError:
            return None
        if stat.S_ISDIR(st.st_mode):
            return "previous"
        if stat.S_ISREG(st.st_mode) and st.st_size == 0:
            return "none"
        raise UnexpectedType(f"{os.path.basename(self.names.rollback)} is neither a directory nor the empty "
                             "no-prior marker")

    def _check_types(self) -> None:
        """Every unexpected type stops setup before anything is changed."""
        self._rollback_kind()
        try:
            st = os.lstat(self.names.venv)
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(st.st_mode):
            raise UnexpectedType(f"{os.path.basename(self.names.venv)} is not a directory (a symlink or a file)")

    def _restore(self, prefix: str) -> str | None:
        """Put back the state from before the set-aside, if a rollback entry says it wasn't
        committed. Returns "previous", "none", or None when there was nothing to restore."""
        kind = self._rollback_kind()
        if os.path.lexists(self.names.discard):
            self._delete(self.names.discard, f"{prefix}:delete-discard")
        if kind is None:
            return None
        if os.path.lexists(self.names.venv):
            self._rename(self.names.venv, self.names.discard, f"{prefix}:rename-venv-to-discard")
        if kind == "previous":
            self._rename(self.names.rollback, self.names.venv, f"{prefix}:rename-rollback-to-venv")
        else:
            self._unlink(self.names.rollback, f"{prefix}:unlink-marker")
        if os.path.lexists(self.names.discard):
            self._delete(self.names.discard, f"{prefix}:delete-partial")
        return kind

    # --- signals --------------------------------------------------------------------------------
    def _on_signal(self, signum, frame) -> None:
        if self.signum is None:
            self.signum = signum

    def _arm(self) -> None:
        for s in SIGNALS:
            signal.signal(s, self._on_signal)
        self.armed = True

    def _window(self, fd: int | None, seconds: float) -> bool:
        """Wait up to `seconds` with the three signals unblocked; True if `fd` became readable."""
        signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)
        try:
            if fd is None:
                time.sleep(seconds)
                return False
            r, _, _ = select.select([fd], [], [], seconds)
            return bool(r)
        finally:
            signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)

    def _check_signal(self) -> None:
        if self.signum is not None:
            raise Interrupted(self.signum)

    # --- children -------------------------------------------------------------------------------
    def _spawn(self, phase: str, payload: list[str]) -> tuple[Child, int, int]:
        rep_r, rep_w = os.pipe()
        go_r, go_w = os.pipe()
        high = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 10) for fd in (self.lock_fd, rep_w, go_r)]
        devnull = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
        try:
            actions = [(os.POSIX_SPAWN_DUP2, devnull, 0), (os.POSIX_SPAWN_DUP2, high[0], 3),
                       (os.POSIX_SPAWN_DUP2, high[1], 4), (os.POSIX_SPAWN_DUP2, high[2], 5)]
            for fd in _inheritable_fds():
                if fd > 5:
                    actions.append((os.POSIX_SPAWN_CLOSE, fd))
            argv = [self.python, "-I", "-c", BOOTSTRAP, *payload]
            pid = os.posix_spawn(self.python, argv, dict(os.environ), file_actions=actions, setsigmask=(),
                                 setsigdef=(signal.SIGHUP, signal.SIGINT, signal.SIGTERM, signal.SIGPIPE),
                                 **self.spawn_attrs(phase))
        except BaseException:
            for fd in (rep_r, go_w):
                os.close(fd)
            raise
        finally:
            for fd in (*high, devnull, rep_w, go_r):
                os.close(fd)
        return Child(phase, pid, self.scanner), rep_r, go_w

    def _read_report(self, child: Child, rep_r: int) -> tuple[int, int, int] | None:
        buf = b""
        deadline = time.monotonic() + REPORT_TIMEOUT
        while b"\n" not in buf:
            self._check_signal()
            if time.monotonic() > deadline:
                return None
            if self._window(rep_r, 0.05):
                chunk = os.read(rep_r, 64)
                if not chunk:
                    return None
                buf += chunk
            elif child.poll() is not None:
                return None
            self._check_signal()
        try:
            a, b, c = (int(x) for x in buf.split(b"\n", 1)[0].split())
        except ValueError:
            return None
        return a, b, c

    def _session_ok(self, child: Child, reported) -> bool:
        if reported is None or reported != (child.pid, child.pid, child.pid):
            return False
        try:
            return os.getpgid(child.pid) == child.pid and os.getsid(child.pid) == child.pid
        except OSError:
            return False

    def _stop(self, child: Child) -> None:
        """Stop the whole group (signals stay blocked): SIGTERM, then SIGKILL, then wait until
        no process remains in it, however long that takes; reap the leader last."""
        child.signal_group(signal.SIGTERM)
        t0 = self.clock()
        while child.alive() and self.clock() - t0 < TERM_GRACE:
            time.sleep(POLL)
        child.signal_group(signal.SIGKILL)
        killed = last = self.clock()
        warned = False
        while child.alive():
            now = self.clock()
            if not warned and now - killed >= STUCK_AFTER:
                self.err(WAITING)
                warned = True
                self.hook("group:waiting", {"phase": child.phase, "pid": child.pid})
            if now - last >= 1.0:
                child.signal_group(signal.SIGKILL)
                last = now
            time.sleep(POLL)
        child.reap()
        self.hook("group:empty", {"phase": child.phase, "pid": child.pid})

    def _run_child(self, phase: str, payload: list[str]) -> None:
        child, rep_r, go_w = self._spawn(phase, payload)
        self.child = child
        try:
            reported = self._read_report(child, rep_r)
            self.hook(f"child:{phase}:reported", {"pid": child.pid, "ids": reported})
            if not self._session_ok(child, reported):
                os.close(go_w)           # EOF: the bootstrap exits without starting its payload
                go_w = -1
                t0 = time.monotonic()
                while child.poll() is None and time.monotonic() - t0 < 5.0:
                    time.sleep(POLL)
                self._stop(child)
                self.hook(f"child:{phase}:refused", {"pid": child.pid, "ids": reported,
                                                     "returncode": child.returncode})
                raise StepFailed(phase, "the step did not start in its own session (PID, PGID and SID must "
                                        "be equal)")
            os.write(go_w, b"G")
            os.close(go_w)
            go_w = -1
            self.hook(f"child:{phase}:released", {"pid": child.pid})
            while child.poll() is None:
                self._check_signal()
                self._window(None, POLL)
                self._check_signal()
            if child.others():
                self._stop(child)        # a leftover member after a normal exit
            child.reap()
            self._check_signal()
            if child.returncode != 0:
                raise StepFailed(phase, f"exit status {child.returncode}")
        except BaseException:
            if not child.reaped:
                self._stop(child)
            raise
        finally:
            if go_w >= 0:
                os.close(go_w)
            os.close(rep_r)
            self.last_child, self.child = child, None
        self.hook(f"child:{phase}:done", {"pid": child.pid})

    # --- the transaction ------------------------------------------------------------------------
    def recover_only(self) -> int:
        """Steps 1 and 2 only (tests, and the next-run checks)."""
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
        try:
            if not self._acquire():
                self.err(LOCKED)
                return 1
            try:
                self._check_types()
                self._report_recovery(self._restore("recover"))
                return 0
            except UnexpectedType as e:
                self.err(f"ERROR: {e}; setup changed nothing. Check what it is and move it away, then run "
                         "./setup.sh again.")
                return 1
            finally:
                self._release()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)

    def _report_recovery(self, kind: str | None) -> None:
        if kind == "previous":
            self.out("   an interrupted setup was found: the previous environment is back")
        elif kind == "none":
            self.out("   an interrupted setup was found: its partial environment was removed")

    def run(self) -> int:
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
        old_handlers = {s: signal.getsignal(s) for s in SIGNALS}
        try:
            try:
                acquired = self._acquire()
            except OSError as e:
                self.err(f"ERROR: {os.path.basename(self.names.lock)} can't be opened as a lock file "
                         f"({type(e).__name__}); setup changed nothing.")
                return 1
            if not acquired:
                self.err(LOCKED)
                return 1
            try:
                return self._transaction()
            finally:
                self._release()
        finally:
            for s, h in old_handlers.items():
                signal.signal(s, h)
            if not self.committed:
                signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)

    def _transaction(self) -> int:
        try:
            self._check_types()
            self._report_recovery(self._restore("recover"))
            self._arm()
            self._run_child("noop", [self.python, "-I", "-c", "pass"])
        except UnexpectedType as e:
            self.err(f"ERROR: {e}; setup changed nothing. Check what it is and move it away, then run "
                     "./setup.sh again.")
            return 1
        except (StepFailed, Interrupted, OSError, NotImplementedError) as e:
            self.err(f"setup: {self._describe(e)}")
            self.err(ERROR_BEFORE)
            return 1
        prior = "previous" if os.path.lexists(self.names.venv) else "none"
        commit_started = False
        try:
            # step 4: set aside
            if prior == "previous":
                self._rename(self.names.venv, self.names.rollback, "setaside:rename-venv-to-rollback")
            else:
                self._create_marker(self.names.rollback, "setaside:create-marker")
            steps = {"venv": "building a new .venv", "pip": "installing requirements.lock (hash-checked, wheels "
                     "only)", "installcheck": "checking the installed versions"}
            for phase in PHASES:
                self.out(f"   {steps[phase]}")
                self._run_child(phase, self.commands[phase])
            self.hook("commit:before", {})
            commit_started = True
            self._rename(self.names.rollback, self.names.discard, "commit:rename-rollback-to-discard")
        except BaseException as e:
            if os.path.lexists(self.names.rollback):          # the disk says: not committed
                self.hook("rollback:start", {"child": self.last_child})
                self._restore("rollback")
                self.err(f"setup: {self._describe(e)}")
                self.err(ERROR_RESTORED if prior == "previous" else ERROR_FRESH)
                return 1
            if not commit_started:                            # nothing was set aside
                self.err(f"setup: {self._describe(e)}")
                self.err(ERROR_BEFORE)
                return 1
            self.err(f"setup: {self._describe(e)} (after the commit; the new environment is kept)")
        # committed: a signal pending across the commit now ends the installer at once
        self.committed = True
        for s in SIGNALS:
            signal.signal(s, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)
        try:
            if os.path.lexists(self.names.discard):
                self._delete(self.names.discard, "commit:delete-discard")
        except OSError:
            self.err("setup: the old environment could not be removed yet; the next run removes it")
        self.out(DONE)
        return 0

    @staticmethod
    def _describe(e: BaseException) -> str:
        if isinstance(e, Interrupted):
            return f"interrupted by {e}"
        if isinstance(e, StepFailed):
            return f"the {e.phase} step failed ({e.detail})"
        if isinstance(e, NotImplementedError):
            return "this Python can't start a step in its own session (posix_spawn setsid)"
        return f"{type(e).__name__}: {e}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build .venv from requirements.lock in one locked transaction.")
    ap.add_argument("--venv", required=True)
    ap.add_argument("--lock", required=True)
    args = ap.parse_args(argv)
    if tuple(sys.version_info[:2]) not in SUPPORTED:
        print(f"ERROR: Python {sys.version_info[0]}.{sys.version_info[1]} is outside the supported 3.12 to "
              "3.14; setup changed nothing.", file=sys.stderr)
        return 1
    lock = os.path.abspath(args.lock)
    if not os.path.isfile(lock):
        print("ERROR: the lock file was not found; setup changed nothing.", file=sys.stderr)
        return 1
    names = Names(args.venv)
    commands = production_commands(sys.executable, names, lock, str(REPO / "installcheck.py"))
    try:
        return Installer(names, lock, commands).run()
    except Exception as e:
        print(f"setup: {type(e).__name__}: {e}", file=sys.stderr)
        print(ERROR_INTERRUPTED, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
