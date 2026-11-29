"""Stub children and a driver for tests/test_install_locked.py (synthetic folders only).

Roles (run with -I; nothing here is imported by the installer):
    install_stubs.py venv <venv-path>   stand-in for `python -m venv`: writes a stub bin/python
    <venv>/bin/python ...               the stub interpreter: answers the installer's own pip and
                                        installcheck command lines
    install_stubs.py driver <case.json> runs tools/install_locked.py's Installer with a case's
                                        injected spawn attributes, scanner, clock and callback

Every stub records its PID, process-group ID, session ID, argv and open descriptors before it
does any work. Behaviour comes from the JSON file named by INSTALL_STUB_CONTROL:
    {"rec": <folder>, "phases": {"venv"|"pip"|"installcheck": {"exit": 0, "hang": false,
     "grandchild": false, "sleep": 0}}}
"""
import importlib.util
import json
import os
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent


def _control():
    path = os.environ.get("INSTALL_STUB_CONTROL")
    return json.loads(pathlib.Path(path).read_text()) if path else {"rec": None, "phases": {}}


def _write(path, data):
    tmp = f"{path}.tmp-{os.getpid()}"
    pathlib.Path(tmp).write_text(data)
    os.replace(tmp, path)


def _record(phase, ctl):
    fds = [fd for fd in range(256) if _ino(fd) is not None]
    rec = {"phase": phase, "pid": os.getpid(), "pgid": os.getpgrp(), "sid": os.getsid(0), "argv": sys.argv,
           "fds": fds, "fd3_ino": _ino(3), "t": time.monotonic()}
    if ctl.get("rec"):
        _write(os.path.join(ctl["rec"], f"{phase}.json"), json.dumps(rec))
    return rec


def _ino(fd):
    try:
        return os.fstat(fd).st_ino
    except OSError:
        return None


def _behave(phase, ctl):
    spec = ctl.get("phases", {}).get(phase, {})
    rec_dir = ctl.get("rec")
    if spec.get("grandchild"):
        gpid = os.fork()
        if gpid == 0:
            try:
                _write(os.path.join(rec_dir, f"{phase}.grandchild"), str(os.getpid()))
                time.sleep(300)
            finally:
                os._exit(0)
        while not os.path.exists(os.path.join(rec_dir, f"{phase}.grandchild")):
            time.sleep(0.01)
    if rec_dir:
        _write(os.path.join(rec_dir, f"{phase}.ready"), "1")
    if spec.get("hang"):
        time.sleep(300)
    if spec.get("hold"):
        release = os.path.join(rec_dir, f"{phase}.release")
        deadline = time.monotonic() + 120
        while not os.path.exists(release) and time.monotonic() < deadline:
            time.sleep(0.02)
    if spec.get("sleep"):
        time.sleep(spec["sleep"])
    return spec.get("exit", 0)


STUB_PYTHON = """#!{python} -I
import importlib.util, sys
spec = importlib.util.spec_from_file_location("install_stubs", {stubs!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
sys.exit(mod.stub_python(sys.argv))
"""


def stub_venv(venv):
    ctl = _control()
    _record("venv", ctl)
    code = _behave("venv", ctl)
    bindir = os.path.join(venv, "bin")
    os.makedirs(bindir, exist_ok=True)
    py = os.path.join(bindir, "python")
    with open(py, "w") as f:
        f.write(STUB_PYTHON.format(python=sys.executable, stubs=str(pathlib.Path(__file__).resolve())))
    os.chmod(py, 0o755)
    _write(os.path.join(venv, "new-marker"), "new environment")
    return code


def stub_python(argv):
    """The stub venv's interpreter: argv is the installer's own command line."""
    args = argv[1:]
    venv = os.path.dirname(os.path.dirname(os.path.abspath(argv[0])))
    ctl = _control()
    if args[:3] == ["-I", "-m", "pip"]:
        phase = "pip"
    elif len(args) >= 2 and args[0] == "-I" and args[1].endswith("installcheck.py"):
        phase = "installcheck"
    else:
        print(f"stub python: unexpected command line {args}", file=sys.stderr)
        return 2
    _record(phase, ctl)
    code = _behave(phase, ctl)
    with open(os.path.join(venv, f"{phase}-ran"), "a") as f:
        f.write(json.dumps(args) + "\n")
    if phase == "installcheck" and code == 0:
        _write(os.path.join(venv, "checked"), "passed installcheck")
    return code


def load_installer():
    name = "install_locked_under_test"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, REPO / "tools" / "install_locked.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    return sys.modules[name]


def commands(il, names, lock):
    """The installer's production commands, with venv creation replaced by the stub."""
    cmds = il.production_commands(sys.executable, names, lock, str(REPO / "installcheck.py"))
    cmds["venv"] = [sys.executable, "-I", str(pathlib.Path(__file__).resolve()), "venv", names.venv]
    return cmds


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def driver(case_path):
    case = json.loads(pathlib.Path(case_path).read_text())
    il = load_installer()
    names = il.Names(case["venv"])
    events = open(case["events"], "a", buffering=1)
    rec_dir = case.get("rec")

    def log(entry):
        events.write(json.dumps(entry) + "\n")

    phase_of = {}

    fault = case.get("fault") or {}
    seen = {"commit": False}

    def hook(event, info):
        entry = {"event": event, "t": time.monotonic(), "tree": sorted(os.listdir(names.root))}
        if event.endswith(":reported"):
            phase_of[info["pid"]] = event.split(":")[1]
            entry.update(pid=info["pid"], ids=info["ids"])
        if event.endswith(":refused"):
            entry.update(ids=info["ids"], returncode=info["returncode"])
        if event == "commit:rename-rollback-to-discard":
            seen["commit"] = True
        # invariant: an unchecked new .venv never exists without .venv.rollback
        if (os.path.lexists(names.venv) and not os.path.lexists(os.path.join(names.venv, "prior-marker"))
                and not os.path.lexists(os.path.join(names.venv, "checked"))
                and not os.path.lexists(names.rollback)):
            entry["violation"] = "an unchecked new .venv exists without .venv.rollback"
        if event.endswith(":reported") and case.get("delay_at_reported"):
            phase = event.split(":")[1]
            time.sleep(case["delay_at_reported"])
            pid = info["pid"]
            try:
                still = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None
            except ChildProcessError:
                still = False
            entry.update(pid=pid, ids=info["ids"], at_barrier=still,
                         payload_started=bool(rec_dir) and os.path.exists(os.path.join(rec_dir, f"{phase}.json")))
        if event == "rollback:start" and rec_dir:
            pids = {}
            for p in pathlib.Path(rec_dir).iterdir():
                if p.suffix == ".json":
                    pids[p.stem] = json.loads(p.read_text())["pid"]
                elif p.suffix == ".grandchild":
                    pids[p.stem + "-grandchild"] = int(p.read_text())
            entry["alive"] = {k: _alive(v) for k, v in pids.items()}
            child = info.get("child")
            if child is not None:
                try:
                    os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    entry["leader_reaped"] = False
                except ChildProcessError:
                    entry["leader_reaped"] = True
        if event in ("commit:before",) and case.get("queue_signal"):
            os.kill(os.getpid(), case["queue_signal"])
            entry["queued"] = case["queue_signal"]
        log(entry)
        if fault.get("event") == event:
            if fault["action"] == "kill":
                os._exit(77)
            raise RuntimeError(f"injected fault at {event}")

    attrs = case.get("attrs") or {}
    scanner = None
    if case.get("phantom"):
        real = il._load_group_pids()
        phantom = case["phantom"]
        target = case.get("phantom_phase")

        def scanner(pgid):
            extra = os.path.exists(phantom) and phase_of.get(pgid) == target
            return real(pgid) + ([999999] if extra else [])
    clock = None
    if case.get("fast_clock"):
        factor = case["fast_clock"]
        clock = lambda: time.monotonic() * factor  # noqa: E731
    inst = il.Installer(names, case["lock"], commands(il, names, case["lock"]), hook=hook,
                        spawn_attrs=lambda phase: attrs.get(phase, {"setsid": True}), scanner=scanner, clock=clock)
    if case.get("mode") == "recover":
        return inst.recover_only()
    log({"event": "driver:start", "pid": os.getpid()})
    try:
        return inst.run()
    except Exception:
        import traceback
        traceback.print_exc()
        return 70


if __name__ == "__main__":
    role = sys.argv[1]
    if role == "venv":
        sys.exit(stub_venv(sys.argv[2]))
    if role == "driver":
        sys.exit(driver(sys.argv[2]))
    sys.exit(2)
