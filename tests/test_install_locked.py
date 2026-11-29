"""tools/install_locked.py (offline): the locked venv transaction behind setup.sh.

- Real pip against local synthetic wheels: the right hashes install, and a wrong hash, an
  unpinned transitive requirement, an sdist-only requirement and a missing file all fail with
  pip's own error and the previous state back. No index is reachable (PIP_NO_INDEX).
- Fault matrix, for a previous environment and a fresh install, on the success path and with a
  failing pip: the transaction is killed (no cleanup) or raises at every filesystem step and
  child-phase boundary; the real recovery then leaves exactly the prior or the committed tree.
  Recovery itself is killed after each of its steps and run again.
- Signals during each child phase, signals queued across the commit, parent-only kills while a
  child can still write, unexpected types, the session check and its bootstrap barrier, the
  setpgroup=0 negative control, and a child group that won't empty.

Stub children (tests/install_stubs.py) stand in for venv creation and answer the installer's
own pip and installcheck command lines; every case runs in synthetic folders under .test-tmp/.
"""
from tests import support  # noqa: F401  (must be first: isolates the runtime root)

import hashlib
import importlib.util
import io
import json
import os
import pathlib
import signal
import subprocess
import sys
import tarfile
import time
import unittest
import zipfile

REPO = support.REPO
STUBS = REPO / "tests" / "install_stubs.py"
INSTALLER = REPO / "tools" / "install_locked.py"
PHASES = ("venv", "pip", "installcheck")
SIGS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
PRIORS = ("previous", "none")


def _installer():
    name = "install_locked_under_test"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, INSTALLER)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            del sys.modules[name]
            raise
    return sys.modules[name]


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def _wait_for(pred, timeout=30.0, what="condition", proc=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return
        if proc is not None and proc.poll() is not None:
            raise AssertionError(f"the driver exited ({proc.returncode}) before {what}")
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {what}")


def snapshot(root: pathlib.Path) -> dict:
    """Every entry below root, except the lock file: type plus bytes or link target."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            p = pathlib.Path(dirpath) / name
            rel = str(p.relative_to(root))
            if rel == ".venv.lock":
                continue
            if p.is_symlink():
                out[rel] = ("link", os.readlink(p))
            elif p.is_dir():
                out[rel] = ("dir", None)
            else:
                out[rel] = ("file", p.read_bytes())
    return out


class Case:
    """One synthetic install root, with its stub control file, records and event log."""

    def __init__(self, prior: str, name: str = "installer"):
        self.dir = support.scratch(name)
        self.root = self.dir / "root"
        self.root.mkdir()
        self.venv = self.root / ".venv"
        self.lock = self.root / "requirements.lock"
        self.lock.write_text("synthetic-dist==1.0 \\\n    --hash=sha256:" + "a" * 64 + "\n")
        self.rec = self.dir / "rec"
        self.rec.mkdir()
        self.events_path = self.dir / "events.jsonl"
        self.control_path = self.dir / "control.json"
        self.prior = prior
        if prior == "previous":
            (self.venv / "lib").mkdir(parents=True)
            (self.venv / "prior-marker").write_bytes(os.urandom(32))
            (self.venv / "lib" / "nested").write_bytes(os.urandom(64))
        self.prior_tree = snapshot(self.root)
        self.control({})

    def control(self, phases: dict) -> None:
        self.control_path.write_text(json.dumps({"rec": str(self.rec), "phases": phases}))

    def env(self) -> dict:
        return dict(os.environ, INSTALL_STUB_CONTROL=str(self.control_path))

    def case_file(self, **case) -> pathlib.Path:
        case = {"venv": str(self.venv), "lock": str(self.lock), "events": str(self.events_path),
                "rec": str(self.rec), **case}
        p = self.dir / f"case-{time.monotonic_ns()}.json"
        p.write_text(json.dumps(case))
        return p

    def driver(self, **case) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", str(STUBS), "driver", str(self.case_file(**case))],
                              env=self.env(), capture_output=True, text=True, timeout=180)

    def start_driver(self, **case) -> subprocess.Popen:
        self.out_path = self.dir / f"driver-{time.monotonic_ns()}.out"
        self.err_path = self.dir / f"driver-{time.monotonic_ns()}.err"
        with open(self.out_path, "w") as out, open(self.err_path, "w") as err:
            return subprocess.Popen([sys.executable, "-I", str(STUBS), "driver", str(self.case_file(**case))],
                                    env=self.env(), stdout=out, stderr=err)

    def recover(self, **case) -> subprocess.CompletedProcess:
        return self.driver(mode="recover", **case)

    def cli(self, **env) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", str(INSTALLER), "--venv", str(self.venv), "--lock",
                               str(self.lock)], env=dict(os.environ, **env), capture_output=True, text=True,
                              timeout=600)

    def events(self) -> list[dict]:
        if not self.events_path.exists():
            return []
        return [json.loads(line) for line in self.events_path.read_text().splitlines() if line.strip()]

    def reset_events(self) -> None:
        if self.events_path.exists():
            self.events_path.unlink()
        for p in self.rec.iterdir():
            p.unlink()

    def names(self) -> set[str]:
        return set(os.listdir(self.root))

    def is_prior(self) -> bool:
        return snapshot(self.root) == self.prior_tree and self.names() <= {".venv", ".venv.lock", "requirements.lock"}

    def is_committed(self) -> bool:
        return (self.names() == {".venv", ".venv.lock", "requirements.lock"}
                and (self.venv / "new-marker").exists() and not (self.venv / "prior-marker").exists()
                and (self.venv / "checked").exists())

    def record(self, phase: str) -> dict | None:
        p = self.rec / f"{phase}.json"
        return json.loads(p.read_text()) if p.exists() else None


def _ok(proc) -> str:
    return f"rc={proc.returncode}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"


# --- real pip with local wheels ---------------------------------------------------------------------
def _wheel(folder: pathlib.Path, name: str, version: str, requires=()) -> tuple[pathlib.Path, str]:
    dist = name.replace("-", "_")
    info = f"{dist}-{version}.dist-info"
    files = {
        f"{dist}/__init__.py": b"VALUE = 1\n",
        f"{info}/METADATA": (f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
                             + "".join(f"Requires-Dist: {r}\n" for r in requires)).encode(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    import base64
    record = "".join(f"{p},sha256={base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b'=').decode()},"
                     f"{len(b)}\n" for p, b in files.items()) + f"{info}/RECORD,,\n"
    files[f"{info}/RECORD"] = record.encode()
    path = folder / f"{dist}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as z:
        for p, b in files.items():
            z.writestr(zipfile.ZipInfo(p, date_time=(2026, 1, 1, 0, 0, 0)), b)
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def _sdist(folder: pathlib.Path, name: str, version: str, built_marker: pathlib.Path) -> tuple[pathlib.Path, str]:
    dist = name.replace("-", "_")
    base = f"{dist}-{version}"
    setup_py = (f"import pathlib\npathlib.Path({str(built_marker)!r}).write_text('built')\n"
                f"from setuptools import setup\nsetup(name={name!r}, version={version!r})\n").encode()
    pkg_info = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode()
    path = folder / f"{base}.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for rel, data in ((f"{base}/setup.py", setup_py), (f"{base}/PKG-INFO", pkg_info)):
            ti = tarfile.TarInfo(rel)
            ti.size = len(data)
            ti.mtime = 1767225600
            tar.addfile(ti, io.BytesIO(data))
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def _lock_text(pins) -> str:
    return "".join(f"{n}=={v} \\\n    --hash=sha256:{h}\n" for n, v, h in pins)


class RealPipTests(unittest.TestCase):
    """The real CLI: real venv creation, real pip, the repo's installcheck, local files only."""

    def setUp(self):
        _installer()

    @classmethod
    def setUpClass(cls):
        cls.wheels = support.scratch("wheels")
        cls.app, cls.app_hash = _wheel(cls.wheels, "gmcp-app", "1.0", ["gmcp-dep>=1.0"])
        cls.dep, cls.dep_hash = _wheel(cls.wheels, "gmcp-dep", "1.0")
        cls.built = cls.wheels / "sdist-was-built"
        cls.src, cls.src_hash = _sdist(cls.wheels, "gmcp-src", "1.0", cls.built)
        cls.env = {"PIP_NO_INDEX": "1", "PIP_FIND_LINKS": str(cls.wheels), "PIP_CONFIG_FILE": os.devnull}

    def _case(self, prior, pins):
        c = Case(prior, "real-pip")
        c.lock.write_text(_lock_text(pins))
        c.prior_tree = snapshot(c.root)
        return c

    def test_right_hashes_install_both_and_pass_installcheck(self):
        for prior in PRIORS:
            with self.subTest(prior=prior):
                c = self._case(prior, [("gmcp-app", "1.0", self.app_hash), ("gmcp-dep", "1.0", self.dep_hash)])
                p = c.cli(**self.env)
                self.assertEqual(p.returncode, 0, _ok(p))
                self.assertIn(_installer().DONE, p.stdout)
                self.assertEqual(c.names(), {".venv", ".venv.lock", "requirements.lock"})
                self.assertFalse((c.venv / "prior-marker").exists())
                vpy = c.venv / "bin" / "python"
                imp = subprocess.run([str(vpy), "-I", "-c", "import gmcp_app, gmcp_dep"], capture_output=True)
                self.assertEqual(imp.returncode, 0, imp.stderr)
                chk = subprocess.run([str(vpy), "-I", str(REPO / "installcheck.py"), "--strict", "--lock", str(c.lock)],
                                     capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, chk.stderr)
                self.assertIn("all 2 locked distributions match", chk.stdout)

    def _assert_failed_and_restored(self, c, p, pip_text):
        self.assertEqual(p.returncode, 1, _ok(p))
        self.assertIn(pip_text, p.stdout + p.stderr)
        self.assertIn("Nothing unpinned was installed", p.stderr)
        self.assertIn("The security update is incomplete", p.stderr)
        self.assertTrue(c.is_prior(), c.names())

    def test_wrong_hash_fails_with_pips_error_and_restores(self):
        c = self._case("previous", [("gmcp-app", "1.0", self.app_hash), ("gmcp-dep", "1.0", "0" * 64)])
        self._assert_failed_and_restored(c, c.cli(**self.env), "THESE PACKAGES DO NOT MATCH THE HASHES")

    def test_unpinned_transitive_requirement_fails(self):
        c = self._case("previous", [("gmcp-app", "1.0", self.app_hash)])
        self._assert_failed_and_restored(c, c.cli(**self.env), "must have their versions pinned")

    def test_sdist_only_requirement_fails_and_builds_nothing(self):
        c = self._case("none", [("gmcp-src", "1.0", self.src_hash)])
        p = c.cli(**self.env)
        self._assert_failed_and_restored(c, p, "No matching distribution found for gmcp-src")
        self.assertFalse(self.built.exists())
        self.assertIn("so the server can't run until this step succeeds", p.stderr)

    def test_requirement_without_any_file_fails(self):
        c = self._case("previous", [("gmcp-gone", "1.0", "1" * 64)])
        self._assert_failed_and_restored(c, c.cli(**self.env), "No matching distribution found for gmcp-gone")


# --- the fault matrix -------------------------------------------------------------------------------
FS_PREFIXES = ("recover:", "setaside:", "rollback:", "commit:")


class FaultMatrixTests(unittest.TestCase):
    """Kill (no cleanup) or raise at every filesystem step and child-phase boundary, then run
    the real recovery: the tree is exactly the prior or the committed environment."""

    def setUp(self):
        _installer()

    SCENARIOS = [(prior, pip_fails) for prior in PRIORS for pip_fails in (False, True)]

    def _points(self, events):
        pts = []
        for e in events:
            ev = e["event"]
            if ev.startswith(FS_PREFIXES) or (ev.startswith("child:") and ev.endswith(":done")):
                if ev not in pts:
                    pts.append(ev)
        return pts

    def _violations(self, c):
        return [e for e in c.events() if "violation" in e]

    def test_uninterrupted_runs(self):
        for prior, pip_fails in self.SCENARIOS:
            with self.subTest(prior=prior, pip_fails=pip_fails):
                c = Case(prior)
                c.control({"pip": {"exit": 1}} if pip_fails else {})
                p = c.driver()
                self.assertEqual(p.returncode, 1 if pip_fails else 0, _ok(p))
                self.assertTrue(c.is_prior() if pip_fails else c.is_committed(), c.names())
                self.assertEqual(self._violations(c), [])
                if pip_fails:
                    self.assertIn("Nothing unpinned was installed", p.stderr)
                    self.assertIn("The security update is incomplete", p.stderr)
                    self.assertNotIn(_installer().DONE, p.stdout)
                else:
                    self.assertIn(_installer().DONE, p.stdout)
                pip_runs = (c.venv / "pip-ran").read_text().splitlines() if not pip_fails else []
                if not pip_fails:
                    self.assertEqual(len(pip_runs), 1)
                    args = json.loads(pip_runs[0])
                    self.assertEqual(args, ["-I", "-m", "pip", "install", "--require-hashes", "--only-binary=:all:",
                                            "--no-input", "--disable-pip-version-check", "-r", str(c.lock)])
                for phase in PHASES:
                    rec = c.record(phase)
                    if rec:
                        self.assertNotIn("requirements.txt", " ".join(rec["argv"]))

    def test_kill_and_raise_at_every_step(self):
        cases = 0
        for prior, pip_fails in self.SCENARIOS:
            probe = Case(prior)
            probe.control({"pip": {"exit": 1}} if pip_fails else {})
            probe.driver()
            points = self._points(probe.events())
            self.assertTrue(points)
            committed_from = points.index("commit:rename-rollback-to-discard") if not pip_fails else len(points)
            for i, point in enumerate(points):
                for action in ("kill", "raise"):
                    with self.subTest(prior=prior, pip_fails=pip_fails, point=point, action=action):
                        c = Case(prior)
                        c.control({"pip": {"exit": 1}} if pip_fails else {})
                        p = c.driver(fault={"event": point, "action": action})
                        if action == "kill":
                            self.assertEqual(p.returncode, 77, _ok(p))
                        r = c.recover()
                        self.assertEqual(r.returncode, 0, _ok(r))
                        expect_committed = i >= committed_from
                        self.assertTrue(c.is_committed() if expect_committed else c.is_prior(),
                                        (point, action, sorted(c.names())))
                        self.assertEqual(self._violations(c), [])
                        cases += 1
        self.assertGreaterEqual(cases, 48)

    def test_recovery_killed_after_each_of_its_steps_and_run_again(self):
        tried, seen = 0, set()
        for prior, pip_fails in self.SCENARIOS:
            control = {"pip": {"exit": 1}} if pip_fails else {}
            probe = Case(prior)
            probe.control(control)
            probe.driver()

            def leftover(point):
                lc = Case(prior)
                lc.control(control)
                lc.driver(fault={"event": point, "action": "kill"})
                lc.reset_events()
                return lc

            for point in self._points(probe.events()):
                lc = leftover(point)
                shape = (prior, tuple(sorted(lc.names())), (lc.venv / "new-marker").exists())
                if shape in seen:
                    continue
                seen.add(shape)
                committed = not (lc.root / ".venv.rollback").exists() and (lc.venv / "new-marker").exists()
                self.assertEqual(lc.recover().returncode, 0)
                steps = [e["event"] for e in lc.events() if e["event"].startswith("recover:")]
                for step in steps:
                    with self.subTest(prior=prior, leftover=point, recovery_step=step):
                        rc = leftover(point)
                        r1 = rc.recover(fault={"event": step, "action": "kill"})
                        self.assertEqual(r1.returncode, 77, _ok(r1))
                        r2 = rc.recover()
                        self.assertEqual(r2.returncode, 0, _ok(r2))
                        self.assertTrue(rc.is_committed() if committed else rc.is_prior(), sorted(rc.names()))
                        self.assertEqual(self._violations(rc), [])
                        tried += 1
        self.assertGreaterEqual(tried, 8)


# --- signals ----------------------------------------------------------------------------------------
class SignalTests(unittest.TestCase):
    def setUp(self):
        _installer()

    def test_signal_during_each_child_phase_restores_the_prior_state(self):
        for sig in SIGS:
            for phase in PHASES:
                for prior in PRIORS:
                    with self.subTest(sig=sig.name, phase=phase, prior=prior):
                        c = Case(prior)
                        c.control({phase: {"hang": True, "grandchild": phase == "venv"}})
                        proc = c.start_driver()
                        _wait_for(lambda: (c.rec / f"{phase}.ready").exists(), what=f"{phase} ready", proc=proc)
                        os.kill(proc.pid, sig)
                        self.assertEqual(proc.wait(timeout=60), 1, c.err_path.read_text())
                        self.assertTrue(c.is_prior(), sorted(c.names()))
                        start = [e for e in c.events() if e["event"] == "rollback:start"]
                        self.assertEqual(len(start), 1)
                        self.assertTrue(start[0]["alive"], start[0])
                        self.assertFalse(any(start[0]["alive"].values()), start[0]["alive"])
                        if phase == "venv":
                            self.assertIn("venv-grandchild", start[0]["alive"])
                        self.assertTrue(start[0]["leader_reaped"])
                        err = c.err_path.read_text()
                        self.assertIn(f"interrupted by {sig.name}", err)
                        self.assertIn("The security update is incomplete", err)

    def test_signal_queued_across_the_commit_keeps_the_checked_environment(self):
        for sig in SIGS:
            for prior in PRIORS:
                with self.subTest(sig=sig.name, prior=prior):
                    c = Case(prior)
                    p = c.driver(queue_signal=int(sig))
                    self.assertEqual(p.returncode, -int(sig), _ok(p))
                    self.assertNotIn(_installer().DONE, p.stdout)
                    self.assertEqual(c.names(), {".venv", ".venv.discard", ".venv.lock", "requirements.lock"})
                    self.assertTrue((c.venv / "installcheck-ran").exists())
                    r = c.recover()
                    self.assertEqual(r.returncode, 0, _ok(r))
                    self.assertTrue(c.is_committed(), sorted(c.names()))


# --- parent-only kills --------------------------------------------------------------------------------
class ParentKillTests(unittest.TestCase):
    def setUp(self):
        _installer()

    def _kill_parent_during(self, phase, prior, kill_group):
        c = Case(prior)
        c.control({phase: {"hold": True}})
        proc = c.start_driver()
        _wait_for(lambda: (c.rec / f"{phase}.ready").exists(), what=f"{phase} ready", proc=proc)
        child = c.record(phase)["pid"]
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=30)
        if kill_group:
            os.killpg(child, signal.SIGKILL)
        else:
            before = snapshot(c.root)
            second = c.cli(PIP_NO_INDEX="1", PIP_CONFIG_FILE=os.devnull)
            self.assertEqual(second.returncode, 1, _ok(second))
            self.assertIn(_installer().LOCKED, second.stderr)
            self.assertEqual(snapshot(c.root), before)
            self.assertTrue(_alive(child))
            (c.rec / f"{phase}.release").write_text("1")
        _wait_for(lambda: not _alive(child), what="the child to exit")
        r = c.recover()
        self.assertEqual(r.returncode, 0, _ok(r))
        self.assertTrue(c.is_prior(), sorted(c.names()))

    def test_parent_only_kill_keeps_the_lock_until_the_child_exits(self):
        for phase in PHASES:
            for prior in PRIORS:
                with self.subTest(phase=phase, prior=prior):
                    self._kill_parent_during(phase, prior, kill_group=False)

    def test_killing_parent_and_group_recovers_the_same_way(self):
        for phase in PHASES:
            for prior in PRIORS:
                with self.subTest(phase=phase, prior=prior):
                    self._kill_parent_during(phase, prior, kill_group=True)


# --- unexpected types ---------------------------------------------------------------------------------
class UnexpectedTypeTests(unittest.TestCase):
    def setUp(self):
        _installer()

    def _assert_unchanged(self, c, p):
        self.assertEqual(p.returncode, 1, _ok(p))
        self.assertIn("setup changed nothing", p.stderr)
        self.assertEqual(snapshot(c.root), c.prior_tree)
        self.assertEqual([e for e in c.events() if e["event"].startswith(("child:", "setaside:", "recover:"))], [])

    def test_rollback_as_a_non_empty_file(self):
        c = Case("previous")
        (c.root / ".venv.rollback").write_bytes(b"not empty")
        c.prior_tree = snapshot(c.root)
        self._assert_unchanged(c, c.driver())

    def test_rollback_as_a_symlink(self):
        c = Case("none")
        target = c.dir / "elsewhere"
        target.mkdir()
        (target / "keep").write_text("keep")
        os.symlink(target, c.root / ".venv.rollback")
        c.prior_tree = snapshot(c.root)
        self._assert_unchanged(c, c.driver())
        self.assertEqual((target / "keep").read_text(), "keep")

    def test_venv_as_a_symlink(self):
        c = Case("none")
        target = c.dir / "real-env"
        target.mkdir()
        (target / "keep").write_text("keep")
        os.symlink(target, c.venv)
        c.prior_tree = snapshot(c.root)
        self._assert_unchanged(c, c.driver())
        self.assertEqual((target / "keep").read_text(), "keep")


# --- session identity, the bootstrap barrier and the negative control ---------------------------------
class SessionTests(unittest.TestCase):
    def setUp(self):
        _installer()

    def test_every_child_leads_its_own_session_and_holds_only_the_lock(self):
        c = Case("previous")
        p = c.driver()
        self.assertEqual(p.returncode, 0, _ok(p))
        lock_ino = os.stat(c.root / ".venv.lock").st_ino
        reported = {e["event"].split(":")[1]: e for e in c.events() if e["event"].endswith(":reported")}
        self.assertEqual(set(reported), {"noop", *PHASES})
        for phase in PHASES:
            rec = c.record(phase)
            self.assertEqual(rec["pid"], rec["pgid"])
            self.assertEqual(rec["pid"], rec["sid"])
            self.assertNotEqual(rec["sid"], os.getsid(0))
            self.assertEqual(reported[phase]["ids"], [rec["pid"]] * 3)
            self.assertEqual(reported[phase]["pid"], rec["pid"])
            self.assertEqual(rec["fds"], [0, 1, 2, 3])
            self.assertEqual(rec["fd3_ino"], lock_ino)

    def test_children_wait_at_the_barrier_until_the_parent_check_passes(self):
        # a no-op child's normal lifetime, measured without a delay
        fast = Case("none")
        self.assertEqual(fast.driver().returncode, 0)
        ev = {e["event"]: e["t"] for e in fast.events() if "t" in e}
        lifetime = ev["child:noop:done"] - ev["child:noop:released"]
        delay = max(1.0, 10 * lifetime)
        for prior in PRIORS:
            with self.subTest(prior=prior):
                c = Case(prior)
                p = c.driver(delay_at_reported=delay)
                self.assertEqual(p.returncode, 0, _ok(p))
                events = c.events()
                for phase in ("noop", *PHASES):
                    rep = next(e for e in events if e["event"] == f"child:{phase}:reported")
                    rel = next(e for e in events if e["event"] == f"child:{phase}:released")
                    self.assertTrue(rep["at_barrier"], (phase, rep))
                    self.assertFalse(rep["payload_started"], (phase, rep))
                    self.assertEqual(rep["ids"], [rep["pid"]] * 3)
                    if phase != "noop":
                        self.assertGreater(c.record(phase)["t"], rel["t"])
                self.assertTrue(c.is_committed())

    def test_setpgroup_control_fails_the_check_and_starts_no_payload(self):
        for phase in ("noop", *PHASES):
            for prior in PRIORS:
                with self.subTest(phase=phase, prior=prior):
                    c = Case(prior)
                    attrs = {phase: {"setpgroup": 0}}
                    p = c.driver(attrs=attrs)
                    self.assertEqual(p.returncode, 1, _ok(p))
                    self.assertIn("did not start in its own session", p.stderr)
                    self.assertTrue(c.is_prior(), sorted(c.names()))
                    refused = [e for e in c.events() if e["event"] == f"child:{phase}:refused"]
                    self.assertEqual(len(refused), 1)
                    pid, pgid, sid = refused[0]["ids"]
                    self.assertEqual(pid, pgid)
                    self.assertNotEqual(pid, sid)
                    self.assertEqual(refused[0]["returncode"], 125)    # the bootstrap's no-payload exit
                    if phase != "noop":
                        self.assertIsNone(c.record(phase))
                    if phase == "noop":
                        self.assertIn(_installer().ERROR_BEFORE, p.stderr)
                        self.assertEqual([e for e in c.events() if e["event"].startswith("setaside:")], [])

    def test_python_without_setsid_support_fails_closed(self):
        il = _installer()
        for prior in PRIORS:
            with self.subTest(prior=prior):
                c = Case(prior)
                errs = []

                def no_setsid(phase):
                    raise NotImplementedError("setsid")
                inst = il.Installer(il.Names(c.venv), str(c.lock), {}, spawn_attrs=no_setsid,
                                    out=lambda s: None, err=errs.append)
                self.assertEqual(inst.run(), 1)
                self.assertIn(il.ERROR_BEFORE, errs)
                self.assertTrue(c.is_prior())


# --- a child group that won't empty (B2) ------------------------------------------------------------------
class StuckGroupTests(unittest.TestCase):
    def test_waiting_line_then_rollback_only_after_the_group_is_empty(self):
        il = _installer()
        for phase in PHASES:
            for prior in PRIORS:
                with self.subTest(phase=phase, prior=prior):
                    c = Case(prior)
                    phantom = c.dir / "phantom"
                    phantom.write_text("1")
                    c.control({phase: {"exit": 1}})
                    proc = c.start_driver(phantom=str(phantom), phantom_phase=phase, fast_clock=60)
                    _wait_for(lambda: il.WAITING in c.err_path.read_text(), timeout=60, what="the waiting line",
                              proc=proc)
                    lines = c.err_path.read_text().splitlines()
                    self.assertEqual([ln for ln in lines if "waiting" in ln], [il.WAITING])
                    held = snapshot(c.root)
                    self.assertTrue((c.root / ".venv.rollback").exists())
                    time.sleep(1.0)
                    self.assertIsNone(proc.poll())
                    self.assertEqual(snapshot(c.root), held)
                    second = c.cli(PIP_NO_INDEX="1", PIP_CONFIG_FILE=os.devnull)
                    self.assertEqual(second.returncode, 1, _ok(second))
                    self.assertIn(il.LOCKED, second.stderr)
                    self.assertEqual(snapshot(c.root), held)
                    after_wait = [e["event"] for e in c.events()]
                    tail = after_wait[after_wait.index("group:waiting") + 1:]
                    self.assertFalse([e for e in tail if e.startswith(FS_PREFIXES)], tail)
                    phantom.unlink()
                    self.assertEqual(proc.wait(timeout=60), 1)
                    events = [e for e in c.events()]
                    names = [e["event"] for e in events]
                    self.assertLess(names.index("group:empty"), names.index("rollback:start"))
                    self.assertTrue(next(e for e in events if e["event"] == "rollback:start")["leader_reaped"])
                    self.assertTrue(c.is_prior(), sorted(c.names()))

    def test_waiting_line_wording(self):
        line = _installer().WAITING
        for phrase in ("waiting for a stopped step", "neither committed nor rolled back", "still holds its lock",
                       "must be left running"):
            self.assertIn(phrase, line)
        self.assertNotIn("nothing has been changed", line.lower())
        self.assertNotIn("\n", line)


class HostTests(unittest.TestCase):
    def test_full_fsync_of_a_directory_succeeds_here(self):
        il = _installer()
        for root in (REPO, support.scratch("fsync")):
            inst = il.Installer(il.Names(pathlib.Path(root) / ".venv"), "x", {}, scanner=lambda g: [])
            inst._sync()

    def test_isolated(self):
        support.assert_isolated(self)


if __name__ == "__main__":
    unittest.main()
