"""installcheck.py: the install check the server runs first (D9). It parses as Python 3.9, it
runs before any third-party or project import in server.py, it counts locked distributions
that are missing or at another version, it reports an unsupported Python, and its one fixed
line goes to stderr and into list_accounts, never to stdout."""
from tests import support  # noqa: F401  (must be first: isolates the runtime root)

import ast
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import unittest

REPO = support.REPO
CHECK = REPO / "installcheck.py"
LINE_RE = re.compile(r"^Install check: [0-9]+ installed project distributions differ from requirements\.lock\. "
                     r"Run \./setup\.sh --deps-only, then start a new session\.$")


def _ic():
    import installcheck
    return installcheck


class InstallCheckTests(unittest.TestCase):
    def test_parses_as_python_3_9(self):
        ast.parse(CHECK.read_text(), feature_version=(3, 9))

    def test_server_runs_it_before_any_third_party_or_project_import(self):
        tree = ast.parse((REPO / "server.py").read_text())
        stdlib = set(sys.stdlib_module_names) | {"__future__"}
        order = []
        for node in tree.body:
            if isinstance(node, ast.Import):
                order.extend(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                order.append((node.module or "").split(".")[0])
            elif isinstance(node, ast.Assign) and "installcheck.startup_notice" in ast.unparse(node.value):
                order.append("<startup_notice>")
        first_other = next(i for i, m in enumerate(order) if m not in stdlib)
        self.assertEqual(order[first_other], "installcheck")
        self.assertEqual(order[first_other + 1], "<startup_notice>")

    def test_counts_missing_and_other_versions(self):
        ic = _ic()
        lock = support.scratch("ic") / "requirements.lock"
        lock.write_text("alpha==1.0 \\\n    --hash=sha256:" + "a" * 64 + "\nbeta[x]==2.0 \\\n    --hash=sha256:"
                        + "b" * 64 + "\ngamma==3.0.0 \\\n    --hash=sha256:" + "c" * 64 + "\n")
        r = ic.check(lock, python=(3, 14, 6), installed={"alpha": "1.0", "beta": "2.1", "gamma": "3.0"})
        self.assertEqual((r.locked, r.missing, r.differ), (3, 0, 1))
        r2 = ic.check(lock, python=(3, 14, 6), installed={"alpha": "1.0"})
        self.assertEqual((r2.missing, r2.differ), (2, 0))
        self.assertRegex(ic.notice(r2), LINE_RE)
        self.assertEqual(ic.notice(r2).split()[2], "2")
        clean = ic.check(lock, python=(3, 12, 1), installed={"alpha": "1.0", "beta": "2.0", "gamma": "3.0.0"})
        self.assertTrue(clean.clean)
        self.assertIsNone(ic.notice(clean))

    def test_reports_a_python_outside_the_supported_range(self):
        ic = _ic()
        for py in ((3, 10, 16), (3, 11, 9), (3, 15, 0)):
            with self.subTest(py=py):
                line = ic.notice(ic.check(REPO / "requirements.lock", python=py, installed={}))
                self.assertTrue(line.startswith(f"Install check: Python {py[0]}.{py[1]} is outside the supported "
                                                "3.12 to 3.14."), line)
        unreadable = ic.notice(ic.check(support.scratch("ic") / "missing.lock", python=(3, 14, 6)))
        self.assertEqual(unreadable, "Install check: requirements.lock could not be read. Run ./setup.sh "
                                     "--deps-only, then start a new session.")

    def test_strict_exit_status(self):
        d = support.scratch("ic-strict")
        bad = d / "bad.lock"
        bad.write_text("gmcp-not-installed==1.0 \\\n    --hash=sha256:" + "a" * 64 + "\n")
        good = d / "good.lock"
        good.write_text(f"pip=={importlib.metadata.version('pip')} \\\n    --hash=sha256:" + "a" * 64 + "\n")
        p = subprocess.run([sys.executable, "-I", str(CHECK), "--strict", "--lock", str(bad)],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(p.stdout, "")
        self.assertRegex(p.stderr.strip(), LINE_RE)
        p = subprocess.run([sys.executable, "-I", str(CHECK), "--strict", "--lock", str(good)],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("all 1 locked distributions match", p.stdout)

    def test_server_notice_goes_to_stderr_and_list_accounts(self):
        d = support.scratch("ic-server")
        lock = d / "requirements.lock"
        lock.write_text("gmcp-not-installed==1.0 \\\n    --hash=sha256:" + "a" * 64 + "\n")
        code = ("import json, sys; from tests import support; import installcheck; "
                f"installcheck.LOCK = {str(lock)!r}; import server; "
                "print(json.dumps(server.list_accounts()))")
        p = subprocess.run([sys.executable, "-c", code], cwd=REPO, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = json.loads(p.stdout.strip().splitlines()[-1])
        first = out.splitlines()[0]
        self.assertRegex(first, LINE_RE)
        self.assertEqual([ln for ln in p.stderr.splitlines() if ln.startswith("Install check:")], [first])
        self.assertNotIn("Install check:", p.stdout.replace(json.dumps(out), ""))

    def test_isolated(self):
        support.assert_isolated(self)


if __name__ == "__main__":
    unittest.main()
