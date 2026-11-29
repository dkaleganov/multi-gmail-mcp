"""setup.sh (static) and the update documentation. setup.sh is never run here: only its argument
block is executed, extracted on its own, so no venv, config, sign-in or registration step runs.

- no stderr discarded, no pip call and no install from requirements.txt;
- CPython 3.12 to 3.14, both Homebrew prefixes, a fixed message when none qualifies;
- the dependency step is tools/install_locked.py, and --deps-only exits right after it;
- unknown arguments are refused; the handoff lines (D16);
- README's "Updating" section and CLAUDE.md's "Updating" entry: the session that runs an update
  makes no Gmail tool call from `git pull` on and is closed right after setup.
"""
from tests import support  # noqa: F401  (must be first: isolates the runtime root)

import importlib.util
import re
import subprocess
import sys
import unittest

REPO = support.REPO
SETUP = (REPO / "setup.sh").read_text()


def _section(text: str, heading: str) -> str:
    m = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", text, re.S | re.M)
    if not m:
        raise AssertionError(f"no '## {heading}' section")
    return m.group(1)


class SetupScriptTests(unittest.TestCase):
    def test_no_discarded_stderr_no_pip_no_requirements_txt(self):
        self.assertNotIn("2>/dev/null", SETUP)
        self.assertNotIn("requirements.txt", SETUP)
        for line in SETUP.splitlines():
            code = line.split("#", 1)[0]
            self.assertIsNone(re.search(r"(^|[\s;&|(/\"'])pip3?(\s|$)|-m pip\b|/pip\"", code), line)

    def test_python_candidates_and_supported_range(self):
        m = re.search(r"for cand in (.*?); do", SETUP, re.S)
        self.assertIsNotNone(m)
        cands = m.group(1).replace("\\\n", " ").split()
        self.assertEqual(cands, ["python3.14", "/opt/homebrew/opt/python@3.14/bin/python3.14",
                                 "/usr/local/opt/python@3.14/bin/python3.14", "python3.13", "python3.12", "python3"])
        self.assertIn("    3.12|3.13|3.14) PY=\"$c\"; break ;;", SETUP)
        self.assertIn("Python 3.12, 3.13 or 3.14 is required (found ${FOUND:-none}). Install Python 3.14, for "
                      "example Homebrew's python@3.14, and re-run ./setup.sh.", SETUP)

    def test_dependency_step_is_the_installer_and_deps_only_stops_there(self):
        step = ('"$PY" -I "$HERE/tools/install_locked.py" --venv "$HERE/.venv" --lock "$HERE/requirements.lock"\n'
                'if [ "$DEPS_ONLY" = 1 ]; then\n  exit 0\nfi\n')
        self.assertIn(step, SETUP)
        self.assertEqual(SETUP.count("install_locked.py"), 2)     # the header comment and the call
        self.assertLess(SETUP.index(step), SETUP.index("==> 3/7"))

    def test_unknown_arguments_are_refused(self):
        block = SETUP[SETUP.index("DEPS_ONLY=0"):SETUP.index('echo "==> 1/7')]
        prog = "set -euo pipefail\n" + block + 'echo "DEPS_ONLY=$DEPS_ONLY"\n'
        for args, rc, out in (([], 0, "DEPS_ONLY=0"), (["--deps-only"], 0, "DEPS_ONLY=1"),
                              (["--bogus"], 2, "usage: ./setup.sh [--deps-only]"),
                              (["--deps-only", "x"], 2, "usage: ./setup.sh [--deps-only]")):
            with self.subTest(args=args):
                p = subprocess.run(["/bin/bash", "-c", prog, "setup.sh", *args], capture_output=True, text=True)
                self.assertEqual(p.returncode, rc, p.stderr)
                self.assertEqual(p.stdout.strip(), out)

    def test_handoff_lines(self):
        self.assertIn('echo "Done. Close any Claude session that was using this server, then open a new session '
                      'and try: list_accounts"', SETUP)
        spec = importlib.util.spec_from_file_location("install_locked_static", REPO / "tools" / "install_locked.py")
        il = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = il
        spec.loader.exec_module(il)
        self.assertEqual(il.DONE, "Dependencies installed from requirements.lock. Don't use this server again in "
                                  "the current session: close it now and start a new session.")

    def test_gitignore_names_the_transaction_entries(self):
        lines = (REPO / ".gitignore").read_text().splitlines()
        for name in (".venv.lock", ".venv.rollback", ".venv.discard"):
            self.assertIn(name, lines)


class UpdateDocsTests(unittest.TestCase):
    def test_readme_updating_section(self):
        s = _section((REPO / "README.md").read_text(), "Updating")
        self.assertIn("it makes no Gmail tool call from step 2 on.", s)
        self.assertIn("2. `git pull`.", s)
        self.assertIn("3. `./setup.sh --deps-only`.", s)
        self.assertIn("Close the session that ran steps 2 and 3 right away, then start a new Claude session.", s)

    def test_claude_md_updating_entry(self):
        s = _section((REPO / "CLAUDE.md").read_text(), "Updating")
        self.assertIn("From `git pull` on, make no Gmail tool call in this session", s)
        self.assertIn("Run `git pull`, then `./setup.sh --deps-only`.", s)
        self.assertIn("tell the user to close this session now and start a new one", s)

    def test_install_rules_and_python_range(self):
        claude = (REPO / "CLAUDE.md").read_text()
        self.assertIn("Never install from\n   `requirements.txt` or without `--require-hashes`", claude)
        self.assertIn("never create, clear or delete `.venv` by hand", claude)
        self.assertIn("CPython 3.12, 3.13 or 3.14 runs the server", claude)
        self.assertIn("If only\n   Python 3.10, 3.11 or 3.15 is available, stop and ask the user to install Python 3.14.",
                      claude)
        readme = (REPO / "README.md").read_text()
        self.assertIn("**CPython 3.12, 3.13 or 3.14** for the server", readme)
        self.assertNotIn("Python 3.10 or newer", readme)
        self.assertNotIn("pip install -r requirements.txt", claude + readme)

    def test_isolated(self):
        support.assert_isolated(self)


if __name__ == "__main__":
    unittest.main()
