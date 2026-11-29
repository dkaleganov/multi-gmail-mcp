"""Install check: does this interpreter match requirements.lock? (PLAN D9)

It compares the Python version with the supported range and every locked distribution's
installed version (importlib.metadata) with its pin, and returns counts.

    .venv/bin/python -I installcheck.py --strict --lock requirements.lock   (setup's last step)
    import installcheck                                                    (server.py, first import)

Standard library only, in syntax that Python 3.9 parses, so it can report on an interpreter the
server doesn't support. Its notice holds fixed text and counts only, so it fits the trusted part
of a tool result.
"""
import importlib.metadata
import os
import re
import sys

SUPPORTED = ((3, 12), (3, 13), (3, 14))
LOCK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "requirements.lock")
_ENTRY = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9._,-]+\])?==([A-Za-z0-9.!+_-]+)")

UPDATE = "Run ./setup.sh --deps-only, then start a new session."


class Result(object):
    def __init__(self, python, lock_ok, locked, missing, differ):
        self.python = python          # (major, minor, micro)
        self.lock_ok = lock_ok        # False: the lock couldn't be read
        self.locked = locked          # number of locked distributions
        self.missing = missing        # locked but not installed
        self.differ = differ          # installed at another version

    @property
    def python_ok(self):
        return tuple(self.python[:2]) in SUPPORTED

    @property
    def clean(self):
        return self.python_ok and self.lock_ok and not self.missing and not self.differ


def read_lock(path):
    """[(name, version), ...] pinned in a pip-compile lock, or None if it can't be read."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        return None
    pins = []
    for line in text.splitlines():
        m = _ENTRY.match(line)
        if m:
            pins.append((m.group(1), m.group(2)))
    return pins or None


def _norm(version):
    v = version.strip().lower()
    if v.startswith("v"):
        v = v[1:]
    parts = v.split(".")
    if all(p.isdigit() for p in parts):
        nums = [int(p) for p in parts]
        while len(nums) > 1 and nums[-1] == 0:
            nums.pop()
        return tuple(nums)
    return v


def check(lock_path=None, python=None, installed=None):
    """Compare with the lock. `python` and `installed` (name -> version or None) are for tests."""
    py = tuple(python or sys.version_info[:3])
    pins = read_lock(lock_path or LOCK)
    if pins is None:
        return Result(py, False, 0, 0, 0)
    missing = differ = 0
    for name, version in pins:
        if installed is not None:
            got = installed.get(name)
        else:
            try:
                got = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                got = None
            except Exception:
                got = None
        if got is None:
            missing += 1
        elif _norm(got) != _norm(version):
            differ += 1
    return Result(py, True, len(pins), missing, differ)


def notice(result):
    """The one fixed line for a difference, or None when the install matches the lock."""
    if not result.python_ok:
        return ("Install check: Python %d.%d is outside the supported 3.12 to 3.14. Install Python 3.14, "
                "run ./setup.sh --deps-only, then start a new session." % tuple(result.python[:2]))
    if not result.lock_ok:
        return "Install check: requirements.lock could not be read. " + UPDATE
    n = result.missing + result.differ
    if n:
        return ("Install check: %d installed project distributions differ from requirements.lock. %s"
                % (n, UPDATE))
    return None


_printed = []


def startup_notice(stream=None):
    """For server.py: print the notice once to stderr (never stdout, which carries MCP) and
    return it. Never raises."""
    try:
        line = notice(check())
    except Exception:
        line = "Install check: the installed versions could not be checked. " + UPDATE
    if line and not _printed:
        _printed.append(line)
        try:
            print(line, file=stream or sys.stderr, flush=True)
        except Exception:
            pass
    return line


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    strict = "--strict" in args
    lock = LOCK
    if "--lock" in args:
        i = args.index("--lock")
        if i + 1 >= len(args):
            print("usage: installcheck.py [--strict] [--lock requirements.lock]", file=sys.stderr)
            return 2
        lock = args[i + 1]
    unknown = [a for i, a in enumerate(args) if a not in ("--strict", "--lock")
               and not (i > 0 and args[i - 1] == "--lock")]
    if unknown:
        print("usage: installcheck.py [--strict] [--lock requirements.lock]", file=sys.stderr)
        return 2
    result = check(lock)
    line = notice(result)
    if line:
        print(line, file=sys.stderr, flush=True)
        return 1 if strict else 0
    print("Install check: Python %d.%d.%d and all %d locked distributions match requirements.lock."
          % (result.python[0], result.python[1], result.python[2], result.locked), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
