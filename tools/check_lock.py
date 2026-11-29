#!/usr/bin/env python3
"""Checks for requirements.lock. Run with the venv's Python, from the repo root:

    .venv/bin/python tools/check_lock.py            # offline checks (no network)
    .venv/bin/python tools/check_lock.py --online   # adds the release checks below

Offline:
- every lock entry is `name==version` (extras allowed) with at least one sha256 hash;
- the certifi pin is at least CERTIFI_FLOOR;
- the installed certifi bundle holds no certificate whose SHA-256 is in REMOVED_ROOTS;
- every locked distribution is installed at its pinned version;
- marker coverage: for CPython 3.12, 3.13 and 3.14 on macOS (arm64 and x86_64), every
  Requires-Dist of every locked distribution whose marker applies, with the extras the lock or
  a dependent requests, names a distribution the lock pins, at a version it accepts.

Online (release checks; the unittest suite never runs these):
- two pip-audit runs, one per vulnerability service (PyPI, then OSV), through uvx so nothing
  is installed into the venv. One reviewed ignore table (IGNORES) applies to both results;
  collection must be complete and every finding must be covered by one current entry;
- a wheels-only dry-run install of the lock for each of the six targets, with pip's marker
  environment set to the target. Each run's "Would install" list is the release's wheel table,
  and every wheel it selects must carry a hash the lock allows.

Standard library plus pip's vendored `packaging`. Exit status 0 means every check passed.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import importlib.metadata
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field

from pip._vendor.packaging.markers import default_environment
from pip._vendor.packaging.requirements import Requirement
from pip._vendor.packaging.utils import canonicalize_name
from pip._vendor.packaging.version import Version

REPO = pathlib.Path(__file__).resolve().parents[1]
LOCK = REPO / "requirements.lock"

CERTIFI_FLOOR = "2026.10.19"
# emSign ECC Root CA - G3 (GHSA-6q48-6c7w-9gw2): must not be in the trust bundle.
REMOVED_ROOTS = {
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b": "emSign ECC Root CA - G3",
}
MIN_BUNDLE_CERTS = 100

# (python_version, the full versions checked for it). Both ends of the minor line, so a marker on
# python_full_version is evaluated at the first and a late patch release.
PYTHONS = (("3.12", ("3.12.0", "3.12.99")), ("3.13", ("3.13.0", "3.13.99")), ("3.14", ("3.14.0", "3.14.99")))
MACHINES = ("arm64", "x86_64")
DRY_RUN_TARGETS = tuple((py, fulls[-1], m) for py, fulls in PYTHONS for m in MACHINES)
MAC_PLATFORM = {"arm64": "macosx_14_0_arm64", "x86_64": "macosx_14_0_x86_64"}

PIP_AUDIT = "pip-audit==2.10.1"
AUDIT_SERVICES = ("pypi", "osv")

# The reviewed pip-audit ignore table. Each entry covers one advisory (its id and every alias)
# for one exact package version, and expires on its review-by date.
IGNORES = (
    {"id": "PYSEC-2026-3552", "aliases": ("GHSA-g6cj-pr64-35w5", "CVE-2026-69247"),
     "package": "cryptography", "version": "48.0.1", "review_by": "2027-02-24",
     "reason": "PKCS#7 EnvelopedData decryption (pkcs7_decrypt_der, pkcs7_decrypt_pem, pkcs7_decrypt_smime); "
               "the server uses cryptography for Fernet only and never calls these. 49+ ships no Intel Mac "
               "wheel (D4)."},
    {"id": "PYSEC-2026-3553", "aliases": ("GHSA-jwv3-5hgf-82ww", "CVE-2026-69249"),
     "package": "cryptography", "version": "48.0.1", "review_by": "2027-02-24",
     "reason": "X.509 chain building in cryptography.x509.verification; the server never uses that API "
               "(TLS goes through Python's ssl module). 49+ ships no Intel Mac wheel (D4)."},
    {"id": "PYSEC-2026-3554", "aliases": ("GHSA-m2h6-j472-rp4c", "CVE-2026-69248"),
     "package": "cryptography", "version": "48.0.1", "review_by": "2027-02-24",
     "reason": "X.509 name constraints in cryptography.x509.verification; the server never uses that API "
               "(TLS goes through Python's ssl module). 49+ ships no Intel Mac wheel (D4)."},
)


class LockError(ValueError):
    """The lock file is malformed: an entry isn't pinned with ==, or has no sha256 hash."""


class NotInstalled(RuntimeError):
    """A locked distribution isn't installed, so installed metadata can't be read."""


@dataclass
class Entry:
    name: str                 # as written in the lock
    key: str                  # canonical name
    extras: frozenset
    version: str
    hashes: list = field(default_factory=list)
    line: int = 0


_ENTRY_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([A-Za-z0-9._,-]+)\])?==([A-Za-z0-9.!+_-]+)\s*\\?$")
_HASH_RE = re.compile(r"^--hash=sha256:([0-9a-f]{64})\s*\\?$")


def parse_lock(text: str) -> list[Entry]:
    """Parse a pip-compile --generate-hashes lock. Every requirement must be `name==version`
    (extras allowed) followed by at least one sha256 hash; anything else raises LockError."""
    entries: list[Entry] = []
    cur: Entry | None = None
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if raw[:1] in (" ", "\t"):
            m = _HASH_RE.match(line)
            if not m or cur is None:
                raise LockError(f"line {no}: expected a sha256 hash line")
            cur.hashes.append(m.group(1))
            continue
        m = _ENTRY_RE.match(line)
        if not m:
            raise LockError(f"line {no}: not a `name==version` requirement")
        extras = frozenset(canonicalize_name(x) for x in (m.group(2) or "").split(",") if x)
        cur = Entry(m.group(1), canonicalize_name(m.group(1)), extras, m.group(3), [], no)
        entries.append(cur)
    keys = [e.key for e in entries]
    dup = sorted({k for k in keys if keys.count(k) > 1})
    if dup:
        raise LockError(f"duplicate entries: {', '.join(dup)}")
    for e in entries:
        if not e.hashes:
            raise LockError(f"line {e.line}: {e.name}=={e.version} has no sha256 hash")
    if not entries:
        raise LockError("no requirements")
    return entries


def load(path: pathlib.Path = LOCK) -> list[Entry]:
    return parse_lock(path.read_text())


def certifi_pin_ok(entries: list[Entry], floor: str = CERTIFI_FLOOR) -> bool:
    pins = [e for e in entries if e.key == "certifi"]
    return len(pins) == 1 and Version(pins[0].version) >= Version(floor)


def bundle_fingerprints(path: str) -> list[str]:
    """SHA-256 fingerprints (hex) of every certificate in a PEM bundle."""
    text = pathlib.Path(path).read_text(encoding="ascii", errors="strict")
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----", text, re.S)
    return [hashlib.sha256(base64.b64decode("".join(b.split()), validate=True)).hexdigest() for b in blocks]


def removed_roots_present(path: str) -> list[str]:
    return sorted(REMOVED_ROOTS[f] for f in set(bundle_fingerprints(path)) if f in REMOVED_ROOTS)


def installed_differences(entries: list[Entry]) -> tuple[list[str], list[str]]:
    """(missing, wrong_version) for the locked distributions in this interpreter."""
    missing, wrong = [], []
    for e in entries:
        try:
            v = importlib.metadata.version(e.name)
        except importlib.metadata.PackageNotFoundError:
            missing.append(e.name)
            continue
        if Version(v) != Version(e.version):
            wrong.append(f"{e.name} {v} (lock {e.version})")
    return missing, wrong


def _requires(e: Entry) -> list[Requirement]:
    try:
        dist = importlib.metadata.distribution(e.name)
    except importlib.metadata.PackageNotFoundError:
        raise NotInstalled(e.name) from None
    return [Requirement(r) for r in (dist.requires or [])]


def marker_env(python_version: str, full_version: str, machine: str) -> dict:
    env = dict(default_environment())
    env.update({
        "implementation_name": "cpython", "platform_python_implementation": "CPython",
        "implementation_version": full_version, "python_version": python_version,
        "python_full_version": full_version, "sys_platform": "darwin", "platform_system": "Darwin",
        "os_name": "posix", "platform_machine": machine,
    })
    return env


def coverage_gaps(entries: list[Entry], env: dict, requires=None) -> list[str]:
    """Requirements that apply in `env` but name a distribution the lock doesn't pin, or a
    version the pin doesn't satisfy. Extras requested by the lock or by any applicable
    requirement of a locked distribution are followed to a fixpoint. `requires` maps an Entry
    to its Requirement list (default: installed metadata)."""
    requires = requires or _requires
    by_key = {e.key: e for e in entries}
    reqs = {e.key: requires(e) for e in entries}
    wanted = {e.key: set(e.extras) for e in entries}
    gaps: set[str] = set()
    changed = True
    while changed:
        changed = False
        for e in entries:
            for extra in [""] + sorted(wanted[e.key]):
                ev = dict(env, extra=extra)
                for r in reqs[e.key]:
                    if r.marker is not None and not r.marker.evaluate(ev):
                        continue
                    k = canonicalize_name(r.name)
                    target = by_key.get(k)
                    via = f"{e.name}[{extra}]" if extra else e.name
                    if target is None:
                        gaps.add(f"{r.name} (required by {via}) is not in the lock")
                        continue
                    if r.specifier and not r.specifier.contains(Version(target.version), prereleases=True):
                        gaps.add(f"{r.name}{r.specifier} (required by {via}) is not met by {target.version}")
                    new = {canonicalize_name(x) for x in r.extras} - wanted[k]
                    if new:
                        wanted[k] |= new
                        changed = True
    return sorted(gaps)


def coverage_report(entries: list[Entry], requires=None) -> dict[str, list[str]]:
    """{"3.12 arm64": gaps, ...} for every supported Python and Mac architecture."""
    out: dict[str, list[str]] = {}
    for py, fulls in PYTHONS:
        for m in MACHINES:
            gaps: set[str] = set()
            for full in fulls:
                gaps.update(coverage_gaps(entries, marker_env(py, full, m), requires))
            out[f"{py} {m}"] = sorted(gaps)
    return out


# --- offline ---------------------------------------------------------------------------------
def offline(lock: pathlib.Path = LOCK, out=print) -> list[str]:
    """Run the offline checks; return the failures (empty means pass)."""
    fails: list[str] = []
    try:
        entries = load(lock)
    except LockError as e:
        return [f"lock: {e}"]
    out(f"lock: {len(entries)} entries, each pinned with == and hashed (sha256)")
    if certifi_pin_ok(entries):
        out(f"certifi pin: {next(e.version for e in entries if e.key == 'certifi')} >= {CERTIFI_FLOOR}")
    else:
        fails.append(f"certifi pin is below {CERTIFI_FLOOR}")
    missing, wrong = installed_differences(entries)
    for m in missing:
        fails.append(f"not installed: {m}")
    for w in wrong:
        fails.append(f"installed version differs: {w}")
    if not missing and not wrong:
        out(f"installed: all {len(entries)} locked distributions at their pinned versions")
    try:
        import certifi
        where = certifi.where()
        fps = bundle_fingerprints(where)
        bad = removed_roots_present(where)
        if bad:
            fails.append(f"certifi bundle still holds: {', '.join(bad)}")
        if len(fps) <= MIN_BUNDLE_CERTS:
            fails.append(f"certifi bundle holds only {len(fps)} certificates")
        if not bad and len(fps) > MIN_BUNDLE_CERTS:
            out(f"certifi bundle: {len(fps)} certificates, none of the removed roots")
    except ImportError:
        fails.append("certifi is not importable")
    if missing:
        fails.append("marker coverage not checked: a locked distribution is not installed")
    else:
        for target, gaps in coverage_report(entries).items():
            if gaps:
                fails.extend(f"marker coverage, CPython {target}: {g}" for g in gaps)
            else:
                out(f"marker coverage, CPython {target}: every applicable requirement is pinned")
    return fails


# --- online: pip-audit -----------------------------------------------------------------------
def audit_command(service: str, lock: pathlib.Path = LOCK) -> list[str]:
    return ["uvx", "--from", PIP_AUDIT, "pip-audit", "--require-hashes", "--disable-pip", "--strict",
            "--format", "json", "--vulnerability-service", service, "-r", str(lock)]


def evaluate_audit(result: dict, entries: list[Entry], ignores=IGNORES, today: datetime.date | None = None,
                   ) -> tuple[list[str], list[str]]:
    """Apply the ignore table to one pip-audit JSON result. Returns (failures, ignored findings)."""
    today = today or datetime.date.today()
    fails, ignored = [], []
    for ig in ignores:
        if datetime.date.fromisoformat(ig["review_by"]) < today:
            fails.append(f"ignore entry {ig['id']} is past its review-by date {ig['review_by']}")
    deps = result.get("dependencies")
    if not isinstance(deps, list):
        return fails + ["audit result has no dependency list"], ignored
    locked = {(e.key, Version(e.version)) for e in entries}
    seen = set()
    for d in deps:
        name, version = d.get("name"), d.get("version")
        if "skip_reason" in d or not name or not version:
            fails.append(f"not audited: {name} ({d.get('skip_reason', 'no version')})")
            continue
        seen.add((canonicalize_name(name), Version(version)))
        for v in d.get("vulns") or []:
            ids = {v.get("id")} | set(v.get("aliases") or [])
            cover = [ig for ig in ignores
                     if canonicalize_name(ig["package"]) == canonicalize_name(name)
                     and Version(ig["version"]) == Version(version)
                     and ids <= ({ig["id"]} | set(ig["aliases"]))]
            if len(cover) != 1:
                fails.append(f"unreviewed finding: {name} {version} {v.get('id')} (aliases: "
                             f"{', '.join(sorted(a for a in ids if a != v.get('id'))) or 'none'})")
            elif datetime.date.fromisoformat(cover[0]["review_by"]) >= today:
                ignored.append(f"{name} {version} {v.get('id')}")
    if seen != locked:
        fails.append(f"audit collection incomplete: {len(seen)} audited, {len(locked)} locked"
                     + (f"; missing {sorted(k for k, _ in locked - seen)}" if locked - seen else ""))
    return fails, ignored


def run_audit(service: str, entries: list[Entry], save_dir: pathlib.Path | None, out=print) -> list[str]:
    cmd = audit_command(service)
    out(f"pip-audit ({service}): {' '.join(cmd)}")
    env = dict(os.environ, UV_PYTHON_DOWNLOADS="never")
    p = subprocess.run(cmd, cwd=REPO, env=env, capture_output=True, text=True, timeout=900)
    if save_dir:
        (save_dir / f"pip-audit-{service}.json").write_text(p.stdout)
        (save_dir / f"pip-audit-{service}.stderr.txt").write_text(p.stderr)
        (save_dir / f"pip-audit-{service}.command.txt").write_text(" ".join(cmd) + f"\nexit status: {p.returncode}\n")
    if p.returncode not in (0, 1):
        return [f"pip-audit ({service}) exited {p.returncode}: {p.stderr.strip()[-400:]}"]
    try:
        result = json.loads(p.stdout)
    except json.JSONDecodeError:
        return [f"pip-audit ({service}) printed no JSON"]
    fails, ignored = evaluate_audit(result, entries)
    if p.returncode == 1 and not ignored and not fails:
        fails.append(f"pip-audit ({service}) exited 1 without a finding")
    for i in ignored:
        out(f"  reviewed and ignored: {i}")
    if not fails:
        out(f"  pip-audit ({service}): {len(result['dependencies'])} audited, no unreviewed finding")
    return [f"pip-audit ({service}): {f}" for f in fails]


# --- online: wheels-only dry runs ------------------------------------------------------------
# Runs in a child interpreter: pip's marker environment is set to the target (pip's
# --python-version changes wheel tags and Requires-Python only, not marker evaluation).
_DRY_RUN = r"""
import sys
py, full, machine = sys.argv[1:4]
import pip._vendor.packaging.markers as markers
_real = markers.default_environment
def _target():
    env = _real()
    env.update({"python_version": py, "python_full_version": full, "implementation_version": full,
                "implementation_name": "cpython", "platform_python_implementation": "CPython",
                "sys_platform": "darwin", "platform_system": "Darwin", "os_name": "posix",
                "platform_machine": machine})
    return env
markers.default_environment = _target
from pip._internal.cli.main import main
sys.exit(main(sys.argv[4:]))
"""


def dry_run_command(py: str, full: str, machine: str, target: str, report: str, lock: pathlib.Path = LOCK,
                    ) -> list[str]:
    return [sys.executable, "-I", "-c", _DRY_RUN, py, full, machine,
            "install", "--dry-run", "--no-cache-dir", "--disable-pip-version-check", "--no-input",
            "--require-hashes", "--only-binary=:all:", "--ignore-installed", "--target", target,
            "--python-version", py, "--implementation", "cp", "--platform", MAC_PLATFORM[machine],
            "--report", report, "-r", str(lock)]


def evaluate_dry_run(report: dict, entries: list[Entry]) -> tuple[list[str], list[tuple[str, str, str]]]:
    """(failures, wheel table rows (name, version, wheel file)) for one pip --report."""
    fails, rows = [], []
    by_key = {e.key: e for e in entries}
    got = set()
    for item in report.get("install", []):
        meta, info = item.get("metadata", {}), item.get("download_info", {})
        key, version = canonicalize_name(meta.get("name", "")), meta.get("version", "")
        url = info.get("url", "")
        wheel = url.rsplit("/", 1)[-1].split("#", 1)[0]
        got.add(key)
        e = by_key.get(key)
        if e is None:
            fails.append(f"would install {meta.get('name')} {version}, which the lock doesn't pin")
            continue
        if Version(version) != Version(e.version):
            fails.append(f"would install {e.name} {version}, the lock pins {e.version}")
        if not wheel.endswith(".whl"):
            fails.append(f"{e.name}: selected file isn't a wheel ({wheel})")
        sha = (info.get("archive_info", {}).get("hashes") or {}).get("sha256")
        if sha not in e.hashes:
            fails.append(f"{e.name}: the selected wheel's sha256 isn't one the lock allows")
        rows.append((e.name, version, wheel))
    missing = sorted(set(by_key) - got)
    if missing:
        fails.append(f"would not install: {', '.join(missing)}")
    return fails, sorted(rows)


def run_dry_runs(entries: list[Entry], save_dir: pathlib.Path | None, out=print) -> list[str]:
    fails: list[str] = []
    env = {k: v for k, v in os.environ.items() if not k.startswith("PIP_")}
    env["PIP_CONFIG_FILE"] = os.devnull
    for py, full, machine in DRY_RUN_TARGETS:
        label = f"CPython {py} macOS {machine}"
        with tempfile.TemporaryDirectory(prefix="check-lock-") as tmp:
            report = os.path.join(tmp, "report.json")
            cmd = dry_run_command(py, full, machine, os.path.join(tmp, "target"), report)
            p = subprocess.run(cmd, cwd=REPO, env=env, capture_output=True, text=True, timeout=1800)
            would = next((ln for ln in p.stdout.splitlines() if ln.startswith("Would install")), "")
            if save_dir:
                name = f"dry-run-{py}-{machine}"
                shown = [c if c != _DRY_RUN else "<marker bootstrap>" for c in cmd]
                (save_dir / f"{name}.txt").write_text(
                    f"command: {' '.join(shown)}\nexit status: {p.returncode}\n\n{p.stdout}\n--- stderr ---\n{p.stderr}")
            if p.returncode != 0:
                fails.append(f"dry run {label}: pip exited {p.returncode}: {p.stderr.strip()[-400:]}")
                continue
            try:
                rep = json.loads(pathlib.Path(report).read_text())
            except (OSError, json.JSONDecodeError):
                fails.append(f"dry run {label}: no pip report")
                continue
            if rep.get("environment", {}).get("python_version") != py or \
                    rep.get("environment", {}).get("platform_machine") != machine:
                fails.append(f"dry run {label}: pip's marker environment wasn't the target")
            f, rows = evaluate_dry_run(rep, entries)
            fails.extend(f"dry run {label}: {x}" for x in f)
            if save_dir:
                (save_dir / f"wheels-{py}-{machine}.tsv").write_text(
                    "name\tversion\twheel\n" + "".join(f"{n}\t{v}\t{w}\n" for n, v, w in rows))
            if not f:
                out(f"dry run {label}: exit 0, {len(rows)} wheels, every hash allowed by the lock "
                    f"({would[:60]}...)")
    return fails


def online(save_dir: pathlib.Path | None = None, out=print) -> list[str]:
    try:
        entries = load()
    except LockError as e:
        return [f"lock: {e}"]
    fails: list[str] = []
    missing, wrong = installed_differences(entries)
    if missing or wrong:
        fails.append("a locked distribution is not installed at its pinned version: "
                     + ", ".join(missing + wrong))
    for service in AUDIT_SERVICES:
        fails.extend(run_audit(service, entries, save_dir, out))
    fails.extend(run_dry_runs(entries, save_dir, out))
    return fails


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--online", action="store_true", help="also run pip-audit (PyPI and OSV) and the six dry runs")
    ap.add_argument("--save", type=pathlib.Path, help="folder for the audit JSON, the dry-run lists and the wheel tables")
    args = ap.parse_args(argv)
    if args.save:
        args.save.mkdir(parents=True, exist_ok=True)
    fails = offline()
    if args.online:
        fails += online(args.save)
    for f in fails:
        print(f"FAIL: {f}")
    print("check_lock: " + ("PASS" if not fails else f"FAIL ({len(fails)})"))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
