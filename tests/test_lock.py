"""The dependency lock (offline): certifi is at a fixed release and its bundle lacks the removed
root, every entry is pinned and hashed, the Google TLS paths use certifi, and marker coverage
holds for CPython 3.12, 3.13 and 3.14 on macOS, extras included. The checker's own decisions
(parser, coverage, pip-audit ignore table, dry-run reports) are tested on synthetic inputs."""
from tests import support  # noqa: F401  (must be first: isolates the runtime root)

import datetime
import hashlib
import importlib.util
import re
import ssl
import sys
import unittest

LOCK = support.REPO / "requirements.lock"
G3_SHA256 = "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
NOT_INSTALLED = ("a locked distribution isn't installed in this interpreter; marker coverage needs a venv "
                 "built from requirements.lock")


def _checker():
    """tools/check_lock.py, loaded once (registered first: its dataclass needs its module)."""
    name = "check_lock_under_test"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, support.REPO / "tools" / "check_lock.py")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            del sys.modules[name]
            raise
    return sys.modules[name]


def _fingerprints(path: str) -> list[str]:
    pem = open(path, encoding="ascii").read()
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    return [hashlib.sha256(ssl.PEM_cert_to_DER_cert(b)).hexdigest() for b in blocks]


class LockContentTests(unittest.TestCase):
    def test_certifi_pin_is_at_least_the_fixed_release(self):
        m = re.search(r"^certifi==([0-9.]+) ", LOCK.read_text(), re.M)
        self.assertIsNotNone(m, "certifi is not pinned")
        self.assertGreaterEqual(tuple(int(x) for x in m.group(1).split(".")), (2026, 10, 19))

    def test_trust_bundle_lacks_the_removed_root(self):
        import certifi

        fps = _fingerprints(certifi.where())
        self.assertGreater(len(fps), 100)
        self.assertNotIn(G3_SHA256, fps)

    def test_google_tls_paths_use_the_certifi_bundle(self):
        import certifi
        import httplib2.certs
        import requests.certs

        self.assertEqual(httplib2.certs.where(), certifi.where())
        self.assertEqual(requests.certs.where(), certifi.where())

    def test_every_entry_is_pinned_and_hashed(self):
        entries = _checker().load(LOCK)
        self.assertGreater(len(entries), 40)
        for e in entries:
            self.assertTrue(e.hashes, e.name)
            self.assertRegex(e.version, r"^[0-9]")

    def test_marker_coverage_for_supported_pythons(self):
        cl = _checker()
        entries = cl.load(LOCK)
        missing, _ = cl.installed_differences(entries)
        if missing:
            self.skipTest(NOT_INSTALLED)
        report = cl.coverage_report(entries)
        self.assertEqual(sorted(report), ["3.12 arm64", "3.12 x86_64", "3.13 arm64", "3.13 x86_64",
                                          "3.14 arm64", "3.14 x86_64"])
        for target, gaps in report.items():
            self.assertEqual(gaps, [], target)


class LockCheckerTests(unittest.TestCase):
    """The checker's decisions on synthetic inputs."""

    H = "--hash=sha256:" + "a" * 64

    def test_parser_refuses_unpinned_unhashed_and_foreign_lines(self):
        cl = _checker()
        good = f"alpha==1.0 \\\n    {self.H}\n    # via x\nbeta[extra]==2.0 \\\n    {self.H}\n"
        self.assertEqual([(e.key, e.version, sorted(e.extras)) for e in cl.parse_lock(good)],
                         [("alpha", "1.0", []), ("beta", "2.0", ["extra"])])
        for bad in (f"alpha>=1.0 \\\n    {self.H}\n",               # not pinned
                    "alpha==1.0\n",                                  # no hash
                    f"alpha==1.0 \\\n    --hash=md5:{'a' * 32}\n",   # not sha256
                    f"-e ./local \\\n    {self.H}\n",                # editable
                    f"alpha==1.0 \\\n    {self.H}\nalpha==1.1 \\\n    {self.H}\n",   # duplicate
                    f"alpha @ https://example.test/a.whl \\\n    {self.H}\n"):
            with self.subTest(bad=bad.splitlines()[0]):
                with self.assertRaises(cl.LockError):
                    cl.parse_lock(bad)

    def test_certifi_floor(self):
        cl = _checker()
        mk = lambda v: cl.parse_lock(f"certifi=={v} \\\n    {self.H}\n")  # noqa: E731
        self.assertFalse(cl.certifi_pin_ok(mk("2026.5.20")))
        self.assertTrue(cl.certifi_pin_ok(mk("2026.10.19")))
        self.assertTrue(cl.certifi_pin_ok(mk("2026.11.20")))

    def test_coverage_follows_markers_and_extras(self):
        cl = _checker()
        from pip._vendor.packaging.requirements import Requirement

        lock = cl.parse_lock("".join(f"{n}==1.0 \\\n    {self.H}\n" for n in ("app", "lib", "crypt")))
        reqs = {
            "app": ["lib[secure]>=1.0", 'old-backport ; python_version < "3.13"'],
            "lib": ['crypt ; extra == "secure"', 'needs-extra-only ; extra == "secure"', 'never ; extra == "other"'],
            "crypt": ["lib>=2.0 ; sys_platform == 'win32'"],
        }
        requires = lambda e: [Requirement(r) for r in reqs[e.key]]  # noqa: E731
        env312 = cl.marker_env("3.12", "3.12.0", "arm64")
        env314 = cl.marker_env("3.14", "3.14.0", "x86_64")
        gaps312 = cl.coverage_gaps(lock, env312, requires)
        gaps314 = cl.coverage_gaps(lock, env314, requires)
        self.assertTrue(any(g.startswith("old-backport ") for g in gaps312), gaps312)
        self.assertFalse(any(g.startswith("old-backport ") for g in gaps314), gaps314)
        for gaps in (gaps312, gaps314):
            self.assertTrue(any("needs-extra-only" in g and "lib[secure]" in g for g in gaps), gaps)
            self.assertFalse(any(g.startswith("never ") for g in gaps), gaps)
            self.assertFalse(any(g.startswith("lib>=2.0") for g in gaps), gaps)   # win32 only
        bad_version = {"app": ["lib>=3"], "lib": [], "crypt": []}
        self.assertEqual(cl.coverage_gaps(lock, env314, lambda e: [Requirement(r) for r in bad_version[e.key]]),
                         ["lib>=3 (required by app) is not met by 1.0"])

    def _audit(self, vulns, extra_deps=()):
        deps = [{"name": "cryptography", "version": "48.0.1", "vulns": vulns},
                {"name": "certifi", "version": "2026.11.20", "vulns": []}, *extra_deps]
        return {"dependencies": deps, "fixes": []}

    def test_audit_ignore_table(self):
        cl = _checker()
        lock = cl.parse_lock(f"cryptography==48.0.1 \\\n    {self.H}\ncertifi==2026.11.20 \\\n    {self.H}\n")
        today = datetime.date(2026, 11, 29)
        ign = ({"id": "PYSEC-1", "aliases": ("GHSA-1", "CVE-1"), "package": "cryptography", "version": "48.0.1",
                "review_by": "2027-02-24", "reason": "unused API"},)
        covered = self._audit([{"id": "PYSEC-1", "aliases": ["CVE-1", "GHSA-1"]},
                               {"id": "GHSA-1", "aliases": ["PYSEC-1"]}])
        fails, ignored = cl.evaluate_audit(covered, lock, ign, today)
        self.assertEqual(fails, [])
        self.assertEqual(len(ignored), 2)
        cases = {
            "unreviewed id": self._audit([{"id": "PYSEC-2", "aliases": []}]),
            "unreviewed alias": self._audit([{"id": "PYSEC-1", "aliases": ["GHSA-1", "CVE-9"]}]),
            "other version": {"dependencies": [{"name": "cryptography", "version": "48.0.0",
                                                "vulns": [{"id": "PYSEC-1", "aliases": []}]},
                                               {"name": "certifi", "version": "2026.11.20", "vulns": []}]},
            "skipped": self._audit([], [{"name": "extra-dist", "skip_reason": "could not be audited"}]),
            "incomplete": {"dependencies": [{"name": "certifi", "version": "2026.11.20", "vulns": []}]},
            "no list": {"fixes": []},
        }
        for name, result in cases.items():
            with self.subTest(name):
                self.assertNotEqual(cl.evaluate_audit(result, lock, ign, today)[0], [])
        expired = cl.evaluate_audit(covered, lock, ign, datetime.date(2027, 2, 25))[0]
        self.assertTrue(any("review-by" in f for f in expired), expired)

    def test_shipped_ignore_table_is_limited_and_dated(self):
        cl = _checker()
        self.assertEqual(sorted(i["id"] for i in cl.IGNORES), ["PYSEC-2026-3552", "PYSEC-2026-3553", "PYSEC-2026-3554"])
        for i in cl.IGNORES:
            self.assertEqual((i["package"], i["version"], i["review_by"]), ("cryptography", "48.0.1", "2027-02-24"))
            self.assertTrue(i["aliases"] and i["reason"])
        self.assertEqual(cl.AUDIT_SERVICES, ("pypi", "osv"))
        for service in cl.AUDIT_SERVICES:
            cmd = cl.audit_command(service)
            for flag in ("--require-hashes", "--disable-pip", "--strict"):
                self.assertIn(flag, cmd)
            self.assertEqual(cmd[cmd.index("--vulnerability-service") + 1], service)

    def test_dry_run_report_evaluation(self):
        cl = _checker()
        good_hash = "b" * 64
        lock = cl.parse_lock(f"alpha==1.0 \\\n    --hash=sha256:{good_hash}\nbeta==2.0 \\\n    {self.H}\n")

        def item(name, version, file, sha):
            return {"metadata": {"name": name, "version": version},
                    "download_info": {"url": f"https://files.example.test/{file}",
                                      "archive_info": {"hashes": {"sha256": sha}}}}
        ok = {"install": [item("alpha", "1.0", "alpha-1.0-py3-none-any.whl", good_hash),
                          item("beta", "2.0", "beta-2.0-cp312-cp312-macosx_11_0_arm64.whl", "a" * 64)]}
        fails, rows = cl.evaluate_dry_run(ok, lock)
        self.assertEqual(fails, [])
        self.assertEqual([r[0] for r in rows], ["alpha", "beta"])
        bad = {
            "hash": {"install": [item("alpha", "1.0", "alpha-1.0-py3-none-any.whl", "c" * 64), ok["install"][1]]},
            "sdist": {"install": [item("alpha", "1.0", "alpha-1.0.tar.gz", good_hash), ok["install"][1]]},
            "missing": {"install": [ok["install"][0]]},
            "foreign": {"install": ok["install"] + [item("gamma", "1.0", "gamma-1.0-py3-none-any.whl", "d" * 64)]},
        }
        for name, rep in bad.items():
            with self.subTest(name):
                self.assertNotEqual(cl.evaluate_dry_run(rep, lock)[0], [])

    def test_dry_run_targets_cover_six_wheels_only_installs(self):
        cl = _checker()
        self.assertEqual([(p, m) for p, _, m in cl.DRY_RUN_TARGETS],
                         [("3.12", "arm64"), ("3.12", "x86_64"), ("3.13", "arm64"), ("3.13", "x86_64"),
                          ("3.14", "arm64"), ("3.14", "x86_64")])
        cmd = cl.dry_run_command("3.13", "3.13.99", "x86_64", "/t", "/r.json")
        for flag in ("--dry-run", "--require-hashes", "--only-binary=:all:", "--ignore-installed"):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[cmd.index("--platform") + 1], "macosx_14_0_x86_64")
        self.assertEqual(cmd[cmd.index("--python-version") + 1], "3.13")


class IsolationTests(unittest.TestCase):
    def test_isolated(self):
        support.assert_isolated(self)


if __name__ == "__main__":
    unittest.main()
