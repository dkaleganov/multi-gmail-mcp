"""GML-04: each account's `scope` is validated, and a readonly account is refused the mailbox-changing
tools before any Gmail call. Each case runs server.py in a subprocess with its own config, as
test_tool_annotations does; every Gmail call goes to a fake that records it."""
from tests import support  # noqa: F401  (must be first: isolates the runtime root)

import json
import os
import subprocess
import sys
import unittest

INVALID = {"bad1": "read-only", "bad2": "ReadOnly", "bad3": "", "bad4": None, "bad5": 7}

# Runs in the subprocess: every registered tool is called on one account, and each call's output,
# the fake Gmail calls it made, and whether it read a token are recorded.
DRIVER = r"""
import asyncio, json, os, sys
from tests import support
if os.environ.get("SCOPE_TEST_ARM_SEND"):
    os.environ["GMAIL_MCP_ALLOW_SEND"] = "1"
import auth, server
from tests import messages as M
h = support.ServerHarness()
creds_for, status_for = [], []
real_get = auth.get_credentials
auth.get_credentials = lambda alias, scopes: (creds_for.append(alias), real_get(alias, scopes))[1]
real_status = auth.account_status
auth.account_status = lambda alias, scopes: (status_for.append(alias), "authorized")[1]
alias = sys.argv[1]
fake = h.fake(alias)
mid = fake.add_message(M.plain())
args = {
    "search_emails": dict(query="x"), "read_email": dict(message_id=mid), "read_thread": dict(thread_id=mid),
    "list_labels": {}, "modify_labels": dict(message_id=mid, add_labels=["STARRED"]),
    "create_draft": dict(to="someone@example.test", subject="s", body="b"),
    "save_attachments": dict(message_id=mid), "export_email": dict(message_id=mid, formats=["eml"]),
    "create_label": dict(name="Gate"), "update_label": dict(label="Label_1", new_name="Gate2"),
    "delete_label": dict(label="Label_1", confirm_name="Gate"), "list_label_operations": {},
    "undo_label_change": dict(operation_id="0" * 32),
    "send_email": dict(to="someone@example.test", subject="s", body="b"),
}
tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
out = {"tools": {}, "list_accounts": server.list_accounts(), "status_for": status_for,
       "destructive": sorted(n for n, t in tools.items() if t.annotations and t.annotations.destructiveHint)}
for name in sorted(tools):
    if name == "list_accounts":
        continue
    before, creds_before = len(fake.calls), len(creds_for)
    text = getattr(server, name)(alias, **args[name])
    out["tools"][name] = {"text": text.splitlines()[0], "gmail_calls": len(fake.calls) - before,
                          "read_token": len(creds_for) - creds_before}
others = {}
for a in server.CONFIG["accounts"]:
    if a["alias"] != alias and auth.effective_scope(a) is not None:
        others[a["alias"]] = server.search_emails(a["alias"], "x").splitlines()[0]
out["others"] = others
print("RESULT " + json.dumps(out))
"""


def run_server(alias: str, accounts: list, arm_send: bool = False) -> tuple[dict, str]:
    d = support.scratch("scope")
    cfg = support.default_config(support.EXPORTS_DIR)
    cfg["accounts"] = accounts
    cfg["enable_send"] = arm_send
    support.write_config(d / "accounts.json", cfg)
    env = dict(os.environ, GMAIL_MCP_CONFIG=str(d / "accounts.json"))
    if arm_send:
        env["SCOPE_TEST_ARM_SEND"] = "1"
    p = subprocess.run([sys.executable, "-c", DRIVER, alias], cwd=support.REPO, env=env, capture_output=True,
                       text=True, timeout=180)
    line = next((ln for ln in p.stdout.splitlines() if ln.startswith("RESULT ")), None)
    if line is None:
        raise AssertionError(f"driver failed: {p.returncode}\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}")
    return json.loads(line[len("RESULT "):]), p.stderr


def invalid_accounts() -> list:
    out = []
    for alias, scope in INVALID.items():
        out.append({"alias": alias, "email": f"{alias}@example.test", "scope": scope})
    return out + [{"alias": "good", "email": "good@example.test"}]


class InvalidScopeTests(unittest.TestCase):
    def test_an_invalid_scope_disables_only_that_account(self):
        accounts = invalid_accounts()
        for alias in INVALID:
            with self.subTest(alias=alias, scope=INVALID[alias]):
                res, stderr = run_server(alias, accounts)
                self.assertTrue(res["tools"])
                for name, r in res["tools"].items():
                    self.assertIn("(error=invalid-scope)", r["text"], name)
                    self.assertTrue(r["text"].startswith(f"[{alias}] "), r["text"])
                    self.assertEqual((r["gmail_calls"], r["read_token"]), (0, 0), name)
                self.assertIn("good", res["others"])
                self.assertNotIn("error=", res["others"]["good"])
                self.assertIn(f'- {alias} <{alias}@example.test> scope=invalid (account disabled: use "modify" or '
                              f'"readonly")', res["list_accounts"])
                self.assertIn("- good <good@example.test> scope=modify", res["list_accounts"])
                self.assertEqual(res["status_for"], ["good"])            # no token read for a disabled account
                warn = [ln for ln in stderr.splitlines() if 'has an invalid "scope"' in ln]
                self.assertEqual(len(warn), len(INVALID))
                self.assertTrue(all("example.test" not in ln for ln in warn))   # the alias only


class ReadonlyTests(unittest.TestCase):
    def test_readonly_refuses_exactly_the_destructive_tools(self):
        accounts = [{"alias": "ro", "email": "ro@example.test", "scope": "readonly"},
                    {"alias": "rw", "email": "rw@example.test", "scope": "modify"}]
        res, _ = run_server("ro", accounts, arm_send=True)
        refused = sorted(n for n, r in res["tools"].items() if "(error=account-readonly)" in r["text"])
        self.assertEqual(refused, res["destructive"])
        self.assertEqual(refused, sorted(["modify_labels", "create_draft", "create_label", "update_label",
                                          "delete_label", "undo_label_change", "send_email"]))
        for name in refused:
            self.assertEqual((res["tools"][name]["gmail_calls"], res["tools"][name]["read_token"]), (0, 0), name)
        for name, r in res["tools"].items():
            if name not in refused:
                self.assertNotIn("account-readonly", r["text"], name)
                self.assertNotIn("invalid-scope", r["text"], name)
        self.assertIn("- ro <ro@example.test> scope=readonly", res["list_accounts"])
        self.assertIn("- rw <rw@example.test> scope=modify", res["list_accounts"])

    def test_effective_scope(self):
        import auth
        self.assertEqual(auth.effective_scope({"alias": "a"}), "modify")
        self.assertEqual(auth.effective_scope({"scope": "modify"}), "modify")
        self.assertEqual(auth.effective_scope({"scope": "readonly"}), "readonly")
        for bad in ("read-only", "ReadOnly", "", None, 7, "Modify", " modify", ["readonly"]):
            self.assertIsNone(auth.effective_scope({"scope": bad}), bad)


class ScopeDocsTests(unittest.TestCase):
    REFUSED = ("modify_labels", "create_draft", "create_label", "update_label", "delete_label", "undo_label_change",
               "send_email")

    def test_docs_name_the_refused_and_allowed_tools(self):
        for doc in ("README.md", "SECURITY.md", "CLAUDE.md"):
            text = " ".join((support.REPO / doc).read_text().split())
            with self.subTest(doc=doc):
                self.assertIn("account-readonly", text)
                self.assertIn("invalid-scope", text)
                self.assertIn(", ".join(self.REFUSED[:-1]) + " and send_email", text)
        readme = " ".join((support.REPO / "README.md").read_text().split())
        self.assertIn("reading, list_label_operations, save_attachments and export_email keep working", readme)
        self.assertIn("editing the file doesn't revoke a grant Google already issued", readme)
        self.assertIn("An invalid `scope` disables only that account.", readme)
        self.assertNotIn("An invalid value never crashes the server", readme)


class AuthenticateTests(unittest.TestCase):
    def test_invalid_scope_never_starts_a_sign_in(self):
        d = support.scratch("scope-auth")
        cfg = support.default_config(support.EXPORTS_DIR)
        cfg["accounts"] = invalid_accounts()
        support.write_config(d / "accounts.json", cfg)
        env = dict(os.environ, GMAIL_MCP_CONFIG=str(d / "accounts.json"))
        code = ("import sys; from tests import support; import auth, authenticate\n"
                "def boom(*a, **k):\n    raise SystemExit('SIGN-IN STARTED')\n"
                "auth.authorize_interactive = boom\nsys.exit(authenticate.main(sys.argv[1:]))")
        for alias in INVALID:
            with self.subTest(alias=alias):
                p = subprocess.run([sys.executable, "-c", code, alias], cwd=support.REPO, env=env, capture_output=True,
                                   text=True, timeout=120)
                self.assertNotEqual(p.returncode, 0)
                self.assertNotIn("SIGN-IN STARTED", p.stderr + p.stdout)
                self.assertIn('invalid "scope"', p.stderr)
        p = subprocess.run([sys.executable, "-c", code, "--list"], cwd=support.REPO, env=env, capture_output=True,
                           text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        rows = {ln.split()[0]: ln.split()[-1] for ln in p.stdout.splitlines() if ln.strip()}
        self.assertEqual(rows["bad1"], "scope=invalid")
        self.assertEqual(rows["good"], "scope=modify")

    def test_isolated(self):
        support.assert_isolated(self)


if __name__ == "__main__":
    unittest.main()
