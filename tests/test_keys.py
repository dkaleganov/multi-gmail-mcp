"""GML-06: the token key is created only for a write. Reads try every key reachable in the session
and never create one; every write under the key file warns. A fake Keychain stands in for the
real one (the suite's tripwire stays untouched), and each test has its own key folder. Tokens are
read without a refresh, so nothing reaches for the network."""
from tests import support  # noqa: F401  (must be first: isolates the runtime root)

import contextlib
import io
import sys
import types
import unittest
from unittest import mock

import auth

SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]


def creds():
    from google.oauth2.credentials import Credentials
    return Credentials(token="synthetic-access", refresh_token="synthetic-refresh",
                       token_uri="https://oauth2.example.test/token", client_id="synthetic-client",
                       client_secret="synthetic-secret", scopes=SCOPES)


def fake_keyring(store=None, broken=False):
    mod = types.ModuleType("keyring")

    def get_password(service, name):
        if broken:
            raise RuntimeError("Keychain locked (fake)")
        return (store or {}).get((service, name))

    def set_password(service, name, value):
        if broken:
            raise RuntimeError("Keychain locked (fake)")
        store[(service, name)] = value
    mod.get_password, mod.set_password = get_password, set_password
    return mod


class KeyTests(unittest.TestCase):
    def setUp(self):
        d = support.scratch("keys")
        patches = [mock.patch.object(auth, "CONFIG_DIR", d), mock.patch.object(auth, "TOKENS_DIR", d / "tokens"),
                   mock.patch.object(auth, "KEY_FILE", d / "fernet.key"), mock.patch.object(auth, "_kc_note_printed", True)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.dir = d

    def keyring(self, **kw):
        p = mock.patch.dict(sys.modules, {"keyring": fake_keyring(**kw)})
        p.start()
        self.addCleanup(p.stop)

    def save(self, alias="alpha"):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            auth.save_credentials(alias, creds())
        return [ln for ln in err.getvalue().splitlines() if "WARNING" in ln]

    def test_reads_never_create_a_key(self):
        self.keyring(broken=True)
        auth._ensure_dirs()
        (self.dir / "tokens" / "alpha.enc").write_bytes(b"gAAAAABsynthetic-not-a-real-token")
        self.assertTrue(auth.account_status("alpha", SCOPES).startswith("unreadable"))
        with self.assertRaises(auth.TokenDecryptError):
            auth.get_credentials("alpha", SCOPES)
        self.assertFalse((self.dir / "fernet.key").exists())

    def test_every_write_under_the_key_file_warns(self):
        self.keyring(broken=True)
        first, second = self.save(), self.save()
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)
        for line in first + second:
            self.assertIn("'alpha'", line)
            self.assertIn(str(self.dir / "fernet.key"), line)
        self.assertIn("(created now)", first[0])
        self.assertNotIn("(created now)", second[0])
        self.assertEqual(auth._load_credentials("alpha", SCOPES).refresh_token, "synthetic-refresh")

    def test_a_working_keychain_writes_without_a_key_file_or_warning(self):
        store = {}
        self.keyring(store=store)
        self.assertEqual(self.save(), [])
        self.assertFalse((self.dir / "fernet.key").exists())
        self.assertIn((auth.KEYRING_SERVICE, auth.KEYRING_KEY_NAME), store)
        self.assertEqual(auth._load_credentials("alpha", SCOPES).refresh_token, "synthetic-refresh")

    def test_both_keys_reachable(self):
        from cryptography.fernet import Fernet
        kc, fk = Fernet.generate_key(), Fernet.generate_key()
        auth._ensure_dirs()
        (self.dir / "fernet.key").write_bytes(fk)
        store = {(auth.KEYRING_SERVICE, auth.KEYRING_KEY_NAME): kc.decode()}
        self.keyring(store=store)
        tokens = self.dir / "tokens"
        (tokens / "kc.enc").write_bytes(Fernet(kc).encrypt(creds().to_json().encode()))
        (tokens / "file.enc").write_bytes(Fernet(fk).encrypt(creds().to_json().encode()))
        self.assertEqual(auth._load_credentials("kc", SCOPES).refresh_token, "synthetic-refresh")
        self.assertEqual(auth._load_credentials("file", SCOPES).refresh_token, "synthetic-refresh")
        self.assertEqual(self.save("new"), [])
        Fernet(kc).decrypt((tokens / "new.enc").read_bytes())                # written under the Keychain key

    def test_a_keychain_token_stays_unreadable_without_the_keychain(self):
        from cryptography.fernet import Fernet
        kc, fk = Fernet.generate_key(), Fernet.generate_key()
        auth._ensure_dirs()
        (self.dir / "fernet.key").write_bytes(fk)
        (self.dir / "tokens" / "alpha.enc").write_bytes(Fernet(kc).encrypt(creds().to_json().encode()))
        self.keyring(broken=True)
        with self.assertRaises(auth.TokenDecryptError):
            auth._load_credentials("alpha", SCOPES)
        self.assertEqual((self.dir / "fernet.key").read_bytes(), fk)            # no new key either

    def test_docs_state_reachable_key_reads(self):
        for doc in ("README.md", "SECURITY.md"):
            text = " ".join((support.REPO / doc).read_text().split())
            with self.subTest(doc=doc):
                self.assertIn("created only when a token is written", text)
                self.assertIn("every key reachable in the session", text)
                self.assertIn("unreadable while the key that encrypted it is unreachable", text)
        self.assertNotIn("can't strand", (support.REPO / "README.md").read_text())

    def test_isolated(self):
        support.assert_isolated(self)


if __name__ == "__main__":
    unittest.main()
