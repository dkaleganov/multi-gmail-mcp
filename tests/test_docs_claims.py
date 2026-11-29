"""GML-09 and GML-11: SECURITY.md describes the label journal's checksum and the audit log as what
they are. The journal's checksum catches accidental damage only, and the audit log is a rotating,
metadata-only usage record that code running as the user can edit. The behaviour itself is
covered by the journal and audit tests; these check the wording."""
from tests import support  # noqa: F401  (must be first: isolates the runtime root)

import ast
import unittest

REPO = support.REPO


def _text(name: str) -> str:
    return " ".join((REPO / name).read_text().split())


class DocsClaimsTests(unittest.TestCase):
    def test_security_md_makes_no_tamper_claims(self):
        text = _text("SECURITY.md")
        for phrase in ("corrupt or tampered", "Tamper-evident usage", "append-only audit log"):
            self.assertNotIn(phrase.lower(), text.lower(), phrase)

    def test_auditlog_docstring(self):
        doc = ast.get_docstring(ast.parse((REPO / "auditlog.py").read_text()))
        self.assertFalse(doc.startswith("Append-only audit log"))
        self.assertTrue(doc.startswith("Rotating, metadata-only audit log"))

    def test_journal_row_states_the_checksum_boundary(self):
        text = _text("SECURITY.md")
        self.assertIn("A corrupt journal (a record that fails its checksum, or a break in the sequence) refuses all "
                      "label administration.", text)
        self.assertIn("The checksum catches accidental damage; code running as your user can still rewrite the journal.",
                      text)
        self.assertIn("The journal is append-only, sequenced and fsynced.", text)

    def test_audit_row_states_rotation_and_editability(self):
        text = _text("SECURITY.md")
        self.assertIn("| Metadata-only usage log |", text)
        self.assertIn("The log rotates at about 1 MB and keeps three older files, so old records age out, and code "
                      "running as your user can edit it.", text)

    def test_the_rotation_the_docs_state_is_the_code(self):
        src = (REPO / "auditlog.py").read_text()
        self.assertIn("maxBytes=1_000_000, backupCount=3", src)

    def test_isolated(self):
        support.assert_isolated(self)


if __name__ == "__main__":
    unittest.main()
