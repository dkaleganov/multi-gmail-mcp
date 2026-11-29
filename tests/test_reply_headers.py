"""GML-08: a reply draft's threading headers are rebuilt from validated msg-ids, never copied from
the original message; an original whose Message-ID is missing or malformed is refused before any
draft is created. Fake Gmail, synthetic messages."""
from tests import support  # noqa: F401  (must be first: isolates the runtime root)

import base64
import email
import email.mime.text
import email.policy
import unittest
from unittest import mock

import gmail
from tests import messages as M

PARENT = "<synthetic-parent@example.test>"


def _set(fake, mid, name, value):
    hs = fake.messages[mid]["payload"]["headers"]
    for h in hs:
        if h["name"].lower() == name.lower():
            if value is None:
                hs.remove(h)
            else:
                h["value"] = value
            return
    if value is not None:
        hs.append({"name": name, "value": value})


class _OldGenerator(email.mime.text.MIMEText):
    """The stdlib's generated-header check turned off, as on interpreters without it."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.policy = self.policy.clone(verify_generated_headers=False)


class ReplyHeaderTests(unittest.TestCase):
    def setUp(self):
        self.h = support.ServerHarness()
        self.s, self.f = self.h.server, self.h.fake("alpha")
        self.mid = self.f.add_message(M.plain(subject="Quarterly numbers"))
        _set(self.f, self.mid, "Message-ID", PARENT)

    def tearDown(self):
        self.h.close()
        support.assert_isolated(self)

    def reply(self, **kw):
        before = self.f.count("drafts.create")
        out = self.s.create_draft("alpha", to="colleague@example.test", subject="x", body="Reply body",
                                  reply_to_message_id=self.mid, **kw)
        return out, self.f.count("drafts.create") - before

    def draft(self):
        body = [kw for m, kw in self.f.calls if m == "drafts.create"][-1]["body"]
        raw = base64.urlsafe_b64decode(body["message"]["raw"])
        return body, raw, email.message_from_bytes(raw, policy=email.policy.compat32)

    def test_poisoned_message_ids_are_refused_with_and_without_the_stdlib_check(self):
        values = ["<synthetic-1@example.test>\r\nBcc: someone@example.test",
                  "<synthetic-1@example.test>\r\nBcc : someone@example.test",
                  "<synthetic-1@example.test>\r\n\r\nStray line"]
        for generator in (email.mime.text.MIMEText, _OldGenerator):
            for value in values:
                with self.subTest(generator=generator.__name__, value=value):
                    _set(self.f, self.mid, "Message-ID", value)
                    with mock.patch.object(gmail, "MIMEText", generator):
                        out, created = self.reply()
                    self.assertIn("(error=reply-headers-invalid)", out.splitlines()[0])
                    self.assertEqual(created, 0)

    def test_missing_message_id_is_refused(self):
        _set(self.f, self.mid, "Message-ID", None)
        out, created = self.reply()
        self.assertIn("(error=reply-headers-invalid)", out)
        self.assertIn("Create the draft without reply_to_message_id", out)
        self.assertEqual(created, 0)

    def test_message_id_forms(self):
        ok = ["<CAJ1abc+def=XYZ_123@mail.example.test>", "  <a.b-c@d.example.test>  ", "<" + "a" * 976 + "@b.test>"]
        bad = ["<a@b> (comment)", "<a@b>(c)", "< a@b >", "<a .b@c>", "<a..b@c>", "<.a@b>", "<a@[127.0.0.1]>",
               '<"a b"@c>', "<a@b><c@d>", "a@b", "<a@b", "<ä@b.test>", "<a@b.test>\r\nX", "<" + "a" * 977 + "@b.test>", ""]
        self.assertEqual((len("<" + "a" * 976 + "@b.test>"), len("<" + "a" * 977 + "@b.test>")), (985, 986))
        for v in ok:
            self.assertEqual(gmail.valid_msg_id(v), v.strip(), v)
        for v in bad:
            self.assertIsNone(gmail.valid_msg_id(v), repr(v[:40]))

    def test_references_keep_only_valid_ids_within_bounds(self):
        many = " ".join(f"<id{i}@example.test>" for i in range(50))
        cases = {
            "junk": "junk (x) <not valid> <ok1@example.test>\r\n <ok2@example.test> \x00",
            "duplicates": "<d@example.test> <d@example.test> " + PARENT + " <e@example.test>",
            "over-long id": "<" + "a" * 990 + "@b.test> <ok@example.test>",
            "fifty": many,
            "at 64 KiB": ("<x@example.test> " * 4096)[:64 * 1024],
            "over 64 KiB": "<first@example.test> " + "-" * (64 * 1024) + " <late@example.test>",
            "near 8 KiB": " ".join(f"<{'r' * 380}{i}@example.test>" for i in range(19)),
            "over 8 KiB": " ".join(f"<{'r' * 500}{i}@example.test>" for i in range(19)),
        }
        for name, refs in cases.items():
            with self.subTest(name):
                _set(self.f, self.mid, "References", refs)
                out, created = self.reply()
                self.assertEqual(created, 1, out)
                body, raw, msg = self.draft()
                ids = msg["References"].split()
                for i in ids:
                    self.assertEqual(gmail.valid_msg_id(i), i)
                self.assertEqual(ids[-1], PARENT)
                self.assertEqual(len(ids), len(set(ids)))
                self.assertLessEqual(len(ids), 20)
                self.assertEqual(msg["In-Reply-To"], PARENT)
                head = raw.split(b"\n\n", 1)[0]
                lines = head.split(b"\n")
                field, collecting = [], False
                for ln in lines:
                    if ln.lower().startswith(b"references:"):
                        collecting = True
                    elif collecting and not ln[:1] in (b" ", b"\t"):
                        collecting = False
                    if collecting:
                        field.append(ln.rstrip(b"\r"))
                self.assertLessEqual(sum(len(x) + 2 for x in field), 8 * 1024)
                self.assertTrue(all(len(ln.rstrip(b"\r")) <= 998 for ln in lines))
                expected = gmail.reply_references(refs, PARENT)
                self.assertEqual(ids, expected)
                if name == "fifty":
                    self.assertEqual(ids[0], "<id0@example.test>")
                    self.assertEqual(ids[1:-1], [f"<id{i}@example.test>" for i in range(32, 50)])
                if name == "over 64 KiB":
                    self.assertEqual(ids, ["<first@example.test>", PARENT])

    def test_a_normal_reply_threads(self):
        _set(self.f, self.mid, "References", "<root@example.test>")
        out, created = self.reply()
        self.assertEqual(created, 1, out)
        body, raw, msg = self.draft()
        self.assertEqual(msg["In-Reply-To"], PARENT)
        self.assertEqual(msg["References"].split(), ["<root@example.test>", PARENT])
        self.assertEqual(msg["Subject"], "Re: Quarterly numbers")
        self.assertEqual(body["message"]["threadId"], self.f.messages[self.mid]["threadId"])

    def test_subject_of_the_original_is_cleaned(self):
        _set(self.f, self.mid, "Subject", "RE: re: Totals\x85 for\u2028Q3\x1b")
        self.reply()
        self.assertEqual(self.draft()[2]["Subject"], "Re: Totals  for Q3")     # each control became a space

    def test_an_original_without_a_subject_keeps_the_callers(self):
        _set(self.f, self.mid, "Subject", None)
        out, created = self.reply()
        self.assertEqual(created, 1, out)
        self.assertEqual(self.draft()[2]["Subject"], "x")

    def test_header_values_refuse_controls(self):
        for field, value in (("to", "a@example.test\x85b"), ("cc", "a@example.test\u2028"), ("subject", "s\x1bx")):
            with self.subTest(field=field):
                kw = {"to": "a@example.test", "subject": "s", "body": "b", field: value}
                out = self.s.create_draft("alpha", **kw)
                self.assertIn("(error=invalid-argument)", out)


if __name__ == "__main__":
    unittest.main()
