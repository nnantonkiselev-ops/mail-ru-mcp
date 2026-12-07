from concurrent.futures import ThreadPoolExecutor
from email.parser import BytesParser
from email import policy
import hashlib
from pathlib import Path
import smtplib
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import outbox
from mailru import MailError


class FakeSMTP:
    def __init__(self, *, refuse=(), result=250, error=None):
        self.refuse = refuse
        self.result = result
        self.error = error
        self.recipients, self.messages = [], []
        self.closed = False

    def set_debuglevel(self, level):
        assert level == 0

    def login(self, sender, password):
        assert sender == "owner@example.test" and password == "fake-password"

    def mail(self, sender):
        assert sender == "owner@example.test"
        return 250, b"OK"

    def rcpt(self, recipient):
        self.recipients.append(recipient)
        return (550 if recipient in self.refuse else 250), b"details are private"

    def data(self, wire):
        self.messages.append(wire)
        if self.error:
            raise self.error
        return self.result, b"response must not surface"

    def close(self):
        self.closed = True


class OutboxTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.directory = Path(temp, "outbox")
        self.enterContext(patch.dict(outbox.os.environ, {
            "MAILRU_MODE": "manage", "MAILRU_OUTBOX_DIR": str(self.directory),
        }))
        self.account = self.enterContext(patch.object(outbox.mailru, "private_json", return_value={
            "account": "owner@example.test", "password": "fake-password"}))
        self.smtp = self.enterContext(patch.object(outbox.smtplib, "SMTP_SSL"))

    def prepare(self, **kw):
        return outbox.prepare_send(**({"to": ["recipient@example.test"], "subject": "Привет", "body": "Hello"} | kw))

    def approved(self, **kw):
        p = self.prepare(**kw)
        view, digest = outbox._inspect(p["plan_id"])
        self.assertEqual(view["to"], p["to"])
        outbox._approve(p["plan_id"], digest)
        return p

    def test_default_does_not_prepare_or_send(self):
        with patch.dict(outbox.os.environ, {"MAILRU_MODE": "readonly"}):
            with self.assertRaisesRegex(MailError, "management_disabled"):
                self.prepare()
            with self.assertRaisesRegex(MailError, "management_disabled"):
                outbox.send_approved("x")
        self.account.assert_not_called()
        self.smtp.assert_not_called()

    def test_unapproved_and_cancelled(self):
        p = self.prepare()
        self.assertEqual(p["status"], "needs_local_approval")
        with self.assertRaisesRegex(MailError, "plan_not_locally_approved"):
            outbox.send_approved(p["plan_id"])
        outbox._cancel(p["plan_id"])
        with self.assertRaisesRegex(MailError, "not_found"):
            outbox.send_approved(p["plan_id"])
        self.smtp.assert_not_called()

    def test_attachment_snapshot_no_bcc_in_mime(self):
        blob = b"private attachment contents"
        staged = SimpleNamespace(read_staged=lambda ref: ("Отчёт.pdf", "application/pdf", blob))
        with patch.dict(sys.modules, {"attachments": staged}):
            p = self.approved(cc=["copy@example.test"], bcc=["hidden@example.test"], attachment_ids=["staged"])
        self.assertEqual(p["bcc"], ["hidden@example.test"])
        self.assertEqual(p["attachments"], [{"name": "Отчёт.pdf", "content_type": "application/pdf",
                              "bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}])
        fake = FakeSMTP()
        self.smtp.return_value = fake
        result = outbox.send_approved(p["plan_id"])
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(fake.recipients, p["to"] + p["cc"] + p["bcc"])
        self.assertIsNotNone(self.smtp.call_args.kwargs["context"])
        self.assertEqual(self.smtp.call_args.args, ("smtp.mail.ru", 465))
        self.assertEqual(hashlib.sha256(fake.messages[0]).hexdigest(), p["message_sha256"])
        mail = BytesParser(policy=policy.default).parsebytes(fake.messages[0])
        self.assertIsNone(mail["Bcc"])
        self.assertEqual(mail["Subject"], "Привет")
        att, = mail.iter_attachments()
        self.assertEqual(att.get_filename(), "Отчёт.pdf")
        self.assertEqual(att.get_payload(decode=True), blob)
        self.assertTrue(fake.closed)
        self.assertEqual((self.directory / "outbox.sqlite3").stat().st_mode & 0o777, 0o600)
        with sqlite3.connect(self.directory / "outbox.sqlite3") as conn:
            self.assertEqual(conn.execute("SELECT status,preview,message FROM plans").fetchone(),
                             ("consumed", None, None))
        with self.assertRaisesRegex(MailError, "already_consumed"):
            outbox.send_approved(p["plan_id"])

    def test_header_and_envelope_validation(self):
        for kwargs in ({"subject": "subject\r\nBcc: other@example.test"},
                       {"to": ["recipient@example.test,extra@example.test"]},
                       {"to": ["Fake Person <recipient@example.test>"]},
                       {"to": ["recipient@example.test\r\n"]},
                       {"to": ["recipient@example.test"], "cc": ["recipient@EXAMPLE.TEST"]},
                       {"to": ["bad..local@example.test"]}, {"attachment_ids": ["one", "one"]}):
            with self.subTest(kwargs=kwargs), self.assertRaises(MailError):
                self.prepare(**kwargs)
        self.smtp.assert_not_called()

    def test_partial_and_explicit_rejections(self):
        cc = ["copy@example.test"]
        self.smtp.return_value = FakeSMTP(refuse=cc)
        p = self.approved(cc=cc)
        result = outbox.send_approved(p["plan_id"])
        self.assertEqual(result["status"], "partially_accepted")
        self.assertEqual(result["accepted"], p["to"])
        self.assertEqual(result["refused"], [{"address": cc[0], "smtp_code": 550}])
        self.smtp.return_value = FakeSMTP(result=552)
        p = self.approved()
        self.assertEqual(outbox.send_approved(p["plan_id"])["status"], "not_sent")

    def test_uncertain_does_not_retry(self):
        p = self.approved()
        self.smtp.return_value = FakeSMTP(error=smtplib.SMTPServerDisconnected("private SMTP details"))
        r = outbox.send_approved(p["plan_id"])
        self.assertEqual(r["status"], "delivery_unknown")
        self.assertNotIn("private SMTP details", repr(r))
        with self.assertRaisesRegex(MailError, "already_consumed"):
            outbox.send_approved(p["plan_id"])
        self.smtp.assert_called_once()

    def test_tampering_fails(self):
        p = self.approved()
        with sqlite3.connect(self.directory / "outbox.sqlite3") as conn:
            conn.execute("UPDATE plans SET message=? WHERE id=?", (b"tampered", p["plan_id"]))
        with self.assertRaisesRegex(MailError, "plan_mismatch"):
            outbox.send_approved(p["plan_id"])
        self.smtp.assert_not_called()

    def test_send_race_consumes_one_plan(self):
        p = self.approved()
        self.smtp.return_value = FakeSMTP()
        def send():
            try:
                return outbox.send_approved(p["plan_id"])["status"]
            except MailError as error:
                return str(error)
        with ThreadPoolExecutor(max_workers=2) as pool:
            one, two = pool.submit(send), pool.submit(send)
            self.assertCountEqual([one.result(), two.result()], ["accepted", "plan_already_consumed"])
        self.smtp.assert_called_once()

    def test_expired_plan_and_pending_bound(self):
        with patch.object(outbox, "_MAX_PENDING", 1):
            p = self.prepare()
            with self.assertRaisesRegex(MailError, "outbox_full"):
                self.prepare()
            with patch.object(outbox.time, "time", return_value=p["expires_at_unix"] + 1):
                with self.assertRaisesRegex(MailError, "expired"):
                    outbox._inspect(p["plan_id"])
                self.prepare()
        self.smtp.assert_not_called()

    def test_sender_account_change_does_not_send(self):
        p = self.approved()
        self.account.return_value = {"account": "other@example.test", "password": "fake-password"}
        with self.assertRaisesRegex(MailError, "sender_changed"):
            outbox.send_approved(p["plan_id"])
        self.smtp.assert_not_called()


if __name__ == "__main__":
    unittest.main()
