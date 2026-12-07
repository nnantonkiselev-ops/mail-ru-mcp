import os
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import audit_log
import mailru
import server

MAIL=(b"Subject: fixture\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
      b"<p>Hello</p><script>NEVER SHOW</script><img src='https://example.invalid/hidden'>")

class Fake:
    literal=None
    def __init__(self):
        self.commands=[]
        self.validity=b"17"
        self.ids=b"10 51 51"
        self.body=MAIL
        self.returned_uid=51
        self.uid_in_trailer=False
    def select(self,name,readonly=False):
        self.commands.append(("SELECT",name,readonly))
        return "OK",[b"1"]
    def response(self,name):
        return name,[self.validity]
    def uid(self,*args):
        self.commands.append(args)
        if args[0]=="SEARCH":
            return "OK",[self.ids]
        mark=f" UID {self.returned_uid}".encode()
        if self.uid_in_trailer:
            return "OK",[(b"1 (BODY[] {64}",self.body),mark+b")"]
        return "OK",[(b"1 ("+mark+b" BODY[] {64}",self.body),b")"]

class TestMail(unittest.TestCase):
    def setUp(self):
        self.fake=Fake()
        @contextmanager
        def s(): yield self.fake
        ctx=patch("mailru.session",s)
        ctx.start()
        self.addCleanup(ctx.stop)
    def test_search_deduplicates_and_is_readonly(self):
        d=mailru.search_mail(query="проверка",unread_only=True,limit=1)
        self.assertEqual(self.fake.commands[0],("SELECT","INBOX",True))
        self.assertEqual(self.fake.commands[1][1:3],("CHARSET","UTF-8"))
        self.assertEqual(self.fake.literal,"проверка".encode())
        self.assertEqual(d["messages"][0]["uid"],51)
        self.assertEqual(d["matches"],2)
        self.assertIn("BODY.PEEK",self.fake.commands[2][2])
    def test_ascii_quoting(self):
        mailru.search_mail(query='a"b',limit=1)
        self.assertEqual(self.fake.commands[1][-1],'"a\\"b"')
    def test_bad_arguments(self):
        for args in ({"query":"a\r\nb"},{"limit":26},{"days":False},{"unread_only":"yes"},{"field":"tag"},{"folder":"untrusted"}):
            with self.subTest(args=args),self.assertRaises(mailru.MailError):
                mailru.search_mail(**args)
    def test_invalid_search_reply(self):
        for value in (b"0",b"51 wrong",b"99999999999"):
            with self.subTest(value=value),self.assertRaisesRegex(mailru.MailError,"invalid_search_reply"):
                self.fake.ids=value
                mailru.search_mail()
    def test_html_safe(self):
        d=mailru.read_mail(51,17)
        self.assertEqual(d["text"].strip(),"Hello")
        self.assertEqual(d["source"],"untrusted_email")
        self.assertIn("BODY.PEEK",self.fake.commands[-1][2])
    def test_attachment_not_returned(self):
        self.fake.body=(b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=TEST\r\n\r\n"
                        b"--TEST\r\nContent-Type: text/plain\r\n\r\nMessage\r\n"
                        b"--TEST\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=test.txt\r\n\r\n"
                        b"NEVERRETURNATTACHMENT\r\n--TEST--\r\n")
        self.assertEqual(mailru.read_mail(51,17)["text"].strip(),"Message")
    def test_mailbox_identity(self):
        with self.assertRaisesRegex(mailru.MailError,"folder_changed"):
            mailru.read_mail(51,18)
        self.assertEqual(len(self.fake.commands),1)
    def test_bad_mailbox_generation(self):
        self.fake.validity=b"999999999999"
        with self.assertRaisesRegex(mailru.MailError,"folder_identity"):
            mailru.read_mail(51,17)
    def test_wrong_uid_refused(self):
        self.fake.returned_uid=52
        with self.assertRaisesRegex(mailru.MailError,"message_identity"):
            mailru.read_mail(51,17)
    def test_uid_may_come_after_literal(self):
        self.fake.uid_in_trailer=True
        self.assertEqual(mailru.read_mail(51,17)["uid"],51)
    def test_spec_limit_enforced_locally(self):
        self.fake.body=b"x"*16385
        with self.assertRaisesRegex(mailru.MailError,"invalid_fetch_reply"):
            mailru.search_mail(limit=1)
    def test_header_text_does_not_contain_bidi_controls(self):
        self.assertEqual(mailru.sanitize("abc\u202edef\x00",100),"abcdef")
    def test_password_file_permissions_and_cap(self):
        with TemporaryDirectory() as loc:
            p=Path(loc)/"app.json"
            p.write_text("{}")
            p.chmod(0o644)
            with self.assertRaisesRegex(mailru.MailError,"permissions"):
                mailru.private_json(p)
            p.chmod(0o600)
            self.assertEqual(mailru.private_json(p),{})
            p.write_text(" "*4097)
            with self.assertRaisesRegex(mailru.MailError,"settings_too_large"):
                mailru.private_json(p)
            p.write_text("[]")
            with self.assertRaisesRegex(mailru.MailError,"invalid_settings"):
                mailru.private_json(p)
            link=Path(loc)/"path"
            link.symlink_to(p)
            with self.assertRaises(OSError):
                mailru.private_json(link)
    def test_audit_rotation_and_metadata_only(self):
        with TemporaryDirectory() as loc,patch.object(audit_log,"PATH",Path(loc)),patch.object(audit_log,"SIZE",500):
            for _ in range(100):
                audit_log.event("search","ok")
                audit_log.event("subject-private","ok")
            paths=list(Path(loc).glob("audit.jsonl*"))
            self.assertEqual(len(paths),4)
            self.assertTrue(all(f.stat().st_size<=500 for f in paths))
            self.assertTrue(all("subject-private" not in p.read_text() for p in paths))
            self.assertTrue(all((p.stat().st_mode&0o077)==0 for p in paths))
    def test_stdio_returns_a_bounded_error(self):
        with patch.object(server,"event"):
            self.assertEqual(server.mailru_read(1,1),{"error":"folder_changed_search_again"})

if __name__=="__main__":
    unittest.main()
