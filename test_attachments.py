import base64
from contextlib import contextmanager
from email.message import EmailMessage
from email import policy
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import attachments as a
from mailru import MailError

PAYLOAD=bytes(range(256))*200
def sample():
    msg=EmailMessage()
    msg["Subject"]="Synthetic"
    msg.set_content("Test body, not an attachment.")
    msg.add_attachment(PAYLOAD,maintype="application",subtype="octet-stream",filename="../../test.bin")
    return msg.as_bytes(policy=policy.SMTP)

class Fake:
    def __init__(self,body):
        self.body=body
        self.size=len(body)
        self.calls=[]
    def select(self,name,readonly=False):
        self.calls.append(("EXAMINE",name,readonly))
        return "OK",[b"1"]
    def response(self,name):
        return name,[b"17"]
    def uid(self,*args):
        self.calls.append(args)
        if "RFC822.SIZE" in args[2]:
            return "OK",[f"1 (UID 51 RFC822.SIZE {self.size})".encode()]
        return "OK",[(b"1 (UID 51 BODY[]<0> {88}",self.body),b")"]

class TestAttachment(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        p=patch.object(a,"STATE",Path(self.d.name))
        p.start()
        self.addCleanup(p.stop)
        self.m=Fake(sample())
        @contextmanager
        def s(**kw):
            self.assertEqual(kw["max_literal"],a.MAX_RAW)
            yield self.m
        p=patch.object(a,"session",s)
        p.start()
        self.addCleanup(p.stop)
    def test_roundtrip_reconstruct_and_digest(self):
        meta=a.list_attachments(51,17)["attachments"]
        self.assertEqual([(m["filename"],m["size"]) for m in meta],[("test.bin",len(PAYLOAD))])
        m=meta[0]
        self.assertEqual(m["sha256"],hashlib.sha256(PAYLOAD).hexdigest())
        staged=a.fetch_attachment(51,17,m["part"],m["sha256"])
        c1=a.attachment_chunk(staged["attachment_id"])
        c2=a.attachment_chunk(staged["attachment_id"],c1["next_offset"])
        self.assertEqual(base64.b64decode(c1["data_base64"])+base64.b64decode(c2["data_base64"]),PAYLOAD)
        self.assertIsNone(c2["next_offset"])
        self.assertTrue(any(isinstance(c[-1],str) and "BODY.PEEK" in c[-1] for c in self.m.calls))
        self.assertEqual(self.m.calls[0],("EXAMINE","INBOX",True))
    def test_provider_size_is_only_a_preflight(self):
        self.m.size+=304
        self.assertEqual(a.list_attachments(51,17)["attachments"][0]["size"],len(PAYLOAD))
        self.assertEqual(self.m.calls[-1][-1],"(UID BODY.PEEK[])")
    def test_wrong_digest_or_generation(self):
        m=a.list_attachments(51,17)["attachments"][0]
        with self.assertRaisesRegex(MailError,"changed"):
            a.fetch_attachment(51,17,m["part"],"a"*64)
        with self.assertRaisesRegex(MailError,"folder_changed"):
            a.fetch_attachment(51,18,m["part"],m["sha256"])
    def test_blocks_large_before_body(self):
        with patch.object(a,"MAX_RAW",1024):
            with self.assertRaisesRegex(MailError,"too_large"):
                a.list_attachments(51,17)
        self.assertEqual(len(self.m.calls),2)
    def test_rejects_bad_reference_and_range(self):
        with self.assertRaisesRegex(MailError,"invalid_attachment_id"):
            a.read_staged("../../unsafe")
        with self.assertRaisesRegex(MailError,"invalid_attachment_range"):
            a.attachment_chunk("a"*32,0,a.CHUNK+1)
    def test_staged_file_has_expiry_and_limit(self):
        s=a.stage("test.bin","application/octet-stream",b"1234")
        with patch.object(a,"MAX_TOTAL",4):
            with self.assertRaisesRegex(MailError,"storage_limit"):
                a.stage("other.bin","application/octet-stream",b"1234")
        with patch.object(a.time,"time",return_value=a.time.time()+a.TTL+1):
            with self.assertRaisesRegex(MailError,"expired"):
                a.read_staged(s["attachment_id"])
    def test_cli_staging_wont_follow_link(self):
        path=Path(self.d.name)/"safe.txt"
        path.write_text("test")
        link=Path(self.d.name)/"link.txt"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            a.stage_file(link)
        self.assertEqual(a.stage_file(path)["size"],4)
    def test_stored_length_bound(self):
        with patch.object(a,"MAX_ATTACHMENT",24):
            m=a.list_attachments(51,17)["attachments"][0]
        self.assertFalse(m["downloadable"])
        self.assertNotIn("sha256",m)
    def test_attached_messages_not_exposed_as_independent_children(self):
        msg=EmailMessage()
        msg.set_content("outside")
        child=EmailMessage()
        child.set_content("inside")
        child.add_attachment(b"secret",maintype="application",subtype="octet-stream",filename="inner")
        msg.add_attachment(child,filename="attached.eml")
        rows=a.parts_from(msg.as_bytes(policy=policy.SMTP))
        self.assertEqual([x[0]["filename"] for x in rows],["attached.eml"])

if __name__=="__main__":
    unittest.main()
