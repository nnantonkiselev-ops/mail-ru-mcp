from contextlib import contextmanager
import unittest
from unittest.mock import patch

import folders as f
from mailru import MailError


class IMAP:
    def __init__(self):
        self.commands = []
        self.caps = b"IMAP4rev1 MOVE UIDPLUS"
        self.listing = [
            b'(\\HasNoChildren) "/" INBOX',
            b'(\\HasNoChildren \\Archive) "/" Archive',
            b'(\\HasNoChildren) "/" "'+f.encode_name("Архив & сезон") + b'"',
            b'(\\Noselect) "/" Disabled',
        ]
        self.validity = b"52"
        self.returned_uid = 7
        self.flags = {b"\\seen", b"$custom"}
        self.receipt = b"55 7 11"
        self.lost = False
        self.write_failed = False

    def capability(self):
        self.commands.append(("CAPABILITY",))
        return "OK", [self.caps]

    def list(self, *args):
        self.commands.append(("LIST", *args))
        return "OK", self.listing

    def select(self, which, readonly):
        self.commands.append(("SELECT", which, readonly))
        return "OK", [b"3"]

    def response(self, code):
        if code == "UIDVALIDITY":
            return code, [self.validity]
        if code == "COPYUID":
            return code, [self.receipt]
        raise AssertionError(code)

    def uid(self, command, uid, *rest):
        self.commands.append((command, uid, *rest))
        if command == "FETCH":
            if self.lost:
                return "OK", [None]
            return "OK", [b"1 (FLAGS ("+b" ".join(sorted(self.flags))+b") UID " + str(self.returned_uid).encode()+b")"]
        if self.write_failed:
            raise OSError("private provider error")
        if command == "STORE":
            values = {x.lower() for x in rest[1][1:-1].encode().split()}
            if rest[0] == "+FLAGS.SILENT":
                self.flags |= values
            if rest[0] == "-FLAGS.SILENT":
                self.flags -= values
            return "OK", [None]
        if command in {"MOVE", "COPY"}:
            return "OK", [b"provider considered it complete"]
        raise AssertionError(command)

    def create(self, wire):
        self.commands.append(("CREATE", wire))
        return "OK", [b"ok"]


class FoldersTests(unittest.TestCase):
    def setUp(self):
        self.box = IMAP()

        @contextmanager
        def fake_session():
            yield self.box
        ctx = patch.object(f, "session", fake_session)
        ctx.start()
        self.addCleanup(ctx.stop)

    def writes(self):
        return [v for v in self.box.commands if v[0] in {"MOVE", "COPY", "STORE", "CREATE", "EXPUNGE"}]

    def test_inventory_and_custom_folder_open(self):
        out = f.list_folders()
        self.assertTrue(out["capabilities"]["move"])
        self.assertEqual(out["folders"][0]["id"], "inbox")
        self.assertEqual(out["folders"][1]["special_use"], ["archive"])
        fancy = out["folders"][2]
        self.assertEqual(fancy["name"], "Архив & сезон")
        self.assertFalse(out["folders"][3]["selectable"])
        self.assertEqual(f.open_folder(self.box, fancy["id"]), 52)
        self.assertEqual(self.box.commands[-1],
                         ("SELECT", b'"'+f.encode_name(fancy["name"])+b'"', True))
        self.assertFalse(self.writes())

    def test_round_trip_modified_utf7(self):
        for name in ("&", "Work & home", "Чеки", 'Счёт "😀"/2026', "台北/日本語"):
            self.assertEqual(f.decode_name(f.encode_name(name)), name)
        self.assertEqual(f.encode_name("&"),b"&-")
        self.assertEqual(f.encode_name("台北"),b"&U,BTFw-")

    def test_reject_unsafe_names_and_bad_encodings(self):
        for name in ("", "evil\r\nmail", "\u202eabc", "leading ", "\ud800", "a\x00b"):
            with self.subTest(name=name), self.assertRaises(MailError):
                f.encode_name(name)
        for raw in (b"&x", b"&=?-", b"&AGE-", b"&wA-"):
            with self.subTest(raw=raw), self.assertRaises(MailError):
                f.decode_name(raw)
        for token in ('unknown "mail"', "imap:", "imap:SU5CT1g", "imap:dG8K"):
            with self.subTest(token=token), self.assertRaises(MailError):
                f.resolve_folder(token)

    def test_list_literal_and_escaped_quote(self):
        self.box.listing += [(b'(\\HasNoChildren) "/" {3}', b'A"B'), b"", b'bad',
                             b'(\\HasNoChildren) NIL "X\\"Y\\\\Z"']
        result = f.list_folders()
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(result["folders"][-2]["name"], 'A"B')
        item = result["folders"][-1]
        self.assertEqual(item["name"], 'X"Y\\Z')
        self.assertIsNone(item["delimiter"])
        self.assertEqual(f.resolve_folder(item["id"]), b'"X\\"Y\\\\Z"')

    def test_list_inventory_limit(self):
        with patch.object(f, "MAX_FOLDERS", 2):
            out = f.list_folders()
        self.assertEqual(len(out["folders"]), 2)
        self.assertTrue(out["truncated"])

    def test_move_is_native_and_returns_destination_receipt(self):
        out = f.move_mail(7, 52, "inbox", "archive")
        self.assertEqual(out, {"status": "confirmed", "retry": False,
                               "destination": "archive",
                               "receipt": {"folder": "archive", "uidvalidity": 55, "uid": 11}})
        self.assertIn(("SELECT", "INBOX", False), self.box.commands)
        self.assertEqual(self.writes(), [("MOVE", "7", b'"Archive"')])

    def test_move_never_falls_back_to_copy_or_delete(self):
        self.box.caps = b"IMAP4rev1 UIDPLUS"
        with self.assertRaisesRegex(MailError, "native_move_unavailable"):
            f.move_mail(7, 52, "inbox", "archive")
        self.assertFalse(self.writes())

    def test_copy_from_source_readonly(self):
        self.box.caps = b"IMAP4rev1"
        self.box.receipt = None
        out = f.copy_mail(7, 52, "inbox", "archive")
        self.assertEqual(out["status"],"accepted_unverified")
        self.assertIsNone(out["receipt"])
        self.assertEqual(self.writes(), [("COPY", "7", b'"Archive"')])
        self.assertIn(("SELECT", "INBOX", True), self.box.commands)

    def test_bad_receipt_is_not_claimed_verified(self):
        self.box.receipt = b"55 8 11"
        self.assertEqual(f.move_mail(7, 52, "inbox", "archive")["status"], "accepted_unverified")

    def test_failure_after_write_is_not_retried(self):
        self.box.write_failed = True
        self.assertEqual(f.move_mail(7, 52, "inbox", "archive"), {"status": "outcome_unknown", "retry": False})
        self.assertEqual(len(self.writes()), 1)

    def test_preflight_validates_identity_and_destination(self):
        for source, dest, uid, validity, reason in [
            ("inbox", "inbox", 7, 52, "same_mail_folder"),
            ("inbox", "trash", 7, 52, "destination_folder_unavailable"),
            ("inbox", "archive", True, 52, "invalid_message_identity"),
            ("inbox", "archive", 7, 53, "folder_changed"),
            ("inbox", "archive", 8, 52, "message_not_found"),
        ]:
            with self.subTest(reason=reason), self.assertRaisesRegex(MailError, reason):
                f.move_mail(uid, validity, source, dest)
        self.assertFalse(self.writes())

    def test_flag_changes_keep_other_flags(self):
        out = f.set_flags(7, 52, "inbox", seen=False, starred=True)
        self.assertEqual(out, {"status": "confirmed", "retry": False, "seen": False, "starred": True})
        self.assertIn(b"$custom", self.box.flags)
        self.assertEqual(self.writes(), [("STORE", "7", "+FLAGS.SILENT", r"(\Flagged)"),
                                         ("STORE", "7", "-FLAGS.SILENT", r"(\Seen)")])

    def test_idempotent_flags_and_invalid_input(self):
        self.assertEqual(f.set_flags(7, 52, "inbox", seen=True)["status"], "unchanged")
        for kwargs in ({}, {"seen": 1}, {"starred": ""}):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(MailError, "invalid_flag_change"):
                f.set_flags(7, 52, "inbox", **kwargs)
        self.assertFalse(self.writes())

    def test_fetch_metadata_has_to_bind_one_standalone_uid(self):
        def malformed(command, *args):
            if command == "FETCH":
                return "OK", [b"1 (UID 7 FLAGS (\\Seen) BODY[HEADER] extra)"]
            raise AssertionError("unexpected write")
        with patch.object(self.box, "uid", malformed):
            with self.assertRaisesRegex(MailError, "message_identity_unverified"):
                f.move_mail(7, 52, "inbox", "archive")

    def test_copy_receipt_is_not_reused_from_before_the_command(self):
        seen = iter([b"55 7 11", None])
        def response(code):
            return code, [next(seen)] if code == "COPYUID" else [b"52"]
        with patch.object(self.box, "response", response):
            out = f.move_mail(7, 52, "inbox", "archive")
        self.assertEqual(out["status"], "accepted_unverified")

    def test_create_uses_one_escaped_mailbox_argument(self):
        out = f.create_folder('Подпапка "чек"\\2026')
        self.assertEqual(out["status"], "created")
        self.assertEqual(self.writes(), [("CREATE", f.resolve_folder(out["folder"]))])
        with self.assertRaisesRegex(MailError, "reserved_folder_name"):
            f.create_folder("inBoX")


if __name__ == "__main__":
    unittest.main()
