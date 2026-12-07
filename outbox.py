"""Private, one-use outbox for operator-approved SMTP submission."""

from contextlib import contextmanager
from email import policy
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import smtplib
import sqlite3
import ssl
import stat
import sys
import time
import unicodedata

import mailru
from mailru import MailError

_HOST, _PORT = "smtp.mail.ru", 465
_TTL, _MAX_PENDING = 15 * 60, 8
_MAX_RAW, _MAX_WIRE = 15 * 1024**2, 22 * 1024**2
_MAX_BODY = 128 * 1024
_ID = re.compile(r"[a-f0-9]{32}", re.ASCII)
_MIME = re.compile(r"[a-z0-9][a-z0-9!#$&^_.+-]{0,62}/[a-z0-9][a-z0-9!#$&^_.+-]{0,62}", re.ASCII)
_LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*", re.ASCII)
_DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def _require_manage():
    if os.environ.get("MAILRU_MODE") != "manage":
        raise MailError("management_disabled")


def _safe_prompt_text(value, byte_limit, *, multiline=False):
    if (type(value) is not str or len(value) > byte_limit
            or any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
                   and not (multiline and c in "\t\n") for c in value)):
        raise MailError("unsafe_message_text")
    if len(value.encode("utf-8")) > byte_limit:
        raise MailError("message_text_too_large")
    return value


def _address(value):
    if type(value) is not str or not value.isascii() or not (3 <= len(value) <= 254) or value.count("@") != 1:
        raise MailError("invalid_address")
    local, domain = value.split("@")
    domain = domain.lower()
    labels = domain.split(".")
    if (len(local) > 64 or not _LOCAL.fullmatch(local) or len(labels) < 2
            or not all(_DOMAIN.fullmatch(label) for label in labels)):
        raise MailError("invalid_address")
    return local + "@" + domain


def _addresses(values):
    if values is None:
        return []
    if type(values) is not list or len(values) > 25:
        raise MailError("invalid_recipients")
    return [_address(value) for value in values]


def _config():
    config = mailru.private_json(mailru.SECRET)
    account, password = config.get("account"), config.get("password")
    mailru.validate_account(account, password)
    return _address(account), password


def _outbox_db():
    directory = Path(os.environ.get("MAILRU_OUTBOX_DIR", mailru.SECRET.parent / "outbox"))
    try:
        # lstat rejects a symlink at the private directory's final component.
        directory.mkdir(mode=0o700, exist_ok=True)
        meta = directory.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
            raise MailError("unsafe_outbox_permissions")
        path = directory / "outbox.sqlite3"
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid() or
                    meta.st_mode & 0o077 or meta.st_nlink != 1):
                raise MailError("unsafe_outbox_permissions")
        finally:
            os.close(fd)
        return path
    except OSError:
        raise MailError("outbox_unavailable") from None


@contextmanager
def _transaction():
    conn = None
    try:
        conn = sqlite3.connect(_outbox_db(), isolation_level=None, timeout=5)
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""CREATE TABLE IF NOT EXISTS plans(
            id TEXT PRIMARY KEY, created INTEGER NOT NULL, expires INTEGER NOT NULL,
            status TEXT NOT NULL, preview TEXT, message BLOB, digest TEXT NOT NULL)""")
        conn.execute("DELETE FROM plans WHERE expires <= ?", (int(time.time()),))
        yield conn
        conn.commit()
    except sqlite3.Error:
        raise MailError("outbox_unavailable") from None
    finally:
        if conn is not None:
            conn.close()


def _get(conn, plan_id):
    if type(plan_id) is not str or not _ID.fullmatch(plan_id):
        raise MailError("invalid_plan_id")
    row = conn.execute("SELECT created,expires,status,preview,message,digest FROM plans WHERE id = ?", (plan_id,)).fetchone()
    if row is None or not row[0] <= int(time.time()) < row[1]:
        raise MailError("plan_not_found_or_expired")
    if row[2] == "consumed":
        raise MailError("plan_already_consumed")
    preview, message, digest = row[3:]
    if not isinstance(message, bytes) or len(message) > _MAX_WIRE or _digest(preview, message) != digest:
        raise MailError("outbox_plan_mismatch")
    return row[2], json.loads(preview), message, digest


def _digest(preview, message):
    # The approved data binds both SMTP envelope/preview and exact MIME bytes.
    return hashlib.sha256(preview.encode("utf-8") + b"\0" + message).hexdigest()


def prepare_send(to: list[str], subject: str, body: str, cc: list[str] | None = None,
                 bcc: list[str] | None = None, attachment_ids: list[str] | None = None) -> dict:
    """Prepare but never send; bound the exact MIME message to a local approval."""
    _require_manage()
    src, _ = _config()
    to, cc, bcc = _addresses(to), _addresses(cc), _addresses(bcc)
    people = to + cc + bcc
    if not to or len(people) > 25 or len(set(people)) != len(people):
        raise MailError("invalid_recipients")
    subject = _safe_prompt_text(subject, 512)
    body = _safe_prompt_text(body, _MAX_BODY, multiline=True)
    ids = [] if attachment_ids is None else attachment_ids
    if (type(ids) is not list or len(ids) > 10 or
            not all(type(value) is str and 0 < len(value) <= 128 for value in ids)
            or len(set(ids)) != len(ids)):
        raise MailError("invalid_attachments")
    msg = EmailMessage(policy=policy.SMTP)
    msg["From"], msg["To"], msg["Subject"] = src, ", ".join(to), subject
    if cc:
        msg["Cc"] = ", ".join(cc)
    msg["Date"] = formatdate(usegmt=True)
    msg["Message-ID"] = make_msgid(domain=src.split("@", 1)[1])
    msg.set_content(body, charset="utf-8", cte="quoted-printable")
    files, size = [], 0
    if ids:
        from attachments import read_staged
        for attachment_id in ids:
            filename, content_type, payload = read_staged(attachment_id)
            filename = _safe_prompt_text(filename, 240)
            if not filename or filename in {".", ".."} or any(ch in filename for ch in "/\\"):
                raise MailError("invalid_attachment_name")
            if type(content_type) is not str or not _MIME.fullmatch(content_type):
                raise MailError("invalid_attachment_type")
            maintype, subtype = content_type.split("/")
            if type(payload) is not bytes:
                raise MailError("invalid_attachment")
            # Preserve embedded mail as opaque attachment bytes; do not reinterpret or
            # recursively normalize its headers on the outbound MIME connection.
            if maintype in {"multipart", "message"}:
                maintype, subtype = "application", "octet-stream"
                content_type = "application/octet-stream"
            size += len(payload)
            if size > _MAX_RAW:
                raise MailError("attachments_too_large")
            msg.add_attachment(payload, maintype=maintype, subtype=subtype, filename=filename)
            files.append({"name": filename, "content_type": content_type, "bytes": len(payload),
                          "sha256": hashlib.sha256(payload).hexdigest()})
    wire = msg.as_bytes()
    if len(wire) > _MAX_WIRE:
        raise MailError("message_too_large")
    plan_id, now = secrets.token_hex(16), int(time.time())
    view = {"plan_id": plan_id, "expires_at_unix": now + _TTL,
            "from": src, "to": to, "cc": cc, "bcc": bcc, "subject": subject,
            "body": body, "attachments": files, "wire_bytes": len(wire),
            "message_id": msg["Message-ID"], "message_sha256": hashlib.sha256(wire).hexdigest()}
    preview = json.dumps(view, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    with _transaction() as conn:
        count = conn.execute("SELECT count(*) FROM plans WHERE status != 'consumed'").fetchone()[0]
        if count >= _MAX_PENDING:
            raise MailError("outbox_full")
        conn.execute("INSERT INTO plans VALUES(?,?,?,?,?,?,?)",
                     (plan_id, now, now + _TTL, "pending", preview, wire, _digest(preview, wire)))
    return {"status": "needs_local_approval", **view}


def _inspect(plan_id):
    _require_manage()
    with _transaction() as conn:
        status, preview, _, digest = _get(conn, plan_id)
    return {"status": status, **preview}, digest


def _approve(plan_id, preview_digest):
    _require_manage()
    with _transaction() as conn:
        status, _, _, digest = _get(conn, plan_id)
        if status != "pending" or digest != preview_digest:
            raise MailError("plan_changed_or_already_approved")
        conn.execute("UPDATE plans SET status = 'approved' WHERE id = ?", (plan_id,))


def _cancel(plan_id):
    _require_manage()
    with _transaction() as conn:
        _get(conn, plan_id)
        conn.execute("DELETE FROM plans WHERE id = ?", (plan_id,))


def _submit(sender, password, recipients, wire):
    accepted, refused = [], []
    smtp, data_entered = None, False
    try:
        smtp = smtplib.SMTP_SSL(_HOST, _PORT, timeout=15, context=ssl.create_default_context())
        smtp.set_debuglevel(0)
        smtp.login(sender, password)
        code, _ = smtp.mail(sender)
        if code != 250:
            return {"status": "not_sent", "reason": "sender_refused", "smtp_code": code}
        for address in recipients:
            code, _ = smtp.rcpt(address)
            if code in {250, 251, 252}:
                accepted.append(address)
            else:
                refused.append({"address": address, "smtp_code": code})
        if not accepted:
            return {"status": "not_sent", "reason": "all_recipients_refused", "refused": refused}
        # Never retry automatically. A lost final reply means delivery is unknown.
        data_entered = True
        code, _ = smtp.data(wire)
        if code == 250:
            return {"status": "partially_accepted" if refused else "accepted",
                    "accepted": accepted, "refused": refused}
        if 400 <= code <= 599:
            return {"status": "not_sent", "reason": "message_refused", "smtp_code": code}
        return {"status": "delivery_unknown", "possibly_accepted": accepted,
                "refused": refused, "smtp_code": code}
    except smtplib.SMTPDataError as error:
        if 400 <= error.smtp_code <= 599:
            return {"status": "not_sent", "reason": "message_refused", "smtp_code": error.smtp_code}
        return {"status": "delivery_unknown", "possibly_accepted": accepted, "refused": refused}
    except (OSError, smtplib.SMTPException):
        if data_entered:
            return {"status": "delivery_unknown", "possibly_accepted": accepted, "refused": refused}
        return {"status": "not_sent", "reason": "smtp_connection_or_authentication_failed"}
    finally:
        if smtp is not None:
            try:
                smtp.close()
            except OSError:
                pass


def send_approved(plan_id: str) -> dict:
    """Consume the exact locally approved plan before contacting SMTP."""
    _require_manage()
    sender, password = _config()
    with _transaction() as conn:
        status, view, wire, _ = _get(conn, plan_id)
        if status != "approved":
            raise MailError("plan_not_locally_approved")
        if sender != view["from"]:
            raise MailError("sender_changed")
        # Commit before sending, preserving only a short-lived replay tombstone.
        conn.execute("UPDATE plans SET status = 'consumed', preview = NULL, message = NULL WHERE id = ?", (plan_id,))
    result = _submit(sender, password, view["to"] + view["cc"] + view["bcc"], wire)
    return {"plan_id": plan_id, "message_id": view["message_id"], **result}


def _main(args):
    if len(args) != 2 or args[0] not in {"inspect", "approve", "cancel"}:
        raise MailError("usage: python -m outbox {inspect|approve|cancel} PLAN_ID")
    command, plan_id = args
    if command == "cancel":
        _cancel(plan_id)
        print("cancelled")
        return
    view, digest = _inspect(plan_id)
    print(json.dumps(view, ensure_ascii=False, indent=2))
    if command == "approve":
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise MailError("local_interactive_approval_required")
        if input("To approve exactly this message, enter its plan ID: ").strip() != plan_id:
            raise MailError("approval_cancelled")
        _approve(plan_id, digest)
        print("approved")


if __name__ == "__main__":
    try:
        _main(sys.argv[1:])
    except MailError as error:
        raise SystemExit(str(error)) from None
