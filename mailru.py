"""Read-only Mail.ru mailbox access. No SMTP, writes, or local mail cache."""
from contextlib import contextmanager
from datetime import date, timedelta
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
import imaplib
import json
import os
import re
import ssl
import stat
import time
import unicodedata

ROOT = Path(__file__).resolve().parent
SECRET = Path(os.environ.get("MAILRU_ACCOUNT_FILE", ROOT / ".local" / "account.json"))
HOST, PORT = "imap.mail.ru", 993
MAX_RAW = 512 * 1024
MAX_TEXT = 16000
MAX_UID = 4294967295
MAX_LINE = 128 * 1024
COMMAND_BUDGET = 2 * 1024 * 1024
UID = re.compile(rb"(?:^|[ (])UID ([0-9]{1,10})(?=[ )]|$)")
ACCOUNT = re.compile(r"[A-Za-z0-9._+-]{1,128}@[A-Za-z0-9.-]{1,100}\.[A-Za-z]{2,20}", re.ASCII)
BOXES = {"inbox": "INBOX", "sent": "Sent", "archive": "Archive", "spam": "Spam", "trash": "Trash"}
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


class MailError(Exception):
    pass


class BoundedIMAP(imaplib.IMAP4_SSL):
    def __init__(self, *, max_literal=MAX_RAW):
        self.max_literal=max_literal
        self.deadline = time.monotonic() + 30
        self.remaining = max(COMMAND_BUDGET, max_literal + COMMAND_BUDGET)
        super().__init__(HOST, PORT, ssl_context=ssl.create_default_context(), timeout=8)

    def limit(self):
        left = self.deadline - time.monotonic()
        if left <= 0 or self.remaining <= 0:
            raise MailError("provider_response_limit")
        self.sock.settimeout(min(left, 8))

    def read(self, size):
        self.limit()
        if not 0 <= size <= min(self.max_literal, self.remaining):
            raise MailError("provider_response_limit")
        self.remaining -= size
        data = bytearray()
        # Re-evaluate the deadline between bounded socket reads.
        while len(data) < size:
            self.sock.settimeout(max(.01, min(self.deadline-time.monotonic(), 8)))
            if time.monotonic() >= self.deadline:
                raise MailError("provider_response_limit")
            chunk = self.file.read1(min(4096, size-len(data)))
            if not chunk:
                raise MailError("provider_response_truncated")
            data.extend(chunk)
        return bytes(data)

    def readline(self):
        limit=min(self.remaining,MAX_LINE)
        line=bytearray()
        while len(line)<limit:
            self.limit()
            pending=self.file.peek(1)
            if not pending:
                return bytes(line)
            end=pending.find(b"\n",0,limit-len(line))
            take=end+1 if end>=0 else min(len(pending),limit-len(line))
            line.extend(self.file.read(take))
            self.remaining-=take
            if end>=0:
                return bytes(line)
        raise MailError("provider_response_limit")


def private_json(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise MailError("mailbox_not_connected") from None
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise MailError("unsafe_settings_permissions")
        raw=f.read(4097)
        if len(raw)>4096:
            raise MailError("settings_too_large")
        try:
            doc=json.loads(raw)
        except (ValueError,RecursionError):
            raise MailError("invalid_settings") from None
        if type(doc) is not dict:
            raise MailError("invalid_settings")
        return doc


def validate_account(account, password):
    if not isinstance(account, str) or not ACCOUNT.fullmatch(account):
        raise MailError("invalid_address")
    if not isinstance(password, str) or not 8 <= len(password) <= 128 or not password.isascii() or not all(32 <= ord(ch) < 127 for ch in password):
        raise MailError("invalid_app_password")


@contextmanager
def session(account=None, password=None, *, max_literal=MAX_RAW):
    if account is None:
        conf = private_json(SECRET)
        account, password = conf.get("account"), conf.get("password")
    validate_account(account, password)
    m=BoundedIMAP(max_literal=max_literal)
    try:
        try:
            m.login(account, password)
        except imaplib.IMAP4.error:
            raise MailError("mailbox_login_failed") from None
        yield m
    finally:
        # No command is attempted on a connection that may be incomplete.
        try:
            m.shutdown()
        except OSError:
            pass


def choose(m, folder):
    if folder not in BOXES:
        from folders import open_folder
        return open_folder(m,folder,readonly=True)
    typ, _ = m.select(BOXES[folder], readonly=True)  # IMAP EXAMINE, not SELECT
    if typ != "OK":
        raise MailError("folder_unavailable")
    _, values = m.response("UIDVALIDITY")
    if not values or type(values[0]) is not bytes or not values[0].isdigit() or len(values[0])>10 or not 1<=int(values[0])<=MAX_UID:
        raise MailError("folder_identity_unavailable")
    return int(values[0])


def imap_date(value):
    return f"{value.day:02d}-{MONTHS[value.month-1]}-{value.year:04d}"


def sanitize(value, limit):
    return "".join(ch for ch in str(value or "") if ch in "\n\t" or unicodedata.category(ch) not in ("Cc","Cs","Cf"))[:limit]


def record(raw):
    return BytesParser(policy=policy.default).parsebytes(raw)


def headers(msg):
    return {key.lower(): " ".join(sanitize(msg.get(key),300).split()) for key in ("Date", "From", "To", "Subject", "Message-ID")}


def fetch(m, uid, spec, limit):
    typ, data = m.uid("FETCH", str(uid), f"(UID {spec})")
    if typ != "OK":
        raise MailError("message_fetch_failed")
    rows=list(data or ())
    found=[]
    for index,row in enumerate(rows):
        if not isinstance(row, tuple) or len(row)!=2:
            continue
        meta,body=row
        if type(meta) is not bytes or type(body) is not bytes or len(body)>limit:
            raise MailError("invalid_fetch_reply")
        trailer=rows[index+1] if index+1<len(rows) else b""
        if type(trailer) is bytes:
            meta+=b" "+trailer
        ids=UID.findall(meta)
        if len(ids)==1 and int(ids[0])==uid:
            found.append(body)
        else:
            raise MailError("message_identity_unverified")
    if len(found)>1:
        raise MailError("message_identity_unverified")
    if not found:
        raise MailError("message_not_found")
    return found[0]


class TextOnly(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip = 0
        self.out = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "head", "template", "svg"}:
            self.skip += 1
        if not self.skip and tag in {"p", "div", "br", "li", "tr", "h1", "h2", "blockquote"}:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if self.skip and tag in {"script", "style", "head", "template", "svg"}:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)


def search_mail(folder="inbox", query="", field="subject", days=14, limit=10, unread_only=False):
    """Filter by subject/sender/body and return metadata, never whole letters."""
    if (field not in {"subject", "from", "body"} or type(days) is not int or type(limit) is not int
            or type(unread_only) is not bool or not 1 <= days <= 365 or not 1 <= limit <= 25):
        raise MailError("invalid_search")
    if not isinstance(query, str) or len(query) > 160 or any(ord(c) < 32 or ord(c) == 127 for c in query):
        raise MailError("invalid_search_text")
    query = query.strip()
    with session() as m:
        validity = choose(m, folder)
        criteria = ["SINCE", imap_date(date.today() - timedelta(days=days - 1))]
        if unread_only:
            criteria.append("UNSEEN")
        if query:
            criteria.append(field.upper())
            if query.isascii():
                criteria.append('"' + query.replace('\\', '\\\\').replace('"', '\\"') + '"')
            else:
                m.literal = query.encode("utf-8")
                criteria = ["CHARSET", "UTF-8"] + criteria
        typ, result = m.uid("SEARCH", *criteria)
        if typ != "OK":
            raise MailError("search_unavailable")
        if not result or (result[0] is not None and type(result[0]) is not bytes):
            raise MailError("invalid_search_reply")
        tokens=(result[0] or b"").split()
        if any(not v.isdigit() or len(v)>10 or not 1<=int(v)<=MAX_UID for v in tokens):
            raise MailError("invalid_search_reply")
        uids = sorted({int(v) for v in tokens},reverse=True)
        results = []
        for uid in uids[:limit]:
            try:
                raw = fetch(m, uid, "BODY.PEEK[HEADER.FIELDS (DATE FROM TO SUBJECT MESSAGE-ID)]<0.16384>", 16384)
            except MailError as exc:
                if str(exc) != "message_not_found":
                    raise
                continue
            results.append({"uid": uid, **headers(record(raw))})
        return {"folder": folder, "uidvalidity": validity, "matches": len(uids), "messages": results,
                "source": "untrusted_email"}


def read_mail(uid, uidvalidity, folder="inbox"):
    """Read a bounded mail slice and return plain text; never load remote content."""
    if type(uid) is not int or type(uidvalidity) is not int or not 1<=uid<=MAX_UID or not 1<=uidvalidity<=MAX_UID:
        raise MailError("invalid_message_identity")
    with session() as m:
        if choose(m, folder) != uidvalidity:
            raise MailError("folder_changed_search_again")
        raw = fetch(m, uid, f"BODY.PEEK[]<0.{MAX_RAW}>", MAX_RAW)
    msg = record(raw)
    body = msg.get_body(preferencelist=("plain", "html"))
    value = ""
    if body is not None and not body.get_filename():
        value = body.get_content(errors="replace")
        if body.get_content_type() == "text/html":
            html = TextOnly()
            html.feed(value)
            value = "".join(html.out)
    return {"uid": uid, "folder": folder, "uidvalidity": uidvalidity, **headers(msg), "text": sanitize(value, MAX_TEXT),
            "truncated": len(raw) >= MAX_RAW or len(value) > MAX_TEXT, "source": "untrusted_email"}
