"""IMAP folder inventory and explicitly requested single-message operations.

Only UID-based writes. MOVE requires the native extension: there is no
COPY/DELETE/EXPUNGE fallback, no CLOSE, and no mailbox deletion.
"""
import base64
import binascii
import imaplib
import re
import unicodedata

from mailru import BOXES, MAX_UID, UID, MailError, session

MAX_FOLDERS = 200
MAX_WIRE_NAME = 384
ID = re.compile(r"imap:([A-Za-z0-9_-]{1,512})\Z")
BASE64 = re.compile(rb"[A-Za-z0-9+,]+\Z")
NUMBER = re.compile(rb"[0-9]{1,10}\Z")
QSTRING = rb'"(?:[^"\\\r\n]|\\["\\])*"'
LIST_PREFIX = re.compile(rb"^\(([^()\r\n]*)\) ("+QSTRING+rb"|NIL) ", re.I)
UID_FLAGS = (
    re.compile(rb"[0-9]+ +\(UID +([0-9]{1,10}) +FLAGS +\(([^()\r\n]*)\)\)", re.I),
    re.compile(rb"[0-9]+ +\(FLAGS +\(([^()\r\n]*)\) +UID +([0-9]{1,10})\)", re.I),
)
ATOM = re.compile(rb"[^ \t\r\n(){%*\"\\]+\Z")
COPYUID = re.compile(rb"([0-9]{1,10}) ([0-9]{1,10}) ([0-9]{1,10})\Z")


def _number(raw):
    if type(raw) is not bytes or not NUMBER.fullmatch(raw) or not 1 <= int(raw) <= MAX_UID:
        raise MailError("invalid_uid")
    return int(raw)


def _identity(uid, validity):
    if (type(uid) is not int or type(validity) is not int or
            not 1 <= uid <= MAX_UID or not 1 <= validity <= MAX_UID):
        raise MailError("invalid_message_identity")


def _name_ok(value):
    return (type(value) is str and 0 < len(value) <= MAX_WIRE_NAME and
            not any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in value) and
            value == value.strip())


def encode_name(name):
    """RFC 3501 modified UTF-7, with canonical ASCII and ampersand handling."""
    if not _name_ok(name):
        raise MailError("invalid_folder_name")
    result = bytearray()
    nonascii = []

    def flush():
        if nonascii:
            raw = "".join(nonascii).encode("utf-16-be")
            result.extend(b"&"+base64.b64encode(raw).rstrip(b"=").replace(b"/", b",")+b"-")
            nonascii.clear()

    for char in name:
        if 32 <= ord(char) <= 126:
            flush()
            result.extend(b"&-" if char == "&" else char.encode("ascii"))
        else:
            nonascii.append(char)
    flush()
    if len(result) > MAX_WIRE_NAME:
        raise MailError("invalid_folder_name")
    return bytes(result)


def decode_name(raw):
    if (type(raw) is not bytes or not 0 < len(raw) <= MAX_WIRE_NAME or
            any(not 32 <= c <= 126 for c in raw)):
        raise MailError("invalid_folder_name")
    pos, out = 0, []
    while pos < len(raw):
        start = raw.find(b"&", pos)
        if start < 0:
            out.append(raw[pos:].decode("ascii"))
            break
        out.append(raw[pos:start].decode("ascii"))
        stop = raw.find(b"-", start+1)
        if stop < 0:
            raise MailError("invalid_folder_name")
        part = raw[start+1:stop]
        if not part:
            out.append("&")
        else:
            if not BASE64.fullmatch(part):
                raise MailError("invalid_folder_name")
            try:
                pad = b"="*((-len(part)) % 4)
                out.append(base64.b64decode(part.replace(b",", b"/")+pad, validate=True).decode("utf-16-be"))
            except (binascii.Error, UnicodeError):
                raise MailError("invalid_folder_name") from None
        pos = stop+1
    name = "".join(out)
    if encode_name(name) != raw:
        raise MailError("invalid_folder_name")
    return name


def _identifier(wire):
    if wire.upper() == b"INBOX":
        return "inbox"
    for alias, name in BOXES.items():
        if wire == name.encode("ascii"):
            return alias
    return "imap:"+base64.urlsafe_b64encode(wire).rstrip(b"=").decode("ascii")


def _wire(folder):
    if type(folder) is not str:
        raise MailError("unsupported_folder")
    if folder in BOXES:
        return BOXES[folder].encode("ascii")
    match = ID.fullmatch(folder)
    if not match:
        raise MailError("unsupported_folder")
    payload = match[1].encode("ascii")
    try:
        raw = base64.b64decode(payload+b"="*((-len(payload)) % 4), altchars=b"-_", validate=True)
    except binascii.Error:
        raise MailError("unsupported_folder") from None
    decode_name(raw)
    if _identifier(raw) != folder:
        raise MailError("unsupported_folder")
    return raw


def _quoted(wire):
    return b'"'+wire.replace(b"\\", b"\\\\").replace(b'"', b'\\"')+b'"'


def resolve_folder(folder):
    """Return one validated, quoted ASCII IMAP argument for the public folder ID."""
    return _quoted(_wire(folder))


def open_folder(m, folder, *, readonly=True):
    """Select a public folder ID and validate its current UIDVALIDITY."""
    argument = resolve_folder(folder)
    # Preserve the old built-in command form for existing clients/fakes.
    if folder in BOXES:
        argument = BOXES[folder]
    try:
        typ, _ = m.select(argument, readonly=readonly)
    except imaplib.IMAP4.readonly:
        raise MailError("folder_read_only") from None
    if typ != "OK":
        raise MailError("folder_unavailable")
    _, values = m.response("UIDVALIDITY")
    if len(values or []) != 1:
        raise MailError("folder_identity_unavailable")
    try:
        return _number(values[0])
    except MailError:
        raise MailError("folder_identity_unavailable") from None


def _unquote(token):
    if re.fullmatch(QSTRING, token):
        return re.sub(rb'\\(["\\])', rb"\1", token[1:-1])
    if ATOM.fullmatch(token):
        return token
    raise MailError("invalid_folder_listing")


def _entry(row):
    literal = None
    if isinstance(row, tuple) and len(row) == 2:
        row, literal = row
        if type(literal) is not bytes:
            raise MailError("invalid_folder_listing")
    if type(row) is not bytes:
        raise MailError("invalid_folder_listing")
    match = LIST_PREFIX.match(row)
    if not match:
        raise MailError("invalid_folder_listing")
    attrs = [x.lower() for x in match[1].split()]
    delimiter = None if match[2].upper() == b"NIL" else _unquote(match[2]).decode("ascii")
    if delimiter is not None and (len(delimiter) != 1 or not 32 <= ord(delimiter) <= 126):
        raise MailError("invalid_folder_listing")
    token = row[match.end():]
    if literal is not None:
        if not re.fullmatch(rb"\{[0-9]{1,4}\}", token) or int(token[1:-1]) != len(literal):
            raise MailError("invalid_folder_listing")
        wire = literal
    else:
        wire = _unquote(token)
    name = decode_name(wire)
    special = [x[1:].decode("ascii") for x in
               (b"\\archive", b"\\drafts", b"\\flagged", b"\\junk", b"\\sent", b"\\trash", b"\\all")
               if x in attrs]
    return {"id": _identifier(wire), "name": name, "delimiter": delimiter,
            "selectable": not any(x in attrs for x in (b"\\noselect", b"\\nonexistent")),
            "special_use": special}


def _inventory(m, *, limit):
    typ, rows = m.list('""', '"*"')
    if typ != "OK":
        raise MailError("folder_list_unavailable")
    entries, seen, skipped = [], set(), 0
    truncated = False
    for row in rows or ():
        if row in (None, b""):
            continue
        try:
            item = _entry(row)
        except (MailError, UnicodeError):
            skipped += 1
            continue
        if item["id"] in seen:
            skipped += 1
            continue
        if len(entries) >= limit:
            truncated = True
            break
        seen.add(item["id"])
        entries.append(item)
    return entries, skipped, truncated


def _capabilities(m):
    typ, rows = m.capability()
    if typ != "OK":
        raise MailError("capabilities_unavailable")
    return {entry.upper() for row in rows or () if type(row) is bytes for entry in row.split()}


def list_folders():
    with session() as m:
        caps = _capabilities(m)
        folders, skipped, truncated = _inventory(m, limit=MAX_FOLDERS)
    return {"folders": folders, "skipped": skipped, "truncated": truncated,
            "capabilities": {"move": b"MOVE" in caps or b"IMAP4REV2" in caps,
                             "copy_receipt": b"UIDPLUS" in caps or b"IMAP4REV2" in caps},
            "source": "untrusted_email"}


def _current_flags(m, uid):
    typ, rows = m.uid("FETCH", str(uid), "(UID FLAGS)")
    if typ != "OK":
        raise MailError("message_identity_unverified")
    flags = []
    for row in rows or ():
        if type(row) is not bytes:
            if row is not None:
                raise MailError("message_identity_unverified")
            continue
        match = UID_FLAGS[0].fullmatch(row)
        if match:
            reply_uid, raw_flags = match.groups()
        else:
            match = UID_FLAGS[1].fullmatch(row)
            if not match:
                if str(uid).encode() in UID.findall(row):
                    raise MailError("message_identity_unverified")
                continue
            raw_flags, reply_uid = match.groups()
        if _number(reply_uid) == uid:
            flags.append({flag.lower() for flag in raw_flags.split()})
    if len(flags) > 1:
        raise MailError("message_identity_unverified")
    return flags[0] if flags else None


def _select_and_verify(m, folder, uid, uidvalidity, *, readonly):
    if open_folder(m, folder, readonly=readonly) != uidvalidity:
        raise MailError("folder_changed_search_again")
    flags = _current_flags(m, uid)
    if flags is None:
        raise MailError("message_not_found")
    return flags


def _copy_receipt(m, uid, destination):
    _, rows = m.response("COPYUID")
    usable = [x for x in rows or [] if x is not None]
    if len(usable) != 1 or type(usable[0]) is not bytes:
        return None
    match = COPYUID.fullmatch(usable[0])
    if not match:
        return None
    try:
        validity, source, dest = map(_number, match.groups())
    except MailError:
        return None
    if source != uid:
        return None
    return {"folder": destination, "uidvalidity": validity, "uid": dest}


def _transfer(uid, uidvalidity, source, destination, *, move):
    _identity(uid, uidvalidity)
    left, right = _wire(source), _wire(destination)
    if left == right or left.upper() == right.upper() == b"INBOX":
        raise MailError("same_mail_folder")
    with session() as m:
        if move and not (_capabilities(m) & {b"MOVE", b"IMAP4REV2"}):
            raise MailError("native_move_unavailable")
        actual, _, _ = _inventory(m, limit=MAX_FOLDERS)
        if not any(x["id"] == destination and x["selectable"] for x in actual):
            raise MailError("destination_folder_unavailable")
        _select_and_verify(m, source, uid, uidvalidity, readonly=not move)
        # No pre-existing unsolicited response code can count as this receipt.
        m.response("COPYUID")
        try:
            typ, _ = m.uid("MOVE" if move else "COPY", str(uid), _quoted(right))
            receipt = _copy_receipt(m, uid, destination) if typ == "OK" else None
        except (OSError, imaplib.IMAP4.error, MailError):
            return {"status": "outcome_unknown", "retry": False}
        if typ != "OK":
            return {"status": "outcome_unknown", "retry": False}
        return {"status": "confirmed" if receipt else "accepted_unverified",
                "retry": False, "destination": destination, "receipt": receipt}


def move_mail(uid, uidvalidity, source, destination):
    return _transfer(uid, uidvalidity, source, destination, move=True)


def copy_mail(uid, uidvalidity, source, destination):
    return _transfer(uid, uidvalidity, source, destination, move=False)


def set_flags(uid, uidvalidity, folder, seen=None, starred=None):
    _identity(uid, uidvalidity)
    if (seen is None and starred is None) or any(x is not None and type(x) is not bool for x in (seen, starred)):
        raise MailError("invalid_flag_change")
    desired = [(b"\\seen", r"\Seen", seen), (b"\\flagged", r"\Flagged", starred)]
    with session() as m:
        before = _select_and_verify(m, folder, uid, uidvalidity, readonly=False)
        old = lambda flags: {"seen": b"\\seen" in flags, "starred": b"\\flagged" in flags}
        plan = [(wire, desired) for norm, wire, desired in desired if desired is not None and desired != (norm in before)]
        if not plan:
            return {"status": "unchanged", **old(before)}
        try:
            for add in (True, False):
                targets = [wire for wire, value in plan if value is add]
                if targets:
                    typ, _ = m.uid("STORE", str(uid), "+FLAGS.SILENT" if add else "-FLAGS.SILENT",
                                   "("+(" ".join(targets))+")")
                    if typ != "OK":
                        return {"status": "outcome_unknown", "retry": False}
            after = _current_flags(m, uid)
        except (OSError, imaplib.IMAP4.error, MailError):
            return {"status": "outcome_unknown", "retry": False}
        if after is None:
            return {"status": "outcome_unknown", "retry": False}
        confirmed = all(value is None or value == (norm in after) for norm, _, value in desired)
        return {"status": "confirmed" if confirmed else "outcome_unknown",
                "retry": False, **old(after)}


def create_folder(folder):
    wire = encode_name(folder)
    if wire.upper() == b"INBOX":
        raise MailError("reserved_folder_name")
    with session() as m:
        try:
            typ, _ = m.create(_quoted(wire))
        except (OSError, imaplib.IMAP4.error, MailError):
            return {"status": "outcome_unknown", "retry": False}
        if typ != "OK":
            return {"status": "outcome_unknown", "retry": False}
    return {"status": "created", "folder": _identifier(wire)}
