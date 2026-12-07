"""Bounded read-only MIME attachment extraction plus owner-local staging."""
from contextlib import contextmanager, closing
from email import policy
from email.parser import BytesParser
import argparse
import base64
import hashlib
import json
import mimetypes
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time

from mailru import MailError, MAX_UID, ROOT, UID, choose, fetch, sanitize, session

MAX_RAW=20*1024*1024
MAX_ATTACHMENT=10*1024*1024
MAX_TOTAL=40*1024*1024
MAX_ITEMS=24
TTL=3600
CHUNK=32768
PARTS=100
STATE=Path(os.environ.get("MAILRU_STATE_DIR",ROOT/".local"))
ID=re.compile(r"[0-9a-f]{32}",re.ASCII)
SHA=re.compile(r"[0-9a-f]{64}",re.ASCII)
MEDIA=re.compile(r"[a-z0-9!#$&^_.+-]{1,60}/[a-z0-9!#$&^_.+-]{1,60}",re.ASCII)
SIZE=re.compile(rb"(?:^|[ (])RFC822\.SIZE ([0-9]{1,12})(?=[ )]|$)")

def filename(value):
    clean=sanitize(value,240).replace("\\","/").rsplit("/",1)[-1]
    clean="".join(" " if c in "\r\n\t" else c for c in clean).strip().strip(". ")
    return clean[:120] or "attachment.bin"

def content_type(value):
    return value if type(value) is str and MEDIA.fullmatch(value) else "application/octet-stream"

def identity(uid,uidvalidity,folder):
    if (type(uid) is not int or type(uidvalidity) is not int or
            not 1<=uid<=MAX_UID or not 1<=uidvalidity<=MAX_UID or type(folder) is not str):
        raise MailError("invalid_message_identity")

def full_message(uid,uidvalidity,folder):
    identity(uid,uidvalidity,folder)
    with session(max_literal=MAX_RAW) as m:
        if choose(m,folder)!=uidvalidity:
            raise MailError("folder_changed_search_again")
        kind,rows=m.uid("FETCH",str(uid),"(UID RFC822.SIZE)")
        found=[]
        if kind=="OK":
            for row in rows or ():
                if type(row) is bytes:
                    ids=UID.findall(row)
                    sizes=SIZE.findall(row)
                    if len(ids)==len(sizes)==1 and int(ids[0])==uid:
                        found.append(int(sizes[0]))
        if len(found)!=1:
            raise MailError("message_size_unverified")
        if not 1<=found[0]<=MAX_RAW:
            raise MailError("message_too_large_for_attachment_extraction")
        # RFC822.SIZE is a preflight only. Some providers report the size
        # of a different serialized representation than BODY[]. Request one
        # complete literal and let BoundedIMAP reject an oversized literal
        # before it is read instead of relying on the reported byte count.
        raw=fetch(m,uid,"BODY.PEEK[]",MAX_RAW)
        if not raw:
            raise MailError("incomplete_message")
    return raw

def parts_from(raw):
    try:
        msg=BytesParser(policy=policy.default).parsebytes(raw)
        out=[]
        pending=[msg]
        i=0
        while pending:
            part=pending.pop()
            i+=1
            if i>PARTS:
                raise MailError("too_many_mime_parts")
            name=part.get_filename()
            if part.get_content_disposition()!="attachment" and not name:
                if part.is_multipart():
                    pending.extend(reversed(part.get_payload()))
                continue
            kind=content_type(part.get_content_type())
            if part.is_multipart():
                # Return attached mail (message/rfc822) only as bytes, not its descendants.
                if kind!="message/rfc822":
                    continue
                payload=part.get_payload()
                data=payload[0].as_bytes(policy=policy.SMTP) if isinstance(payload,list) and len(payload)==1 else None
            else:
                data=part.get_payload(decode=True)
            if type(data) is not bytes:
                continue
            if len(data)>MAX_ATTACHMENT:
                out.append(({"part":i,"filename":filename(name),"content_type":kind,
                             "size":len(data),"downloadable":False},None))
            else:
                out.append(({"part":i,"filename":filename(name),"content_type":kind,"size":len(data),
                             "downloadable":True,"sha256":hashlib.sha256(data).hexdigest()},data))
        return out
    except MailError:
        raise
    except (ValueError,TypeError,UnicodeError,RecursionError):
        raise MailError("unsupported_mime") from None

@contextmanager
def vault():
    if not STATE.is_absolute():
        raise MailError("absolute_state_path_required")
    STATE.mkdir(mode=0o700,exist_ok=True)
    s=STATE.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077:
        raise MailError("unsafe_state_directory")
    path=STATE/"attachments.sqlite"
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        m=os.fstat(fd)
        if not stat.S_ISREG(m.st_mode) or m.st_uid!=os.getuid() or m.st_mode&0o077:
            raise MailError("unsafe_storage")
    finally:
        os.close(fd)
    with closing(sqlite3.connect(path,timeout=2)) as db:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA secure_delete=ON")
        db.execute("PRAGMA max_page_count=12288")
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS staged (id TEXT PRIMARY KEY, created REAL NOT NULL, expires REAL NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, digest TEXT NOT NULL, payload BLOB NOT NULL)")
        yield db

def stage(name,kind,data):
    if type(data) is not bytes or len(data)>MAX_ATTACHMENT:
        raise MailError("attachment_too_large")
    pid=secrets.token_hex(16)
    now=time.time()
    name,kind=filename(name),content_type(kind)
    digest=hashlib.sha256(data).hexdigest()
    with vault() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM staged WHERE expires<=? OR created>?",(now,now))
        count,total=db.execute("SELECT COUNT(*),COALESCE(SUM(length(payload)),0) FROM staged").fetchone()
        if count>=MAX_ITEMS or total+len(data)>MAX_TOTAL:
            db.rollback()
            raise MailError("attachment_storage_limit")
        db.execute("INSERT INTO staged VALUES(?,?,?,?,?,?,?)",(pid,now,now+TTL,name,kind,digest,data))
        db.commit()
    return {"attachment_id":pid,"filename":name,"content_type":kind,"size":len(data),
            "sha256":digest,"expires_in_s":TTL,"source":"untrusted_attachment"}

def read_staged(attachment_id):
    if type(attachment_id) is not str or not ID.fullmatch(attachment_id):
        raise MailError("invalid_attachment_id")
    with vault() as db:
        now=time.time()
        with db:
            db.execute("DELETE FROM staged WHERE expires<=? OR created>?",(now,now))
        result=db.execute("SELECT name,kind,digest,payload FROM staged WHERE id=?",(attachment_id,)).fetchone()
    if result is None:
        raise MailError("attachment_expired_or_missing")
    name,kind,digest,data=result
    if hashlib.sha256(data).hexdigest()!=digest:
        raise MailError("attachment_integrity_failed")
    return name,kind,data

def list_attachments(uid,uidvalidity,folder="inbox"):
    return {"attachments":[m for m,_ in parts_from(full_message(uid,uidvalidity,folder))],
            "uid":uid,"uidvalidity":uidvalidity,"folder":folder,"source":"untrusted_email"}

def fetch_attachment(uid,uidvalidity,part,sha256,folder="inbox"):
    if (type(part) is not int or not 1<=part<=PARTS or
            type(sha256) is not str or not SHA.fullmatch(sha256)):
        raise MailError("invalid_attachment_reference")
    for metadata,data in parts_from(full_message(uid,uidvalidity,folder)):
        if metadata["part"]==part:
            if data is None or metadata.get("sha256")!=sha256:
                raise MailError("attachment_changed_or_too_large")
            return stage(metadata["filename"],metadata["content_type"],data)
    raise MailError("attachment_not_found")

def attachment_chunk(attachment_id,offset=0,length=CHUNK):
    if type(offset) is not int or not 0<=offset<=MAX_ATTACHMENT or type(length) is not int or not 1<=length<=CHUNK:
        raise MailError("invalid_attachment_range")
    name,kind,data=read_staged(attachment_id)
    if offset>len(data):
        raise MailError("invalid_attachment_range")
    chunk=data[offset:offset+length]
    end=offset+len(chunk)
    return {"attachment_id":attachment_id,"filename":name,"content_type":kind,"offset":offset,
            "next_offset":end if end<len(data) else None,"size":len(data),"sha256":hashlib.sha256(data).hexdigest(),
            "data_base64":base64.b64encode(chunk).decode("ascii"),"source":"untrusted_attachment"}

def stage_file(path):
    if not path.is_absolute():
        raise MailError("absolute_path_required")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        m=os.fstat(f.fileno())
        if not stat.S_ISREG(m.st_mode) or m.st_uid!=os.getuid() or m.st_size>MAX_ATTACHMENT:
            raise MailError("unsafe_attachment_file")
        data=f.read(MAX_ATTACHMENT+1)
    return stage(path.name,mimetypes.guess_type(path.name)[0],data)

if __name__=="__main__":
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=["stage"])
    parser.add_argument("file",type=Path)
    args=parser.parse_args()
    try:
        print(json.dumps(stage_file(args.file),ensure_ascii=False))
    except (MailError,OSError,sqlite3.Error) as exc:
        print(str(exc) if isinstance(exc,MailError) else "Attachment staging failed.")
        raise SystemExit(2) from None
