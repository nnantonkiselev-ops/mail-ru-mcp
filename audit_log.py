"""Small bounded metadata-only audit log; never log addresses, queries, or bodies."""
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import stat

LEVELS={"status","search","read","folders","attachments_list","attachments_fetch","attachments_chunk",
        "folder_create","move","copy","flags","send_prepare","send"}
PATH=Path(os.environ.get("MAILRU_LOG_DIR",Path(__file__).resolve().parent/".local"))
SIZE=256*1024
COPIES=3

def own(d):
    m=d.lstat()
    if not stat.S_ISDIR(m.st_mode) or m.st_uid!=os.getuid() or m.st_mode&0o077:
        raise OSError("unsafe_log_directory")

def event(action,outcome):
    if action not in LEVELS or outcome not in ("ok","refused","unavailable"):
        return
    try:
        PATH.mkdir(mode=0o700,exist_ok=True)
        own(PATH)
        flags=os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK
        f=os.open(PATH/"audit.lock",os.O_RDWR|flags,0o600)
        try:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            data=json.dumps({"time":datetime.now(timezone.utc).isoformat(),"operation":action,"result":outcome}).encode()+b"\n"
            base=PATH/"audit.jsonl"
            out=os.open(base,os.O_WRONLY|os.O_APPEND|flags,0o600)
            try:
                meta=os.fstat(out)
                if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.getuid() or meta.st_mode&0o077:
                    return
                if meta.st_size+len(data)>SIZE:
                    for idx in range(COPIES,1,-1):
                        old=PATH/f"audit.jsonl.{idx-1}"
                        if old.is_file() and not old.is_symlink():
                            old.replace(PATH/f"audit.jsonl.{idx}")
                    base.replace(PATH/"audit.jsonl.1")
                    newer=os.open(base,os.O_WRONLY|os.O_EXCL|flags,0o600)
                    try:
                        os.write(newer,data)
                    finally:
                        os.close(newer)
                else:
                    os.write(out,data)
            finally:
                os.close(out)
        finally:
            os.close(f)
    except OSError:
        # Logging cannot change the mailbox result or disclose untrusted inputs.
        return
