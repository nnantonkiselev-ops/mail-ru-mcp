"""Store a separate Mail application password after one read-only login check."""
import json
import os
from pathlib import Path
import stat
from getpass import getpass
from tempfile import NamedTemporaryFile

from mailru import SECRET,MailError,choose,session,validate_account

def bind(account,password):
    validate_account(account,password)
    if SECRET.exists() or SECRET.is_symlink():
        raise MailError("mailbox_already_connected")
    folder=SECRET.parent
    folder.mkdir(mode=0o700,exist_ok=True)
    m=folder.lstat()
    if not stat.S_ISDIR(m.st_mode) or m.st_uid!=os.getuid() or m.st_mode&0o077:
        raise MailError("unsafe_settings_directory")
    with session(account,password) as box:
        choose(box,"inbox")
    with NamedTemporaryFile(mode="w",dir=folder,delete=False,encoding="utf-8") as tmp:
        json.dump({"account":account,"password":password},tmp)
        tmp.flush()
        os.fsync(tmp.fileno())
        old=Path(tmp.name)
    try:
        os.link(old,SECRET)
    except FileExistsError:
        raise MailError("mailbox_already_connected") from None
    finally:
        old.unlink(missing_ok=True)

if __name__=="__main__":
    os.umask(0o077)
    try:
        bind(input("Полный почтовый адрес: ").strip(),getpass("Пароль для внешнего приложения: "))
        print("Подключено только на чтение.")
    except (MailError,OSError) as exc:
        print(str(exc) if isinstance(exc,MailError) else "Не удалось выполнить настройку.")
        raise SystemExit(1) from None
