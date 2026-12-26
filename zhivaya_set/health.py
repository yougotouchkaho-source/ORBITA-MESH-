from __future__ import annotations
import os, shutil, sqlite3, time
from pathlib import Path
from typing import Any

def _sqlite_check(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {"status":"missing","detail":"Файл базы данных отсутствует"}
    try:
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=3) as db:
            row=db.execute("PRAGMA quick_check").fetchone()
        ok=bool(row and row[0]=="ok")
        return {"status":"ok" if ok else "error","detail":"SQLite quick_check: ok" if ok else str(row[0] if row else "no result")}
    except (sqlite3.Error,OSError) as exc:
        return {"status":"error","detail":type(exc).__name__}

def inspect_health(app: Any, stale_after_hours: int=24) -> dict[str, Any]:
    """Read-only diagnostics for the local demo; does not mutate business data."""
    root=Path(app.root); key=root/"bunker.key"; checks=[]
    key_ok=key.is_file() and key.stat().st_size==32
    checks.append({"name":"Ключ шифрования","status":"ok" if key_ok else "error","detail":"Ключ AES-256 найден" if key_ok else "Ключ отсутствует или имеет неверный размер"})
    if os.name!="nt" and key.exists():
        mode=key.stat().st_mode & 0o777
        checks.append({"name":"Права ключа","status":"ok" if mode & 0o077==0 else "warning","detail":"Доступ ограничен владельцем" if mode & 0o077==0 else "Права допускают доступ группы или других пользователей"})
    checks.append({"name":"База бизнес-операций",**_sqlite_check(root/"operations.sqlite3")})
    checks.append({"name":"Каталог зашифрованного хранилища",**_sqlite_check(Path(app.vault.db_path))})
    try:
        writable = os.access(app.workspace, os.W_OK)
        checks.append({"name":"Рабочая папка","status":"ok" if writable else "warning",
                       "detail":"По системным правам запись разрешена" if writable else "По системным правам запись не разрешена"})
    except OSError as exc:
        checks.append({"name":"Рабочая папка","status":"warning","detail":type(exc).__name__})
    usage=shutil.disk_usage(root)
    checks.append({"name":"Свободное место","status":"ok" if usage.free>=512*1024*1024 else "warning","detail":f"{usage.free//(1024*1024)} МБ свободно"})
    snaps=app.vault.list_snapshots(1); age=None
    if not snaps:
        checks.append({"name":"Свежесть резервной копии","status":"warning","detail":"Контрольные точки ещё не созданы"})
    else:
        age=max(0,int(time.time())-snaps[0].created_at)
        checks.append({"name":"Свежесть резервной копии","status":"ok" if age<=stale_after_hours*3600 else "warning","detail":f"Последняя точка: {age//3600} ч. назад"})
    errors=sum(x["status"]=="error" for x in checks); warnings=sum(x["status"]=="warning" for x in checks)
    return {"status":"critical" if errors else ("attention" if warnings else "healthy"),"checked_at":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),"summary":{"checks":len(checks),"errors":errors,"warnings":warnings},"latest_snapshot_age_seconds":age,"checks":checks,"scope":"LOCAL_DEMO_ONLY"}
