from __future__ import annotations

import json
import os
import shutil
import tempfile
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .vault import Vault, VaultError
from .operations import LocalOperations, OperationsError
from .health import inspect_health
from .runbook import build_continuity_runbook
from .diagnostics import build_diagnostic_bundle

VERSION = "0.7.0"
LOCK = threading.RLock()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class BunkerDemo:
    """Persistent local demo. All destructive actions are confined to demo files."""

    def __init__(self, root: Path):
        self.root = root.expanduser().resolve()
        self.workspace = self.root / "company_workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.vault = Vault.open(self.root / "encrypted_vault", self.root / "bunker.key")
        self.operations = LocalOperations(self.root / "operations.sqlite3")
        self.internet_available = True
        self.incident_active = False
        self.events: list[dict] = []
        self._seed()
        self.log("system", "Локальное демонстрационное ядро запущено", "ok")

    def _seed(self) -> None:
        samples = {
            "Производство/сменное_задание.txt": "ДЕМО-СМЕНА\nЛиния: 1\nЗаказ: DEMO-1042\nПлан: 120 единиц\n",
            "Склад/остатки.txt": "ДЕМО-СКЛАД\nСталь: 840 кг\nКомплектующие: 216 шт.\n",
            "Офис/регламент.txt": "ВНУТРЕННИЙ РЕГЛАМЕНТ\nТолько демонстрационные данные.\n",
            "ИТ/контакты_дежурных.txt": "ДЕЖУРНАЯ СМЕНА\nИТ: demo@example.invalid\nИнженер: внутренний номер 100\n",
        }
        for name, body in samples.items():
            path = self.workspace / name
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body, encoding="utf-8")

    def log(self, category: str, message: str, level: str = "info") -> None:
        self.events.insert(0, {"time": utc_now(), "category": category,
                               "message": message, "level": level})
        self.events = self.events[:80]

    def snapshots(self) -> list[dict]:
        return [{
            "id": item.snapshot_id,
            "created": datetime.fromtimestamp(item.created_at, timezone.utc).isoformat(timespec="seconds"),
            "files": item.file_count, "bytes": item.total_bytes, "label": item.label,
        } for item in self.vault.list_snapshots(100)]

    def state(self) -> dict:
        with LOCK:
            files = [p for p in self.workspace.rglob("*") if p.is_file() and not p.is_symlink()]
            snapshots = self.snapshots()
            operations = self.operations.dashboard()
            return {
                "product": "Цифровой бункер", "version": VERSION, "mode": "LOCAL_DEMO",
                "core": "running", "internet_available": self.internet_available,
                "incident_active": self.incident_active,
                "workspace": {"files": len(files), "bytes": sum(p.stat().st_size for p in files)},
                "snapshot_count": len(snapshots), "snapshots": snapshots[:12], "operations": operations,
                "events": list(self.events),
                "capabilities": {
                    "encrypted_snapshots": "implemented", "restore": "implemented",
                    "offline_mode": "simulated", "ransomware_scenario": "simulated_on_demo_files",
                    "cluster_failover": "not_implemented", "power_backup": "hardware_required",
                    "industrial_control": "not_implemented",
                },
                "notice": "Локальная демоверсия. Не является готовой промышленной системой непрерывности.",
            }

    def create_snapshot(self, label: str = "Ручная контрольная точка") -> dict:
        with LOCK:
            # Back up the live SQLite business ledger through SQLite's backup API
            # before snapshotting the workspace; copying a live WAL database is unsafe.
            self.operations.backup_to(self.workspace / "Система" / "operations.sqlite3")
            item = self.vault.create_snapshot(self.workspace, label[:120])
            check = self.vault.verify_snapshot(item.snapshot_id)
            self.log("backup", "Создан и проверен снимок " + item.snapshot_id[:12], "ok")
            return {"snapshot_id": item.snapshot_id, "verification": check,
                    "message": "Контрольная точка создана; целостность проверена."}

    def toggle_internet(self) -> dict:
        with LOCK:
            self.internet_available = not self.internet_available
            if self.internet_available:
                message = "Внешний интернет восстановлен (симуляция)."
                self.log("network", message, "ok")
            else:
                message = "Внешний интернет отключён (симуляция). Локальное ядро продолжает работать."
                self.log("network", message, "warning")
            return {"message": message}

    def simulate_attack(self) -> dict:
        with LOCK:
            if self.incident_active:
                return {"message": "Учебный инцидент уже активен. Выполните восстановление."}
            self.create_snapshot("До учебного инцидента")
            target = self.workspace / "Производство" / "сменное_задание.txt"
            target.write_text(
                "DEMO INCIDENT: файл изменён учебным сценарием. Это не настоящая атака.\n",
                encoding="utf-8",
            )
            self.incident_active = True
            message = "Учебный инцидент: изменён только тестовый файл. Предварительный снимок сохранён."
            self.log("security", message, "danger")
            return {"message": message}

    def restore_latest(self) -> dict:
        with LOCK, self.operations._lock:
            snapshots = self.snapshots()
            if not snapshots:
                raise VaultError("Нет снимков для восстановления")
            chosen = snapshots[0]
            self.vault.verify_snapshot(chosen["id"])
            staging = Path(tempfile.mkdtemp(prefix=".restore-staging-", dir=self.root))
            backup = self.root / (".workspace-previous-" + uuid.uuid4().hex)
            replacement_db = self.root / (".operations-restore-" + uuid.uuid4().hex)
            old_db = self.root / (".operations-previous-" + uuid.uuid4().hex)
            moved_workspace = swapped_workspace = moved_db = swapped_db = False
            try:
                self.vault.restore(chosen["id"], staging)
                saved_db = staging / "Система" / "operations.sqlite3"
                if not saved_db.is_file():
                    raise VaultError("В снимке отсутствует база бизнес-операций")
                with sqlite3.connect(f"file:{saved_db}?mode=ro", uri=True) as check_db:
                    check = check_db.execute("PRAGMA quick_check").fetchone()
                if not check or check[0] != "ok":
                    raise VaultError("Восстановленная база SQLite не прошла проверку")
                with self.operations._connect() as live_db:
                    live_db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                shutil.copy2(saved_db, replacement_db)
                with sqlite3.connect(f"file:{replacement_db}?mode=ro", uri=True) as check_db:
                    check = check_db.execute("PRAGMA quick_check").fetchone()
                if not check or check[0] != "ok":
                    raise VaultError("Подготовленная база SQLite повреждена")
                os.replace(self.workspace, backup)
                moved_workspace = True
                os.replace(staging, self.workspace)
                swapped_workspace = True
                os.replace(self.root / "operations.sqlite3", old_db)
                moved_db = True
                os.replace(replacement_db, self.root / "operations.sqlite3")
                swapped_db = True
                self.operations = LocalOperations(self.root / "operations.sqlite3")
                shutil.rmtree(backup, ignore_errors=True)
                old_db.unlink(missing_ok=True)
            except Exception:
                if swapped_db:
                    (self.root / "operations.sqlite3").unlink(missing_ok=True)
                if moved_db and old_db.exists():
                    os.replace(old_db, self.root / "operations.sqlite3")
                if swapped_workspace:
                    shutil.rmtree(self.workspace, ignore_errors=True)
                if moved_workspace and backup.exists():
                    os.replace(backup, self.workspace)
                raise
            finally:
                shutil.rmtree(staging, ignore_errors=True)
                replacement_db.unlink(missing_ok=True)
            self.incident_active = False
            self.log("recovery", "Демо восстановлено из проверенного снимка " + chosen["id"][:12], "ok")
            return {"message": "Рабочая папка и база операций заменены проверенным снимком.",
                    "snapshot_id": chosen["id"]}

    def verify_latest(self) -> dict:
        with LOCK:
            snapshots = self.snapshots()
            if not snapshots:
                return {"valid": False, "message": "Снимков пока нет"}
            result = self.vault.verify_snapshot(snapshots[0]["id"])
            self.log("integrity", "Проверена целостность последнего снимка", "ok")
            return result


PAGE = r"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Цифровой бункер</title><style>
:root{color-scheme:dark;--bg:#090f19;--panel:#111d2b;--line:#26394d;--muted:#91a5ba;--text:#edf5fc;--green:#43d6a0;--amber:#f5bd55;--red:#ff6677}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 75% -10%,#19334b 0,transparent 35%),var(--bg);color:var(--text);font:15px/1.5 system-ui,Arial,sans-serif}
main{max-width:1180px;margin:auto;padding:28px 22px 60px}.top{display:flex;justify-content:space-between;align-items:center;gap:20px;margin-bottom:26px}
.brand{display:flex;align-items:center;gap:14px}.mark{width:48px;height:48px;border:1px solid #42627d;border-radius:14px;display:grid;place-items:center;background:#17334a;font-size:25px}
h1{font-size:25px;margin:0}.sub,.hint,.k{color:var(--muted);font-size:12px}.pill{border:1px solid var(--line);border-radius:999px;padding:7px 12px;color:var(--muted);font-size:12px}
.hero{background:linear-gradient(115deg,#142c40,#111e2c 60%,#172b3b);border:1px solid #2b4961;border-radius:20px;padding:25px;margin-bottom:18px}
.hero h2{font-size:24px;margin:0 0 7px}.hero p{color:#b4c6d7;max-width:760px;margin:0}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin:17px 0}.card{background:var(--panel);border:1px solid var(--line);border-radius:15px;padding:17px;min-width:0}
.v{font-size:24px;font-weight:700;margin:5px 0}.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--green);margin-right:7px}.warn{background:var(--amber)}
.layout{display:grid;grid-template-columns:1.2fr .8fr;gap:15px}.section-title{font-size:16px;margin:0 0 13px}.actions{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
button{border:1px solid #35516b;background:#1a3045;color:var(--text);padding:13px 14px;border-radius:11px;font:inherit;cursor:pointer;text-align:left}
button:hover{background:#24435e}button.primary{background:#17664f;border-color:#278d6e}button.danger{background:#512632;border-color:#8c4352}button small{display:block;color:#b1c6d8;font-size:11px;margin-top:3px}
.row{display:flex;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid var(--line)}.status{font-size:12px;color:var(--green)}
.events{max-height:300px;overflow:auto}.event{padding:10px 0;border-bottom:1px solid var(--line);display:flex;gap:10px}.event time{color:var(--muted);font-size:11px;white-space:nowrap}.event p{margin:0;font-size:13px}
.snapshot{font-size:12px;padding:10px 0;border-bottom:1px solid var(--line)}.snapshot b{display:block;color:#dceaf7}
.notice{margin-top:16px;padding:13px 15px;border:1px solid #69552f;background:#302819;border-radius:12px;color:#f4d9a5;font-size:12px}
.footer{margin-top:18px;color:#71869b;font-size:11px;text-align:center}
@media(max-width:850px){.grid{grid-template-columns:repeat(2,1fr)}.layout{grid-template-columns:1fr}}
@media(max-width:520px){main{padding:18px 13px}.top .pill{display:none}.hero{padding:19px}.hero h2{font-size:20px}.actions{grid-template-columns:1fr}.grid{gap:9px}.card{padding:13px}}
</style></head><body><main>
<header class="top"><div class="brand"><div class="mark">⬡</div><div><h1>ЦИФРОВОЙ БУНКЕР</h1><div class="sub">Автономность и устойчивость предприятия</div></div></div><div class="pill">DEVELOPER DEMO · v0.7</div></header>
<section class="hero"><h2>Работа продолжается, даже когда внешняя сеть недоступна.</h2><p>Локальное зашифрованное ядро, контрольные точки данных и демонстрация сценариев сбоя. Панель показывает реальные операции локального хранилища и отдельно помеченные симуляции.</p></section>
<section class="grid">
<div class="card"><div class="k">Локальное ядро</div><div class="v"><span class="dot"></span>Активно</div><div class="hint">Панель и зашифрованное хранилище</div></div>
<div class="card"><div class="k">Внешний интернет</div><div class="v" id="internet">—</div><div class="hint" id="mode">Локальный режим демо</div></div>
<div class="card"><div class="k">Файлы рабочей папки</div><div class="v" id="files">—</div><div class="hint" id="size">—</div></div>
<div class="card"><div class="k">Контрольные точки</div><div class="v" id="snapshots">—</div><div class="hint">Зашифрованные снимки</div></div></section>
<section class="layout"><div class="card"><h3 class="section-title">Центр управления</h3><div class="actions">
<button class="primary" onclick="act('snapshot')">＋ Создать контрольную точку<small>Снимок и проверка целостности</small></button>
<button onclick="act('internet')">⇄ Отключить / вернуть интернет<small>Симуляция режима offline</small></button>
<button class="danger" onclick="act('attack')">⚠ Учебная кибератака<small>Изменит только демонстрационный файл</small></button>
<button class="primary" onclick="act('restore')">↶ Восстановить данные<small>Из проверенного снимка</small></button>
<button onclick="act('verify')">✓ Проверить целостность<small>Последняя контрольная точка</small></button>
<button onclick="refresh()">⟳ Обновить состояние<small>Состояние локального ядра</small></button>
</div><div class="notice" id="notice">Демо-режим: все операции ограничены папкой company_workspace.</div></div>
<div class="card"><h3 class="section-title">Состояние компонентов</h3>
<div class="row"><span>Локальное ядро</span><span class="status">АКТИВНО</span></div>
<div class="row"><span>Шифрованное хранилище</span><span class="status">АКТИВНО</span></div>
<div class="row"><span>Снимки и восстановление</span><span class="status">АКТИВНО</span></div>
<div class="row"><span>Автономный режим</span><span class="status">СИМУЛЯЦИЯ</span></div>
<div class="row"><span>Отказоустойчивый кластер</span><span class="status" style="color:var(--amber)">НЕ РЕАЛИЗОВАН</span></div>
<div class="row"><span>Резервное питание</span><span class="status" style="color:var(--amber)">НУЖНО ОБОРУДОВАНИЕ</span></div>
<div class="row"><span>Промышленное управление</span><span class="status" style="color:var(--amber)">НЕ РЕАЛИЗОВАНО</span></div>
</div></section>
<section class="card" style="margin-top:15px"><h3 class="section-title">Локальная операционная система предприятия · демонстрационные данные</h3>
<div class="layout"><div><div class="k">ПРОИЗВОДСТВЕННЫЕ ЗАДАНИЯ</div><div id="orders"></div></div>
<div><div class="k">СКЛАДСКИЕ ОСТАТКИ · локальная SQLite-база</div><div id="stock"></div></div></div>
<div style="margin-top:15px"><div class="k">ЗАДАЧИ СОТРУДНИКОВ</div><div id="tasks"></div></div>
<div class="actions" style="margin-top:14px">
<div><input id="taskTitle" placeholder="Новая задача" style="width:100%;padding:11px;border-radius:9px;background:#0d1723;color:#edf5fc;border:1px solid #35516b;margin-bottom:7px"><input id="taskOwner" placeholder="Исполнитель / отдел" style="width:100%;padding:11px;border-radius:9px;background:#0d1723;color:#edf5fc;border:1px solid #35516b;margin-bottom:7px"><button class="primary" onclick="createTask()">＋ Создать задачу</button></div>
<div class="hint">Операции сохраняются в локальной базе данных на этом компьютере. Интернет для этих демонстрационных действий не нужен.</div>
</div></section>
<section class="layout" style="margin-top:15px"><div class="card"><h3 class="section-title">Журнал событий</h3><div class="events" id="events">Загрузка…</div></div>
<div class="card"><h3 class="section-title">История контрольных точек</h3><div id="history">Загрузка…</div></div></section>
<div class="footer">ЦИФРОВОЙ БУНКЕР · ЛОКАЛЬНАЯ ДЕМОНСТРАЦИЯ · НЕ ПРЕДНАЗНАЧЕНО ДЛЯ ПРОИЗВОДСТВЕННОГО ИСПОЛЬЗОВАНИЯ</div>
</main><script>
const el=id=>document.getElementById(id);
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function refresh(){try{const s=await(await fetch('/api/state')).json();
el('internet').innerHTML=s.internet_available?'<span class="dot"></span>Доступен':'<span class="dot warn"></span>Отключён';
el('mode').textContent=s.internet_available?'Обычный режим демо':'Автономный режим (симуляция)';
el('files').textContent=s.workspace.files;el('size').textContent=(s.workspace.bytes/1024).toFixed(1)+' КБ данных';
el('snapshots').textContent=s.snapshot_count;
el('orders').innerHTML=s.operations.work_orders.map(o=>'<div class="row"><span><b>'+esc(o.code)+'</b><br><span class="hint">'+esc(o.title)+' · '+esc(o.line)+' · '+o.completed_units+'/'+o.planned_units+'</span></span><span><span class="status">'+esc(o.status)+'</span><br><button style="padding:5px 8px" onclick="advanceOrder(\''+esc(o.id)+'\',1)">+1 шт.</button></span></div>').join('');
el('tasks').innerHTML=s.operations.tasks.map(t=>'<div class="row"><span>'+esc(t.title)+'<br><span class="hint">'+esc(t.owner)+' · '+esc(t.priority)+'</span></span><button style="padding:7px 10px" onclick="taskStatus(\''+esc(t.id)+'\',\''+(t.status==='done'?'open':'done')+'\')">'+(t.status==='done'?'Вернуть':'Выполнено')+'</button></div>').join('');
el('stock').innerHTML=s.operations.stock.map(x=>'<div class="row"><span>'+esc(x.title)+'<br><span class="hint">'+esc(x.sku)+'</span></span><span><b>'+x.quantity+' '+esc(x.unit)+'</b><br><button style="padding:4px 8px" onclick="adjustStock(\''+esc(x.sku)+'\',-1)">−1</button> <button style="padding:4px 8px" onclick="adjustStock(\''+esc(x.sku)+'\',1)">+1</button></span></div>').join('');
el('events').innerHTML=s.events.map(e=>'<div class="event"><time>'+esc(e.time.slice(11,19))+'</time><div><div class="k">'+esc(e.category)+'</div><p>'+esc(e.message)+'</p></div></div>').join('')||'Событий пока нет';
el('history').innerHTML=s.snapshots.map(x=>'<div class="snapshot"><b>'+esc(x.label||'Контрольная точка')+'</b>'+esc(x.created)+'<div class="hint">'+x.files+' файлов · '+(x.bytes/1024).toFixed(1)+' КБ · '+esc(x.id.slice(0,12))+'</div></div>').join('')||'Снимков пока нет';
el('notice').textContent=s.notice;
}catch(e){el('notice').textContent='Ошибка связи с локальным ядром: '+e}}
async function act(name){try{const r=await fetch('/api/'+name,{method:'POST'});const j=await r.json();el('notice').textContent=j.message||j.error||'Операция выполнена';await refresh()}catch(e){el('notice').textContent='Ошибка: '+e}}
async function postJson(path,data){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});const j=await r.json();if(!r.ok)throw new Error(j.error||'Ошибка операции');return j}
async function createTask(){try{const j=await postJson('/api/task',{title:el('taskTitle').value,owner:el('taskOwner').value,priority:'normal'});el('notice').textContent='Задача создана: '+j.title;el('taskTitle').value='';await refresh()}catch(e){el('notice').textContent=e.message}}
async function taskStatus(id,status){try{await postJson('/api/task/status',{id:id,status:status});await refresh()}catch(e){el('notice').textContent=e.message}}
async function adjustStock(sku,delta){try{const j=await postJson('/api/stock',{sku:sku,delta:delta,reason:delta>0?'Демо-приёмка':'Демо-списание'});el('notice').textContent='Остаток обновлён: '+j.quantity;await refresh()}catch(e){el('notice').textContent=e.message}}
async function advanceOrder(id,units){try{const j=await postJson('/api/order/progress',{id:id,units:units});el('notice').textContent='Задание '+j.code+': '+j.completed_units+'/'+j.planned_units;await refresh()}catch(e){el('notice').textContent=e.message}}
refresh();setInterval(refresh,5000);
</script></body></html>"""


def run_demo(data_dir: str | Path = "./bunker-demo-data", port: int = 8000) -> None:
    # The unauthenticated demo control API must never be exposed on a LAN interface.
    host = "127.0.0.1"
    app = BunkerDemo(Path(data_dir))

    class Handler(BaseHTTPRequestHandler):
        server_version = "BunkerDemo/0.2"

        def send(self, status: int, payload: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(payload)

        def json(self, status: int, value: dict) -> None:
            self.send(status, json.dumps(value, ensure_ascii=False).encode("utf-8"),
                      "application/json; charset=utf-8")

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/":
                self.send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/api/state":
                self.json(200, app.state())
            elif path == "/api/health":
                health = inspect_health(app)
                runbook = build_continuity_runbook(health, app.internet_available, app.incident_active)
                self.json(200, {"health": health, "continuity": runbook})
            elif path == "/api/diagnostics":
                health = inspect_health(app)
                runbook = build_continuity_runbook(health, app.internet_available, app.incident_active)
                self.json(200, build_diagnostic_bundle(health, runbook, app.state()))
            elif path == "/health":
                self.json(200, {"ok": True, "mode": "LOCAL_DEMO", "version": VERSION})
            else:
                self.json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                return self.json(400, {"error": "invalid_content_length"})
            if length > 16384:
                return self.json(413, {"error": "request_too_large"})
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("JSON body must be an object")
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                return self.json(400, {"error": "invalid_json"})
            try:
                if path == "/api/snapshot":
                    result = app.create_snapshot()
                elif path == "/api/task":
                    result = app.operations.create_task(
                        payload.get("title", ""), payload.get("owner", ""),
                        payload.get("priority", "normal"))
                elif path == "/api/task/status":
                    result = app.operations.set_task_status(
                        str(payload.get("id", "")), str(payload.get("status", "")))
                elif path == "/api/order/progress":
                    result = app.operations.advance_work_order(
                        str(payload.get("id", "")), payload.get("units", 1))
                elif path == "/api/stock":
                    result = app.operations.adjust_stock(
                        str(payload.get("sku", "")), payload.get("delta", 0),
                        str(payload.get("reason", "")))
                elif path == "/api/internet":
                    result = app.toggle_internet()
                elif path == "/api/attack":
                    result = app.simulate_attack()
                elif path == "/api/restore":
                    result = app.restore_latest()
                elif path == "/api/verify":
                    result = app.verify_latest()
                else:
                    return self.json(404, {"error": "not_found"})
                self.json(200, result)
            except (VaultError, OperationsError, OSError, ValueError) as exc:
                self.json(400, {"error": str(exc)})

        def log_message(self, fmt: str, *args) -> None:
            return

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    print("Цифровой бункер demo: http://%s:%s" % (host, server.server_port))
    print("Тестовые данные: %s" % app.root)
    print("Остановить сервер: Ctrl+C")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nЗавершение демо…")
    finally:
        server.server_close()


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Цифровой бункер — локальная демоверсия")
    parser.add_argument("command", nargs="?", choices=["demo"], default="demo")
    parser.add_argument("--data", default="./bunker-demo-data")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    run_demo(args.data, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
