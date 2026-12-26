from __future__ import annotations

import math
import sqlite3
import threading
import time
import uuid
from functools import wraps
from pathlib import Path


class OperationsError(ValueError):
    pass


def _serialized(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper


class LocalOperations:
    """Small local-first operations ledger used by the Digital Bunker demo.

    The SQLite database is stored on the same machine and does not require
    an external service. It is a demo workflow engine, not a certified MES/ERP.
    """

    def __init__(self, database: str | Path):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _initialize(self) -> None:
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS work_order (
                    id TEXT PRIMARY KEY,
                    code TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    line TEXT NOT NULL,
                    planned_units INTEGER NOT NULL CHECK(planned_units > 0),
                    completed_units INTEGER NOT NULL DEFAULT 0 CHECK(completed_units >= 0),
                    status TEXT NOT NULL CHECK(status IN ('queued','in_progress','completed','blocked')),
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS task (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    priority TEXT NOT NULL CHECK(priority IN ('low','normal','high','critical')),
                    status TEXT NOT NULL CHECK(status IN ('open','in_progress','done')),
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS stock_item (
                    sku TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    unit TEXT NOT NULL,
                    quantity REAL NOT NULL CHECK(quantity >= 0),
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS stock_movement (
                    id TEXT PRIMARY KEY,
                    sku TEXT NOT NULL REFERENCES stock_item(sku),
                    delta REAL NOT NULL,
                    reason TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS operation_audit (
                    id TEXT PRIMARY KEY,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
            """)
            now = int(time.time())
            if db.execute("SELECT COUNT(*) FROM work_order").fetchone()[0] == 0:
                db.execute(
                    "INSERT INTO work_order VALUES(?,?,?,?,?,?,?,?,?)",
                    ("wo-demo-1042", "DEMO-1042", "Корпус редуктора", "Линия 1", 120, 48,
                     "in_progress", now, now),
                )
                db.execute(
                    "INSERT INTO work_order VALUES(?,?,?,?,?,?,?,?,?)",
                    ("wo-demo-1043", "DEMO-1043", "Кронштейн крепления", "Линия 2", 80, 0,
                     "queued", now, now),
                )
            if db.execute("SELECT COUNT(*) FROM task").fetchone()[0] == 0:
                db.execute(
                    "INSERT INTO task VALUES(?,?,?,?,?,?,?)",
                    ("task-demo-1", "Проверить остатки стали", "Склад", "high", "in_progress", now, now),
                )
                db.execute(
                    "INSERT INTO task VALUES(?,?,?,?,?,?,?)",
                    ("task-demo-2", "Подготовить сменный отчёт", "Мастер смены", "normal", "open", now, now),
                )
            if db.execute("SELECT COUNT(*) FROM stock_item").fetchone()[0] == 0:
                db.execute("INSERT INTO stock_item VALUES(?,?,?,?,?)",
                           ("MAT-STEEL", "Сталь листовая", "кг", 840.0, now))
                db.execute("INSERT INTO stock_item VALUES(?,?,?,?,?)",
                           ("CMP-BEARING", "Подшипник", "шт.", 216.0, now))

    @staticmethod
    def _audit(db: sqlite3.Connection, entity_type: str, entity_id: str,
               action: str, details: str) -> None:
        db.execute(
            "INSERT INTO operation_audit VALUES(?,?,?,?,?,?)",
            (uuid.uuid4().hex, entity_type, entity_id, action, details[:500], int(time.time())),
        )

    @_serialized
    def backup_to(self, destination: str | Path) -> Path:
        """Create a transactionally consistent SQLite backup at destination."""
        target_path = Path(destination).expanduser().resolve()
        target_path.parent.mkdir(parents=True, exist_ok=True)
        source = self._connect()
        target = sqlite3.connect(target_path)
        try:
            source.backup(target)
            target.commit()
        finally:
            target.close()
            source.close()
        return target_path

    @_serialized
    def dashboard(self) -> dict:
        with self._connect() as db:
            orders = [dict(row) for row in db.execute(
                "SELECT * FROM work_order ORDER BY created_at DESC"
            )]
            tasks = [dict(row) for row in db.execute(
                "SELECT * FROM task ORDER BY CASE priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, created_at DESC"
            )]
            stock = [dict(row) for row in db.execute(
                "SELECT * FROM stock_item ORDER BY title"
            )]
            audit = [dict(row) for row in db.execute(
                "SELECT entity_type,entity_id,action,details,created_at FROM operation_audit ORDER BY created_at DESC LIMIT 20"
            )]
        return {"work_orders": orders, "tasks": tasks, "stock": stock, "audit": audit}

    @_serialized
    def create_task(self, title: str, owner: str, priority: str = "normal") -> dict:
        if not isinstance(title, str) or not isinstance(owner, str):
            raise OperationsError("Название задачи и исполнитель должны быть текстом")
        title, owner = title.strip(), owner.strip()
        if not title or len(title) > 160:
            raise OperationsError("Название задачи должно содержать от 1 до 160 символов")
        if not owner or len(owner) > 80:
            raise OperationsError("Укажите исполнителя (до 80 символов)")
        if not isinstance(priority, str) or priority not in {"low", "normal", "high", "critical"}:
            raise OperationsError("Недопустимый приоритет")
        task_id, now = uuid.uuid4().hex, int(time.time())
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO task VALUES(?,?,?,?,?,?,?)",
                       (task_id, title, owner, priority, "open", now, now))
            self._audit(db, "task", task_id, "created", title)
        return {"id": task_id, "title": title, "owner": owner, "priority": priority, "status": "open"}

    @_serialized
    def set_task_status(self, task_id: str, status: str) -> dict:
        if not isinstance(task_id, str) or not isinstance(status, str) or status not in {"open", "in_progress", "done"}:
            raise OperationsError("Недопустимый статус задачи")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT id,title FROM task WHERE id=?", (task_id,)).fetchone()
            if row is None:
                raise OperationsError("Задача не найдена")
            db.execute("UPDATE task SET status=?,updated_at=? WHERE id=?",
                       (status, int(time.time()), task_id))
            self._audit(db, "task", task_id, "status_changed", status)
        return {"id": task_id, "title": row["title"], "status": status}

    @_serialized
    def advance_work_order(self, order_id: str, units: int = 1) -> dict:
        if not isinstance(order_id, str) or not order_id:
            raise OperationsError("Некорректный идентификатор производственного задания")
        if isinstance(units, bool):
            raise OperationsError("Количество выпущенных единиц должно быть целым числом")
        try:
            numeric_units = float(units)
            if not math.isfinite(numeric_units) or not numeric_units.is_integer():
                raise ValueError
            units = int(numeric_units)
        except (TypeError, ValueError, OverflowError):
            raise OperationsError("Количество выпущенных единиц должно быть целым числом")
        if units < 1 or units > 10000:
            raise OperationsError("За один шаг можно выпустить от 1 до 10 000 единиц")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT code,planned_units,completed_units FROM work_order WHERE id=?",
                (order_id,),
            ).fetchone()
            if row is None:
                raise OperationsError("Производственное задание не найдено")
            completed = int(row["completed_units"]) + units
            if completed > int(row["planned_units"]):
                raise OperationsError("Нельзя выпустить больше запланированного объёма")
            status = "completed" if completed == int(row["planned_units"]) else "in_progress"
            db.execute(
                "UPDATE work_order SET completed_units=?,status=?,updated_at=? WHERE id=?",
                (completed, status, int(time.time()), order_id),
            )
            self._audit(db, "work_order", order_id, "production_progress",
                        "completed=%s/%s" % (completed, row["planned_units"]))
        return {"id": order_id, "code": row["code"], "completed_units": completed,
                "planned_units": int(row["planned_units"]), "status": status}

    @_serialized
    def adjust_stock(self, sku: str, delta: float, reason: str) -> dict:
        if not isinstance(sku, str) or not isinstance(reason, str):
            raise OperationsError("Код товара и причина должны быть текстом")
        sku, reason = sku.strip(), reason.strip()
        if not sku or len(reason) < 3 or len(reason) > 160:
            raise OperationsError("Укажите код товара и причину изменения (3–160 символов)")
        if isinstance(delta, bool):
            raise OperationsError("Количество должно быть конечным числом")
        try:
            delta = float(delta)
        except (TypeError, ValueError, OverflowError):
            raise OperationsError("Количество должно быть конечным числом")
        if not math.isfinite(delta):
            raise OperationsError("Количество должно быть конечным числом")
        if delta == 0 or abs(delta) > 1_000_000:
            raise OperationsError("Изменение количества должно быть ненулевым и не больше 1 000 000")
        movement_id, now = uuid.uuid4().hex, int(time.time())
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT quantity FROM stock_item WHERE sku=?", (sku,)).fetchone()
            if row is None:
                raise OperationsError("Позиция склада не найдена")
            updated = float(row["quantity"]) + delta
            if updated < 0:
                raise OperationsError("Недостаточно остатка на складе")
            db.execute("UPDATE stock_item SET quantity=?,updated_at=? WHERE sku=?",
                       (updated, now, sku))
            db.execute("INSERT INTO stock_movement VALUES(?,?,?,?,?)",
                       (movement_id, sku, delta, reason, now))
            self._audit(db, "stock", sku, "quantity_adjusted",
                        "delta=%s; reason=%s" % (delta, reason))
        return {"sku": sku, "quantity": updated, "delta": delta}
