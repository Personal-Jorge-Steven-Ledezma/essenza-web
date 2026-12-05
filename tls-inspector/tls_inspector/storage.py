"""Historial local transaccional compartido por CLI y panel."""
import json
import sqlite3
import os
import shutil
import tempfile
from contextlib import closing
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from .passive import ROOT, read_json


class History:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.validator = Draft202012Validator(read_json(ROOT / "report.schema.json"), format_checker=FormatChecker())
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, mode TEXT NOT NULL, payload TEXT NOT NULL)")

    def connect(self):
        return sqlite3.connect(self.path, timeout=5)

    def add(self, reports):
        self.validator.validate(reports)
        rows = [(r["id"], r["created_at_utc"], r["mode"], json.dumps(r, ensure_ascii=True, allow_nan=False)) for r in reports]
        created = []
        try:
            with closing(self.connect()) as db, db:
                db.executemany("INSERT INTO reports(id, created_at, mode, payload) VALUES (?, ?, ?, ?)", rows)
                from .bundles import files_for
                sessions = self.path.parent / "sessions"
                sessions.mkdir(exist_ok=True)
                for result in reports:
                    target = sessions / result["id"]
                    if target.exists():
                        raise ValueError("La carpeta de sesión ya existe; no se sobrescribe evidencia.")
                    with tempfile.TemporaryDirectory(dir=sessions, prefix=".session-") as temporary:
                        for name, content in files_for(result).items():
                            Path(temporary, name).write_bytes(content)
                        os.rename(temporary, target)
                    created.append(target)
        except BaseException:
            for target in created:
                shutil.rmtree(target)
            raise

    def get(self, report_id):
        with closing(self.connect()) as db:
            row = db.execute("SELECT payload FROM reports WHERE id = ?", (report_id,)).fetchone()
        if row is None:
            raise ValueError("Registro no encontrado.")
        return json.loads(row[0])

    def preference(self, value=None):
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS preferences (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)")
            if value is not None:
                from .bundles import CATEGORIES
                if not value or set(value) - set(CATEGORIES):
                    raise ValueError("Categorías de evidencia inválidas.")
                db.execute("INSERT INTO preferences VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET value=excluded.value", (json.dumps(value),))
            row = db.execute("SELECT value FROM preferences WHERE id=1").fetchone()
        from .bundles import CATEGORIES
        return json.loads(row[0]) if row else list(CATEGORIES)

    def list(self, mode=None, limit=None):
        query = "SELECT payload FROM reports"
        params = []
        if mode is not None:
            query += " WHERE mode = ?"
            params.append(mode)
        query += " ORDER BY created_at DESC, id DESC"
        if limit is not None:
            if type(limit) is not int or limit < 1:
                raise ValueError("Límite inválido.")
            query += " LIMIT ?"
            params.append(limit)
        with closing(self.connect()) as db:
            return [json.loads(row[0]) for row in db.execute(query, params)]
