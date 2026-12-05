"""Historial local transaccional compartido por CLI y panel."""
import json
import sqlite3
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
        with closing(self.connect()) as db, db:
            db.executemany("INSERT INTO reports(id, created_at, mode, payload) VALUES (?, ?, ?, ?)", rows)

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
