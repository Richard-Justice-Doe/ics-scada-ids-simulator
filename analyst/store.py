"""
The analyst's own SQLite database (volume analyst-data): processing state and
cached embedding vectors (keyed by model, installed digest and text).
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path


class Store:
    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self._lock = threading.Lock()
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS embeddings (key TEXT PRIMARY KEY, vector TEXT NOT NULL)")

    # ----------------------------------------------------------- key/value
    def get(self, key: str, default=None):
        row = self.db.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set(self, key: str, value) -> None:
        with self._lock, self.db:
            self.db.execute("INSERT INTO state (key, value) VALUES (?, ?) "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, json.dumps(value)))

    # ------------------------------------------------------------ vectors
    def get_vectors(self, keys: list[str]) -> dict[str, list[float]]:
        out: dict[str, list[float]] = {}
        unique = list(dict.fromkeys(keys))
        for start in range(0, len(unique), 500):
            chunk = unique[start:start + 500]
            marks = ",".join("?" * len(chunk))
            for key, vector in self.db.execute(f"SELECT key, vector FROM embeddings WHERE key IN ({marks})", chunk):
                out[key] = json.loads(vector)
        return out

    def put_vectors(self, vectors: dict[str, list[float]]) -> None:
        with self._lock, self.db:
            self.db.executemany("INSERT OR REPLACE INTO embeddings (key, vector) VALUES (?, ?)",
                                [(k, json.dumps(v)) for k, v in vectors.items()])

    def close(self) -> None:
        self.db.close()
