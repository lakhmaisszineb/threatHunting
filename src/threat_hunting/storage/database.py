"""Connexion SQLite : une connexion par thread, WAL, clés étrangères, transactions imbriquées.

Toute la logique spécifique à SQLite (PRAGMA, BEGIN IMMEDIATE, SAVEPOINT) vit ici.
Pour migrer vers PostgreSQL, on remplace cette classe et les dépôts (repositories.py),
pas la logique métier qui n'utilise que les interfaces de ports.py.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

logger = logging.getLogger(__name__)


class Database:
    """Fabrique de connexions SQLite sûres pour un usage multi-threads (pool de threads FastAPI + scheduler)."""

    def __init__(self, path: str | Path, busy_timeout_ms: int = 5000):
        if str(path) == ":memory:":
            raise ValueError("':memory:' n'est pas supporté (une base par thread) : utiliser un fichier.")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.busy_timeout_ms = busy_timeout_ms
        self._local = threading.local()
        self._all: list[sqlite3.Connection] = []
        self._all_lock = threading.Lock()

    # ---------- connexions ----------
    def connection(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self.path), timeout=self.busy_timeout_ms / 1000,
                                   isolation_level=None, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)}")
            self._local.conn = conn
            self._local.depth = 0
            with self._all_lock:
                self._all.append(conn)
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Transaction d'écriture. BEGIN IMMEDIATE au niveau externe, SAVEPOINT si imbriquée.

        Commit à la sortie normale, rollback sur exception.
        """
        conn = self.connection()
        depth = self._local.depth
        savepoint = f"sp_{uuid.uuid4().hex[:8]}"
        conn.execute("BEGIN IMMEDIATE" if depth == 0 else f"SAVEPOINT {savepoint}")
        self._local.depth = depth + 1
        try:
            yield conn
        except BaseException:
            conn.execute("ROLLBACK" if depth == 0 else f"ROLLBACK TO {savepoint}")
            if depth > 0:
                conn.execute(f"RELEASE {savepoint}")
            raise
        else:
            conn.execute("COMMIT" if depth == 0 else f"RELEASE {savepoint}")
        finally:
            self._local.depth = depth

    def read(self) -> sqlite3.Connection:
        """Connexion pour lectures (WAL : les lecteurs ne bloquent pas l'écrivain)."""
        return self.connection()

    def backup(self, dest: str | Path) -> Path:
        """Copie cohérente de la base (API de backup SQLite, sûre même en cours d'utilisation)."""
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        target = sqlite3.connect(str(dest))
        try:
            self.connection().backup(target)
        finally:
            target.close()
        return dest

    def close_all(self) -> None:
        with self._all_lock:
            for conn in self._all:
                try:
                    conn.close()
                except sqlite3.Error:
                    logger.debug("Fermeture de connexion SQLite ignorée", exc_info=True)
            self._all.clear()
        self._local = threading.local()