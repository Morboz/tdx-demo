from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from typing import List, Optional

from fastapi import FastAPI, HTTPException

from proto.schemas import UserMemoryRecord


class UntrustedCiphertextDB:
    """
    Untrusted External Ciphertext Database (SQLite):
      - Stores ONLY opaque user_id_hash, ciphertext_mem, mem_nonce, wrapped_dek, dek_nonce.
      - NEVER receives or stores plaintext audio, plaintext memories, account_token, or MK_user.
      - Supports Crypto-Shredding: destroys wrapped_dek & dek_nonce while retaining ciphertext_mem
        (simulating immutable cold backups/snapshots) to prove unrecoverability.
    """

    def __init__(self, db_path: str = ":memory:") -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_memories (
                    memory_id TEXT PRIMARY KEY,
                    user_id_hash TEXT NOT NULL,
                    ciphertext_mem TEXT NOT NULL,
                    mem_nonce TEXT NOT NULL,
                    wrapped_dek TEXT,
                    dek_nonce TEXT,
                    created_at INTEGER NOT NULL
                )
                """
            )
            self._conn.commit()

    def insert_memory(
        self,
        user_id_hash: str,
        ciphertext_mem: str,
        mem_nonce: str,
        wrapped_dek: str,
        dek_nonce: str,
        memory_id: Optional[str] = None,
    ) -> UserMemoryRecord:
        mid = memory_id or f"mem_{uuid.uuid4().hex[:8]}"
        ts = int(time.time())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO user_memories
                (memory_id, user_id_hash, ciphertext_mem, mem_nonce, wrapped_dek, dek_nonce, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (mid, user_id_hash, ciphertext_mem, mem_nonce, wrapped_dek, dek_nonce, ts),
            )
            self._conn.commit()
        return UserMemoryRecord(
            memory_id=mid,
            user_id_hash=user_id_hash,
            ciphertext_mem=ciphertext_mem,
            mem_nonce=mem_nonce,
            wrapped_dek=wrapped_dek,
            dek_nonce=dek_nonce,
            created_at=ts,
        )

    def list_memories(self, user_id_hash: str) -> List[UserMemoryRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM user_memories WHERE user_id_hash = ? ORDER BY created_at ASC",
                (user_id_hash,),
            ).fetchall()
        return [UserMemoryRecord(**dict(r)) for r in rows]

    def get_memory(self, memory_id: str) -> Optional[UserMemoryRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM user_memories WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()
        return UserMemoryRecord(**dict(row)) if row else None

    def shred_memory(self, memory_id: str, expected_user_id_hash: Optional[str] = None) -> bool:
        """
        Crypto-shredding: wipe wrapped_dek and dek_nonce while keeping ciphertext_mem intact
        (simulating that cold backup snapshots still contain ciphertext_mem).
        If expected_user_id_hash is provided, enforces strict ownership verification.
        """
        with self._lock:
            if expected_user_id_hash is not None:
                row = self._conn.execute(
                    "SELECT user_id_hash FROM user_memories WHERE memory_id = ?",
                    (memory_id,),
                ).fetchone()
                if row is None:
                    return False
                if row["user_id_hash"] != expected_user_id_hash:
                    raise PermissionError("Crypto-shredding denied: memory does not belong to this user")
            cur = self._conn.execute(
                "UPDATE user_memories SET wrapped_dek = NULL, dek_nonce = NULL WHERE memory_id = ?",
                (memory_id,),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def dump_raw_records(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM user_memories ORDER BY created_at ASC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def dump_all_raw_text(self) -> str:
        """Helper for tests to verify zero plaintext exists anywhere in the DB."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM user_memories").fetchall()
        return "\n".join(str(dict(r)) for r in rows)


def create_app(db: UntrustedCiphertextDB) -> FastAPI:
    app = FastAPI(title="Untrusted External Ciphertext DB")

    @app.post("/v1/memories")
    def insert(record: UserMemoryRecord):
        return db.insert_memory(
            user_id_hash=record.user_id_hash,
            ciphertext_mem=record.ciphertext_mem,
            mem_nonce=record.mem_nonce,
            wrapped_dek=record.wrapped_dek or "",
            dek_nonce=record.dek_nonce or "",
            memory_id=record.memory_id,
        ).model_dump()

    @app.get("/v1/memories/{user_id_hash}")
    def list_by_user(user_id_hash: str):
        return [m.model_dump() for m in db.list_memories(user_id_hash)]

    @app.delete("/v1/memories/{memory_id}/shred")
    def shred(memory_id: str):
        ok = db.shred_memory(memory_id)
        if not ok:
            raise HTTPException(status_code=404, detail="memory not found")
        return {"memory_id": memory_id, "shredded": True}

    return app
