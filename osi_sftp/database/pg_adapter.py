"""
OSI Secure SFTP Vault — Enterprise PostgreSQL 18 Adapter
Provides a drop-in DB-API wrapper over psycopg v3 with:
  1. Quote-aware SQLite '?' -> PostgreSQL '%s' translation & safe '%' literal escaping
  2. Dual-indexed row objects (_FlexRow: supports row['col'], row[0], and dict(row))
  3. Automatic DDL translation (BIGSERIAL PRIMARY KEY, UTC TEXT timestamps)
  4. Automatic RETURNING id capture for cursor.lastrowid parity
  5. Optional isolated PostgreSQL schema support (ideal for multi-env & QA isolation)
"""

import os
import re
from typing import Optional, Dict, Any, Iterable, Tuple, List

import psycopg
from psycopg.rows import tuple_row


_SEQ_INSERT_RE = re.compile(
    r"^\s*INSERT\s+INTO\s+(sftp_superusers|ssh_public_keys|org_ssh_public_keys|file_metadata|org_file_metadata|folder_permissions|audit_logs)\b",
    re.IGNORECASE,
)


class _FlexRow(dict):
    """Mapping row supporting both dict-key access (row['col']) and positional access (row[0])."""

    def __init__(self, columns: Tuple[str, ...], values: Tuple[Any, ...]):
        super().__init__(zip(columns, values))
        self._values = values

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


def _translate_sql_to_postgres(sql: str, has_params: bool = False) -> Tuple[str, bool]:
    """
    Translates SQLite-flavored SQL into PostgreSQL-compatible SQL safely.
    Returns (pg_sql, capture_lastrowid).
    """
    stripped = sql.strip()
    if stripped.upper().rstrip(";") == "BEGIN IMMEDIATE":
        return "SELECT 1", False

    # Translate SQLite DDL constructs
    if re.search(r"\b(CREATE|ALTER)\s+TABLE\b", sql, re.IGNORECASE):
        work = re.sub(
            r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b",
            "BIGSERIAL PRIMARY KEY",
            sql,
            flags=re.IGNORECASE,
        )
        work = re.sub(
            r"\bINTEGER\b",
            "BIGINT",
            work,
            flags=re.IGNORECASE,
        )
        work = re.sub(
            r"\bTIMESTAMP\s+DEFAULT\s+CURRENT_TIMESTAMP\b",
            "TEXT DEFAULT TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')",
            work,
            flags=re.IGNORECASE,
        )
        work = re.sub(
            r"\bTIMESTAMP\s+NOT\s+NULL\b",
            "TEXT NOT NULL",
            work,
            flags=re.IGNORECASE,
        )
    else:
        work = sql

    # Quote-aware rewrite of '?' placeholders -> '%s' and literal '%' -> '%%' when parameterized
    out: List[str] = []
    i = 0
    n = len(work)
    in_sq = False
    in_dq = False
    while i < n:
        ch = work[i]
        if ch == "'" and not in_dq:
            if in_sq and i + 1 < n and work[i + 1] == "'":
                out.append("''")
                i += 2
                continue
            in_sq = not in_sq
            out.append("%%" if (has_params and ch == "%") else ch)
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            out.append(ch)
        elif ch == "?" and not in_sq and not in_dq:
            out.append("%s")
        elif ch == "%" and has_params:
            out.append("%%")
        else:
            out.append(ch)
        i += 1

    pg_sql = "".join(out)

    # Capture id via RETURNING id for single inserts into BIGSERIAL tables
    capture_id = False
    if _SEQ_INSERT_RE.match(pg_sql) and "RETURNING" not in pg_sql.upper() and "ON CONFLICT" not in pg_sql.upper():
        pg_sql = pg_sql.rstrip().rstrip(";") + " RETURNING id"
        capture_id = True

    return pg_sql, capture_id


def sanitize_pg_schema(schema: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9_]", "", (schema or "").strip())
    return clean or "public"


class _PgCursorWrapper:
    def __init__(self, raw_cursor: psycopg.Cursor):
        self._cur = raw_cursor
        self._columns: Tuple[str, ...] = ()
        self._cached_rows: Optional[List[_FlexRow]] = None
        self.lastrowid: Optional[int] = None

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount

    def _capture_columns(self):
        if self._cur.description:
            self._columns = tuple(col.name for col in self._cur.description)
        else:
            self._columns = ()

    def execute(self, sql: str, params: Optional[Iterable[Any]] = None):
        has_params = params is not None
        pg_sql, capture_id = _translate_sql_to_postgres(sql, has_params=has_params)
        self._cached_rows = None
        self.lastrowid = None

        if has_params:
            self._cur.execute(pg_sql, tuple(params))
        else:
            self._cur.execute(pg_sql)

        self._capture_columns()
        if capture_id and self._columns:
            row = self._cur.fetchone()
            if row:
                self.lastrowid = int(row[0])
        return self

    def executemany(self, sql: str, seq_of_params: Iterable[Iterable[Any]]):
        items = list(seq_of_params)
        if not items:
            return self
        pg_sql, _ = _translate_sql_to_postgres(sql, has_params=True)
        # Do not attach RETURNING id on executemany
        pg_sql = re.sub(r"\s+RETURNING\s+id\s*$", "", pg_sql, flags=re.IGNORECASE)
        self._cached_rows = None
        self.lastrowid = None
        self._cur.executemany(pg_sql, [tuple(p) for p in items])
        self._columns = ()
        return self

    def fetchone(self) -> Optional[_FlexRow]:
        row = self._cur.fetchone()
        if row is None:
            return None
        if not self._columns:
            self._capture_columns()
        return _FlexRow(self._columns, row)

    def fetchall(self) -> List[_FlexRow]:
        rows = self._cur.fetchall()
        if not self._columns:
            self._capture_columns()
        return [_FlexRow(self._columns, r) for r in rows]

    def close(self):
        self._cur.close()


class _PgConnWrapper:
    def __init__(self, dsn: str, schema: str = "public"):
        self._schema = sanitize_pg_schema(schema)
        timeout_s = max(2, int(os.environ.get("OSI_PG_CONNECT_TIMEOUT", "10")))
        self._conn = psycopg.connect(dsn, row_factory=tuple_row, autocommit=False, connect_timeout=timeout_s)
        if self._schema != "public":
            with self._conn.cursor() as c:
                c.execute(f'CREATE SCHEMA IF NOT EXISTS "{self._schema}"')
                c.execute(f'SET search_path TO "{self._schema}", public')
            self._conn.commit()

    def cursor(self) -> _PgCursorWrapper:
        return _PgCursorWrapper(self._conn.cursor())

    def execute(self, sql: str, params: Optional[Iterable[Any]] = None) -> _PgCursorWrapper:
        cur = self.cursor()
        cur.execute(sql, params)
        return cur

    def executemany(self, sql: str, seq_of_params: Iterable[Iterable[Any]]) -> _PgCursorWrapper:
        cur = self.cursor()
        cur.executemany(sql, seq_of_params)
        return cur

    def copy_into(self, table: str, columns: Tuple[str, ...], rows: Iterable[Tuple[Any, ...]]):
        """High-throughput PostgreSQL COPY protocol helper for millions of records."""
        col_list = ", ".join(columns)
        with self._conn.cursor().copy(f"COPY {table} ({col_list}) FROM STDIN") as copy:
            for r in rows:
                copy.write_row(r)

    @property
    def in_transaction(self) -> bool:
        return self._conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None:
            try:
                self._conn.rollback()
            except Exception:
                pass
        elif self.in_transaction:
            try:
                self._conn.commit()
            except Exception:
                pass
        return False


def ensure_pg_columns(cursor: _PgCursorWrapper, table_name: str, column_defs: Dict[str, str], schema: str = "public"):
    """Safely adds missing columns in PostgreSQL without failing on already-present columns."""
    clean_schema = sanitize_pg_schema(schema)
    cursor.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = ? AND table_name = ?",
        (clean_schema, table_name.lower()),
    )
    existing = {r[0] for r in cursor.fetchall()}
    for col, col_type in column_defs.items():
        if col.lower() not in existing:
            cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN IF NOT EXISTS {col} {col_type};")
