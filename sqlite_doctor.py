#!/usr/bin/env python3
"""Read-only SQLite B-Tree fragmentation auditor, WAL bloat detector,
EXPLAIN QUERY PLAN full-scan advisor, and sandbox VACUUM benchmarker.

Strictly Python 3.12 standard library (0 external dependencies).
Always opens existing databases with `file:<uri>?mode=ro&immutable=0`.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import html
import json
import os
import re
import secrets
import sqlite3
import stat
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

VERSION = "1.0.0"
__version__ = VERSION

TOOL_DIR = Path(__file__).resolve().parent
DEFAULT_STATE_DIR = TOOL_DIR / "state"
DEFAULT_SANDBOX_DIR = DEFAULT_STATE_DIR / "sandbox"

KNOWN_CORE_TARGETS: tuple[Path, ...] = ()
SCAN_SUBDIRS: tuple[Path, ...] = ()

SKIP_DIR_NAMES = frozenset({
    "node_modules",
    ".git",
    "site-packages",
    "sandbox",
    "__pycache__",
    ".venv",
    "venv",
    "skills-import",
    "DawnGraphiteCache",
    "GPUPersistentCache",
})

DB_EXTENSIONS = frozenset({".db", ".sqlite", ".sqlite3"})

FTS_SHADOW_SUFFIXES = (
    "_data",
    "_idx",
    "_content",
    "_docsize",
    "_config",
    "_stat",
    "_segments",
    "_segdir",
)
RTREE_SHADOW_SUFFIXES = ("_node", "_parent", "_rowid")

TIME_COL_RE = re.compile(
    r"^(created_at|updated_at|deleted_at|modified_at|timestamp|ts|date|time|mtime|ctime|atime|event_time|log_time|last_[a-z0-9_]+|[a-z0-9_]+_(at|time|ts|date|mtime|ctime))$",
    re.IGNORECASE,
)
FK_COL_RE = re.compile(
    r"^([a-z0-9_]+_id|parent_[a-z0-9_]+|session_[a-z0-9_]+|user_[a-z0-9_]+|project_[a-z0-9_]+|source_[a-z0-9_]+|target_[a-z0-9_]+|owner_[a-z0-9_]+|ref_[a-z0-9_]+)$",
    re.IGNORECASE,
)
STATUS_COL_RE = re.compile(
    r"^(status|state|type|kind|category|level|severity|mode|role|enabled|active|archived|deleted|is_[a-z0-9_]+|has_[a-z0-9_]+|[a-z0-9_]+_(status|state|type|kind|level))$",
    re.IGNORECASE,
)

SCAN_PLAN_RE = re.compile(r"\bSCAN\s+(?:TABLE\s+)?(?:\"([^\"]+)\"|([^\s]+))", re.IGNORECASE)
SEARCH_INDEX_RE = re.compile(
    r"\bSEARCH\s+(?:TABLE\s+)?(?:\"[^\"]+\"|[^\s]+)\s+USING\s+(?:COVERING\s+)?(?:INDEX|INTEGER PRIMARY KEY|AUTOMATIC COVERING INDEX)\b",
    re.IGNORECASE,
)
TEMP_BTREE_RE = re.compile(r"\bUSE TEMP B-TREE FOR (ORDER BY|GROUP BY|DISTINCT)\b", re.IGNORECASE)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(sk-[a-z0-9_\-]{12,})"), "[REDACTED_KEY]"),
    (re.compile(r"(?i)(gh[pousr]_[a-z0-9]{16,})"), "[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(bearer\s+)[a-z0-9._\-]{12,}"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[^\s'\",;}{]+"), r"\1=[REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
)

USER_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)[a-z]:[\\/]+Users[\\/]+[^\\/\s'\":]+(?=[\\/]|$|\s|['\"])"), r"%USERPROFILE%"),
    (re.compile(r"/(?:home|Users)/[^/\s'\":]+(?=/|$|\s|['\"])"), r"%USERPROFILE%"),
)
_LOCAL_USER_TOKEN = (os.environ.get("USERNAME") or os.environ.get("USER") or "").strip()

DEFAULT_WAL_WARN_BYTES = 16 * 1024 * 1024
DEFAULT_WAL_CRIT_BYTES = 64 * 1024 * 1024
LARGE_TABLE_ROWS = 1000
MAX_TABLES_FOR_EXPLAIN = 80
MAX_COLS_PER_TABLE_EXPLAIN = 8
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_FORBIDDEN_REPORT_EXTS = frozenset({
    ".db",
    ".sqlite",
    ".sqlite3",
    ".wal",
    ".shm",
    ".journal",
    ".py",
    ".pyc",
    ".pyo",
    ".exe",
    ".dll",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
})


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def redact_text(value: Any) -> str:
    text = str(value if value is not None else "")
    for pat, repl in USER_PATH_PATTERNS:
        text = pat.sub(repl, text)
    if len(_LOCAL_USER_TOKEN) >= 2 and _LOCAL_USER_TOKEN in text:
        text = text.replace(_LOCAL_USER_TOKEN, "<USER>")
    for pat, repl in SECRET_PATTERNS:
        text = pat.sub(repl, text)
    return text


def redact_path(path: Path | str) -> str:
    return redact_text(str(path))


def escape_html(value: Any) -> str:
    return html.escape(redact_text(value), quote=True)


def _clean_surrogates(value: str) -> str:
    return _SURROGATE_RE.sub("\ufffd", value) if _SURROGATE_RE.search(value) else value


def _sql_comment_safe(value: Any) -> str:
    """Strip CR/LF/NUL so table or column names can never break out of '--' SQL comments."""
    return re.sub(r"[\r\n\x00]+", " ", _clean_surrogates(str(value if value is not None else "")))


def _is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path itself is a symbolic link or Windows NTFS reparse point / junction."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse_flag)


def _strip_win_extended_prefix(raw: str) -> str:
    if raw.startswith(("\\\\?\\UNC\\", "\\\\?\\unc\\")):
        return "\\\\" + raw[8:]
    if raw.startswith("\\\\?\\"):
        return raw[4:]
    return raw


def q_ident(name: str) -> str:
    clean = _clean_surrogates(str(name).replace("\x00", ""))
    return '"' + clean.replace('"', '""') + '"'


def build_ro_uri(path: Path) -> str:
    """Build strict SQLite read-only URI: file:<uri>?mode=ro&immutable=0.

    Safely normalizes Windows \\\\?\\ extended-length and UNC prefixes and percent-encodes
    '?', '#', '%', spaces, '&', '=', and Unicode so query parameters can never be truncated.
    """
    norm_in = _strip_win_extended_prefix(str(path))
    try:
        resolved_raw = str(Path(norm_in).resolve())
    except OSError:
        resolved_raw = os.path.abspath(norm_in)
    clean_resolved = _strip_win_extended_prefix(resolved_raw)
    posix = clean_resolved.replace("\\", "/")
    if posix.startswith("//"):
        encoded = urllib.parse.quote(posix.lstrip("/"), safe="/:")
        file_uri = f"file://{encoded}"
    else:
        encoded = urllib.parse.quote(posix, safe="/:")
        prefix = "file://" if encoded.startswith("/") else "file:///"
        file_uri = f"{prefix}{encoded}"
    return f"{file_uri}?mode=ro&immutable=0"


def connect_readonly(path: Path, timeout_sec: float = 3.0) -> tuple[sqlite3.Connection, str]:
    uri = build_ro_uri(path)
    conn = sqlite3.connect(uri, uri=True, timeout=timeout_sec)
    conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
    try:
        conn.execute(f"PRAGMA busy_timeout = {int(timeout_sec * 1000)}")
        conn.execute("PRAGMA query_only = ON")
    except sqlite3.Error:
        # Leave connection readable even if pragma raises on corrupt header; caller handles errors.
        pass
    return conn, uri


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def safe_file_size(path: Path) -> int:
    try:
        return int(path.stat().st_size) if path.exists() else 0
    except OSError:
        return 0


def format_bytes_mb(num_bytes: int | float) -> float:
    return round(float(num_bytes) / (1024.0 * 1024.0), 3)


def check_sqlite_header(path: Path) -> tuple[bool, str]:
    size = safe_file_size(path)
    if size == 0:
        return True, "empty-file"
    try:
        with path.open("rb") as fh:
            header = fh.read(16)
    except OSError as exc:
        return False, f"unreadable: {exc}"
    if header == b"SQLite format 3\x00":
        return True, "ok"
    return False, f"invalid SQLite header ({header[:16]!r})"


def _is_shadow_table(name: str, virtual_tables: set[str]) -> bool:
    for vt in virtual_tables:
        for suffix in FTS_SHADOW_SUFFIXES + RTREE_SHADOW_SUFFIXES:
            if name == f"{vt}{suffix}":
                return True
    return False


def _grade_db(report: dict[str, Any]) -> tuple[str, str, int]:
    if report.get("status") != "ok":
        return "ERROR", "异常", 0

    score = 100
    if not report.get("integrity_ok", True):
        score -= 55

    frag = float(report.get("fragmentation_pct", 0.0))
    if frag >= 30.0:
        score -= 30
    elif frag >= 15.0:
        score -= 18
    elif frag >= 5.0:
        score -= 8

    wal_bytes = int(report.get("wal_bytes", 0))
    wal_ratio = float(report.get("wal_bloat_ratio", 0.0))
    severe_wal_bloat = wal_bytes >= DEFAULT_WAL_CRIT_BYTES or (
        wal_bytes >= 8 * 1024 * 1024 and wal_ratio >= 1.0
    )
    if severe_wal_bloat:
        score -= 46
    elif wal_bytes >= DEFAULT_WAL_WARN_BYTES or (wal_bytes >= 1 * 1024 * 1024 and wal_ratio >= 0.5):
        score -= 18

    unindexed_count = int(report.get("unindexed_large_table_count", 0))
    if unindexed_count > 0:
        score -= min(25, 8 * unindexed_count)

    score = max(0, min(100, score))
    if not report.get("integrity_ok", True) or severe_wal_bloat or score < 55:
        return "CRITICAL", "告警", score
    if score < 85:
        return "WARN", "关注", score
    return "HEALTHY", "健康", score


def _read_pragma_scalar(conn: sqlite3.Connection, pragma: str, default: Any = None) -> Any:
    try:
        row = conn.execute(f"PRAGMA {pragma}").fetchone()
        return row[0] if row else default
    except sqlite3.Error:
        return default


def inspect_database(
    db_path: Path | str,
    *,
    skip_quick_check: bool = False,
    timeout_sec: float = 3.0,
) -> dict[str, Any]:
    started = time.perf_counter()
    path = Path(db_path).resolve()
    display_name = path.name
    uri = build_ro_uri(path)

    base: dict[str, Any] = {
        "name": display_name,
        "path_redacted": redact_path(path),
        "uri_mode": "mode=ro&immutable=0",
        "uri_redacted": redact_text(uri),
        "checked_at": now_iso(),
        "status": "error",
        "error": None,
        "db_bytes": 0,
        "wal_bytes": 0,
        "shm_bytes": 0,
        "journal_bytes": 0,
        "total_bytes": 0,
        "db_mb": 0.0,
        "wal_mb": 0.0,
        "total_mb": 0.0,
        "wal_bloat_ratio": 0.0,
        "wal_bloated": False,
        "page_size": 0,
        "page_count": 0,
        "freelist_count": 0,
        "fragmentation_pct": 0.0,
        "reclaimable_est_bytes": 0,
        "reclaimable_est_mb": 0.0,
        "journal_mode": "unknown",
        "auto_vacuum": 0,
        "encoding": "unknown",
        "user_version": 0,
        "schema_version": 0,
        "sqlite_version": sqlite3.sqlite_version,
        "integrity_checked": False,
        "integrity_ok": False,
        "integrity_messages": [],
        "table_count": 0,
        "index_count": 0,
        "trigger_count": 0,
        "view_count": 0,
        "total_rows": 0,
        "tables": [],
        "indexes": [],
        "triggers": [],
        "views": [],
        "unindexed_large_tables": [],
        "unindexed_large_table_count": 0,
        "grade": "ERROR",
        "grade_label": "异常",
        "health_score": 0,
        "elapsed_ms": 0.0,
    }

    if not path.exists() or not path.is_file():
        base["error"] = "file_not_found"
        base["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return base

    wal_path = Path(f"{path}-wal")
    shm_path = Path(f"{path}-shm")
    journal_path = Path(f"{path}-journal")

    db_bytes = safe_file_size(path)
    wal_bytes = safe_file_size(wal_path)
    shm_bytes = safe_file_size(shm_path)
    journal_bytes = safe_file_size(journal_path)
    total_bytes = db_bytes + wal_bytes + shm_bytes + journal_bytes
    wal_bloat_ratio = round(wal_bytes / db_bytes, 3) if db_bytes > 0 else (1.0 if wal_bytes > 0 else 0.0)
    wal_bloated = bool(
        wal_bytes >= DEFAULT_WAL_WARN_BYTES
        or (wal_bytes >= 1 * 1024 * 1024 and wal_bloat_ratio >= 0.5)
    )

    base.update({
        "db_bytes": db_bytes,
        "wal_bytes": wal_bytes,
        "shm_bytes": shm_bytes,
        "journal_bytes": journal_bytes,
        "total_bytes": total_bytes,
        "db_mb": format_bytes_mb(db_bytes),
        "wal_mb": format_bytes_mb(wal_bytes),
        "total_mb": format_bytes_mb(total_bytes),
        "wal_bloat_ratio": wal_bloat_ratio,
        "wal_bloated": wal_bloated,
    })

    header_ok, header_msg = check_sqlite_header(path)
    if not header_ok:
        base["error"] = f"corrupt_header: {header_msg}"
        base["integrity_checked"] = True
        base["integrity_ok"] = False
        base["integrity_messages"] = [header_msg]
        base["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return base

    if db_bytes == 0 and wal_bytes == 0:
        base["status"] = "ok"
        base["integrity_checked"] = True
        base["integrity_ok"] = True
        base["integrity_messages"] = ["ok (empty 0-byte database)"]
        grade, label, score = _grade_db(base)
        base["grade"], base["grade_label"], base["health_score"] = grade, label, score
        base["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return base

    conn: sqlite3.Connection | None = None
    try:
        conn, _ = connect_readonly(path, timeout_sec=timeout_sec)

        page_size = int(_read_pragma_scalar(conn, "page_size", 0) or 0)
        page_count = int(_read_pragma_scalar(conn, "page_count", 0) or 0)
        freelist_count = int(_read_pragma_scalar(conn, "freelist_count", 0) or 0)
        journal_mode = str(_read_pragma_scalar(conn, "journal_mode", "unknown") or "unknown").lower()
        auto_vacuum = int(_read_pragma_scalar(conn, "auto_vacuum", 0) or 0)
        encoding = str(_read_pragma_scalar(conn, "encoding", "unknown") or "unknown")
        user_version = int(_read_pragma_scalar(conn, "user_version", 0) or 0)
        schema_version = int(_read_pragma_scalar(conn, "schema_version", 0) or 0)

        frag_pct = round((freelist_count / page_count) * 100.0, 2) if page_count > 0 else 0.0
        reclaim_est = freelist_count * page_size

        base.update({
            "page_size": page_size,
            "page_count": page_count,
            "freelist_count": freelist_count,
            "fragmentation_pct": frag_pct,
            "reclaimable_est_bytes": reclaim_est,
            "reclaimable_est_mb": format_bytes_mb(reclaim_est),
            "journal_mode": journal_mode,
            "auto_vacuum": auto_vacuum,
            "encoding": encoding,
            "user_version": user_version,
            "schema_version": schema_version,
        })

        # Integrity quick_check
        if not skip_quick_check:
            base["integrity_checked"] = True
            try:
                qc_rows = [str(r[0]) for r in conn.execute("PRAGMA quick_check(10)").fetchall()]
                if len(qc_rows) == 1 and qc_rows[0].strip().lower() == "ok":
                    base["integrity_ok"] = True
                    base["integrity_messages"] = ["ok"]
                else:
                    base["integrity_ok"] = False
                    base["integrity_messages"] = [redact_text(m) for m in qc_rows[:10]]
            except sqlite3.DatabaseError as exc:
                base["integrity_ok"] = False
                base["integrity_messages"] = [redact_text(f"quick_check_error: {exc}")]
        else:
            base["integrity_checked"] = False
            base["integrity_ok"] = True
            base["integrity_messages"] = ["skipped"]

        # Schema inventory
        master_rows = conn.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
        ).fetchall()

        raw_tables: list[tuple[str, str]] = []
        indexes: list[dict[str, Any]] = []
        triggers: list[dict[str, Any]] = []
        views: list[dict[str, Any]] = []
        virtual_tables: set[str] = set()

        for obj_type, name, tbl_name, sql in master_rows:
            sql_str = str(sql or "")
            name_str = str(name or "")
            if obj_type == "table":
                if re.match(r"^\s*CREATE\s+VIRTUAL\s+TABLE\b", sql_str, re.IGNORECASE):
                    virtual_tables.add(name_str)
                raw_tables.append((name_str, sql_str))
            elif obj_type == "index":
                indexes.append({
                    "name": name_str,
                    "table": str(tbl_name or ""),
                    "is_autoindex": name_str.startswith("sqlite_autoindex_"),
                })
            elif obj_type == "trigger":
                triggers.append({"name": name_str, "table": str(tbl_name or "")})
            elif obj_type == "view":
                views.append({"name": name_str})

        tables_info: list[dict[str, Any]] = []
        unindexed_large: list[dict[str, Any]] = []
        total_rows = 0

        for tbl_name, tbl_sql in raw_tables:
            is_system = tbl_name.startswith("sqlite_")
            is_virtual = tbl_name in virtual_tables
            is_shadow = (not is_virtual) and _is_shadow_table(tbl_name, virtual_tables)

            row_count: int | None = None
            count_error: str | None = None
            try:
                row = conn.execute(f"SELECT COUNT(*) FROM {q_ident(tbl_name)}").fetchone()
                row_count = int(row[0]) if row else 0
                if not is_system and not is_shadow:
                    total_rows += row_count
            except sqlite3.DatabaseError as exc:
                count_error = redact_text(exc)

            columns: list[dict[str, Any]] = []
            pk_cols: list[str] = []
            fk_cols: list[str] = []
            if not is_virtual:
                try:
                    for cid, cname, ctype, notnull, dflt, pk in conn.execute(
                        f"PRAGMA table_info({q_ident(tbl_name)})"
                    ).fetchall():
                        col_name = str(cname)
                        columns.append({
                            "name": col_name,
                            "type": str(ctype or ""),
                            "notnull": bool(notnull),
                            "pk": int(pk or 0),
                        })
                        if pk:
                            pk_cols.append(col_name)
                except sqlite3.DatabaseError:
                    pass
                try:
                    for fk_row in conn.execute(f"PRAGMA foreign_key_list({q_ident(tbl_name)})").fetchall():
                        if len(fk_row) >= 4 and fk_row[3]:
                            fk_cols.append(str(fk_row[3]))
                except sqlite3.DatabaseError:
                    pass

            pk_index_count = 0
            secondary_index_count = 0
            explicit_index_count = 0
            indexed_cols: set[str] = set(pk_cols)
            leading_indexed_cols: set[str] = set(pk_cols)
            table_indexes: list[dict[str, Any]] = []

            if not is_virtual:
                try:
                    idx_rows = conn.execute(f"PRAGMA index_list({q_ident(tbl_name)})").fetchall()
                    for idx_row in idx_rows:
                        idx_name = str(idx_row[1])
                        is_unique = bool(idx_row[2])
                        origin = str(idx_row[3]) if len(idx_row) > 3 else "c"
                        partial = bool(idx_row[4]) if len(idx_row) > 4 else False
                        if origin == "pk":
                            pk_index_count += 1
                        else:
                            secondary_index_count += 1
                            if origin == "c":
                                explicit_index_count += 1
                        idx_cols: list[str] = []
                        try:
                            for _, _, col_name in conn.execute(
                                f"PRAGMA index_info({q_ident(idx_name)})"
                            ).fetchall():
                                if col_name is not None:
                                    c_str = str(col_name)
                                    idx_cols.append(c_str)
                                    indexed_cols.add(c_str)
                        except sqlite3.DatabaseError:
                            pass
                        if idx_cols and not partial:
                            leading_indexed_cols.add(idx_cols[0])
                        table_indexes.append({
                            "name": idx_name,
                            "origin": origin,
                            "unique": is_unique,
                            "partial": partial,
                            "columns": idx_cols,
                        })
                except sqlite3.DatabaseError:
                    pass

            is_unindexed_large = (
                (not is_system)
                and (not is_virtual)
                and (not is_shadow)
                and (row_count is not None and row_count > LARGE_TABLE_ROWS)
                and (secondary_index_count == 0)
            )

            entry = {
                "name": tbl_name,
                "row_count": row_count,
                "count_error": count_error,
                "is_system": is_system,
                "is_virtual": is_virtual,
                "is_shadow": is_shadow,
                "column_count": len(columns),
                "pk_columns": pk_cols,
                "fk_columns": sorted(set(fk_cols)),
                "pk_index_count": pk_index_count,
                "secondary_index_count": secondary_index_count,
                "explicit_index_count": explicit_index_count,
                "leading_indexed_columns": sorted(leading_indexed_cols),
                "indexes": table_indexes,
                "unindexed_large": is_unindexed_large,
            }
            tables_info.append(entry)
            if is_unindexed_large:
                unindexed_large.append({
                    "table": tbl_name,
                    "row_count": row_count,
                    "pk_columns": pk_cols,
                    "reason": f"大表（{row_count} 行）除主键外 0 个辅助索引",
                })

        base.update({
            "status": "ok",
            "table_count": len(tables_info),
            "index_count": len(indexes),
            "trigger_count": len(triggers),
            "view_count": len(views),
            "total_rows": total_rows,
            "tables": tables_info,
            "indexes": indexes,
            "triggers": triggers,
            "views": views,
            "unindexed_large_tables": unindexed_large,
            "unindexed_large_table_count": len(unindexed_large),
        })
        grade, label, score = _grade_db(base)
        base["grade"], base["grade_label"], base["health_score"] = grade, label, score
    except sqlite3.DatabaseError as exc:
        base["status"] = "error"
        base["error"] = redact_text(exc)
        base["integrity_ok"] = False
        if not base["integrity_messages"]:
            base["integrity_messages"] = [redact_text(exc)]
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    base["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
    return base


def _classify_candidate_column(col_name: str, fk_set: set[str], pk_set: set[str]) -> str | None:
    if col_name in pk_set:
        return None
    if col_name in fk_set:
        return "foreign_key"
    if TIME_COL_RE.match(col_name):
        return "time"
    if FK_COL_RE.match(col_name):
        return "foreign_key"
    if STATUS_COL_RE.match(col_name):
        return "status"
    return None


def _make_index_name(table_name: str, col_name: str) -> str:
    clean_tbl = re.sub(r"[^A-Za-z0-9_]+", "_", table_name).strip("_") or "tbl"
    clean_col = re.sub(r"[^A-Za-z0-9_]+", "_", col_name).strip("_") or "col"
    return f"idx_{clean_tbl}_{clean_col}"[:60]


def _severity_for_rows(row_count: int) -> str:
    if row_count > LARGE_TABLE_ROWS:
        return "HIGH"
    if row_count > 100:
        return "MEDIUM"
    return "LOW"


def explain_audit_database(
    db_path: Path | str,
    *,
    min_rows: int = 0,
    timeout_sec: float = 3.0,
) -> dict[str, Any]:
    started = time.perf_counter()
    path = Path(db_path).resolve()
    result: dict[str, Any] = {
        "name": path.name,
        "path_redacted": redact_path(path),
        "uri_mode": "mode=ro&immutable=0",
        "checked_at": now_iso(),
        "status": "error",
        "error": None,
        "min_rows": min_rows,
        "probes_run": 0,
        "full_scan_count": 0,
        "indexed_count": 0,
        "probes": [],
        "recommendations": [],
        "elapsed_ms": 0.0,
    }

    if not path.exists() or not path.is_file():
        result["error"] = "file_not_found"
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return result

    header_ok, header_msg = check_sqlite_header(path)
    if not header_ok:
        result["error"] = f"corrupt_header: {header_msg}"
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return result

    if safe_file_size(path) == 0:
        result["status"] = "ok"
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return result

    conn: sqlite3.Connection | None = None
    try:
        conn, _ = connect_readonly(path, timeout_sec=timeout_sec)
        master_rows = conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()

        virtual_tables: set[str] = set()
        normal_tables: list[str] = []
        for name, sql in master_rows:
            name_str = str(name)
            sql_str = str(sql or "")
            if re.match(r"^\s*CREATE\s+VIRTUAL\s+TABLE\b", sql_str, re.IGNORECASE):
                virtual_tables.add(name_str)
            elif not name_str.startswith("sqlite_"):
                normal_tables.append(name_str)

        candidates_tables: list[tuple[str, int]] = []
        for tbl_name in normal_tables:
            if _is_shadow_table(tbl_name, virtual_tables):
                continue
            try:
                rc = int(conn.execute(f"SELECT COUNT(*) FROM {q_ident(tbl_name)}").fetchone()[0])
            except sqlite3.DatabaseError:
                continue
            if rc >= min_rows:
                candidates_tables.append((tbl_name, rc))

        candidates_tables.sort(key=lambda item: (-item[1], item[0]))
        candidates_tables = candidates_tables[:MAX_TABLES_FOR_EXPLAIN]

        probes: list[dict[str, Any]] = []
        rec_map: dict[tuple[str, str], dict[str, Any]] = {}
        full_scan_count = 0
        indexed_count = 0

        for tbl_name, row_count in candidates_tables:
            try:
                col_rows = conn.execute(f"PRAGMA table_info({q_ident(tbl_name)})").fetchall()
            except sqlite3.DatabaseError:
                continue
            pk_set = {str(r[1]) for r in col_rows if r[5]}
            fk_set: set[str] = set()
            try:
                for fk_row in conn.execute(f"PRAGMA foreign_key_list({q_ident(tbl_name)})").fetchall():
                    if len(fk_row) >= 4 and fk_row[3]:
                        fk_set.add(str(fk_row[3]))
            except sqlite3.DatabaseError:
                pass

            candidate_cols: list[tuple[str, str, str]] = []
            for r in col_rows:
                col_name = str(r[1])
                col_type = str(r[2] or "")
                cat = _classify_candidate_column(col_name, fk_set, pk_set)
                if cat is not None:
                    candidate_cols.append((col_name, cat, col_type))
            candidate_cols = candidate_cols[:MAX_COLS_PER_TABLE_EXPLAIN]

            for col_name, category, col_type in candidate_cols:
                type_upper = col_type.upper()
                if any(tok in type_upper for tok in ("INT", "REAL", "FLOA", "DOUB", "NUM")):
                    probe_val: Any = 1
                else:
                    probe_val = "__sqlite_doctor_probe__"

                probe_specs: list[tuple[str, str, tuple[Any, ...]]] = [
                    (
                        "eq_filter",
                        f"SELECT * FROM {q_ident(tbl_name)} WHERE {q_ident(col_name)} = ? LIMIT 50",
                        (probe_val,),
                    )
                ]
                if category == "time":
                    probe_specs.append((
                        "time_order",
                        f"SELECT * FROM {q_ident(tbl_name)} ORDER BY {q_ident(col_name)} DESC LIMIT 50",
                        (),
                    ))

                for probe_kind, select_sql, probe_params in probe_specs:
                    try:
                        plan_rows = conn.execute(
                            f"EXPLAIN QUERY PLAN {select_sql}", probe_params
                        ).fetchall()
                    except sqlite3.DatabaseError as exc:
                        probes.append({
                            "table": tbl_name,
                            "column": col_name,
                            "category": category,
                            "probe_kind": probe_kind,
                            "row_count": row_count,
                            "sql": select_sql,
                            "plan": [redact_text(exc)],
                            "is_full_scan": False,
                            "uses_index": False,
                            "temp_btree": False,
                            "error": redact_text(exc),
                        })
                        continue

                    details = [str(pr[-1]) for pr in plan_rows]
                    joined = " | ".join(details)
                    uses_index = bool(SEARCH_INDEX_RE.search(joined))
                    temp_btree = bool(TEMP_BTREE_RE.search(joined))

                    has_raw_scan = False
                    if SCAN_PLAN_RE.search(joined):
                        # Exclude covering-index scans unless ORDER BY needed temp b-tree
                        if "USING COVERING INDEX" not in joined.upper() and "USING INDEX" not in joined.upper():
                            has_raw_scan = True
                        elif temp_btree and probe_kind == "time_order":
                            has_raw_scan = True

                    is_full_scan = has_raw_scan and (not uses_index)
                    if is_full_scan:
                        full_scan_count += 1
                    elif uses_index:
                        indexed_count += 1

                    probes.append({
                        "table": tbl_name,
                        "column": col_name,
                        "category": category,
                        "probe_kind": probe_kind,
                        "row_count": row_count,
                        "sql": select_sql,
                        "plan": details,
                        "is_full_scan": is_full_scan,
                        "uses_index": uses_index,
                        "temp_btree": temp_btree,
                    })

                    if is_full_scan:
                        key = (tbl_name, col_name)
                        if key not in rec_map:
                            idx_name = _make_index_name(tbl_name, col_name)
                            create_sql = (
                                f"CREATE INDEX IF NOT EXISTS {q_ident(idx_name)} "
                                f"ON {q_ident(tbl_name)} ({q_ident(col_name)});"
                            )
                            rec_map[key] = {
                                "table": tbl_name,
                                "column": col_name,
                                "category": category,
                                "row_count": row_count,
                                "severity": _severity_for_rows(row_count),
                                "probe_kinds": [probe_kind],
                                "plan_sample": joined,
                                "suggested_sql": create_sql,
                            }
                        else:
                            if probe_kind not in rec_map[key]["probe_kinds"]:
                                rec_map[key]["probe_kinds"].append(probe_kind)

        recommendations = sorted(
            rec_map.values(),
            key=lambda r: (
                {"HIGH": 0, "MEDIUM": 1, "LOW": 2}.get(r["severity"], 3),
                -int(r["row_count"]),
                r["table"],
                r["column"],
            ),
        )

        result.update({
            "status": "ok",
            "probes_run": len(probes),
            "full_scan_count": full_scan_count,
            "indexed_count": indexed_count,
            "probes": probes,
            "recommendations": recommendations,
        })
    except sqlite3.DatabaseError as exc:
        result["status"] = "error"
        result["error"] = redact_text(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
    return result


def _build_benchmark_queries(conn: sqlite3.Connection, max_queries: int = 5) -> list[tuple[str, tuple[Any, ...], str]]:
    """Build safe read-only benchmark queries against largest regular tables."""
    master_rows = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type='table' ORDER BY name"
    ).fetchall()
    virtual_tables = {
        str(name) for name, sql in master_rows
        if re.match(r"^\s*CREATE\s+VIRTUAL\s+TABLE\b", str(sql or ""), re.IGNORECASE)
    }

    table_sizes: list[tuple[int, str]] = []
    for name, _ in master_rows:
        tname = str(name)
        if tname.startswith("sqlite_") or tname in virtual_tables or _is_shadow_table(tname, virtual_tables):
            continue
        try:
            rc = int(conn.execute(f"SELECT COUNT(*) FROM {q_ident(tname)}").fetchone()[0])
        except sqlite3.DatabaseError:
            continue
        if rc > 0:
            table_sizes.append((rc, tname))

    table_sizes.sort(key=lambda item: (-item[0], item[1]))
    queries: list[tuple[str, tuple[Any, ...], str]] = []

    for rc, tname in table_sizes:
        if len(queries) >= max_queries:
            break
        queries.append((f"SELECT COUNT(*) FROM {q_ident(tname)}", (), f"count:{tname}"))
        if len(queries) >= max_queries:
            break
        try:
            cols = conn.execute(f"PRAGMA table_info({q_ident(tname)})").fetchall()
            pk_cols = [str(r[1]) for r in cols if r[5]]
            filter_col = None
            for r in cols:
                cname = str(r[1])
                if cname not in pk_cols and (TIME_COL_RE.match(cname) or FK_COL_RE.match(cname) or STATUS_COL_RE.match(cname)):
                    filter_col = cname
                    break
            if filter_col:
                sample_row = conn.execute(
                    f"SELECT {q_ident(filter_col)} FROM {q_ident(tname)} WHERE {q_ident(filter_col)} IS NOT NULL LIMIT 1"
                ).fetchone()
                if sample_row is not None:
                    queries.append((
                        f"SELECT * FROM {q_ident(tname)} WHERE {q_ident(filter_col)} = ? LIMIT 100",
                        (sample_row[0],),
                        f"filter:{tname}.{filter_col}",
                    ))
                else:
                    queries.append((
                        f"SELECT * FROM {q_ident(tname)} ORDER BY {q_ident(filter_col)} DESC LIMIT 100",
                        (),
                        f"order:{tname}.{filter_col}",
                    ))
            else:
                queries.append((
                    f"SELECT * FROM {q_ident(tname)} LIMIT 100",
                    (),
                    f"sample:{tname}",
                ))
        except sqlite3.DatabaseError:
            continue

    return queries[:max_queries]


def _run_benchmark(db_path: Path, queries: list[tuple[str, tuple[Any, ...], str]], repeats: int = 3) -> tuple[float, list[dict[str, Any]]]:
    if not queries:
        return 0.0, []
    conn = sqlite3.connect(str(db_path))
    conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
    details: list[dict[str, Any]] = []
    total_ms = 0.0
    try:
        for sql, params, label in queries:
            # 1 warmup
            conn.execute(sql, params).fetchall()
            samples: list[float] = []
            for _ in range(repeats):
                t0 = time.perf_counter()
                conn.execute(sql, params).fetchall()
                samples.append((time.perf_counter() - t0) * 1000.0)
            avg_ms = sum(samples) / len(samples)
            total_ms += avg_ms
            details.append({
                "label": label,
                "avg_ms": round(avg_ms, 3),
                "min_ms": round(min(samples), 3),
                "max_ms": round(max(samples), 3),
            })
    finally:
        conn.close()
    return round(total_ms, 3), details


def _cleanup_sqlite_files(target: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(f"{target}{suffix}")
        try:
            if candidate.exists():
                candidate.unlink()
        except OSError:
            pass


def sandbox_vacuum(
    db_path: Path | str,
    *,
    sandbox_dir: Path | str | None = None,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    started = time.perf_counter()
    src_path = Path(db_path).resolve()
    raw_sb = Path(sandbox_dir) if sandbox_dir else DEFAULT_SANDBOX_DIR
    raw_sb_pre_check = os.path.lexists(raw_sb) and _is_reparse_or_symlink(raw_sb)
    sb_dir = raw_sb.resolve() if not raw_sb_pre_check else Path(os.path.abspath(str(raw_sb)))

    result: dict[str, Any] = {
        "name": src_path.name,
        "path_redacted": redact_path(src_path),
        "sandbox_dir_redacted": redact_path(sb_dir),
        "uri_mode": "mode=ro&immutable=0",
        "checked_at": now_iso(),
        "status": "error",
        "error": None,
        "source_sha256_before": None,
        "source_sha256_after": None,
        "source_unchanged": False,
        "sandbox_cleaned": False,
        "source_db_bytes": 0,
        "source_wal_bytes": 0,
        "source_total_bytes": 0,
        "before_bytes": 0,
        "after_bytes": 0,
        "reclaimed_bytes": 0,
        "reclaimed_mb": 0.0,
        "reclaimed_pct": 0.0,
        "vs_source_total_reclaimed_bytes": 0,
        "vs_source_total_reclaimed_mb": 0.0,
        "before_page_count": 0,
        "after_page_count": 0,
        "before_freelist_count": 0,
        "after_freelist_count": 0,
        "before_fragmentation_pct": 0.0,
        "after_fragmentation_pct": 0.0,
        "before_query_ms": 0.0,
        "after_query_ms": 0.0,
        "query_delta_ms": 0.0,
        "speedup_ratio": 1.0,
        "benchmark_before": [],
        "benchmark_after": [],
        "vacuum_elapsed_ms": 0.0,
        "elapsed_ms": 0.0,
    }

    if not src_path.exists() or not src_path.is_file():
        result["error"] = "file_not_found"
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return result

    header_ok, header_msg = check_sqlite_header(src_path)
    if not header_ok:
        result["error"] = f"corrupt_header: {header_msg}"
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return result

    source_db_bytes = safe_file_size(src_path)
    source_wal_bytes = safe_file_size(Path(f"{src_path}-wal"))
    source_total_bytes = source_db_bytes + source_wal_bytes
    result.update({
        "source_db_bytes": source_db_bytes,
        "source_wal_bytes": source_wal_bytes,
        "source_total_bytes": source_total_bytes,
    })

    if raw_sb_pre_check or (os.path.lexists(sb_dir) and _is_reparse_or_symlink(sb_dir)):
        result["error"] = "unsafe_sandbox_dir_reparse_point"
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return result

    sha_before = sha256_file(src_path)
    result["source_sha256_before"] = sha_before

    sb_dir.mkdir(parents=True, exist_ok=True)
    if _is_reparse_or_symlink(sb_dir):
        result["error"] = "unsafe_sandbox_dir_reparse_point"
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
        return result
    sandbox_file = sb_dir / f"{src_path.stem}.{uuid.uuid4().hex[:12]}.sandbox.db"

    src_conn: sqlite3.Connection | None = None
    dst_conn: sqlite3.Connection | None = None
    try:
        # 1. Read-only Online Backup copy to sandbox (never blocks writers on live DB)
        src_conn, _ = connect_readonly(src_path, timeout_sec=timeout_sec)
        dst_conn = sqlite3.connect(str(sandbox_file))
        src_conn.backup(dst_conn)
        dst_conn.close()
        dst_conn = None
        src_conn.close()
        src_conn = None

        # 2. Measure BEFORE stats on sandbox copy
        before_bytes = safe_file_size(sandbox_file)
        inspect_conn = sqlite3.connect(str(sandbox_file))
        inspect_conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
        try:
            before_pages = int(_read_pragma_scalar(inspect_conn, "page_count", 0) or 0)
            before_free = int(_read_pragma_scalar(inspect_conn, "freelist_count", 0) or 0)
            queries = _build_benchmark_queries(inspect_conn)
        finally:
            inspect_conn.close()
        before_frag = round((before_free / before_pages) * 100.0, 2) if before_pages > 0 else 0.0
        before_q_ms, bench_before = _run_benchmark(sandbox_file, queries)

        # 3. Execute VACUUM + ANALYZE on sandbox copy ONLY
        vac_t0 = time.perf_counter()
        vac_conn = sqlite3.connect(str(sandbox_file))
        try:
            # Ensure sandbox uses DELETE journal so VACUUM compacts into a single file
            try:
                vac_conn.execute("PRAGMA journal_mode = DELETE")
            except sqlite3.Error:
                pass
            vac_conn.execute("VACUUM")
            vac_conn.execute("ANALYZE")
            vac_conn.commit()
        finally:
            vac_conn.close()
        vacuum_elapsed_ms = round((time.perf_counter() - vac_t0) * 1000.0, 2)

        # 4. Measure AFTER stats on sandbox copy
        after_bytes = safe_file_size(sandbox_file)
        after_conn = sqlite3.connect(str(sandbox_file))
        try:
            after_pages = int(_read_pragma_scalar(after_conn, "page_count", 0) or 0)
            after_free = int(_read_pragma_scalar(after_conn, "freelist_count", 0) or 0)
        finally:
            after_conn.close()
        after_frag = round((after_free / after_pages) * 100.0, 2) if after_pages > 0 else 0.0
        after_q_ms, bench_after = _run_benchmark(sandbox_file, queries)

        reclaimed_bytes = max(0, before_bytes - after_bytes)
        reclaimed_pct = round((reclaimed_bytes / before_bytes) * 100.0, 2) if before_bytes > 0 else 0.0
        vs_total_reclaimed = max(0, source_total_bytes - after_bytes)
        speedup = round(before_q_ms / after_q_ms, 2) if after_q_ms > 0.0 else 1.0

        result.update({
            "status": "ok",
            "before_bytes": before_bytes,
            "after_bytes": after_bytes,
            "reclaimed_bytes": reclaimed_bytes,
            "reclaimed_mb": format_bytes_mb(reclaimed_bytes),
            "reclaimed_pct": reclaimed_pct,
            "vs_source_total_reclaimed_bytes": vs_total_reclaimed,
            "vs_source_total_reclaimed_mb": format_bytes_mb(vs_total_reclaimed),
            "before_page_count": before_pages,
            "after_page_count": after_pages,
            "before_freelist_count": before_free,
            "after_freelist_count": after_free,
            "before_fragmentation_pct": before_frag,
            "after_fragmentation_pct": after_frag,
            "before_query_ms": before_q_ms,
            "after_query_ms": after_q_ms,
            "query_delta_ms": round(before_q_ms - after_q_ms, 3),
            "speedup_ratio": speedup,
            "benchmark_before": bench_before,
            "benchmark_after": bench_after,
            "vacuum_elapsed_ms": vacuum_elapsed_ms,
        })
    except sqlite3.DatabaseError as exc:
        result["status"] = "error"
        result["error"] = redact_text(exc)
    finally:
        for c in (dst_conn, src_conn):
            if c is not None:
                try:
                    c.close()
                except sqlite3.Error:
                    pass
        _cleanup_sqlite_files(sandbox_file)
        result["sandbox_cleaned"] = not sandbox_file.exists()

    sha_after = sha256_file(src_path)
    result["source_sha256_after"] = sha_after
    result["source_unchanged"] = sha_before == sha_after
    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
    return result


def load_targets_file(targets_path: Path) -> list[Path]:
    raw = targets_path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return []
    if raw.startswith("["):
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError("JSON targets file must contain an array of paths")
        return [Path(str(item)).expanduser() for item in data if str(item).strip()]
    paths: list[Path] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        paths.append(Path(s).expanduser())
    return paths


def discover_default_fleet(scan_dir: Path | None = None) -> list[Path]:
    seen: set[str] = set()
    found: list[Path] = []

    def _add(p: Path) -> None:
        try:
            resolved = p.resolve()
        except OSError:
            return
        key = str(resolved).lower()
        if key in seen or not resolved.is_file():
            return
        seen.add(key)
        found.append(resolved)

    roots: list[Path] = [Path(scan_dir)] if scan_dir is not None else [Path.cwd()]
    for root in roots:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d for d in dirnames
                if d not in SKIP_DIR_NAMES
                and not d.startswith("_archive")
                and not d.startswith(".chrome")
            ]
            rel_depth = len(Path(dirpath).relative_to(root).parts)
            if rel_depth >= 4:
                dirnames[:] = []
            for fname in filenames:
                fp = Path(dirpath) / fname
                if fp.suffix.lower() in DB_EXTENSIONS:
                    _add(fp)

    found.sort(key=lambda p: -safe_file_size(p))
    return found


def _render_size_wal_svg(databases: list[dict[str, Any]]) -> str:
    if not databases:
        return '<svg viewBox="0 0 760 80" class="chart-svg"><text x="20" y="45" fill="#94a3b8" font-size="13">暂无数据库数据</text></svg>'

    items = databases[:14]
    max_mb = max((max(0.01, float(d.get("db_mb", 0.0)) + float(d.get("wal_mb", 0.0))) for d in items), default=1.0)
    row_h = 30
    top_pad = 30
    left_pad = 175
    right_pad = 120
    chart_w = 760 - left_pad - right_pad
    height = top_pad + len(items) * row_h + 24

    parts = [
        f'<svg viewBox="0 0 760 {height}" role="img" aria-label="数据库与 WAL 体积对比" class="chart-svg">',
        '<rect x="0" y="0" width="760" height="' + str(height) + '" rx="10" fill="#0f172a"/>',
        '<rect x="' + str(left_pad) + '" y="10" width="12" height="10" rx="2" fill="#38bdf8"/>',
        '<text x="' + str(left_pad + 18) + '" y="19" fill="#cbd5e1" font-size="11">主库 DB (MB)</text>',
        '<rect x="' + str(left_pad + 115) + '" y="10" width="12" height="10" rx="2" fill="#f59e0b"/>',
        '<text x="' + str(left_pad + 133) + '" y="19" fill="#cbd5e1" font-size="11">WAL 文件 (MB)</text>',
    ]

    for i, d in enumerate(items):
        y = top_pad + i * row_h
        name = escape_html(d.get("name", "unknown"))
        if len(d.get("name", "")) > 22:
            name = escape_html(d.get("name", "")[:19] + "…")
        db_mb = float(d.get("db_mb", 0.0))
        wal_mb = float(d.get("wal_mb", 0.0))
        db_w = max(2.0 if db_mb > 0 else 0.0, (db_mb / max_mb) * chart_w)
        wal_w = max(2.0 if wal_mb > 0 else 0.0, (wal_mb / max_mb) * chart_w)
        if db_w + wal_w > chart_w:
            scale = chart_w / (db_w + wal_w)
            db_w *= scale
            wal_w *= scale

        parts.append(f'<text x="{left_pad - 10}" y="{y + 15}" text-anchor="end" fill="#e2e8f0" font-size="11">{name}</text>')
        parts.append(f'<rect x="{left_pad}" y="{y + 4}" width="{chart_w}" height="15" rx="4" fill="#1e293b"/>')
        if db_w > 0:
            parts.append(f'<rect x="{left_pad}" y="{y + 4}" width="{db_w:.2f}" height="15" rx="4" fill="#38bdf8"/>')
        if wal_w > 0:
            parts.append(f'<rect x="{left_pad + db_w:.2f}" y="{y + 4}" width="{wal_w:.2f}" height="15" rx="3" fill="#f59e0b"/>')
        label = f"{db_mb:.2f} MB" + (f" (+{wal_mb:.2f})" if wal_mb > 0 else "")
        parts.append(f'<text x="{left_pad + chart_w + 8}" y="{y + 15}" fill="#94a3b8" font-size="11">{escape_html(label)}</text>')

    parts.append("</svg>")
    return "\n".join(parts)


def _render_frag_svg(databases: list[dict[str, Any]]) -> str:
    if not databases:
        return '<svg viewBox="0 0 760 80" class="chart-svg"><text x="20" y="45" fill="#94a3b8" font-size="13">暂无碎片率数据</text></svg>'

    items = sorted(databases, key=lambda d: (-float(d.get("fragmentation_pct", 0.0)), d.get("name", "")))[:14]
    row_h = 30
    top_pad = 30
    left_pad = 175
    right_pad = 90
    chart_w = 760 - left_pad - right_pad
    max_pct = max(35.0, max((float(d.get("fragmentation_pct", 0.0)) for d in items), default=0.0))
    height = top_pad + len(items) * row_h + 28

    warn_x = left_pad + (15.0 / max_pct) * chart_w
    crit_x = left_pad + (30.0 / max_pct) * chart_w

    parts = [
        f'<svg viewBox="0 0 760 {height}" role="img" aria-label="B-Tree 空闲页碎片率对比" class="chart-svg">',
        f'<rect x="0" y="0" width="760" height="{height}" rx="10" fill="#0f172a"/>',
        f'<line x1="{warn_x:.1f}" y1="{top_pad - 6}" x2="{warn_x:.1f}" y2="{height - 16}" stroke="#f59e0b" stroke-dasharray="4 3" stroke-width="1"/>',
        f'<text x="{warn_x:.1f}" y="18" text-anchor="middle" fill="#f59e0b" font-size="10">关注 15%</text>',
        f'<line x1="{crit_x:.1f}" y1="{top_pad - 6}" x2="{crit_x:.1f}" y2="{height - 16}" stroke="#ef4444" stroke-dasharray="4 3" stroke-width="1"/>',
        f'<text x="{crit_x:.1f}" y="18" text-anchor="middle" fill="#ef4444" font-size="10">告警 30%</text>',
    ]

    for i, d in enumerate(items):
        y = top_pad + i * row_h
        raw_name = str(d.get("name", "unknown"))
        name = escape_html(raw_name[:19] + "…" if len(raw_name) > 22 else raw_name)
        frag = float(d.get("fragmentation_pct", 0.0))
        bar_w = max(2.0 if frag > 0 else 0.0, min(chart_w, (frag / max_pct) * chart_w))
        color = "#22c55e"
        if frag >= 30.0:
            color = "#ef4444"
        elif frag >= 15.0:
            color = "#f59e0b"
        elif frag >= 5.0:
            color = "#38bdf8"
        parts.append(f'<text x="{left_pad - 10}" y="{y + 15}" text-anchor="end" fill="#e2e8f0" font-size="11">{name}</text>')
        parts.append(f'<rect x="{left_pad}" y="{y + 4}" width="{chart_w}" height="15" rx="4" fill="#1e293b"/>')
        if bar_w > 0:
            parts.append(f'<rect x="{left_pad}" y="{y + 4}" width="{bar_w:.2f}" height="15" rx="4" fill="{color}"/>')
        parts.append(f'<text x="{left_pad + chart_w + 8}" y="{y + 15}" fill="#cbd5e1" font-size="11">{frag:.2f}%</text>')

    parts.append("</svg>")
    return "\n".join(parts)


def render_fleet_html(fleet_report: dict[str, Any]) -> str:
    summary = fleet_report.get("summary", {})
    databases = fleet_report.get("databases", [])

    size_svg = _render_size_wal_svg(databases)
    frag_svg = _render_frag_svg(databases)

    grade_cls = {
        "HEALTHY": "badge-healthy",
        "WARN": "badge-warn",
        "CRITICAL": "badge-critical",
        "ERROR": "badge-error",
    }

    rows_html: list[str] = []
    rec_blocks: list[str] = []

    for db in databases:
        g = str(db.get("grade", "ERROR"))
        g_label = escape_html(db.get("grade_label", "异常"))
        b_cls = grade_cls.get(g, "badge-error")
        integrity_txt = "通过" if db.get("integrity_ok") else ("异常: " + "; ".join(db.get("integrity_messages", [])[:2]))
        if db.get("status") != "ok":
            integrity_txt = f"读取失败: {db.get('error', 'unknown')}"
        explain = db.get("explain_audit") or {}
        rec_count = len(explain.get("recommendations", []))
        unindexed_count = int(db.get("unindexed_large_table_count", 0))

        rows_html.append(
            "<tr>"
            f"<td><div class='db-name'>{escape_html(db.get('name'))}</div>"
            f"<div class='db-path'>{escape_html(db.get('path_redacted'))}</div></td>"
            f"<td><span class='badge {b_cls}'>{g_label} · {int(db.get('health_score', 0))}</span></td>"
            f"<td class='num'>{float(db.get('db_mb', 0.0)):.2f}</td>"
            f"<td class='num'>{float(db.get('wal_mb', 0.0)):.2f}</td>"
            f"<td class='num'>{float(db.get('wal_bloat_ratio', 0.0)):.2f}x</td>"
            f"<td class='num'>{float(db.get('fragmentation_pct', 0.0)):.2f}%</td>"
            f"<td class='num'>{int(db.get('table_count', 0))} / {int(db.get('total_rows', 0)):,}</td>"
            f"<td class='num'>{unindexed_count}</td>"
            f"<td class='num'>{rec_count}</td>"
            f"<td>{escape_html(db.get('journal_mode', '-'))}</td>"
            f"<td class='integrity'>{escape_html(integrity_txt)}</td>"
            "</tr>"
        )

        recs = explain.get("recommendations", [])
        if recs:
            safe_db_title = _sql_comment_safe(db.get("name"))
            safe_db_path = _sql_comment_safe(redact_path(db.get("path_redacted", "")))
            sql_lines = [f"-- {safe_db_title} ({safe_db_path})"]
            for rec in recs[:25]:
                safe_sev = _sql_comment_safe(rec.get("severity"))
                safe_tbl = _sql_comment_safe(rec.get("table"))
                safe_col = _sql_comment_safe(rec.get("column"))
                safe_cat = _sql_comment_safe(rec.get("category"))
                sql_lines.append(
                    f"-- [{safe_sev}] {safe_tbl}.{safe_col} "
                    f"(rows={int(rec.get('row_count', 0))}, {safe_cat})"
                )
                sql_lines.append(_clean_surrogates(str(rec.get("suggested_sql", ""))))
            joined_sql = escape_html("\n".join(sql_lines))
            rec_blocks.append(
                "<div class='rec-card'>"
                f"<div class='rec-head'><span class='db-name'>{escape_html(db.get('name'))}</span>"
                f"<span class='chip'>{len(recs)} 条索引建议</span></div>"
                f"<pre class='sql-block'><code>{joined_sql}</code></pre>"
                "</div>"
            )

    if not rec_blocks:
        rec_blocks.append("<div class='empty-state'>未检测到需要补充索引的常见全表扫描模式。</div>")

    title = escape_html("SQLite 全家桶只读体检与慢查询审计报告")
    generated_at = escape_html(fleet_report.get("generated_at", now_iso()))

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  :root {{
    --bg: #0f172a;
    --surface: #162033;
    --surface-2: #1e293b;
    --border: #334155;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --crit: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px 20px 48px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1280px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-end;
    gap: 12px;
    padding-bottom: 18px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 22px;
  }}
  h1 {{ margin: 0; font-size: 22px; font-weight: 650; letter-spacing: 0.2px; }}
  .sub {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .ro-pill {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: rgba(56, 189, 248, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.4);
    color: #bae6fd;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
  }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 14px;
    margin-bottom: 22px;
  }}
  .kpi {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px 16px;
  }}
  .kpi-label {{ color: var(--muted); font-size: 12px; }}
  .kpi-value {{ font-size: 24px; font-weight: 700; margin-top: 4px; color: var(--text); }}
  .kpi-note {{ color: var(--muted); font-size: 11px; margin-top: 2px; }}
  .charts-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
    gap: 16px;
    margin-bottom: 22px;
  }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
    margin-bottom: 20px;
  }}
  .card h2 {{ margin: 0 0 12px; font-size: 15px; font-weight: 650; color: #e2e8f0; }}
  .chart-svg {{ width: 100%; height: auto; display: block; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 10px 8px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 12px; white-space: nowrap; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  tr:hover td {{ background: rgba(30, 41, 59, 0.7); }}
  .db-name {{ font-weight: 600; color: var(--text); }}
  .db-path {{ color: var(--muted); font-size: 11px; word-break: break-all; margin-top: 2px; }}
  .integrity {{ font-size: 12px; color: #cbd5e1; max-width: 240px; word-break: break-word; }}
  .badge {{
    display: inline-block;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
    white-space: nowrap;
  }}
  .badge-healthy {{ background: rgba(34, 197, 94, 0.16); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.4); }}
  .badge-warn {{ background: rgba(245, 158, 11, 0.16); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.4); }}
  .badge-critical {{ background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.45); }}
  .badge-error {{ background: rgba(148, 163, 184, 0.16); color: #e2e8f0; border: 1px solid rgba(148, 163, 184, 0.4); }}
  .rec-card {{
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
    margin-bottom: 12px;
  }}
  .rec-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; gap: 10px; }}
  .chip {{
    font-size: 11px;
    color: #bae6fd;
    background: rgba(56, 189, 248, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.35);
    padding: 2px 8px;
    border-radius: 999px;
  }}
  pre.sql-block {{
    margin: 0;
    padding: 10px 12px;
    background: #0f172a;
    border: 1px solid #334155;
    border-radius: 8px;
    overflow-x: auto;
    font-family: "Cascadia Code", Consolas, monospace;
    font-size: 12px;
    color: #e2e8f0;
    line-height: 1.5;
  }}
  .empty-state {{ color: var(--muted); font-size: 13px; padding: 8px 0; }}
  footer {{ color: var(--muted); font-size: 12px; text-align: center; margin-top: 28px; }}
  @media (max-width: 720px) {{
    body {{ padding: 14px 12px 32px; }}
    .charts-grid {{ grid-template-columns: 1fr; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>{title}</h1>
      <div class="sub">生成时间：{generated_at} · sqlite-doctor v{escape_html(VERSION)} · 耗时 {float(summary.get('elapsed_ms', 0.0)):.1f} ms</div>
    </div>
    <div class="ro-pill">强制只读 mode=ro&amp;immutable=0 · 零写盘审计</div>
  </header>

  <section class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">体检数据库数</div>
      <div class="kpi-value">{int(summary.get('db_count', 0))}</div>
      <div class="kpi-note">健康 {int(summary.get('healthy_count', 0))} / 关注 {int(summary.get('warn_count', 0))} / 告警 {int(summary.get('critical_count', 0))} / 异常 {int(summary.get('error_count', 0))}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">总容量（含 WAL）</div>
      <div class="kpi-value">{float(summary.get('total_mb', 0.0)):.2f} MB</div>
      <div class="kpi-note">主库 {float(summary.get('total_db_mb', 0.0)):.2f} MB · WAL {float(summary.get('total_wal_mb', 0.0)):.2f} MB</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">平均碎片率</div>
      <div class="kpi-value">{float(summary.get('avg_fragmentation_pct', 0.0)):.2f}%</div>
      <div class="kpi-note">估算可回收 {float(summary.get('total_reclaimable_est_mb', 0.0)):.2f} MB</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">无辅助索引大表</div>
      <div class="kpi-value">{int(summary.get('total_unindexed_large_tables', 0))}</div>
      <div class="kpi-note">阈值：&gt;{LARGE_TABLE_ROWS:,} 行且除主键外 0 辅助索引</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">索引优化建议</div>
      <div class="kpi-value">{int(summary.get('total_recommendations', 0))}</div>
      <div class="kpi-note">全表扫描探测命中 {int(summary.get('total_full_scans', 0))} 次</div>
    </div>
  </section>

  <section class="charts-grid">
    <div class="card">
      <h2>主库与 WAL 体积分布 (MB)</h2>
      {size_svg}
    </div>
    <div class="card">
      <h2>B-Tree 空闲页碎片率对比 (%)</h2>
      {frag_svg}
    </div>
  </section>

  <section class="card">
    <h2>逐库只读体检明细</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>数据库</th>
            <th>健康评级</th>
            <th class="num">主库 MB</th>
            <th class="num">WAL MB</th>
            <th class="num">WAL 比</th>
            <th class="num">碎片率</th>
            <th class="num">表数 / 总行数</th>
            <th class="num">大表缺索引</th>
            <th class="num">建议索引</th>
            <th>日志模式</th>
            <th>完整性 (quick_check)</th>
          </tr>
        </thead>
        <tbody>
          {"".join(rows_html)}
        </tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>可复制的 CREATE INDEX 优化建议</h2>
    {"".join(rec_blocks)}
  </section>

  <footer>离线单文件生成 · 零外网资源 · 用户路径与敏感字面量已脱敏 · 仅供只读诊断参考</footer>
</div>
</body>
</html>
"""


def run_fleet_audit(
    targets: list[Path] | None = None,
    *,
    skip_quick_check: bool = False,
    min_rows: int = 0,
    html_out: Path | None = None,
    json_out: Path | None = None,
    timeout_sec: float = 3.0,
) -> dict[str, Any]:
    started = time.perf_counter()
    db_list = targets if targets is not None else discover_default_fleet()

    databases: list[dict[str, Any]] = []
    healthy = warn = critical = error = 0
    total_db_bytes = 0
    total_wal_bytes = 0
    total_bytes = 0
    total_reclaim_est = 0
    total_unindexed = 0
    total_recommendations = 0
    total_full_scans = 0
    frag_values: list[float] = []

    for db_path in db_list:
        insp = inspect_database(db_path, skip_quick_check=skip_quick_check, timeout_sec=timeout_sec)
        exp = explain_audit_database(db_path, min_rows=min_rows, timeout_sec=timeout_sec)
        insp["explain_audit"] = exp
        databases.append(insp)

        g = insp.get("grade", "ERROR")
        if g == "HEALTHY":
            healthy += 1
        elif g == "WARN":
            warn += 1
        elif g == "CRITICAL":
            critical += 1
        else:
            error += 1

        total_db_bytes += int(insp.get("db_bytes", 0))
        total_wal_bytes += int(insp.get("wal_bytes", 0))
        total_bytes += int(insp.get("total_bytes", 0))
        total_reclaim_est += int(insp.get("reclaimable_est_bytes", 0))
        total_unindexed += int(insp.get("unindexed_large_table_count", 0))
        total_recommendations += len(exp.get("recommendations", []))
        total_full_scans += int(exp.get("full_scan_count", 0))
        if insp.get("status") == "ok":
            frag_values.append(float(insp.get("fragmentation_pct", 0.0)))

    avg_frag = round(sum(frag_values) / len(frag_values), 2) if frag_values else 0.0
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

    report: dict[str, Any] = {
        "tool": "sqlite-doctor",
        "version": VERSION,
        "generated_at": now_iso(),
        "readonly_mode": "mode=ro&immutable=0",
        "summary": {
            "db_count": len(databases),
            "healthy_count": healthy,
            "warn_count": warn,
            "critical_count": critical,
            "error_count": error,
            "total_db_bytes": total_db_bytes,
            "total_wal_bytes": total_wal_bytes,
            "total_bytes": total_bytes,
            "total_db_mb": format_bytes_mb(total_db_bytes),
            "total_wal_mb": format_bytes_mb(total_wal_bytes),
            "total_mb": format_bytes_mb(total_bytes),
            "avg_fragmentation_pct": avg_frag,
            "total_reclaimable_est_bytes": total_reclaim_est,
            "total_reclaimable_est_mb": format_bytes_mb(total_reclaim_est),
            "total_unindexed_large_tables": total_unindexed,
            "total_recommendations": total_recommendations,
            "total_full_scans": total_full_scans,
            "elapsed_ms": elapsed_ms,
        },
        "databases": databases,
    }

    if json_out is not None:
        _write_safe_report_file(
            json_out,
            json.dumps(_sanitize_obj_surrogates(report), ensure_ascii=False, indent=2),
            protected_dbs=db_list,
        )

    if html_out is not None:
        _write_safe_report_file(
            html_out,
            render_fleet_html(report),
            protected_dbs=db_list,
        )

    return report


def _write_safe_report_file(
    out_path: Path,
    content: str,
    *,
    protected_dbs: Sequence[Path] = (),
) -> None:
    """Atomically write report text while refusing symlinks, junctions, and SQLite DB overwrites."""
    low_name = out_path.name.lower()
    if out_path.suffix.lower() in _FORBIDDEN_REPORT_EXTS or low_name.endswith(("-wal", "-shm", "-journal")):
        raise ValueError(f"Refusing to write report to database or protected file extension: {out_path}")

    if os.path.lexists(out_path):
        if _is_reparse_or_symlink(out_path):
            raise ValueError(f"Refusing to write report through symlink or NTFS reparse point: {out_path}")
        if out_path.is_dir():
            raise ValueError(f"Report output target is a directory: {out_path}")

    if os.path.lexists(out_path.parent) and _is_reparse_or_symlink(out_path.parent):
        raise ValueError(f"Refusing to write report inside symlink or reparse-point directory: {out_path.parent}")

    out_abs_norm = os.path.normcase(os.path.abspath(_strip_win_extended_prefix(str(out_path))))
    out_exists = os.path.exists(out_path)
    for db_p in protected_dbs:
        base_str = _strip_win_extended_prefix(str(db_p))
        for suffix in ("", "-wal", "-shm", "-journal"):
            cand = Path(f"{base_str}{suffix}")
            cand_norm = os.path.normcase(os.path.abspath(str(cand)))
            if out_abs_norm == cand_norm:
                raise ValueError(f"Refusing to overwrite audited database or sidecar: {cand}")
            if out_exists and os.path.exists(cand):
                try:
                    if os.path.samefile(out_path, cand):
                        raise ValueError(f"Refusing to overwrite hardlinked/aliased database file: {cand}")
                except OSError:
                    pass

    if out_exists:
        try:
            with out_path.open("rb") as fh:
                magic = fh.read(16)
            if magic == b"SQLite format 3\x00":
                raise ValueError(f"Refusing to overwrite existing SQLite database file: {out_path}")
        except OSError:
            pass

    out_path.parent.mkdir(parents=True, exist_ok=True)
    if _is_reparse_or_symlink(out_path.parent):
        raise ValueError(f"Refusing to write report inside symlink or reparse-point directory: {out_path.parent}")

    safe_bytes = _clean_surrogates(content).encode("utf-8", errors="replace")
    tmp_path = out_path.parent / f".{out_path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(safe_bytes)
        os.replace(tmp_path, out_path)
    finally:
        if os.path.lexists(tmp_path):
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _sanitize_obj_surrogates(obj: Any) -> Any:
    if isinstance(obj, str):
        return _clean_surrogates(obj)
    if isinstance(obj, list):
        return [_sanitize_obj_surrogates(x) for x in obj]
    if isinstance(obj, tuple):
        return [_sanitize_obj_surrogates(x) for x in obj]
    if isinstance(obj, dict):
        return {
            (_clean_surrogates(k) if isinstance(k, str) else k): _sanitize_obj_surrogates(v)
            for k, v in obj.items()
        }
    return obj


def _write_json_out(
    data: dict[str, Any],
    json_out: str | None,
    *,
    protected_dbs: Sequence[Path | str] = (),
) -> None:
    if json_out:
        out_path = Path(json_out)
        prot = [Path(p) for p in protected_dbs]
        _write_safe_report_file(
            out_path,
            json.dumps(_sanitize_obj_surrogates(data), ensure_ascii=False, indent=2),
            protected_dbs=prot,
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sqlite_doctor.py",
        description="Read-only SQLite B-Tree fragmentation auditor, WAL bloat detector, EXPLAIN QUERY PLAN advisor, and sandbox VACUUM benchmarker.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_insp = sub.add_parser("inspect", help="Read-only page-level, WAL, integrity, and schema audit")
    p_insp.add_argument("db_path", help="Path to SQLite database file")
    p_insp.add_argument("--skip-quick-check", action="store_true", help="Skip PRAGMA quick_check")
    p_insp.add_argument("--json-out", help="Write JSON report to path")

    p_exp = sub.add_parser("explain-audit", help="Read-only EXPLAIN QUERY PLAN full-table-scan detector")
    p_exp.add_argument("db_path", help="Path to SQLite database file")
    p_exp.add_argument("--min-rows", type=int, default=0, help="Only audit tables with at least N rows")
    p_exp.add_argument("--json-out", help="Write JSON report to path")

    p_vac = sub.add_parser("sandbox-vacuum", help="Benchmark VACUUM + ANALYZE on an isolated backup copy")
    p_vac.add_argument("db_path", help="Path to SQLite database file")
    p_vac.add_argument("--sandbox-dir", help="Custom temporary sandbox directory")
    p_vac.add_argument("--json-out", help="Write JSON report to path")

    p_flt = sub.add_parser("fleet-audit", help="Audit SQLite files under --dir (default: cwd) or --targets and render offline HTML report")
    p_flt.add_argument("--dir", dest="scan_dir", help="Directory to scan recursively for SQLite DBs (default: current directory)")
    p_flt.add_argument("--targets", help="Text or JSON file containing target DB paths")
    p_flt.add_argument("--skip-quick-check", action="store_true", help="Skip PRAGMA quick_check")
    p_flt.add_argument("--min-rows", type=int, default=0, help="Minimum rows for explain-audit probes")
    p_flt.add_argument("--html", help="Output path for dark blue-gray offline HTML report")
    p_flt.add_argument("--json-out", help="Output path for JSON fleet report")

    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "inspect":
            report = inspect_database(args.db_path, skip_quick_check=args.skip_quick_check)
            _write_json_out(report, args.json_out, protected_dbs=(args.db_path,))
            print(json.dumps(_sanitize_obj_surrogates(report), ensure_ascii=False, indent=2))
            return 0 if report.get("status") == "ok" else 2

        if args.command == "explain-audit":
            report = explain_audit_database(args.db_path, min_rows=args.min_rows)
            _write_json_out(report, args.json_out, protected_dbs=(args.db_path,))
            print(json.dumps(_sanitize_obj_surrogates(report), ensure_ascii=False, indent=2))
            return 0 if report.get("status") == "ok" else 2

        if args.command == "sandbox-vacuum":
            report = sandbox_vacuum(args.db_path, sandbox_dir=args.sandbox_dir)
            _write_json_out(report, args.json_out, protected_dbs=(args.db_path,))
            print(json.dumps(_sanitize_obj_surrogates(report), ensure_ascii=False, indent=2))
            return 0 if report.get("status") == "ok" and report.get("source_unchanged") else 2

        if args.command == "fleet-audit":
            if args.targets:
                targets = load_targets_file(Path(args.targets))
            else:
                targets = discover_default_fleet(Path(args.scan_dir) if args.scan_dir else Path.cwd())
            html_out = Path(args.html) if args.html else None
            json_out = Path(args.json_out) if args.json_out else None
            report = run_fleet_audit(
                targets=targets,
                skip_quick_check=args.skip_quick_check,
                min_rows=args.min_rows,
                html_out=html_out,
                json_out=json_out,
            )
            summary_payload = {
                "summary": report["summary"],
                "html_out": redact_path(html_out) if html_out else None,
                "json_out": redact_path(json_out) if json_out else None,
                "databases": [
                    {
                        "name": d["name"],
                        "status": d["status"],
                        "grade": d["grade"],
                        "db_mb": d["db_mb"],
                        "wal_mb": d["wal_mb"],
                        "fragmentation_pct": d["fragmentation_pct"],
                        "integrity_ok": d["integrity_ok"],
                        "unindexed_large_table_count": d["unindexed_large_table_count"],
                        "recommendation_count": len((d.get("explain_audit") or {}).get("recommendations", [])),
                        "elapsed_ms": d["elapsed_ms"],
                    }
                    for d in report["databases"]
                ],
            }
            print(json.dumps(_sanitize_obj_surrogates(summary_payload), ensure_ascii=False, indent=2))
            return 0
    except ValueError as exc:
        print(json.dumps({"status": "error", "error": redact_text(str(exc))}, ensure_ascii=False), file=sys.stderr)
        return 2

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
