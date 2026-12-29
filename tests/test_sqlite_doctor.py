#!/usr/bin/env python3
"""Offline unit tests for sqlite_doctor.py (pure stdlib, 0 external deps)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import html
import io
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parents[1]
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

import sqlite_doctor as sd


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _create_fragmented_db(db_path: Path, keep_rows: int = 200, total_rows: int = 2500) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA auto_vacuum = NONE")
    conn.execute(
        """
        CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            payload TEXT NOT NULL
        )
        """
    )
    rows = [
        (i % 50, "active" if i % 2 == 0 else "archived", f"2026-12-29T10:{i % 60:02d}:00Z", "X" * 300)
        for i in range(total_rows)
    ]
    conn.executemany(
        "INSERT INTO events (session_id, status, created_at, payload) VALUES (?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    conn.execute("DELETE FROM events WHERE id > ?", (keep_rows,))
    conn.commit()
    conn.close()


class SqliteDoctorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="sqlite_doctor_test_")
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_01_build_ro_uri_handles_unicode_spaces_and_special_chars(self) -> None:
        special = self.root / "目录 空格 #hash" / "测试库.db"
        special.parent.mkdir(parents=True, exist_ok=True)
        special.write_bytes(b"")
        uri = sd.build_ro_uri(special)
        self.assertTrue(uri.startswith("file:"))
        self.assertTrue(uri.endswith("?mode=ro&immutable=0"))
        self.assertNotIn(" ", uri)
        self.assertNotIn("#hash", uri)
        self.assertIn("%23hash", uri)

        # Pure path with '?' (forbidden on Windows disk, still valid for URI encoding check)
        q_uri = sd.build_ro_uri(Path(r"C:\tmp\a?b#c\demo.db"))
        self.assertIn("%3Fb", q_uri)
        self.assertIn("%23c", q_uri)
        self.assertTrue(q_uri.endswith("?mode=ro&immutable=0"))

    def test_02_inspect_readonly_does_not_modify_file_or_create_sidecars(self) -> None:
        db = self.root / "ro_check.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
        conn.execute("INSERT INTO notes (body) VALUES ('hello')")
        conn.commit()
        conn.close()

        sha_before = _sha256(db)
        stat_before = db.stat()
        report = sd.inspect_database(db)
        sha_after = _sha256(db)
        stat_after = db.stat()

        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["uri_mode"], "mode=ro&immutable=0")
        self.assertEqual(sha_before, sha_after)
        self.assertEqual(stat_before.st_size, stat_after.st_size)
        self.assertEqual(stat_before.st_mtime_ns, stat_after.st_mtime_ns)
        self.assertFalse(Path(f"{db}-wal").exists())
        self.assertFalse(Path(f"{db}-shm").exists())

    def test_03_fragmentation_measurement_on_high_freelist_db(self) -> None:
        db = self.root / "frag.db"
        _create_fragmented_db(db, keep_rows=100, total_rows=2000)

        report = sd.inspect_database(db)
        self.assertEqual(report["status"], "ok")
        self.assertGreater(report["page_size"], 0)
        self.assertGreater(report["page_count"], 0)
        self.assertGreater(report["freelist_count"], 0)
        expected_pct = round(report["freelist_count"] / report["page_count"] * 100.0, 2)
        self.assertAlmostEqual(report["fragmentation_pct"], expected_pct, places=2)
        self.assertGreater(report["fragmentation_pct"], 50.0)
        self.assertTrue(report["integrity_ok"])
        self.assertIn(report["grade"], ("WARN", "CRITICAL"))

    def test_04_wal_bloat_detection_and_grade_escalation(self) -> None:
        db = self.root / "wal_bloat.db"
        conn = sqlite3.connect(str(db))
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
        conn.execute("INSERT INTO t (v) VALUES ('seed')")
        conn.commit()
        conn.close()

        # Simulate a bloated WAL sidecar file (20 MB)
        wal = Path(f"{db}-wal")
        wal.write_bytes(b"\x00" * (20 * 1024 * 1024))

        report = sd.inspect_database(db)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["wal_bytes"], 20 * 1024 * 1024)
        self.assertTrue(report["wal_bloated"])
        self.assertGreater(report["wal_bloat_ratio"], 100.0)
        self.assertEqual(report["grade"], "CRITICAL")

    def test_05_unindexed_large_table_flagged_and_indexed_table_clean(self) -> None:
        db = self.root / "large_tables.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE bad_logs (id INTEGER PRIMARY KEY, status TEXT, created_at TEXT)")
        conn.execute("CREATE TABLE good_logs (id INTEGER PRIMARY KEY, status TEXT, created_at TEXT)")
        conn.execute("CREATE INDEX idx_good_status ON good_logs (status)")
        conn.executemany(
            "INSERT INTO bad_logs (status, created_at) VALUES (?, ?)",
            [("ok", f"2026-12-29T00:00:{i % 60:02d}Z") for i in range(1200)],
        )
        conn.executemany(
            "INSERT INTO good_logs (status, created_at) VALUES (?, ?)",
            [("ok", f"2026-12-29T00:00:{i % 60:02d}Z") for i in range(1200)],
        )
        conn.commit()
        conn.close()

        report = sd.inspect_database(db)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["unindexed_large_table_count"], 1)
        self.assertEqual(report["unindexed_large_tables"][0]["table"], "bad_logs")
        self.assertEqual(report["unindexed_large_tables"][0]["row_count"], 1200)

    def test_06_explain_audit_detects_full_scan_and_suggests_create_index(self) -> None:
        db = self.root / "explain_scan.db"
        conn = sqlite3.connect(str(db))
        conn.execute(
            """
            CREATE TABLE orders (
                id INTEGER PRIMARY KEY,
                customer_id INTEGER,
                status TEXT,
                created_at TEXT
            )
            """
        )
        conn.executemany(
            "INSERT INTO orders (customer_id, status, created_at) VALUES (?, ?, ?)",
            [(i % 20, "paid", f"2026-12-29T12:{i % 60:02d}:00Z") for i in range(1100)],
        )
        conn.commit()
        conn.close()

        report = sd.explain_audit_database(db)
        self.assertEqual(report["status"], "ok")
        self.assertGreaterEqual(report["full_scan_count"], 3)
        rec_cols = {r["column"] for r in report["recommendations"]}
        self.assertTrue({"customer_id", "status", "created_at"}.issubset(rec_cols))
        for rec in report["recommendations"]:
            self.assertTrue(rec["suggested_sql"].startswith("CREATE INDEX IF NOT EXISTS "))
            self.assertEqual(rec["severity"], "HIGH")

    def test_07_explain_audit_recognizes_existing_indexes(self) -> None:
        db = self.root / "explain_indexed.db"
        conn = sqlite3.connect(str(db))
        conn.execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, project_id INTEGER, status TEXT, updated_at TEXT)"
        )
        conn.execute("CREATE INDEX idx_items_proj ON items (project_id)")
        conn.execute("CREATE INDEX idx_items_status ON items (status)")
        conn.execute("CREATE INDEX idx_items_updated ON items (updated_at)")
        conn.executemany(
            "INSERT INTO items (project_id, status, updated_at) VALUES (?, ?, ?)",
            [(i % 10, "open", f"2026-12-29T08:{i % 60:02d}:00Z") for i in range(250)],
        )
        conn.commit()
        conn.close()

        report = sd.explain_audit_database(db)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["full_scan_count"], 0)
        self.assertGreaterEqual(report["indexed_count"], 3)
        self.assertEqual(report["recommendations"], [])

    def test_08_sandbox_vacuum_shrinks_copy_cleans_up_and_keeps_source_unchanged(self) -> None:
        db = self.root / "vac_target.db"
        sb = self.root / "sandbox"
        _create_fragmented_db(db, keep_rows=100, total_rows=2500)
        sha_before = _sha256(db)

        report = sd.sandbox_vacuum(db, sandbox_dir=sb)
        sha_after = _sha256(db)

        self.assertEqual(report["status"], "ok")
        self.assertTrue(report["source_unchanged"])
        self.assertEqual(sha_before, sha_after)
        self.assertTrue(report["sandbox_cleaned"])
        self.assertEqual(list(sb.glob("*.sandbox.db*")), [])
        self.assertGreater(report["reclaimed_bytes"], 0)
        self.assertLess(report["after_bytes"], report["before_bytes"])
        self.assertEqual(report["after_freelist_count"], 0)
        self.assertEqual(report["after_fragmentation_pct"], 0.0)

    def test_09_sandbox_vacuum_reports_benchmark_timings(self) -> None:
        db = self.root / "bench.db"
        sb = self.root / "sandbox_bench"
        _create_fragmented_db(db, keep_rows=300, total_rows=1000)
        report = sd.sandbox_vacuum(db, sandbox_dir=sb)
        self.assertEqual(report["status"], "ok")
        self.assertGreaterEqual(report["before_query_ms"], 0.0)
        self.assertGreaterEqual(report["after_query_ms"], 0.0)
        self.assertGreaterEqual(len(report["benchmark_before"]), 1)
        self.assertEqual(len(report["benchmark_before"]), len(report["benchmark_after"]))

    def test_10_corrupt_header_db_degrades_gracefully(self) -> None:
        db = self.root / "corrupt.db"
        db.write_bytes(b"NOT_A_VALID_SQLITE_FILE_HEADER_1234567890")
        insp = sd.inspect_database(db)
        exp = sd.explain_audit_database(db)
        vac = sd.sandbox_vacuum(db, sandbox_dir=self.root / "sb")
        self.assertEqual(insp["status"], "error")
        self.assertEqual(insp["grade"], "ERROR")
        self.assertFalse(insp["integrity_ok"])
        self.assertEqual(exp["status"], "error")
        self.assertEqual(vac["status"], "error")

    def test_11_corrupt_btree_body_caught_by_quick_check(self) -> None:
        db = self.root / "corrupt_body.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT)")
        conn.executemany("INSERT INTO t (body) VALUES (?)", [("A" * 500,) for _ in range(120)])
        conn.commit()
        conn.close()

        raw = bytearray(db.read_bytes())
        # Corrupt the B-tree page header + cell pointers on page 2 (keep page 1 SQLite header intact)
        self.assertGreater(len(raw), 16384)
        for off in range(4096, len(raw) - 512, 4096):
            raw[off:off + 64] = b"\xff" * 64
        db.write_bytes(bytes(raw))

        insp = sd.inspect_database(db)
        self.assertFalse(insp["integrity_ok"])
        self.assertIn(insp["grade"], ("CRITICAL", "ERROR"))

    def test_12_missing_file_returns_error_status_and_nonzero_cli(self) -> None:
        missing = self.root / "does_not_exist.db"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_insp = sd.main(["inspect", str(missing)])
        self.assertNotEqual(rc_insp, 0)
        self.assertEqual(json.loads(buf.getvalue())["error"], "file_not_found")

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc_exp = sd.main(["explain-audit", str(missing)])
        self.assertNotEqual(rc_exp, 0)

        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc_vac = sd.main(["sandbox-vacuum", str(missing)])
        self.assertNotEqual(rc_vac, 0)

    def test_13_empty_zero_byte_db_handled_cleanly(self) -> None:
        db = self.root / "empty.db"
        db.write_bytes(b"")
        insp = sd.inspect_database(db)
        exp = sd.explain_audit_database(db)
        self.assertEqual(insp["status"], "ok")
        self.assertEqual(insp["grade"], "HEALTHY")
        self.assertEqual(insp["table_count"], 0)
        self.assertEqual(exp["status"], "ok")
        self.assertEqual(exp["probes_run"], 0)

    def test_14_virtual_fts5_table_and_shadow_tables_no_crash_no_bogus_index(self) -> None:
        db = self.root / "fts_test.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE VIRTUAL TABLE docs_fts USING fts5(title, body)")
        conn.executemany(
            "INSERT INTO docs_fts (title, body) VALUES (?, ?)",
            [(f"Doc {i}", f"searchable content item {i}") for i in range(1200)],
        )
        conn.commit()
        conn.close()

        insp = sd.inspect_database(db)
        exp = sd.explain_audit_database(db)
        self.assertEqual(insp["status"], "ok")
        self.assertEqual(exp["status"], "ok")
        # FTS virtual & shadow tables should not trigger bogus unindexed_large warnings or CREATE INDEX recs
        self.assertEqual(insp["unindexed_large_table_count"], 0)
        self.assertEqual(exp["recommendations"], [])

    def test_15_html_theme_no_black_no_cdn_no_setinterval_and_inline_svg(self) -> None:
        db = self.root / "fleet_sample.db"
        _create_fragmented_db(db, keep_rows=150, total_rows=1200)
        html_path = self.root / "report.html"
        report = sd.run_fleet_audit(targets=[db], html_out=html_path)
        content = html_path.read_text(encoding="utf-8")

        self.assertEqual(report["summary"]["db_count"], 1)
        self.assertIn("#0f172a", content.lower())
        self.assertIn("#162033", content.lower())
        self.assertIsNone(re.search(r"#000000\b|#000\b", content, re.IGNORECASE))
        self.assertNotIn("http://", content.lower())
        self.assertNotIn("https://", content.lower())
        self.assertNotIn("setInterval", content)
        self.assertIn("<svg", content)
        self.assertIn("badge-", content)

    def test_16_html_xss_escape_and_special_identifiers(self) -> None:
        db = self.root / "xss_test.db"
        conn = sqlite3.connect(str(db))
        tbl = 'tbl"<script>alert(1)</script>'
        conn.execute(f"CREATE TABLE {sd.q_ident(tbl)} (id INTEGER PRIMARY KEY, status TEXT)")
        conn.execute(f"INSERT INTO {sd.q_ident(tbl)} (status) VALUES ('ok')")
        conn.commit()
        conn.close()

        html_path = self.root / "xss_report.html"
        report = sd.run_fleet_audit(targets=[db], html_out=html_path)
        content = html_path.read_text(encoding="utf-8")

        self.assertEqual(report["databases"][0]["status"], "ok")
        self.assertGreaterEqual(report["summary"]["total_recommendations"], 1)
        self.assertNotIn("<script>alert(1)</script>", content)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", content)

    def test_17_privacy_and_user_path_redaction(self) -> None:
        p1 = "\\".join(["C:", "Users", "SampleDemo", ".local", "memory.db"])
        p2 = "\\".join(["C:", "Users", "AltUser", "work", "a.db"])
        sk = "sk-" + "abcdefghijklmnopqrstuvwxyz"
        em = "@".join(["mail", "example.com"])
        raw = f"{p1} password=SuperSecret123 {sk} {em} {p2}"
        redacted = sd.redact_text(raw)
        self.assertNotIn("SampleDemo", redacted)
        self.assertNotIn("AltUser", redacted)
        self.assertNotIn("SuperSecret123", redacted)
        self.assertNotIn(sk, redacted)
        self.assertNotIn(em, redacted)
        self.assertIn("%USERPROFILE%", redacted)
        self.assertIn("[REDACTED", redacted)

    def test_18_fleet_audit_targets_text_and_json_and_cli(self) -> None:
        db1 = self.root / "a.db"
        db2 = self.root / "b.db"
        for d in (db1, db2):
            conn = sqlite3.connect(str(d))
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, status TEXT)")
            conn.execute("INSERT INTO items (status) VALUES ('ok')")
            conn.commit()
            conn.close()

        txt_targets = self.root / "targets.txt"
        txt_targets.write_text(f"# comment\n{db1}\n{db2}\n", encoding="utf-8")
        json_targets = self.root / "targets.json"
        json_targets.write_text(json.dumps([str(db1), str(db2)]), encoding="utf-8")

        self.assertEqual(len(sd.load_targets_file(txt_targets)), 2)
        self.assertEqual(len(sd.load_targets_file(json_targets)), 2)

        html_out = self.root / "out.html"
        json_out = self.root / "out.json"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = sd.main([
                "fleet-audit",
                "--targets", str(txt_targets),
                "--html", str(html_out),
                "--json-out", str(json_out),
            ])
        self.assertEqual(rc, 0)
        self.assertTrue(html_out.exists())
        self.assertTrue(json_out.exists())
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["summary"]["db_count"], 2)

    def test_19_extended_length_win32_path_and_special_ro_uri_strictly_readonly(self) -> None:
        special_dir = self.root / "dir #hash %25 &mode=rw 空格"
        special_dir.mkdir(parents=True, exist_ok=True)
        db = special_dir / "ro_target.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("INSERT INTO items (name) VALUES ('immutable-seed')")
        conn.commit()
        conn.close()
        sha_before = _sha256(db)

        ext_path = Path("\\\\?\\" + str(db.resolve())) if os.name == "nt" else db
        uri = sd.build_ro_uri(ext_path)
        self.assertNotIn("%3F/C", uri)
        self.assertTrue(uri.endswith("?mode=ro&immutable=0"))

        ro_conn, _ = sd.connect_readonly(ext_path)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                ro_conn.execute("INSERT INTO items (name) VALUES ('illegal-write')")
            with self.assertRaises(sqlite3.OperationalError):
                ro_conn.execute("CREATE TABLE pwned (id INT)")
        finally:
            ro_conn.close()

        rep = sd.inspect_database(ext_path)
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(rep["total_rows"], 1)
        self.assertEqual(_sha256(db), sha_before)

        # Non-existent DB in special-#-% directory must NOT be created by connect_readonly
        missing_db = special_dir / "never_create.db"
        with self.assertRaises(sqlite3.OperationalError):
            c_miss, _ = sd.connect_readonly(missing_db)
            c_miss.close()
        self.assertFalse(missing_db.exists())

    def test_20_report_out_blocks_db_self_overwrite_case_hardlink_junction_and_existing_sqlite(self) -> None:
        db = self.root / "precious.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE vault (id INTEGER PRIMARY KEY, secret_note TEXT)")
        conn.execute("INSERT INTO vault (secret_note) VALUES ('must-survive')")
        conn.commit()
        conn.close()
        sha_before = _sha256(db)

        # 1. Case-variant self-overwrite via CLI --json-out
        upper_target = Path(str(db).upper())
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = sd.main(["inspect", str(db), "--json-out", str(upper_target)])
        self.assertEqual(rc, 2)
        self.assertEqual(_sha256(db), sha_before)

        # 2. WAL sidecar target blocked
        with self.assertRaises(ValueError):
            sd._write_json_out({"ok": True}, f"{db}-wal", protected_dbs=(db,))

        # 3. Hardlink with .json extension pointing to precious.db blocked via samefile + SQLite magic
        hardlink_json = self.root / "disguised_hardlink.json"
        os.link(db, hardlink_json)
        with self.assertRaises(ValueError):
            sd._write_json_out({"ok": True}, str(hardlink_json), protected_dbs=(db,))
        with self.assertRaises(ValueError):
            sd.run_fleet_audit(targets=[db], html_out=hardlink_json)
        self.assertEqual(_sha256(db), sha_before)

        # 4. Unlisted existing SQLite file with .html extension blocked via 16-byte SQLite header guard
        other_sqlite = self.root / "unlisted_sqlite.html"
        c2 = sqlite3.connect(str(other_sqlite))
        c2.execute("CREATE TABLE t (x INT)")
        c2.commit()
        c2.close()
        other_sha = _sha256(other_sqlite)
        with self.assertRaises(ValueError):
            sd.run_fleet_audit(targets=[db], html_out=other_sqlite)
        self.assertEqual(_sha256(other_sqlite), other_sha)

        # 5. Directory junction (Windows) or symlink (POSIX) blocked for report output and sandbox_vacuum
        real_dir = self.root / "real_dir"
        real_dir.mkdir()
        link_dir = self.root / "junc_dir"
        if os.name == "nt":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(link_dir), str(real_dir)], check=True, capture_output=True)
            try:
                with self.assertRaises(ValueError):
                    sd._write_json_out({"ok": True}, str(link_dir / "out.json"), protected_dbs=(db,))
                vac_rep = sd.sandbox_vacuum(db, sandbox_dir=link_dir)
                self.assertEqual(vac_rep["status"], "error")
                self.assertEqual(vac_rep["error"], "unsafe_sandbox_dir_reparse_point")
            finally:
                os.rmdir(link_dir)
        else:
            os.symlink(real_dir, link_dir)
            try:
                with self.assertRaises(ValueError):
                    sd._write_json_out({"ok": True}, str(link_dir / "out.json"), protected_dbs=(db,))
                vac_rep = sd.sandbox_vacuum(db, sandbox_dir=link_dir)
                self.assertEqual(vac_rep["status"], "error")
                self.assertEqual(vac_rep["error"], "unsafe_sandbox_dir_reparse_point")
            finally:
                link_dir.unlink()

    def test_21_newline_identifier_sql_comment_breakout_neutralized_and_surrogate_safe(self) -> None:
        db = self.root / "comment_inj.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE parents (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE important (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO important (id) VALUES (1)")
        conn.execute("CREATE TABLE vault (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO vault (id) VALUES (1)")
        evil_tbl = "orders\nDROP TABLE important;--"
        evil_col = "ref\r\nDELETE FROM vault;--"
        conn.execute(
            f"CREATE TABLE {sd.q_ident(evil_tbl)} ("
            f"id INTEGER PRIMARY KEY, "
            f"status TEXT, "
            f"{sd.q_ident(evil_col)} INTEGER REFERENCES parents(id))"
        )
        conn.execute(f"INSERT INTO {sd.q_ident(evil_tbl)} (status, {sd.q_ident(evil_col)}) VALUES ('ok', 1)")
        conn.commit()
        conn.close()

        html_out = self.root / "safe_advisor.html"
        json_out = self.root / "safe_advisor.json"
        rep = sd.run_fleet_audit(targets=[db])
        rep["databases"][0]["integrity_messages"] = ["bad-\ud800-surrogate"]
        sd._write_safe_report_file(html_out, sd.render_fleet_html(rep), protected_dbs=[db])
        sd._write_safe_report_file(json_out, json.dumps(sd._sanitize_obj_surrogates(rep)), protected_dbs=[db])

        doc = html_out.read_text(encoding="utf-8")
        m = re.search(r"<pre class='sql-block'><code>(.*?)</code></pre>", doc, re.DOTALL)
        self.assertIsNotNone(m)
        rendered_sql = html.unescape(m.group(1))

        # Execute the advisor's copy-paste SQL block directly in SQLite:
        # indexes must be created while 'important' and 'vault' remain 100% intact!
        verify_conn = sqlite3.connect(str(db))
        try:
            verify_conn.executescript(rendered_sql)
            self.assertEqual(verify_conn.execute("SELECT COUNT(*) FROM important").fetchone()[0], 1)
            self.assertEqual(verify_conn.execute("SELECT COUNT(*) FROM vault").fetchone()[0], 1)
        finally:
            verify_conn.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
