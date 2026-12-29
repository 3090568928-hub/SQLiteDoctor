# Changelog

## [Unreleased]

### Security
- **`SD-CONF-01` Overwrite & Reparse-Point Guard**: Added `_write_safe_report_file()` with atomic `O_EXCL` + `os.replace` writes, forbidden DB/script extension checks, symlink/NTFS reparse-point blocking (including `sandbox_vacuum` sandbox dir checks before and after `mkdir`), case-insensitive path & `os.path.samefile` hardlink checks against audited DBs and sidecars, and 16-byte `SQLite format 3\x00` magic header protection.
- **`SD-CONF-02` Extended-Length Path & Special URI Hardening**: Hardened `build_ro_uri()` with `_strip_win_extended_prefix()` (`\\?\` and `\\?\UNC\`) and percent-encoding for `?`, `#`, `%`, `&`, spaces, and Unicode so read-only URI parameters cannot be truncated.
- **`SD-CONF-03` SQL Comment Breakout & Surrogate Safety**: Added `_sql_comment_safe()` (stripping CR/LF/NUL from table/column names inside HTML `--` SQL comment blocks), hardened `q_ident()`, and added `_clean_surrogates()` / `_sanitize_obj_surrogates()` across JSON/HTML outputs.
- Added 3 regression tests (`test_19`–`test_21`), bringing the suite to 21 functional + 4 privacy tests (25 total).

## 1.0.0 - 2026-12-29

### Added
- **Strictly Read-Only URI Inspector (`inspect`)**: opens databases with `file:<uri>?mode=ro&immutable=0` + `PRAGMA query_only = ON`, verifying header integrity, `PRAGMA quick_check`, B-Tree freelist fragmentation %, WAL sidecar bloat ratio, and unindexed large tables (skipping FTS5/R-Tree shadow tables).
- **`EXPLAIN QUERY PLAN` Full-Scan Advisor (`explain-audit`)**: probes common filter columns (`*_id`, timestamps, status/flag columns), flags full-table `SCAN` operations, and emits ready-to-review `CREATE INDEX IF NOT EXISTS` suggestions.
- **Isolated Online Backup Sandbox `VACUUM` (`sandbox-vacuum`)**: copies via SQLite's Online Backup API into an isolated temp directory, runs `VACUUM` + `ANALYZE`, benchmarks before/after query timings, verifies source SHA-256 unchanged, and cleans up the sandbox automatically.
- **Generic Fleet Auditor (`fleet-audit`)**: scans explicit `--targets` list or `--dir` (defaulting to current working directory with zero hardcoded local paths) and renders a self-contained dark slate-blue dual-SVG offline HTML report (zero CDNs, XSS-safe, path/secret redaction).
- **Cross-Platform CI** (`ubuntu-latest` + `windows-latest`, Python 3.12), UTF-8 stdout/stderr safeguard, 18 offline unit tests, and 4 generic structural privacy tests.
