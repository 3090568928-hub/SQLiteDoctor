# Changelog

## 1.0.0 - 2026-12-29

### Added
- **Strictly Read-Only URI Inspector (`inspect`)**: opens databases with `file:<uri>?mode=ro&immutable=0` + `PRAGMA query_only = ON`, verifying header integrity, `PRAGMA quick_check`, B-Tree freelist fragmentation %, WAL sidecar bloat ratio, and unindexed large tables (skipping FTS5/R-Tree shadow tables).
- **`EXPLAIN QUERY PLAN` Full-Scan Advisor (`explain-audit`)**: probes common filter columns (`*_id`, timestamps, status/flag columns), flags full-table `SCAN` operations, and emits ready-to-review `CREATE INDEX IF NOT EXISTS` suggestions.
- **Isolated Online Backup Sandbox `VACUUM` (`sandbox-vacuum`)**: copies via SQLite's Online Backup API into an isolated temp directory, runs `VACUUM` + `ANALYZE`, benchmarks before/after query timings, verifies source SHA-256 unchanged, and cleans up the sandbox automatically.
- **Generic Fleet Auditor (`fleet-audit`)**: scans explicit `--targets` list or `--dir` (defaulting to current working directory with zero hardcoded local paths) and renders a self-contained dark slate-blue dual-SVG offline HTML report (zero CDNs, XSS-safe, path/secret redaction).
- **Cross-Platform CI** (`ubuntu-latest` + `windows-latest`, Python 3.12), UTF-8 stdout/stderr safeguard, 18 offline unit tests, and 4 generic structural privacy tests.
