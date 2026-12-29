# SQLiteDoctor

[![CI](https://github.com/3090568928-hub/SQLiteDoctor/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/SQLiteDoctor/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/deps-stdlib%20only-34d399)
![License](https://img.shields.io/badge/license-MIT-slate)

**Repository:** <https://github.com/3090568928-hub/SQLiteDoctor>

零外部依赖（纯 Python 标准库）、强制只读（`mode=ro&immutable=0` + `PRAGMA query_only=ON`）的 SQLite B-Tree 碎片率、WAL 膨胀比、`EXPLAIN QUERY PLAN` 慢查询全表扫描诊断与 Online Backup 沙盒 `VACUUM` 瘦身对标体检仪。

A zero-dependency, strictly read-only SQLite auditor for B-Tree fragmentation, WAL bloat, full-table-scan query plans, and isolated Online Backup sandbox `VACUUM` benchmarking.

---

## Read-Only Audit & Sandbox Workflow / 只读体检与沙盒流程图

```mermaid
flowchart LR
    A["Target SQLite DB\n(Never Modified)"] --> B["Read-Only URI Open\nfile:... ?mode=ro&immutable=0\nPRAGMA query_only = ON"]
    B --> C["inspect\nHeader, quick_check\nFreelist % & WAL Bloat"]
    B --> D["explain-audit\nEXPLAIN QUERY PLAN\nCREATE INDEX Suggestions"]
    B --> E["Online Backup API\nIsolated Sandbox Copy"]
    E --> F["VACUUM + ANALYZE\nBefore/After Size & Latency"]
    C --> G["fleet-audit\nDual-SVG Slate-Blue HTML\nRedacted JSON Report"]
    D --> G
```

---

## Quick Start / 快速开始

```bash
# Version & help (0 external packages required)
python -B sqlite_doctor.py --version
python -B sqlite_doctor.py --help

# Single DB deep read-only inspection
python -B sqlite_doctor.py inspect path/to/app.db

# Detect full-table scans & emit CREATE INDEX advice
python -B sqlite_doctor.py explain-audit path/to/app.db --min-rows 1000

# Benchmark VACUUM + ANALYZE on an isolated Online Backup copy (source untouched)
python -B sqlite_doctor.py sandbox-vacuum path/to/app.db

# Audit a directory or explicit target list and render offline dual-SVG HTML report
python -B sqlite_doctor.py fleet-audit --dir ./data --html state/fleet.html --json-out state/fleet.json
python -B sqlite_doctor.py fleet-audit --targets targets.txt --html state/fleet.html
```

---

## Testing / 离线测试

```bash
python -B -m compileall -q sqlite_doctor.py tests
python -B -m unittest discover -s tests -v
```

`tests/test_privacy.py` scans the repository using generic structural patterns (Windows default hostnames, RFC1918 IPv4 literals, concrete user-profile paths, non-example emails) and supports runtime extensions via `SQLITEDOCTOR_PRIVACY_DENYLIST` or a git-ignored `.privacy-denylist` file.

---

## License

[MIT](LICENSE)
