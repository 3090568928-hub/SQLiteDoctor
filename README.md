# SQLite 只读碎片与慢查询体检仪（SQLiteDoctor）

> 纯标准库、强制只读打开的 SQLite 碎片、WAL 膨胀、慢查询与沙盒瘦身诊断工具。

[![CI](https://github.com/3090568928-hub/SQLiteDoctor/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/SQLiteDoctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 核心能力

- **强制只读健康检查（`inspect`）**：经 `file:...?mode=ro&immutable=0` 只读 URI 与 `PRAGMA query_only = ON` 检查文件头、`quick_check` 完整性、B-Tree 空闲碎片率与 WAL 日志膨胀比。
- **全表扫描审计（`explain-audit`）**：针对大表执行 `EXPLAIN QUERY PLAN`，定位缺失索引的全表扫描并输出可执行的 `CREATE INDEX` 建议。
- **沙盒 `VACUUM` 基准演练（`sandbox-vacuum`）**：通过 SQLite Online Backup API 克隆隔离副本并在副本上运行 `VACUUM + ANALYZE`，量化体积缩减与耗时，原库零改动。
- **批量巡检离线看板（`fleet-audit`）**：扫描目录或目标清单，导出双内联 SVG 的深蓝灰 HTML 报告与脱敏 JSON。

## 快速开始

仅依赖 Python 3.10+ 标准库，无需安装第三方包：

```bash
# 1. 单库只读深度体检（碎片率 / WAL 膨胀 / 完整性）
python -B sqlite_doctor.py inspect path/to/app.db

# 2. 检出大表全表扫描并生成建索引建议
python -B sqlite_doctor.py explain-audit path/to/app.db --min-rows 1000

# 3. 在隔离沙盒副本上评估 VACUUM + ANALYZE 瘦身收益
python -B sqlite_doctor.py sandbox-vacuum path/to/app.db

# 4. 批量巡检目录或目标列表并生成离线 HTML 报告
python -B sqlite_doctor.py fleet-audit --dir ./data --html state/fleet.html --json-out state/fleet.json
python -B sqlite_doctor.py fleet-audit --targets targets.txt --html state/fleet.html
```

## 设计原则与安全边界

- **源库绝对只读**：双重只读保护（URI `mode=ro&immutable=0` 与 `PRAGMA query_only = ON`），全部压缩演练仅发生在隔离沙盒副本中。
- **零外部依赖、零联网**：纯标准库实现，不发起任何外部请求。
- **隐私正则门禁**：`tests/test_privacy.py` 检查主机名、内网 IPv4、用户目录路径与非示例邮箱，支持 `SQLITEDOCTOR_PRIVACY_DENYLIST` 与 `.privacy-denylist` 运行时扩展。

---

<details>
<summary>English Documentation</summary>

# SQLiteDoctor

**Repository:** <https://github.com/3090568928-hub/SQLiteDoctor>

A zero-dependency, strictly read-only SQLite auditor for B-Tree fragmentation, WAL bloat, full-table-scan query plans, and isolated Online Backup sandbox `VACUUM` benchmarking.

## Read-Only Audit & Sandbox Workflow

```mermaid
flowchart LR
    A["Target SQLite DB (Never Modified)"] --> B["Read-Only URI Open (mode=ro&immutable=0, PRAGMA query_only=ON)"]
    B --> C["inspect: Header, quick_check, Freelist % & WAL Bloat"]
    B --> D["explain-audit: EXPLAIN QUERY PLAN, CREATE INDEX Suggestions"]
    B --> E["Online Backup API: Isolated Sandbox Copy"]
    E --> F["VACUUM + ANALYZE: Before/After Size & Latency"]
    C --> G["fleet-audit: Dual-SVG Slate-Blue HTML & Redacted JSON Report"]
    D --> G
```

## Quick Start

```bash
python -B sqlite_doctor.py --version
python -B sqlite_doctor.py --help
python -B sqlite_doctor.py inspect path/to/app.db
python -B sqlite_doctor.py explain-audit path/to/app.db --min-rows 1000
python -B sqlite_doctor.py sandbox-vacuum path/to/app.db
python -B sqlite_doctor.py fleet-audit --dir ./data --html state/fleet.html --json-out state/fleet.json
python -B sqlite_doctor.py fleet-audit --targets targets.txt --html state/fleet.html
```

## Testing

```bash
python -B -m compileall -q sqlite_doctor.py tests
python -B -m unittest discover -s tests -v
```

`tests/test_privacy.py` scans the repository using generic structural patterns (Windows default hostnames, RFC1918 IPv4 literals, concrete user-profile paths, non-example emails) and supports runtime extensions via `SQLITEDOCTOR_PRIVACY_DENYLIST` or a git-ignored `.privacy-denylist` file.

## License

[MIT](LICENSE)

</details>
