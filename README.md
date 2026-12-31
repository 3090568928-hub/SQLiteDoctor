# SQLite 只读碎片与慢查询体检仪（SQLiteDoctor）

> 纯标准库、强制只读打开的 SQLite B-Tree 碎片率、WAL 膨胀、全表扫描与沙盒瘦身诊断工具。

[![CI](https://github.com/3090568928-hub/SQLiteDoctor/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/SQLiteDoctor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-38bdf8)](CHANGELOG.md)
[![Deps](https://img.shields.io/badge/deps-Python%203.10%2B%20stdlib-475569)](#安装与依赖)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 项目定位与核心价值

生产与桌面应用中广泛嵌入 SQLite 数据库。长期高频增删改后容易出现空闲页（freelist）碎片堆积、`-wal` 文件持续膨胀、大表缺失索引触发全表 `SCAN`，但运维或开发者往往不敢直接对在线数据库执行 `VACUUM`、`ANALYZE` 或写模式打开。

`SQLiteDoctor` 基于纯 Python 3.10+ 标准库实现（零第三方依赖、零网络访问），以**双重只读保护**完成页级健康诊断与执行计划审计，并通过 SQLite Online Backup API 在隔离沙盒副本上量化评估 `VACUUM + ANALYZE` 收益，全程不对源库写入任何字节。

## 目录导航

- [架构与工作流水线](#架构与工作流水线)
- [核心功能与关键机制](#核心功能与关键机制)
- [安装与依赖](#安装与依赖)
- [完整 CLI 参考与实战示例](#完整-cli-参考与实战示例)
- [核心模块 API 概览](#核心模块-api-概览)
- [设计原则与安全边界](#设计原则与安全边界)
- [目录结构与离线单测](#目录结构与离线单测)
- [常见问题排障](#常见问题排障)
- [English Documentation](#english-documentation)

## 架构与工作流水线

```mermaid
flowchart LR
    DB["目标 SQLite 数据库 (永不修改)"] --> URI["只读 URI 打开 (mode=ro & query_only=ON)"]
    URI --> HDR["check_sqlite_header (文件头魔数校验)"]
    HDR --> INS["inspect (碎片率 / WAL 膨胀 / quick_check)"]
    HDR --> EXP["explain-audit (EXPLAIN QUERY PLAN / 索引建议)"]
    HDR --> BK["Online Backup API (隔离沙盒副本)"]
    BK --> VAC["sandbox-vacuum (VACUUM + ANALYZE 对标)"]
    INS --> FLT["fleet-audit (多库汇总与离线报告)"]
    EXP --> FLT
    FLT --> OUT["双 SVG 深蓝灰离线 HTML + 脱敏 JSON"]
```

## 核心功能与关键机制

| 子命令 | 核心机制 | 关键输出 | 对源库影响 |
| :--- | :--- | :--- | :---: |
| **`inspect`** | 文件头校验（`check_sqlite_header`）、`PRAGMA quick_check`、页级空闲率与 `-wal` / `-shm` 体积采集、表与影子表识别（自动区分 FTS 与 R-Tree 影子表） | 碎片率、WAL 膨胀比、完整性结论、Schema 概览 | 零写入 |
| **`explain-audit`** | 遍历非影子业务表（默认上限 `MAX_TABLES_FOR_EXPLAIN = 80`，每表探测列数上限 `MAX_COLS_PER_TABLE_EXPLAIN = 8`），运行 `EXPLAIN QUERY PLAN` 识别全表 `SCAN` | 全表扫描列表、风险表行数、建议 `CREATE INDEX` 语句 | 零写入 |
| **`sandbox-vacuum`** | 使用 SQLite Online Backup API 将只读源库安全复制至隔离临时目录（可经 `--sandbox-dir` 指定），在副本上执行 `VACUUM` + `ANALYZE` | 瘦身前后体积、回收字节数/比例、执行耗时 | 零写入 |
| **`fleet-audit`** | 递归扫描 `--dir`（默认当前工作目录）或读取 `--targets` 文本/JSON 清单，聚合多库健康指标与双内联 SVG 柱图 | 自包含深蓝灰 HTML 报告与脱敏 JSON | 零写入 |

### 关键常量与默认策略

- **影子表识别**：自动过滤 FTS（`_data` / `_idx` / `_content` / `_docsize` / `_config` / `_stat` / `_segments` / `_segdir`）与 R-Tree（`_node` / `_parent` / `_rowid`）影子表，避免无意义的索引建议噪音。
- **执行计划探测上限**：单库最多探测 `80` 张表、每表最多 `8` 列，防止超宽或超多表库导致审计耗时失控。
- **大表参考阈值**：源码内置 `LARGE_TABLE_ROWS = 1000`；CLI `--min-rows` 默认为 `0`，可按需收紧只审计大表。
- **只读 URI 构造**：`build_ro_uri()` 显式拼接 `mode=ro&immutable=0`，配合 `connect_readonly()` 内置的 `PRAGMA query_only = ON` 形成双保险。

## 安装与依赖

仅依赖 Python 3.10+ 标准库（`sqlite3`、`json`、`hashlib`、`argparse` 等），无需 `pip install`：

```bash
git clone https://github.com/3090568928-hub/SQLiteDoctor.git
cd SQLiteDoctor
python -B sqlite_doctor.py --version
```

> 推荐始终使用 `python -B` 运行，防止在目标目录生成 `__pycache__` / `.pyc`。

## 完整 CLI 参考与实战示例

### 子命令与参数速查表

| 子命令 | 位置参数 | 可选参数与默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| 全局 | — | `--version`、`-h/--help` | 查看版本号（`1.0.0`）与帮助 |
| **`inspect`** | `db_path` | `--skip-quick-check`（默认关闭）、`--json-out <path>` | 单库页级、WAL、完整性与 Schema 只读体检 |
| **`explain-audit`** | `db_path` | `--min-rows <N>`（默认 `0`）、`--json-out <path>` | 审计全表扫描并生成 `CREATE INDEX` 建议 |
| **`sandbox-vacuum`** | `db_path` | `--sandbox-dir <dir>`（默认系统临时目录）、`--json-out <path>` | 在隔离副本上测算 `VACUUM + ANALYZE` 瘦身收益 |
| **`fleet-audit`** | 无 | `--dir <dir>`（默认当前目录）、`--targets <file>`、`--skip-quick-check`、`--min-rows <N>`（默认 `0`）、`--html <path>`、`--json-out <path>` | 批量巡检多个 SQLite 文件并生成双 SVG 离线报告 |

### 实战命令示例

```bash
# 1. 对单个数据库进行深度只读体检（跳过大库 quick_check 可加 --skip-quick-check）
python -B sqlite_doctor.py inspect ./data/app.db --json-out ./state/inspect.json

# 2. 仅审计行数 >= 1000 的业务表，排查全表扫描并生成建索引建议
python -B sqlite_doctor.py explain-audit ./data/app.db --min-rows 1000 --json-out ./state/explain.json

# 3. 在隔离沙盒目录中评估 VACUUM + ANALYZE 压缩收益（源库零修改）
python -B sqlite_doctor.py sandbox-vacuum ./data/app.db --sandbox-dir ./sandbox_tmp --json-out ./state/vacuum.json

# 4. 批量巡检目录下全部 SQLite 库并导出离线深蓝灰 HTML 报告
python -B sqlite_doctor.py fleet-audit --dir ./data --min-rows 1000 \
  --html ./state/fleet.html --json-out ./state/fleet.json

# 5. 根据文本或 JSON 目标清单执行批量巡检
python -B sqlite_doctor.py fleet-audit --targets ./targets.txt \
  --skip-quick-check --html ./state/fleet.html
```

典型 `inspect` 输出核心字段示例（结构随数据库状态变化）：

```json
{
  "db_path": "./data/app.db",
  "header_ok": true,
  "db_mb": 12.4,
  "wal_mb": 4.1,
  "fragmentation_pct": 28.6,
  "quick_check": "ok"
}
```

## 核心模块 API 概览

若需在自有脚本中以 Python 模块方式调用 `sqlite_doctor.py`：

- `build_ro_uri(path)` / `connect_readonly(path)`：构建只读 URI 并建立 `PRAGMA query_only = ON` 连接。
- `check_sqlite_header(path)`：核验文件头 SQLite 魔数。
- `inspect_database(path, ...)`：返回单库结构化健康报告。
- `explain_audit_database(path, ...)`：返回全表扫描与索引建议列表。
- `sandbox_vacuum(path, ...)`：基于 Online Backup API 执行沙盒瘦身基准对比。
- `run_fleet_audit(...)` / `render_fleet_html(...)`：多库聚合与离线 HTML 渲染。
- `redact_text` / `redact_path` / `escape_html`：输出隐私脱敏与 XSS 转义工具。

## 设计原则与安全边界

- **源库零写入保证**：所有分析函数通过 `mode=ro&immutable=0` URI 打开源库并立即启用 `PRAGMA query_only = ON`；压缩与统计演练仅在临时沙盒副本上执行。
- **标识符安全引用**：通过 `q_ident()` 对动态表名/列名进行安全引用，避免特殊字符或 SQL 关键字解析异常。
- **隐私脱敏与离线报表**：`fleet-audit` 生成的 HTML 报告采用深蓝灰配色，内嵌双 SVG 图表（数据库与 WAL 体积对比、碎片率分布），零外网 CDN、零 `setInterval`，并经 `escape_html` 转义及路径脱敏。
- **已知限制**：`sandbox-vacuum` 需具备存放一份数据库副本的可用临时磁盘空间；处于极高写入并发下的 WAL 库仍建议在低峰期做副本演练。

## 目录结构与离线单测

```text
SQLiteDoctor/
├── .github/workflows/ci.yml   # Windows + Linux Python 3.12 离线 CI
├── tests/
│   ├── __init__.py
│   ├── test_sqlite_doctor.py  # 碎片/WAL/执行计划/沙盒/批量巡检单测
│   └── test_privacy.py        # 结构化隐私正则与运行时 denylist 门禁
├── CHANGELOG.md
├── LICENSE                    # MIT
├── pyproject.toml
├── README.md
└── sqlite_doctor.py           # 单文件纯标准库引擎与 CLI（1,957 行）
```

运行字节编译与全量离线测试：

```bash
python -B -m compileall -q sqlite_doctor.py tests
python -B -m unittest discover -s tests -v
```

`tests/test_privacy.py` 内置通用结构化正则（Windows 默认主机名、RFC1918 内网 IPv4、具体用户目录路径及非示例邮箱），并支持通过 `SQLITEDOCTOR_PRIVACY_DENYLIST` 环境变量或本地 `.privacy-denylist` 文件扩展敏感词表。

## 常见问题排障

| 现象 | 常见原因 | 处理方式 |
| :--- | :--- | :--- |
| 提示非有效 SQLite 文件 | 目标文件损坏、被加密（如 SQLCipher）或为其他格式 | 通过 `inspect` 查看 `check_sqlite_header` 结果并确认文件未加密 |
| `quick_check` 耗时较长 | 数据库体积较大或磁盘 I/O 繁忙 | 先加 `--skip-quick-check` 获取碎片率、WAL 与 Schema 概览，低峰期再做完整校验 |
| `sandbox-vacuum` 磁盘不足 | 默认系统临时盘剩余空间低于目标库体积 | 使用 `--sandbox-dir <充裕目录>` 指定隔离副本路径 |
| `explain-audit` 未报出预期表 | 表为 FTS/R-Tree 影子表，或行数低于 `--min-rows` | 调整 `--min-rows 0` 排查，确认目标为普通业务表 |
| `fleet-audit` 未发现目标库 | 未指定 `--dir` 且当前目录无 SQLite 文件 | 显式传入 `--dir <数据目录>` 或使用 `--targets <清单文件>` |

## 开源协议

基于 [MIT License](LICENSE) 开源。

---

<details>
<summary>English Documentation</summary>

# SQLiteDoctor (v1.0.0)

**Repository:** <https://github.com/3090568928-hub/SQLiteDoctor>

A zero-dependency, strictly read-only SQLite auditor built solely on Python 3.10+ standard library.

## Highlights

- **Strict Read-Only Access**: Opens every target database with `file:...?mode=ro&immutable=0` plus `PRAGMA query_only = ON`, guaranteeing zero bytes modified on source databases.
- **`inspect`**: Header validation, optional `PRAGMA quick_check`, B-Tree freelist fragmentation %, WAL bloat ratio, and schema summary (separating FTS and R-Tree shadow tables).
- **`explain-audit`**: Runs `EXPLAIN QUERY PLAN` across business tables (up to `MAX_TABLES_FOR_EXPLAIN = 80`, `MAX_COLS_PER_TABLE_EXPLAIN = 8`) to surface full-table `SCAN`s and emit `CREATE INDEX` suggestions.
- **`sandbox-vacuum`**: Clones the source DB via the SQLite Online Backup API into an isolated temp directory (`--sandbox-dir`) and benchmarks `VACUUM + ANALYZE` size savings and runtime without touching the original file.
- **`fleet-audit`**: Scans `--dir` (default: cwd) or `--targets` to emit a redacted JSON report and a self-contained dark blue-gray offline HTML report with dual inline SVG charts.

## Quick Start & Tests

```bash
python -B sqlite_doctor.py --version
python -B sqlite_doctor.py inspect ./data/app.db --json-out ./state/inspect.json
python -B sqlite_doctor.py explain-audit ./data/app.db --min-rows 1000
python -B sqlite_doctor.py sandbox-vacuum ./data/app.db
python -B sqlite_doctor.py fleet-audit --dir ./data --html ./state/fleet.html --json-out ./state/fleet.json

python -B -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)

</details>
