# 本地数据库只读体检仪（SQLiteDoctor）

[![CI](https://github.com/3090568928-hub/SQLiteDoctor/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/SQLiteDoctor/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/deps-stdlib%20only-34d399)
![License](https://img.shields.io/badge/license-MIT-slate)

**只看绝不改：查清 SQLite 数据库碎片、WAL 日志膨胀、慢查询全表扫描，并在隔离沙盒里演练瘦身效果。**

纯 Python 3.10+ 标准库实现，零外部依赖、强制只读打开数据库。仓库地址：[https://github.com/3090568928-hub/SQLiteDoctor](https://github.com/3090568928-hub/SQLiteDoctor)

---

## 它能帮你干什么

- **强制只读体检，不怕把线上库搞坏**：用 `file:...?mode=ro&immutable=0` 加上 `PRAGMA query_only = ON` 打开目标库，检查文件头、`quick_check` 完整性、B-Tree 空闲碎片率与 WAL 日志膨胀比。
- **自动揪出拖慢查询的全表扫描**：对大表执行 `EXPLAIN QUERY PLAN` 审计，找出没有走索引的查询，直接给出可复制执行的 `CREATE INDEX` 建索引建议。
- **先在沙盒里试压缩，心里有底再动真库**：通过 SQLite Online Backup API 克隆一份隔离沙盒副本，在副本里跑 `VACUUM + ANALYZE`，量化对比瘦身前后的体积与耗时，原库一字节不碰。
- **批量巡检多库并导出离线看板**：一条命令扫描整个目录或目标清单，生成双内联 SVG 的深蓝灰离线 HTML 报告与脱敏 JSON，双击即看。

---

## 30 秒上手

零第三方依赖，直接用 Python 3.10+（推荐加 `-B` 避免生成 `.pyc`）执行：

```bash
# 查看版本与帮助信息
python -B sqlite_doctor.py --version
python -B sqlite_doctor.py --help

# 对单个 SQLite 数据库做深度只读体检（碎片率 / WAL 膨胀 / 完整性）
python -B sqlite_doctor.py inspect path/to/app.db

# 检测大表全表扫描并生成 CREATE INDEX 优化建议
python -B sqlite_doctor.py explain-audit path/to/app.db --min-rows 1000

# 在隔离沙盒副本里演练 VACUUM + ANALYZE 瘦身效果（原库零改动）
python -B sqlite_doctor.py sandbox-vacuum path/to/app.db

# 批量巡检目录或目标列表，导出双 SVG 深蓝灰离线 HTML 报告与脱敏 JSON
python -B sqlite_doctor.py fleet-audit --dir ./data --html state/fleet.html --json-out state/fleet.json
python -B sqlite_doctor.py fleet-audit --targets targets.txt --html state/fleet.html

# 运行字节编译与离线单元测试
python -B -m compileall -q sqlite_doctor.py tests
python -B -m unittest discover -s tests -v
```

---

## 工作原理

```mermaid
flowchart LR
    A["目标 SQLite 数据库 (永不修改)"] --> B["只读 URI 打开 (mode=ro & query_only=ON)"]
    B --> C["inspect: 文件头 / 完整性 / 碎片率与 WAL 膨胀"]
    B --> D["explain-audit: 慢查询全表扫描与建索引建议"]
    B --> E["Online Backup API 隔离沙盒副本"]
    E --> F["VACUUM + ANALYZE 前后体积与耗时对比"]
    C --> G["fleet-audit: 双 SVG 深蓝灰 HTML 与脱敏 JSON"]
    D --> G
```

---

## 安全与隐私边界

- **源库绝对只读**：采用 `mode=ro&immutable=0` 只读 URI 与 `PRAGMA query_only = ON` 双重保护，所有压缩/分析演练都在 Online Backup 沙盒副本中进行。
- **零外部依赖、零联网**：纯 Python 标准库实现，不连外网、不安装额外包。
- **结构化隐私门禁**：`tests/test_privacy.py` 使用通用正则拦截主机名、内网 IPv4、具体用户目录路径及非示例邮箱，并支持通过 `SQLITEDOCTOR_PRIVACY_DENYLIST` 或忽略提交的 `.privacy-denylist` 扩展自定义词表。
- **开源协议**：[MIT License](LICENSE)。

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

## Testing

```bash
python -B -m compileall -q sqlite_doctor.py tests
python -B -m unittest discover -s tests -v
```

`tests/test_privacy.py` scans the repository using generic structural patterns (Windows default hostnames, RFC1918 IPv4 literals, concrete user-profile paths, non-example emails) and supports runtime extensions via `SQLITEDOCTOR_PRIVACY_DENYLIST` or a git-ignored `.privacy-denylist` file.

## License

[MIT](LICENSE)

</details>
