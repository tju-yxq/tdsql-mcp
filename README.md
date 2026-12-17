# `tdsql-readonly-mcp` (`v1.1.0`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

面向 **腾讯云 TDSQL / TDSQL-C**（兼容 MySQL 协议）与 **openJiuwen / JiuwenSwarm** 生态的**通用受控读写与 SQL 安全审计 MCP 连接器**（stdio JSON-RPC 2.0）。

## 核心特性

- **完全泛化，零硬编码**：不绑定任何固定数据库地址、账号密码或业务表结构；通过标准环境变量配置即可直连任意 TDSQL / TDSQL-C / MySQL 实例。
- **默认只读 + 显式开启受控读写**：
  - 默认处于只读模式（`TDSQL_ALLOW_WRITE=false`），防止误修改生产数据；
  - 设置 `TDSQL_ALLOW_WRITE=true` 后启用 `tdsql_execute_write`（支持 `INSERT` / `UPDATE` / `DELETE` / `REPLACE`、事务自动提交/回滚、`%s` 参数化防注入绑定与 `dry_run=true` 预演）；
  - 设置 `TDSQL_ALLOW_DDL=true` 后启用 `tdsql_execute_ddl`（支持 `CREATE TABLE/INDEX`、`ALTER TABLE`）。
- **硬安全底线（永不放开）**：
  - 始终拦截多语句分号（防堆叠查询注入）、无 `WHERE` 条件的 `UPDATE`/`DELETE`、以及 `DROP` / `TRUNCATE` / `GRANT` / `REVOKE` / `INTO OUTFILE` / `SLEEP`；
  - `SELECT` 未写 `LIMIT` 自动追加 `LIMIT 50`（上限 200）；返回行中的 `password` / `secret` / `token` / `api_key` 等敏感列自动脱敏为 `***`。
- **纯标准库零依赖启动**：仅需 `python3`（Python >= 3.10），无需预装外部软件或第三方 pip 包即可启动与自检；若环境已安装 `pymysql` 自动优先使用以支持 TLS (`TDSQL_SSL=true`) 与 `caching_sha2_password`。

## 工具清单（8 个）

| 工具名 | 说明 | 权限要求 |
| --- | --- | --- |
| `tdsql_health_check` | 检测连通性、服务端版本、当前库与延迟 | 只读 |
| `tdsql_list_databases` | 列出当前账号可访问的数据库 | 只读 |
| `tdsql_list_tables` | 列出指定库中的所有数据表 | 只读 |
| `tdsql_describe_table` | 查看指定表的字段、类型、键与索引 | 只读 |
| `tdsql_readonly_query` | 执行受只读护栏与 `LIMIT` 保护的查询 | 只读 |
| `tdsql_audit_sql` | 离线审计 SQL 安全与性能缺陷（无 `WHERE` 删改、多语句、缺 `LIMIT`、`SELECT *` 等） | 纯离线 |
| `tdsql_execute_write` | 执行受控单条 DML 写入（`INSERT`/`UPDATE`/`DELETE`/`REPLACE`，支持 `%s` 参数绑定与 `dry_run`） | `TDSQL_ALLOW_WRITE=true` |
| `tdsql_execute_ddl` | 执行受控建表/改表 DDL（`CREATE`/`ALTER`，拦截 `DROP`/`TRUNCATE`） | `TDSQL_ALLOW_DDL=true` |

## 环境变量配置

```bash
export TDSQL_HOST="<your-tdsql-host>"
export TDSQL_PORT="3306"
export TDSQL_USER="<your-user>"
export TDSQL_PASSWORD="<your-password>"
export TDSQL_DATABASE="<your-database>"
export TDSQL_SSL="false"          # 需要 TLS 时设为 true 并安装 pymysql
export TDSQL_TIMEOUT="10"
export TDSQL_ALLOW_WRITE="true"   # 开启受控 DML 写入（默认 false）
export TDSQL_ALLOW_DDL="false"    # 如需建表/改表设为 true（默认 false）
```

## 本地验证

```bash
python3 tdsql-readonly-mcp/scripts/tdsql_mcp.py --self-test
```

## 许可证

[MIT License](./LICENSE)
