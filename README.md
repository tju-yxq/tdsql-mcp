# `tdsql-readonly-mcp` (`v1.0.0`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

面向 **腾讯云 TDSQL / TDSQL-C**（兼容 MySQL 协议）与 **openJiuwen / JiuwenSwarm** 生态的**通用只读查询与 SQL 安全审计 MCP 连接器**（stdio JSON-RPC 2.0）。

## 核心特性

- **完全泛化，零硬编码**：不绑定任何固定数据库地址、账号密码或业务表结构；通过标准环境变量配置即可直连任意 TDSQL / TDSQL-C / MySQL 实例。
- **纯标准库零依赖启动**：仅需 `python3`（Python >= 3.10），无需预装外部软件或第三方 pip 包即可启动、运行离线 SQL 审计与内置回环协议自检；若运行环境已安装 `pymysql`，将自动优先使用以支持 TLS (`TDSQL_SSL=true`) 与 `caching_sha2_password`。
- **多层只读安全护栏**：
  - 仅放行单条 `SELECT` / `SHOW` / `DESCRIBE` / `EXPLAIN`，强制拦截多语句分号（防堆叠查询注入）与全部 DDL/DML 写操作（`INSERT` / `UPDATE` / `DELETE` / `DROP` / `ALTER` / `TRUNCATE` / `INTO OUTFILE` / `SLEEP` 等）；
  - 未显式指定 `LIMIT` 的 `SELECT` 自动追加 `LIMIT 50`（上限 200）；
  - 表名/库名严格正则白名单校验（`^[A-Za-z_][A-Za-z0-9_$]{0,63}$`）；
  - 返回结果中命中 `password` / `secret` / `token` / `api_key` / `private_key` 等敏感列名自动打码为 `***`。

## 工具清单（6 个）

| 工具名 | 说明 | 是否需要连库 |
| --- | --- | --- |
| `tdsql_health_check` | 检测连通性、服务端版本、当前库与延迟 | 是 |
| `tdsql_list_databases` | 列出当前账号可访问的数据库 | 是 |
| `tdsql_list_tables` | 列出指定库中的所有数据表 | 是 |
| `tdsql_describe_table` | 查看指定表的字段、类型、键与索引 | 是 |
| `tdsql_readonly_query` | 执行受只读护栏与 `LIMIT` 保护的查询 | 是 |
| `tdsql_audit_sql` | 离线审计 SQL 安全与性能缺陷（无 `WHERE` 删改、多语句、缺 `LIMIT`、`SELECT *` 等） | 否（纯离线） |

## 环境变量配置

```bash
export TDSQL_HOST="<your-tdsql-host>"
export TDSQL_PORT="3306"
export TDSQL_USER="<readonly-user>"
export TDSQL_PASSWORD="<your-password>"
export TDSQL_DATABASE="<your-database>"
export TDSQL_SSL="false"      # 需要 TLS 时设为 true 并安装 pymysql
export TDSQL_TIMEOUT="10"
```

## 在 openJiuwen / JiuwenSwarm 中接入

```json
{
  "mcpServers": {
    "tdsql-readonly-mcp": {
      "command": "python3",
      "args": ["tdsql-readonly-mcp/scripts/tdsql_mcp.py"]
    }
  }
}
```

## 本地验证

```bash
python3 tdsql-readonly-mcp/scripts/tdsql_mcp.py --self-test
```

## 许可证

[MIT License](./LICENSE)
