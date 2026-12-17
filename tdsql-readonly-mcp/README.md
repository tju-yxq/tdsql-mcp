# TDSQL 与 MySQL 受控读写与审计连接器（`tdsql-readonly-mcp` `v1.1.0`）

面向 **腾讯云 TDSQL / TDSQL-C**（兼容 MySQL 协议）的通用受控读写与 SQL 安全审计 MCP 连接器（stdio JSON-RPC 2.0）。

## 运行依赖与版本信息

| 项目 | 说明 |
| --- | --- |
| 资产版本 | `v1.1.0` |
| 依赖指令 | `python3`（`Python >= 3.10`） |
| 外部软件要求 | **无需预装任何外部软件或第三方包即可启动**（内置纯标准库 MySQL v10 协议客户端与离线 SQL 审计）；若环境已安装 `pymysql`，自动优先使用以支持 TLS 与 `caching_sha2_password` |

## 工具清单（8 个）

1. `tdsql_health_check`：探测连接状态、服务端版本、当前库与延迟。
2. `tdsql_list_databases`：列出可访问数据库。
3. `tdsql_list_tables`：列出指定库中的数据表。
4. `tdsql_describe_table`：查看指定表结构与索引。
5. `tdsql_readonly_query`：受只读护栏、LIMIT 封顶与敏感列脱敏保护的查询。
6. `tdsql_audit_sql`：纯离线 SQL 安全与性能静态检查。
7. `tdsql_execute_write`：受控单条 DML 写入（需 `TDSQL_ALLOW_WRITE=true`，支持 `%s` 参数化绑定、`dry_run` 预演，强制 `UPDATE`/`DELETE` 带 `WHERE`）。
8. `tdsql_execute_ddl`：受控 `CREATE`/`ALTER` DDL（需 `TDSQL_ALLOW_DDL=true`，拦截 `DROP`/`TRUNCATE`/`GRANT`）。

## 连接配置（环境变量）

```bash
export TDSQL_HOST="<your-tdsql-host>"
export TDSQL_PORT="3306"
export TDSQL_USER="<your-user>"
export TDSQL_PASSWORD="<your-password>"
export TDSQL_DATABASE="<your-database>"
export TDSQL_ALLOW_WRITE="true"
export TDSQL_ALLOW_DDL="false"
```

## 本地自检

```bash
python3 scripts/tdsql_mcp.py --self-test
```
