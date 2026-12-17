# TDSQL 与 MySQL 只读审计连接器（`tdsql-readonly-mcp` `v1.0.0`）

面向 **腾讯云 TDSQL / TDSQL-C**（兼容 MySQL 协议）的通用只读查询与 SQL 安全审计 MCP 连接器（stdio JSON-RPC 2.0）。  
不硬编码任何数据库地址、账号密码或业务表结构，通过标准环境变量配置即可直连任意 TDSQL / MySQL 实例。

## 运行依赖与版本信息

| 项目 | 说明 |
| --- | --- |
| 资产版本 | `v1.0.0` |
| 依赖指令 | `python3`（`Python >= 3.10`） |
| 外部软件要求 | **无需预装任何外部软件或第三方包即可启动**（内置纯标准库 MySQL v10 协议客户端与离线 SQL 审计）；若环境已安装 `pymysql`，将自动优先使用以支持 TLS 与 `caching_sha2_password` |

## 工具清单（6 个）

1. `tdsql_health_check`：探测 TDSQL 连接状态、服务端版本、当前库与延迟。
2. `tdsql_list_databases`：列出当前账号可访问的数据库。
3. `tdsql_list_tables`：列出指定库中的数据表。
4. `tdsql_describe_table`：查看指定表的列定义、类型与索引（强制标识符白名单校验）。
5. `tdsql_readonly_query`：执行严格只读查询（仅放行 `SELECT` / `SHOW` / `DESCRIBE` / `EXPLAIN`，拦截多语句分号与全部 DDL/DML 写操作，自动追加 `LIMIT` 上限，并对 `password`/`secret`/`token`/`api_key` 等敏感列自动脱敏）。
6. `tdsql_audit_sql`：纯离线 SQL 安全与性能静态检查（无需连库即可检测无 `WHERE` 删改、多语句堆叠、`DROP`/`TRUNCATE`、`SELECT *`、缺 `LIMIT` 与拼接注入痕迹）。

## 连接配置（环境变量）

```bash
export TDSQL_HOST="<your-tdsql-host>"
export TDSQL_PORT="3306"
export TDSQL_USER="<readonly-user>"
export TDSQL_PASSWORD="<your-password>"
export TDSQL_DATABASE="<your-database>"
export TDSQL_SSL="false"      # 如需 TLS 请设为 true 并安装 pymysql
export TDSQL_TIMEOUT="10"
```

## 本地自检

```bash
python3 scripts/tdsql_mcp.py --self-test
```
