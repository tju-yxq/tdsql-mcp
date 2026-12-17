#!/usr/bin/env python3
"""tdsql-readonly-mcp — Zero-dependency MCP stdio server for Tencent Cloud TDSQL / TDSQL-C (MySQL protocol).

- Zero third-party dependencies required to start or run offline SQL auditing & loopback self-tests.
- Uses ``pymysql`` when installed (full TLS / caching_sha2_password support), and includes a built-in
  pure-stdlib MySQL v10 wire protocol client (mysql_native_password + COM_QUERY) as a fallback.
- Enforces strict read-only SQL guardrails, identifier validation, row caps, timeouts, and sensitive
  column masking.
- Never hardcodes any database host, credentials, or business schema; all connection parameters are
  supplied via environment variables (TDSQL_HOST, TDSQL_PORT, TDSQL_USER, TDSQL_PASSWORD,
  TDSQL_DATABASE, TDSQL_SSL, TDSQL_TIMEOUT).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import struct
import sys
import threading
import time
from typing import Any

SERVER_NAME = "tdsql-readonly-mcp"
SERVER_VERSION = "1.1.0"
PROTOCOL_VERSION = "2024-11-05"

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,63}$")
_ALLOWED_FIRST_TOKENS = frozenset({"SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN"})
_ALLOWED_WRITE_TOKENS = frozenset({"INSERT", "UPDATE", "DELETE", "REPLACE"})
_ALLOWED_DDL_TOKENS = frozenset({"CREATE", "ALTER"})
_ALWAYS_FORBIDDEN_KEYWORDS = frozenset(
    {
        "DROP",
        "TRUNCATE",
        "GRANT",
        "REVOKE",
        "LOAD",
        "KILL",
        "SHUTDOWN",
        "FLUSH",
        "RESET",
        "PURGE",
        "HANDLER",
    }
)
_FORBIDDEN_KEYWORDS = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "TRUNCATE",
        "CREATE",
        "REPLACE",
        "GRANT",
        "REVOKE",
        "RENAME",
        "LOCK",
        "UNLOCK",
        "CALL",
        "EXECUTE",
        "PREPARE",
        "DEALLOCATE",
        "SET",
        "LOAD",
        "HANDLER",
        "KILL",
        "SHUTDOWN",
        "FLUSH",
        "RESET",
        "PURGE",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT",
        "START",
        "BEGIN",
    }
)
_FORBIDDEN_PHRASES = (
    re.compile(r"\bINTO\s+OUTFILE\b", re.IGNORECASE),
    re.compile(r"\bINTO\s+DUMPFILE\b", re.IGNORECASE),
    re.compile(r"\bLOAD_FILE\s*\(", re.IGNORECASE),
    re.compile(r"\bBENCHMARK\s*\(", re.IGNORECASE),
    re.compile(r"\bSLEEP\s*\(", re.IGNORECASE),
    re.compile(r"\bFOR\s+UPDATE\b", re.IGNORECASE),
    re.compile(r"\bLOCK\s+IN\s+SHARE\s+MODE\b", re.IGNORECASE),
)
_SENSITIVE_COL_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|access[_-]?key)",
    re.IGNORECASE,
)
_LIMIT_RE = re.compile(r"\bLIMIT\s+\d+", re.IGNORECASE)
_DEFAULT_MAX_ROWS = 50
_HARD_MAX_ROWS = 200
_DEFAULT_TIMEOUT = 10.0


def _get_config(overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    ov = overrides or {}
    host = str(ov.get("host") or os.environ.get("TDSQL_HOST") or "").strip()
    port_raw = ov.get("port") if ov.get("port") is not None else os.environ.get("TDSQL_PORT", "3306")
    try:
        port = int(port_raw)
    except (TypeError, ValueError):
        port = 3306
    user = str(ov.get("user") or os.environ.get("TDSQL_USER") or "").strip()
    password = str(
        ov.get("password") if ov.get("password") is not None else os.environ.get("TDSQL_PASSWORD", "")
    )
    database = str(
        ov.get("database") if ov.get("database") is not None else os.environ.get("TDSQL_DATABASE", "")
    ).strip()
    ssl_raw = str(ov.get("ssl") if ov.get("ssl") is not None else os.environ.get("TDSQL_SSL", "false")).strip().lower()
    use_ssl = ssl_raw in {"1", "true", "yes", "on", "required"}
    allow_write_raw = str(
        ov.get("allow_write") if ov.get("allow_write") is not None else os.environ.get("TDSQL_ALLOW_WRITE", "false")
    ).strip().lower()
    allow_write = allow_write_raw in {"1", "true", "yes", "on"}
    allow_ddl_raw = str(
        ov.get("allow_ddl") if ov.get("allow_ddl") is not None else os.environ.get("TDSQL_ALLOW_DDL", "false")
    ).strip().lower()
    allow_ddl = allow_ddl_raw in {"1", "true", "yes", "on"}
    timeout_raw = ov.get("timeout") if ov.get("timeout") is not None else os.environ.get("TDSQL_TIMEOUT", str(_DEFAULT_TIMEOUT))
    try:
        timeout = max(1.0, min(60.0, float(timeout_raw)))
    except (TypeError, ValueError):
        timeout = _DEFAULT_TIMEOUT
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "database": database,
        "ssl": use_ssl,
        "allow_write": allow_write,
        "allow_ddl": allow_ddl,
        "timeout": timeout,
    }


def _strip_sql_comments_and_strings(sql: str) -> tuple[str, bool]:
    """Strip string literals & comments for safe token/statement inspection.

    Returns ``(sanitized_sql, has_multi_statement)``.
    """
    out: list[str] = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False
    in_backtick = False
    semicolon_positions: list[int] = []

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        if in_single:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                if nxt == "'":
                    i += 2
                    continue
                in_single = False
                out.append(" '' ")
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                if nxt == '"':
                    i += 2
                    continue
                in_double = False
                out.append(' "" ')
            i += 1
            continue
        if in_backtick:
            if ch == "`":
                in_backtick = False
                out.append(" `id` ")
            i += 1
            continue

        # Comments outside literals
        if ch == "-" and nxt == "-":
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        if ch == "#":
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (sql[i] == "*" and sql[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            out.append(" ")
            continue

        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "`":
            in_backtick = True
            i += 1
            continue

        if ch == ";":
            semicolon_positions.append(len(out))
        out.append(ch)
        i += 1

    sanitized = "".join(out).strip()
    # Allow at most one trailing semicolon
    stripped_no_trail = sanitized.rstrip(";").strip()
    has_multi = ";" in stripped_no_trail
    return stripped_no_trail, has_multi


def validate_readonly_sql(sql: str, max_rows: int = _DEFAULT_MAX_ROWS) -> tuple[str | None, str | None]:
    """Validate that SQL is a single read-only statement and enforce LIMIT cap on SELECT."""
    if not isinstance(sql, str) or not sql.strip():
        return None, "SQL 语句不能为空"
    if len(sql) > 32768:
        return None, "SQL 语句超过 32KB 上限"

    sanitized, has_multi = _strip_sql_comments_and_strings(sql)
    if has_multi:
        return None, "安全拦截：禁止在单次查询中执行多条 SQL 语句（检测到分号分隔）"
    if not sanitized:
        return None, "去除注释后 SQL 为空"

    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", sanitized)
    if not tokens:
        return None, "无法识别 SQL 操作动词"

    first = tokens[0].upper()
    if first not in _ALLOWED_FIRST_TOKENS:
        return None, f"安全拦截：只读模式仅允许 SELECT / SHOW / DESCRIBE / EXPLAIN，已拒绝 `{first}`"

    upper_tokens = {t.upper() for t in tokens}
    blocked = sorted(upper_tokens & _FORBIDDEN_KEYWORDS)
    if blocked:
        return None, f"安全拦截：检测到禁止关键字 {', '.join(blocked)}"

    for pattern in _FORBIDDEN_PHRASES:
        if pattern.search(sanitized):
            return None, f"安全拦截：检测到高危 SQL 子句（{pattern.pattern}）"

    capped = max(1, min(int(max_rows), _HARD_MAX_ROWS))
    cleaned_sql = sql.strip().rstrip(";").strip()
    if first == "SELECT" and not _LIMIT_RE.search(sanitized):
        cleaned_sql = f"{cleaned_sql} LIMIT {capped}"
    return cleaned_sql, None


def validate_identifier(name: str, label: str = "identifier") -> tuple[str | None, str | None]:
    if not isinstance(name, str) or not _IDENT_RE.match(name.strip()):
        return None, f"非法的 {label} 名称（仅允许字母、数字、下划线，长度 1-64）：{name!r}"
    return name.strip(), None


def validate_write_sql(sql: str, allow_ddl: bool = False) -> tuple[str | None, str | None]:
    """Validate a single guarded DML (or optional DDL) statement."""
    if not isinstance(sql, str) or not sql.strip():
        return None, "SQL 语句不能为空"
    if len(sql) > 32768:
        return None, "SQL 语句超过 32KB 上限"

    sanitized, has_multi = _strip_sql_comments_and_strings(sql)
    if has_multi:
        return None, "安全拦截：禁止在单次写入中执行多条 SQL 语句（检测到分号分隔）"
    if not sanitized:
        return None, "去除注释后 SQL 为空"

    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", sanitized)
    if not tokens:
        return None, "无法识别 SQL 操作动词"

    first = tokens[0].upper()
    allowed = set(_ALLOWED_WRITE_TOKENS)
    if allow_ddl:
        allowed |= set(_ALLOWED_DDL_TOKENS)
    if first not in allowed:
        return None, f"安全拦截：当前写入模式仅允许 {' / '.join(sorted(allowed))}，已拒绝 `{first}`"

    upper_tokens = {t.upper() for t in tokens}
    blocked = sorted(upper_tokens & _ALWAYS_FORBIDDEN_KEYWORDS)
    if blocked:
        return None, f"安全拦截：检测到禁止的高危关键字 {', '.join(blocked)}"

    for pattern in _FORBIDDEN_PHRASES:
        if pattern.search(sanitized):
            return None, f"安全拦截：检测到高危 SQL 子句（{pattern.pattern}）"

    if first in {"UPDATE", "DELETE"} and "WHERE" not in upper_tokens:
        return None, f"安全拦截：{first} 语句必须包含 WHERE 条件，禁止无条件全表修改/删除"

    return sql.strip().rstrip(";").strip(), None


def _escape_mysql_literal(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "1" if val else "0"
    if isinstance(val, (int, float)):
        return str(val)
    text = str(val).replace("\\", "\\\\").replace("'", "\\'").replace("\0", "\\0").replace("\n", "\\n").replace("\r", "\\r")
    return f"'{text}'"


def _bind_sql_params(sql: str, params: list[Any] | None) -> tuple[str | None, str | None]:
    if not params:
        return sql, None
    placeholders = sql.count("%s")
    if placeholders != len(params):
        return None, f"参数数量不匹配：SQL 含 {placeholders} 个 %s 占位符，但传入了 {len(params)} 个参数"
    parts = sql.split("%s")
    out = [parts[0]]
    for val, tail in zip(params, parts[1:]):
        out.append(_escape_mysql_literal(val))
        out.append(tail)
    return "".join(out), None


def audit_sql_offline(sql: str) -> dict[str, Any]:
    """Pure offline SQL security & performance linter (zero DB connection required)."""
    if not isinstance(sql, str) or not sql.strip():
        return {"success": False, "error": "sql 不能为空"}

    sanitized, has_multi = _strip_sql_comments_and_strings(sql)
    findings: list[dict[str, str]] = []

    if has_multi:
        findings.append(
            {
                "severity": "critical",
                "rule": "multi-statement",
                "message": "检测到多语句分号分隔，存在堆叠查询注入风险。",
                "remediation": "拆分为单条参数化 SQL 执行，并在驱动层禁用 multi_statements。",
            }
        )

    for pattern in _FORBIDDEN_PHRASES:
        if pattern.search(sanitized):
            findings.append(
                {
                    "severity": "critical",
                    "rule": "dangerous-clause",
                    "message": f"检测到高危子句或文件/锁操作：{pattern.pattern}",
                    "remediation": "移除文件读写、锁表或耗时函数调用。",
                }
            )

    if re.search(r"\b(DELETE\s+FROM|UPDATE\s+\S+)\b", sanitized, re.IGNORECASE) and not re.search(
        r"\bWHERE\b", sanitized, re.IGNORECASE
    ):
        findings.append(
            {
                "severity": "high",
                "rule": "missing-where",
                "message": "UPDATE / DELETE 语句缺少 WHERE 条件，可能导致全表误改或清空。",
                "remediation": "补充精确主键或索引列的 WHERE 过滤条件，并先用 SELECT 核对影响行数。",
            }
        )

    if re.search(r"\b(DROP|TRUNCATE)\s+(TABLE|DATABASE)\b", sanitized, re.IGNORECASE):
        findings.append(
            {
                "severity": "high",
                "rule": "destructive-ddl",
                "message": "检测到破坏性 DDL（DROP / TRUNCATE）。",
                "remediation": "生产库变更须走工单审批与备份流程，禁止在 Agent 侧直接执行。",
            }
        )

    if re.search(r"\bSELECT\s+\*\s+FROM\b", sanitized, re.IGNORECASE):
        findings.append(
            {
                "severity": "low",
                "rule": "select-star",
                "message": "使用了 SELECT *，可能拉取大字段或敏感列并降低索引覆盖率。",
                "remediation": "显式列出所需业务列名。",
            }
        )

    if re.search(r"^\s*SELECT\b", sanitized, re.IGNORECASE) and not _LIMIT_RE.search(sanitized):
        findings.append(
            {
                "severity": "medium",
                "rule": "missing-limit",
                "message": "SELECT 查询未显式指定 LIMIT，大表场景可能引发内存/带宽打满。",
                "remediation": "补充合理的 LIMIT 上限或分页游标。",
            }
        )

    if re.search(r"('\s*\+\s*|\{\w+\}|%s\s*%\s*|\$\{)", sql):
        findings.append(
            {
                "severity": "high",
                "rule": "possible-sqli-concat",
                "message": "检测到疑似字符串拼接/模板插值痕迹，存在 SQL 注入风险。",
                "remediation": "改用预编译参数绑定（Prepared Statement / 占位符参数）。",
            }
        )

    readonly_ok, readonly_err = validate_readonly_sql(sql)
    return {
        "success": True,
        "readonly_allowed": readonly_ok is not None,
        "readonly_note": "符合只读查询策略" if readonly_ok is not None else readonly_err,
        "finding_count": len(findings),
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Pure-stdlib MySQL v10 Wire Protocol Client (fallback when pymysql is absent)
# ---------------------------------------------------------------------------


def _read_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("MySQL 服务端提前关闭连接")
        buf.extend(chunk)
    return bytes(buf)


def _read_packet(sock: socket.socket) -> tuple[int, bytes]:
    header = _read_exact(sock, 4)
    length = header[0] | (header[1] << 8) | (header[2] << 16)
    seq = header[3]
    payload = _read_exact(sock, length) if length else b""
    return seq, payload


def _write_packet(sock: socket.socket, seq: int, payload: bytes) -> None:
    length = len(payload)
    header = bytes((length & 0xFF, (length >> 8) & 0xFF, (length >> 16) & 0xFF, seq & 0xFF))
    sock.sendall(header + payload)


def _read_lenenc_int(data: bytes, pos: int) -> tuple[int | None, int]:
    first = data[pos]
    if first < 0xFB:
        return first, pos + 1
    if first == 0xFB:
        return None, pos + 1
    if first == 0xFC:
        return struct.unpack_from("<H", data, pos + 1)[0], pos + 3
    if first == 0xFD:
        val = data[pos + 1] | (data[pos + 2] << 8) | (data[pos + 3] << 16)
        return val, pos + 4
    return struct.unpack_from("<Q", data, pos + 1)[0], pos + 9


def _read_lenenc_bytes(data: bytes, pos: int) -> tuple[bytes | None, int]:
    length, pos = _read_lenenc_int(data, pos)
    if length is None:
        return None, pos
    return data[pos : pos + length], pos + length


def _native_password_scramble(password: str, salt: bytes) -> bytes:
    if not password:
        return b""
    pw_bytes = password.encode("utf-8")
    stage1 = hashlib.sha1(pw_bytes).digest()
    stage2 = hashlib.sha1(stage1).digest()
    stage3 = hashlib.sha1(salt[:20] + stage2).digest()
    return bytes(a ^ b for a, b in zip(stage1, stage3))


def _parse_err_packet(payload: bytes) -> str:
    if len(payload) < 3:
        return "MySQL ERR packet"
    code = struct.unpack_from("<H", payload, 1)[0]
    msg = payload[9:] if len(payload) > 9 and payload[3:4] == b"#" else payload[3:]
    return f"MySQL Error {code}: {msg.decode('utf-8', errors='replace')}"


class _StdlibMySQLClient:
    """Minimal pure-stdlib MySQL v10 client (mysql_native_password + COM_QUERY)."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self.sock: socket.socket | None = None
        self.server_version: str = ""

    def __enter__(self) -> "_StdlibMySQLClient":
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def connect(self) -> None:
        if self.cfg["ssl"]:
            raise RuntimeError("当前环境未安装 pymysql，纯标准库降级驱动不支持 MySQL TLS；请安装 pymysql 后开启 TDSQL_SSL")
        sock = socket.create_connection((self.cfg["host"], self.cfg["port"]), timeout=self.cfg["timeout"])
        sock.settimeout(self.cfg["timeout"])
        self.sock = sock

        seq, pkt = _read_packet(sock)
        if not pkt or pkt[0] == 0xFF:
            raise RuntimeError(_parse_err_packet(pkt))
        if pkt[0] != 10:
            raise RuntimeError(f"不支持的 MySQL 协议版本：{pkt[0]}")

        ver_end = pkt.index(0, 1)
        self.server_version = pkt[1:ver_end].decode("utf-8", errors="replace")
        pos = ver_end + 1 + 4  # skip connection_id
        salt1 = pkt[pos : pos + 8]
        pos += 9  # salt1 + filler
        cap_low = struct.unpack_from("<H", pkt, pos)[0]
        pos += 2
        salt2 = b""
        auth_plugin = "mysql_native_password"
        if pos < len(pkt):
            pos += 3  # charset(1) + status(2)
            cap_high = struct.unpack_from("<H", pkt, pos)[0]
            pos += 2
            cap_all = cap_low | (cap_high << 16)
            auth_len = pkt[pos]
            pos += 1 + 10  # auth_len + reserved
            if cap_all & 0x00008000:  # CLIENT_SECURE_CONNECTION
                salt2_len = max(13, auth_len - 8)
                salt2 = pkt[pos : pos + salt2_len].rstrip(b"\x00")
                pos += salt2_len
            if (cap_all & 0x00080000) and pos < len(pkt):  # CLIENT_PLUGIN_AUTH
                plugin_end = pkt.find(b"\x00", pos)
                auth_plugin = pkt[pos : (plugin_end if plugin_end != -1 else len(pkt))].decode(
                    "ascii", errors="replace"
                )

        if auth_plugin and auth_plugin != "mysql_native_password":
            raise RuntimeError(
                f"服务端认证插件为 {auth_plugin}；纯标准库降级驱动仅支持 mysql_native_password，请安装 pymysql"
            )

        salt = salt1 + salt2
        auth_resp = _native_password_scramble(self.cfg["password"], salt)

        client_flags = 0x00000001 | 0x00000200 | 0x00008000 | 0x00020000 | 0x00080000
        if self.cfg["database"]:
            client_flags |= 0x00000008  # CLIENT_CONNECT_WITH_DB
        resp = bytearray()
        resp.extend(struct.pack("<II", client_flags, 16 * 1024 * 1024))
        resp.append(45)  # utf8mb4_general_ci
        resp.extend(b"\x00" * 23)
        resp.extend(self.cfg["user"].encode("utf-8") + b"\x00")
        resp.append(len(auth_resp))
        resp.extend(auth_resp)
        if self.cfg["database"]:
            resp.extend(self.cfg["database"].encode("utf-8") + b"\x00")
        resp.extend(b"mysql_native_password\x00")

        _write_packet(sock, seq + 1, bytes(resp))
        _, auth_pkt = _read_packet(sock)
        if not auth_pkt or auth_pkt[0] == 0xFF:
            raise RuntimeError(_parse_err_packet(auth_pkt))
        if auth_pkt[0] != 0x00:
            raise RuntimeError("服务端要求多步认证（如 caching_sha2_password），请安装 pymysql")

    def query(self, sql: str, max_rows: int = _HARD_MAX_ROWS) -> tuple[list[str], list[list[Any]]]:
        assert self.sock is not None
        _write_packet(self.sock, 0, b"\x03" + sql.encode("utf-8"))
        _, first = _read_packet(self.sock)
        if not first:
            return [], []
        if first[0] == 0xFF:
            raise RuntimeError(_parse_err_packet(first))
        if first[0] == 0x00:
            return [], []

        col_count, _ = _read_lenenc_int(first, 0)
        assert col_count is not None
        columns: list[str] = []
        for _ in range(col_count):
            _, col_pkt = _read_packet(self.sock)
            pos = 0
            # catalog, schema, table, org_table, name
            col_name = ""
            for idx in range(5):
                val, pos = _read_lenenc_bytes(col_pkt, pos)
                if idx == 4 and val is not None:
                    col_name = val.decode("utf-8", errors="replace")
            columns.append(col_name)

        # EOF packet after columns
        _, eof_pkt = _read_packet(self.sock)
        if eof_pkt and eof_pkt[0] == 0xFF:
            raise RuntimeError(_parse_err_packet(eof_pkt))

        rows: list[list[Any]] = []
        while True:
            _, row_pkt = _read_packet(self.sock)
            if not row_pkt:
                break
            if row_pkt[0] == 0xFF:
                raise RuntimeError(_parse_err_packet(row_pkt))
            if row_pkt[0] == 0xFE and len(row_pkt) < 9:
                break
            if len(rows) < max_rows:
                pos = 0
                row: list[Any] = []
                for _ in range(col_count):
                    val, pos = _read_lenenc_bytes(row_pkt, pos)
                    row.append(None if val is None else val.decode("utf-8", errors="replace"))
                rows.append(row)
        return columns, rows

    def execute(self, sql: str) -> tuple[int, int]:
        """Execute a DML/DDL statement and return (affected_rows, last_insert_id)."""
        assert self.sock is not None
        _write_packet(self.sock, 0, b"\x03" + sql.encode("utf-8"))
        _, pkt = _read_packet(self.sock)
        if not pkt:
            return 0, 0
        if pkt[0] == 0xFF:
            raise RuntimeError(_parse_err_packet(pkt))
        if pkt[0] == 0x00:
            affected, pos = _read_lenenc_int(pkt, 1)
            last_id, _ = _read_lenenc_int(pkt, pos)
            return int(affected or 0), int(last_id or 0)
        return 0, 0

    def close(self) -> None:
        if self.sock is not None:
            try:
                _write_packet(self.sock, 0, b"\x01")  # COM_QUIT
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def _execute_query(
    sql: str,
    cfg: dict[str, Any],
    max_rows: int = _DEFAULT_MAX_ROWS,
) -> dict[str, Any]:
    if not cfg["host"] or not cfg["user"]:
        return {
            "success": False,
            "error": "未配置数据库连接：请设置环境变量 TDSQL_HOST 和 TDSQL_USER（及可选 TDSQL_PORT / TDSQL_PASSWORD / TDSQL_DATABASE）",
        }

    t0 = time.monotonic()
    pymysql_mod = None
    try:
        import pymysql as _pymysql  # type: ignore[import-not-found]

        pymysql_mod = _pymysql
    except ImportError:
        pymysql_mod = None

    capped = max(1, min(int(max_rows), _HARD_MAX_ROWS))
    try:
        if pymysql_mod is not None:
            connect_kwargs: dict[str, Any] = {
                "host": cfg["host"],
                "port": cfg["port"],
                "user": cfg["user"],
                "password": cfg["password"],
                "database": cfg["database"] or None,
                "charset": "utf8mb4",
                "connect_timeout": cfg["timeout"],
                "read_timeout": cfg["timeout"],
                "write_timeout": cfg["timeout"],
                "autocommit": True,
            }
            if cfg["ssl"]:
                connect_kwargs["ssl"] = {"ssl": {}}
            conn = pymysql_mod.connect(**connect_kwargs)
            try:
                server_version = str(conn.get_server_info())
                with conn.cursor() as cur:
                    cur.execute(sql)
                    cols = [desc[0] for desc in (cur.description or [])]
                    raw_rows = cur.fetchmany(capped) if cols else []
                    rows = [list(r) for r in raw_rows]
            finally:
                conn.close()
            driver = "pymysql"
        else:
            with _StdlibMySQLClient(cfg) as client:
                server_version = client.server_version
                cols, rows = client.query(sql, max_rows=capped)
            driver = "stdlib-mysql"
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "error": f"TDSQL 查询失败：{exc}"}

    masked_rows: list[dict[str, Any]] = []
    for row in rows:
        item: dict[str, Any] = {}
        for col, val in zip(cols, row):
            if _SENSITIVE_COL_RE.search(col) and val is not None:
                item[col] = "***"
            elif isinstance(val, (bytes, bytearray)):
                item[col] = val.decode("utf-8", errors="replace")[:200]
            elif val is None or isinstance(val, (str, int, float, bool)):
                item[col] = val
            else:
                item[col] = str(val)
        masked_rows.append(item)

    return {
        "success": True,
        "driver": driver,
        "server_version": server_version,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "columns": cols,
        "row_count": len(masked_rows),
        "rows": masked_rows,
    }


def _execute_write(
    sql: str,
    cfg: dict[str, Any],
    params: list[Any] | None = None,
) -> dict[str, Any]:
    if not cfg["host"] or not cfg["user"]:
        return {
            "success": False,
            "error": "未配置数据库连接：请设置环境变量 TDSQL_HOST 和 TDSQL_USER（及可选 TDSQL_PORT / TDSQL_PASSWORD / TDSQL_DATABASE）",
        }

    t0 = time.monotonic()
    pymysql_mod = None
    try:
        import pymysql as _pymysql  # type: ignore[import-not-found]

        pymysql_mod = _pymysql
    except ImportError:
        pymysql_mod = None

    try:
        if pymysql_mod is not None:
            connect_kwargs: dict[str, Any] = {
                "host": cfg["host"],
                "port": cfg["port"],
                "user": cfg["user"],
                "password": cfg["password"],
                "database": cfg["database"] or None,
                "charset": "utf8mb4",
                "connect_timeout": cfg["timeout"],
                "read_timeout": cfg["timeout"],
                "write_timeout": cfg["timeout"],
                "autocommit": False,
            }
            if cfg["ssl"]:
                connect_kwargs["ssl"] = {"ssl": {}}
            conn = pymysql_mod.connect(**connect_kwargs)
            try:
                server_version = str(conn.get_server_info())
                with conn.cursor() as cur:
                    if params:
                        cur.execute(sql, tuple(params))
                    else:
                        cur.execute(sql)
                    affected_rows = cur.rowcount if cur.rowcount is not None else 0
                    last_insert_id = cur.lastrowid if cur.lastrowid is not None else 0
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
            driver = "pymysql"
        else:
            bound_sql, bind_err = _bind_sql_params(sql, params)
            if bind_err or bound_sql is None:
                return {"success": False, "error": bind_err or "参数绑定失败"}
            with _StdlibMySQLClient(cfg) as client:
                server_version = client.server_version
                affected_rows, last_insert_id = client.execute(bound_sql)
            driver = "stdlib-mysql"
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "error": f"TDSQL 写入失败：{exc}"}

    return {
        "success": True,
        "driver": driver,
        "server_version": server_version,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "affected_rows": affected_rows,
        "last_insert_id": last_insert_id,
    }


# ---------------------------------------------------------------------------
# MCP Tool Dispatch
# ---------------------------------------------------------------------------

TOOLS: list[dict[str, Any]] = [
    {
        "name": "tdsql_health_check",
        "description": "Check TDSQL / TDSQL-C (MySQL compatible) connectivity, server version, active database, and latency.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "database": {"type": "string", "description": "Optional database name override"},
            },
        },
    },
    {
        "name": "tdsql_list_databases",
        "description": "List accessible databases on the configured TDSQL / TDSQL-C instance.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "tdsql_list_tables",
        "description": "List tables in a database (uses TDSQL_DATABASE if omitted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "database": {"type": "string", "description": "Target database name"},
            },
        },
    },
    {
        "name": "tdsql_describe_table",
        "description": "Inspect columns, data types, keys, and indexes of a specific table.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "table": {"type": "string", "description": "Table name (alphanumeric/underscore only)"},
                "database": {"type": "string", "description": "Optional database name"},
            },
            "required": ["table"],
        },
    },
    {
        "name": "tdsql_readonly_query",
        "description": "Execute a strictly read-only SQL query (SELECT/SHOW/DESCRIBE/EXPLAIN) with automatic LIMIT cap and sensitive column masking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "Read-only SQL statement"},
                "database": {"type": "string", "description": "Optional database name"},
                "max_rows": {"type": "integer", "description": "Row cap (1-200, default 50)"},
            },
            "required": ["sql"],
        },
    },
    {
        "name": "tdsql_audit_sql",
        "description": "Offline SQL security & performance linter (works without DB connection): checks multi-statement injection, missing WHERE/LIMIT, destructive DDL, and SELECT *.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "SQL statement to audit offline"},
            },
            "required": ["sql"],
        },
    },
    {
        "name": "tdsql_execute_write",
        "description": "Execute a guarded single DML write statement (INSERT/UPDATE/DELETE/REPLACE) with parameterized binding (%s), mandatory WHERE on UPDATE/DELETE, and optional dry_run preview. Requires TDSQL_ALLOW_WRITE=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "Single INSERT/UPDATE/DELETE/REPLACE statement (use %s placeholders for parameters)"},
                "params": {"type": "array", "description": "Optional positional parameter list bound to %s placeholders"},
                "database": {"type": "string", "description": "Optional database name"},
                "dry_run": {"type": "boolean", "description": "When true, validate SQL and preview without modifying data (default false)"},
            },
            "required": ["sql"],
        },
    },
    {
        "name": "tdsql_execute_ddl",
        "description": "Execute a guarded schema DDL statement (CREATE TABLE/INDEX or ALTER TABLE). Blocks DROP/TRUNCATE/GRANT. Requires TDSQL_ALLOW_DDL=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "Single CREATE/ALTER DDL statement"},
                "database": {"type": "string", "description": "Optional database name"},
                "dry_run": {"type": "boolean", "description": "When true, validate SQL without applying schema change (default false)"},
            },
            "required": ["sql"],
        },
    },
]


def call_tool(name: str, arguments: dict[str, Any], cfg_override: dict[str, Any] | None = None) -> dict[str, Any]:
    args = arguments if isinstance(arguments, dict) else {}
    if name == "tdsql_audit_sql":
        return audit_sql_offline(str(args.get("sql") or ""))

    ov = dict(cfg_override or {})
    if args.get("database"):
        db_clean, db_err = validate_identifier(str(args["database"]), "database")
        if db_err:
            return {"success": False, "error": db_err}
        ov["database"] = db_clean
    cfg = _get_config(ov)

    if name == "tdsql_health_check":
        res = _execute_query("SELECT VERSION() AS server_version, DATABASE() AS current_database", cfg, max_rows=1)
        if not res["success"]:
            return res
        row0 = res["rows"][0] if res["rows"] else {}
        return {
            "success": True,
            "driver": res["driver"],
            "server_version": row0.get("server_version") or res["server_version"],
            "current_database": row0.get("current_database") or cfg["database"] or None,
            "elapsed_ms": res["elapsed_ms"],
        }

    if name == "tdsql_list_databases":
        res = _execute_query("SHOW DATABASES", cfg, max_rows=200)
        if not res["success"]:
            return res
        dbs = [next(iter(r.values())) for r in res["rows"] if r]
        return {
            "success": True,
            "driver": res["driver"],
            "database_count": len(dbs),
            "databases": dbs,
        }

    if name == "tdsql_list_tables":
        if not cfg["database"]:
            return {"success": False, "error": "请通过参数 database 或环境变量 TDSQL_DATABASE 指定库名"}
        res = _execute_query("SHOW TABLES", cfg, max_rows=200)
        if not res["success"]:
            return res
        tables = [next(iter(r.values())) for r in res["rows"] if r]
        return {
            "success": True,
            "driver": res["driver"],
            "database": cfg["database"],
            "table_count": len(tables),
            "tables": tables,
        }

    if name == "tdsql_describe_table":
        table, err = validate_identifier(str(args.get("table") or ""), "table")
        if err or table is None:
            return {"success": False, "error": err or "缺少 table 参数"}
        if not cfg["database"]:
            return {"success": False, "error": "请通过参数 database 或环境变量 TDSQL_DATABASE 指定库名"}
        res = _execute_query(f"DESCRIBE `{table}`", cfg, max_rows=200)
        if not res["success"]:
            return res
        return {
            "success": True,
            "driver": res["driver"],
            "database": cfg["database"],
            "table": table,
            "column_count": res["row_count"],
            "columns": res["rows"],
        }

    if name == "tdsql_readonly_query":
        max_rows_raw = args.get("max_rows", _DEFAULT_MAX_ROWS)
        try:
            max_rows = max(1, min(int(max_rows_raw), _HARD_MAX_ROWS))
        except (TypeError, ValueError):
            return {"success": False, "error": "max_rows 必须是整数"}
        safe_sql, err = validate_readonly_sql(str(args.get("sql") or ""), max_rows=max_rows)
        if err or safe_sql is None:
            return {"success": False, "error": err or "SQL 校验失败"}
        res = _execute_query(safe_sql, cfg, max_rows=max_rows)
        if res["success"]:
            res["executed_sql"] = safe_sql
        return res

    if name == "tdsql_execute_write":
        if not cfg["allow_write"]:
            return {
                "success": False,
                "error": "写入未启用：当前为默认只读安全模式，请设置环境变量 TDSQL_ALLOW_WRITE=true 后再执行写入操作",
            }
        safe_sql, err = validate_write_sql(str(args.get("sql") or ""), allow_ddl=False)
        if err or safe_sql is None:
            return {"success": False, "error": err or "写入 SQL 校验失败"}
        params = args.get("params")
        if params is not None and not isinstance(params, list):
            return {"success": False, "error": "params 必须是 JSON 数组"}
        if params:
            _, bind_err = _bind_sql_params(safe_sql, params)
            if bind_err:
                return {"success": False, "error": bind_err}
        if bool(args.get("dry_run", False)):
            return {
                "success": True,
                "dry_run": True,
                "validated_sql": safe_sql,
                "param_count": len(params) if params else 0,
                "message": "Dry-run 校验通过（未实际修改数据库）",
            }
        res = _execute_write(safe_sql, cfg, params=params)
        if res["success"]:
            res["executed_sql"] = safe_sql
        return res

    if name == "tdsql_execute_ddl":
        if not cfg["allow_ddl"]:
            return {
                "success": False,
                "error": "DDL 未启用：请设置环境变量 TDSQL_ALLOW_DDL=true 后再执行受控建表/改表操作",
            }
        safe_sql, err = validate_write_sql(str(args.get("sql") or ""), allow_ddl=True)
        if err or safe_sql is None:
            return {"success": False, "error": err or "DDL SQL 校验失败"}
        if bool(args.get("dry_run", False)):
            return {
                "success": True,
                "dry_run": True,
                "validated_sql": safe_sql,
                "message": "Dry-run 校验通过（未实际变更表结构）",
            }
        res = _execute_write(safe_sql, cfg)
        if res["success"]:
            res["executed_sql"] = safe_sql
        return res

    return {"success": False, "error": f"未知工具：{name}"}


# ---------------------------------------------------------------------------
# JSON-RPC 2.0 over stdio
# ---------------------------------------------------------------------------


def _handle_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") or {}
        result = call_tool(tname, targs)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}],
                "isError": not bool(result.get("success", False)),
            },
        }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _serve_stdio() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = _handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


# ---------------------------------------------------------------------------
# Built-in Loopback Mock MySQL v10 Server for Zero-Dependency --self-test
# ---------------------------------------------------------------------------


def _lenenc_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return bytes([len(raw)]) + raw


def _run_mock_mysql_server(stop_event: threading.Event, ready_port: list[int]) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(0.2)
    ready_port.append(srv.getsockname()[1])

    try:
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            with conn:
                conn.settimeout(2.0)
                salt1 = b"12345678"
                salt2 = b"abcdefghijkl"
                handshake = (
                    b"\x0a"
                    + b"8.0.32-TDSQL-C-Mock\x00"
                    + struct.pack("<I", 1)
                    + salt1
                    + b"\x00"
                    + struct.pack("<H", 0xF7FF)
                    + b"\x2d"
                    + struct.pack("<HH", 0x0002, 0x0008)
                    + bytes([21])
                    + (b"\x00" * 10)
                    + salt2
                    + b"\x00"
                    + b"mysql_native_password\x00"
                )
                _write_packet(conn, 0, handshake)
                _read_packet(conn)
                _write_packet(conn, 2, b"\x00\x00\x00\x02\x00\x00\x00")

                while True:
                    try:
                        _, cmd_pkt = _read_packet(conn)
                    except (ConnectionError, OSError):
                        break
                    if not cmd_pkt or cmd_pkt[0] == 0x01:
                        break
                    if cmd_pkt[0] == 0x03:
                        try:
                            q_text = cmd_pkt[1:].decode("utf-8", errors="replace").strip().upper()
                            if q_text.startswith(("SET ", "COMMIT", "ROLLBACK")):
                                _write_packet(conn, 1, b"\x00\x00\x00\x02\x00\x00\x00")
                                continue
                            if q_text.startswith(("INSERT ", "UPDATE ", "DELETE ", "REPLACE ", "CREATE ", "ALTER ")):
                                # OK packet: header=0x00, affected_rows=1, last_insert_id=42
                                _write_packet(conn, 1, b"\x00\x01\x2a\x02\x00\x00\x00")
                                continue
                            # Return a 2-column result set with a sensitive column to verify masking
                            _write_packet(conn, 1, b"\x02")
                            for idx, cname in enumerate(("server_version", "api_key"), start=2):
                                col_def = (
                                    _lenenc_str("def")
                                    + _lenenc_str("demo")
                                    + _lenenc_str("t")
                                    + _lenenc_str("t")
                                    + _lenenc_str(cname)
                                    + _lenenc_str(cname)
                                    + b"\x0c\x2d\x00\x40\x00\x00\x00\xfd\x00\x00\x00\x00\x00"
                                )
                                _write_packet(conn, idx, col_def)
                            _write_packet(conn, 4, b"\xfe\x00\x00\x02\x00")
                            _write_packet(conn, 5, _lenenc_str("8.0.32-TDSQL-C-Mock") + _lenenc_str("sk-secret-value"))
                            _write_packet(conn, 6, b"\xfe\x00\x00\x02\x00")
                        except OSError:
                            break
    finally:
        srv.close()


def _run_self_test() -> int:
    # 1. MCP JSON-RPC initialize & tools/list
    init_resp = _handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp and init_resp["result"]["serverInfo"]["name"] == SERVER_NAME
    list_resp = _handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_resp and len(list_resp["result"]["tools"]) == 8

    # 2. Read-only SQL guardrails
    ok_sql, err = validate_readonly_sql("SELECT id, title FROM vulns")
    assert err is None and ok_sql and "LIMIT 50" in ok_sql
    for bad in (
        "DROP TABLE vulns",
        "DELETE FROM vulns WHERE id = 1",
        "SELECT 1; DELETE FROM vulns",
        "SELECT * FROM vulns INTO OUTFILE '/tmp/x'",
    ):
        bad_sql, bad_err = validate_readonly_sql(bad)
        assert bad_sql is None and bad_err, f"Expected rejection for: {bad}"

    # 3. Offline SQL audit
    audit = call_tool("tdsql_audit_sql", {"sql": "DELETE FROM users"})
    assert audit["success"] is True and audit["readonly_allowed"] is False
    assert any(f["rule"] == "missing-where" for f in audit["findings"])

    # 4. Pure-stdlib loopback MySQL wire protocol + sensitive column masking
    stop_event = threading.Event()
    port_holder: list[int] = []
    t = threading.Thread(target=_run_mock_mysql_server, args=(stop_event, port_holder), daemon=True)
    t.start()
    while not port_holder:
        time.sleep(0.01)
    try:
        cfg = _get_config(
            {
                "host": "127.0.0.1",
                "port": port_holder[0],
                "user": "tester",
                "password": "mock_password",
                "database": "demo",
                "ssl": False,
            }
        )
        with _StdlibMySQLClient(cfg) as client:
            assert "TDSQL-C-Mock" in client.server_version
            cols, rows = client.query("SELECT VERSION() AS server_version, 'x' AS api_key")
            assert cols == ["server_version", "api_key"] and len(rows) == 1

        q_res = call_tool(
            "tdsql_readonly_query",
            {"sql": "SELECT VERSION() AS server_version, 'x' AS api_key"},
            cfg_override=cfg,
        )
        assert q_res["success"] is True
        assert q_res["rows"][0]["api_key"] == "***"

        # 5. Guarded write checks: blocked by default, dry_run, missing WHERE rejected, parameterized INSERT ok
        blocked_write = call_tool(
            "tdsql_execute_write",
            {"sql": "INSERT INTO items(name) VALUES (%s)", "params": ["demo"]},
            cfg_override=cfg,
        )
        assert blocked_write["success"] is False

        cfg_w = dict(cfg)
        cfg_w["allow_write"] = True
        no_where = call_tool("tdsql_execute_write", {"sql": "DELETE FROM items"}, cfg_override=cfg_w)
        assert no_where["success"] is False

        dry = call_tool(
            "tdsql_execute_write",
            {"sql": "UPDATE items SET name = %s WHERE id = %s", "params": ["v2", 1], "dry_run": True},
            cfg_override=cfg_w,
        )
        assert dry["success"] is True and dry["dry_run"] is True

        with _StdlibMySQLClient(cfg_w) as client:
            aff, lid = client.execute("INSERT INTO items(name) VALUES ('demo')")
            assert aff == 1 and lid == 42

        w_res = call_tool(
            "tdsql_execute_write",
            {"sql": "INSERT INTO items(name) VALUES (%s)", "params": ["demo"]},
            cfg_override=cfg_w,
        )
        assert w_res["success"] is True and w_res["affected_rows"] == 1 and w_res["last_insert_id"] == 42
    finally:
        stop_event.set()
        t.join(timeout=2.0)

    print("SELF_TEST_PASSED: tdsql-readonly-mcp 8 tools + readonly/write guards + stdlib MySQL wire protocol + masking verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="TDSQL / TDSQL-C read-only MCP stdio server")
    parser.add_argument("--self-test", action="store_true", help="Run offline & loopback verification tests")
    args = parser.parse_args()
    if args.self_test:
        return _run_self_test()
    _serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
