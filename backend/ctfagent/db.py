"""SQLite 数据层（aiosqlite）。

采用单连接 + WAL + 异步锁的轻量封装，满足后台自循环任务与 WebSocket 读写的并发需求。
表：projects / nodes / edges / findings / runs / events / memory / steering / intents / flags。
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any, Iterable

import aiosqlite

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'single',   -- single | cluster
    target      TEXT,                              -- 域名或 IP（单目标）
    ports       TEXT,                              -- json 列表或 null
    scope       TEXT,                              -- json：授权边界白名单
    config      TEXT,                              -- json：并发/模型
    status      TEXT NOT NULL DEFAULT 'idle',
    parent_id   TEXT,                              -- 集群子项目指向父项目
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL,
    key         TEXT NOT NULL,                     -- 项目内稳定键（upsert 用）
    type        TEXT NOT NULL,                     -- target|info|service|danger|vuln|credential|foothold|honeypot|goal
    title       TEXT NOT NULL,
    detail      TEXT,
    severity    TEXT NOT NULL DEFAULT 'info',      -- info|low|medium|high|critical
    is_rce      INTEGER NOT NULL DEFAULT 0,
    risk_score  REAL NOT NULL DEFAULT 0,
    tags        TEXT,                              -- json 列表
    status      TEXT NOT NULL DEFAULT 'open',      -- open|confirmed|dead|quarantined
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    UNIQUE(project_id, key)
);

CREATE TABLE IF NOT EXISTS edges (
    id           TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL,
    src          TEXT NOT NULL,                    -- node key
    dst          TEXT NOT NULL,                    -- node key
    relation     TEXT NOT NULL DEFAULT 'LEADS_TO', -- LEADS_TO|EXPLOITS|ESCALATES_TO|PIVOTS_TO|CONTAINS
    weight       REAL NOT NULL DEFAULT 0.5,        -- 成功概率 0..1
    rationale    TEXT,
    on_rce_path  INTEGER NOT NULL DEFAULT 0,
    created_at   REAL NOT NULL,
    UNIQUE(project_id, src, dst, relation)
);

CREATE TABLE IF NOT EXISTS findings (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL,
    node_key    TEXT,
    severity    TEXT NOT NULL DEFAULT 'medium',
    category    TEXT NOT NULL DEFAULT 'info',      -- rce|file_read|file_write|db_access|authz|unauth|admin_access|ssrf|sqli|...
    title       TEXT NOT NULL,
    description TEXT,
    evidence    TEXT,
    poc_curl    TEXT,
    poc_python  TEXT,
    cvss        REAL,
    created_at  REAL NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'verified',
    verified_at REAL,
    proof_type  TEXT,
    proof_canary TEXT,
    proof_url   TEXT,
    proof_detail TEXT,
    secondary_verified INTEGER NOT NULL DEFAULT 0,
    redteam_rating TEXT,
    redteam_rating_rationale TEXT,
    report_summary TEXT,
    report_impact TEXT,
    report_rating TEXT,
    report_repro TEXT,
    report_fix TEXT
);

CREATE TABLE IF NOT EXISTS runs (
    id           TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'running',  -- running|completed|stopped|error
    goal_reached INTEGER NOT NULL DEFAULT 0,
    turns        INTEGER NOT NULL DEFAULT 0,
    summary      TEXT,
    started_at   REAL NOT NULL,
    ended_at     REAL
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  TEXT NOT NULL,
    run_id      TEXT,
    ts          REAL NOT NULL,
    type        TEXT NOT NULL,                     -- log|thought|tool|tool_result|node|edge|finding|shell|intent|steer|status|turn
    payload     TEXT
);

CREATE TABLE IF NOT EXISTS memory (
    id          TEXT PRIMARY KEY,
    project_id  TEXT,                              -- null = 全局经验
    target_fp   TEXT,                              -- 目标指纹（技术栈/产品）
    version     INTEGER NOT NULL DEFAULT 1,
    kind        TEXT NOT NULL DEFAULT 'episode',   -- episode | lesson
    tags        TEXT,
    content     TEXT NOT NULL,
    outcome     TEXT,                              -- shell | partial | fail
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS steering (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL,
    ts          REAL NOT NULL,
    role        TEXT NOT NULL DEFAULT 'user',
    content     TEXT NOT NULL,
    applied     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS intents (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL,
    from_keys   TEXT,                              -- json 列表
    description TEXT NOT NULL,
    rationale   TEXT,
    est_success REAL NOT NULL DEFAULT 0.5,
    status      TEXT NOT NULL DEFAULT 'open',      -- open|active|verified|disproved|deferred
    strategy_key TEXT,                             -- stable source + tactic identity
    evidence_fingerprint TEXT,                     -- source evidence version
    priority    REAL NOT NULL DEFAULT 0.5,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    failure_fingerprint TEXT,
    result_summary TEXT,
    active_run_id TEXT,
    created_at  REAL NOT NULL,
    updated_at  REAL
);

CREATE TABLE IF NOT EXISTS flags (
    id           TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL,
    unique_code  TEXT,                              -- 同项目内可选去重键
    flag_index   INTEGER,                           -- 多 flag 题的序号
    value        TEXT NOT NULL,                     -- 捕获的 flag 值
    submitted    INTEGER NOT NULL DEFAULT 1,        -- 已记入本项目
    correct      INTEGER NOT NULL DEFAULT 1,        -- 本局记为正确
    awarded      REAL NOT NULL DEFAULT 0,           -- 本题计分（无单独分值时为 0）
    created_at   REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_flags_project ON flags(project_id);
CREATE INDEX IF NOT EXISTS idx_nodes_project ON nodes(project_id);
CREATE INDEX IF NOT EXISTS idx_edges_project ON edges(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
CREATE INDEX IF NOT EXISTS idx_events_project ON events(project_id, id);
CREATE INDEX IF NOT EXISTS idx_intents_project ON intents(project_id, status);
CREATE INDEX IF NOT EXISTS idx_memory_fp ON memory(target_fp);

CREATE TABLE IF NOT EXISTS auth_users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    totp_secret   TEXT,
    totp_enabled  INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    bootstrap_login_done INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id          TEXT PRIMARY KEY,
    token_hash  TEXT NOT NULL UNIQUE,
    user_id     TEXT NOT NULL,
    expires_at  REAL NOT NULL,
    created_at  REAL NOT NULL,
    last_seen   REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_challenges (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    secret      TEXT NOT NULL,
    expires_at  REAL NOT NULL,
    consumed    INTEGER NOT NULL DEFAULT 0,
    extra       TEXT,
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_lockouts (
    key         TEXT PRIMARY KEY,
    fails       INTEGER NOT NULL DEFAULT 0,
    window_start REAL NOT NULL,
    locked_until REAL NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_hash ON auth_sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_exp ON auth_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_challenges_exp ON auth_challenges(expires_at);

CREATE TABLE IF NOT EXISTS vendors (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id          TEXT PRIMARY KEY,
    vendor_id   TEXT NOT NULL,
    kind        TEXT NOT NULL,                     -- root_domain|subdomain|ip|service|endpoint|app
    identity    TEXT NOT NULL,
    attrs       TEXT,
    verified_at REAL,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    UNIQUE(vendor_id, kind, identity)
);

CREATE TABLE IF NOT EXISTS project_assets (
    project_id  TEXT NOT NULL,
    asset_id    TEXT NOT NULL,
    in_scope    INTEGER NOT NULL DEFAULT 0,
    scope_basis TEXT,
    confirmed_at REAL,
    PRIMARY KEY (project_id, asset_id)
);

CREATE TABLE IF NOT EXISTS finding_assets (
    finding_id  TEXT NOT NULL,
    asset_id    TEXT NOT NULL,
    PRIMARY KEY (finding_id, asset_id)
);

CREATE TABLE IF NOT EXISTS asset_denies (
    id          TEXT PRIMARY KEY,
    pattern     TEXT NOT NULL UNIQUE,
    reason      TEXT,
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS http_exchanges (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL,
    run_id      TEXT,
    method      TEXT NOT NULL,
    url         TEXT NOT NULL,
    request_headers TEXT,
    request_body TEXT,
    status      INTEGER,
    response_headers TEXT,
    response_body TEXT,
    response_summary TEXT,
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_http (
    finding_id  TEXT NOT NULL,
    exchange_id TEXT NOT NULL,
    ordinal     INTEGER NOT NULL,
    role        TEXT NOT NULL,
    PRIMARY KEY (finding_id, exchange_id)
);

CREATE TABLE IF NOT EXISTS webhook_outbox (
    id          TEXT PRIMARY KEY,
    finding_id  TEXT,
    payload     TEXT NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    last_error  TEXT,
    created_at  REAL NOT NULL,
    sent_at     REAL
);

CREATE TABLE IF NOT EXISTS project_templates (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    track       TEXT,
    clocks      TEXT,
    model_chain TEXT,
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS command_confirms (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL,
    intent_id   TEXT,
    command     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    reason      TEXT,
    created_at  REAL NOT NULL,
    decided_at  REAL
);

CREATE INDEX IF NOT EXISTS idx_assets_vendor ON assets(vendor_id, kind);
CREATE INDEX IF NOT EXISTS idx_http_project ON http_exchanges(project_id, created_at);
CREATE INDEX IF NOT EXISTS idx_project_assets_scope ON project_assets(project_id, in_scope);
"""


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex[:12]}"


def now() -> float:
    return time.time()


def _dumps(v: Any) -> str | None:
    if v is None:
        return None
    if isinstance(v, str):
        return v
    return json.dumps(v, ensure_ascii=False)


def _loads(v: Any) -> Any:
    if v is None or v == "":
        return None
    if isinstance(v, (dict, list)):
        return v
    try:
        return json.loads(v)
    except (json.JSONDecodeError, TypeError):
        return v


class Database:
    def __init__(self, path: str | None = None) -> None:
        self.path = str(path or settings.db_path)
        self._conn: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

    async def connect(self) -> None:
        self._conn = await aiosqlite.connect(self.path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA foreign_keys=ON;")
        await self._conn.executescript(SCHEMA)
        await self._migrate_schema()
        await self._conn.commit()

    async def _migrate_schema(self) -> None:
        """为已有数据库补齐推理前沿字段，保持开发中的数据库可直接升级。"""
        cur = await self._conn.execute("PRAGMA table_info(intents)")
        columns = {row[1] for row in await cur.fetchall()}
        await cur.close()
        additions = {
            "strategy_key": "TEXT",
            "evidence_fingerprint": "TEXT",
            "priority": "REAL NOT NULL DEFAULT 0.5",
            "attempt_count": "INTEGER NOT NULL DEFAULT 0",
            "failure_fingerprint": "TEXT",
            "result_summary": "TEXT",
            "active_run_id": "TEXT",
            "updated_at": "REAL",
            "paused": "INTEGER NOT NULL DEFAULT 0",
            "pending_steer": "TEXT",
            "depends_on": "TEXT",
        }
        for name, definition in additions.items():
            if name not in columns:
                await self._conn.execute(f"ALTER TABLE intents ADD COLUMN {name} {definition}")
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_intents_frontier "
            "ON intents(project_id, status, priority DESC)"
        )
        # 无 strategy_key 的 intent 不参加去重索引。
        await self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_intents_strategy_dedupe "
            "ON intents(project_id, strategy_key) "
            "WHERE strategy_key IS NOT NULL AND strategy_key <> ''"
        )

        # findings：状态与证明字段
        cur = await self._conn.execute("PRAGMA table_info(findings)")
        fcols = {row[1] for row in await cur.fetchall()}
        await cur.close()
        finding_adds = {
            "verification_status": "TEXT NOT NULL DEFAULT 'verified'",
            "verified_at": "REAL",
            "proof_type": "TEXT",
            "proof_canary": "TEXT",
            "proof_url": "TEXT",
            "proof_detail": "TEXT",
            "secondary_verified": "INTEGER NOT NULL DEFAULT 0",
            "redteam_rating": "TEXT",
            "redteam_rating_rationale": "TEXT",
            "report_summary": "TEXT",
            "report_impact": "TEXT",
            "report_rating": "TEXT",
            "report_repro": "TEXT",
            "report_fix": "TEXT",
            "disposition": "TEXT",
            "retest_conclusion": "TEXT",
        }
        for name, definition in finding_adds.items():
            if name not in fcols:
                await self._conn.execute(f"ALTER TABLE findings ADD COLUMN {name} {definition}")
        await self._conn.execute(
            """UPDATE findings SET verified_at=COALESCE(verified_at, created_at)
               WHERE verification_status='verified' AND verified_at IS NULL"""
        )
        await self._conn.execute(
            """UPDATE findings SET verification_status='verified',
                   verified_at=COALESCE(verified_at, created_at)
               WHERE secondary_verified=1
                 AND IFNULL(verification_status,'') IN ('pending','flaky','')"""
        )
        await self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_findings_verification "
            "ON findings(project_id, verification_status)"
        )

        cur = await self._conn.execute("PRAGMA table_info(projects)")
        pcols = {row[1] for row in await cur.fetchall()}
        await cur.close()
        for name, definition in (
            ("category", "TEXT"),
            ("archived", "INTEGER NOT NULL DEFAULT 0"),
            ("queued_at", "REAL"),
            ("vendor_id", "TEXT"),
        ):
            if name not in pcols:
                await self._conn.execute(f"ALTER TABLE projects ADD COLUMN {name} {definition}")

        cur = await self._conn.execute("PRAGMA table_info(auth_users)")
        ucols = {row[1] for row in await cur.fetchall()}
        await cur.close()
        for name, definition in (
            ("must_change_password", "INTEGER NOT NULL DEFAULT 0"),
            ("bootstrap_login_done", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if name not in ucols:
                await self._conn.execute(f"ALTER TABLE auth_users ADD COLUMN {name} {definition}")

        # 自进化剧本改为 Claude 蒸馏；一次性清掉旧机械路线。
        await self._conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)"
        )
        cur = await self._conn.execute(
            "SELECT v FROM schema_kv WHERE k='playbook_reset'"
        )
        kv = await cur.fetchone()
        await cur.close()
        mark = ""
        if kv is not None:
            try:
                mark = kv[0] if not isinstance(kv, dict) else str(kv.get("v") or "")
            except Exception:
                mark = str(kv[0] if kv else "")
        if mark != "claude_v1":
            await self._conn.execute("DELETE FROM memory WHERE kind='lesson'")
            await self._conn.execute(
                "INSERT OR REPLACE INTO schema_kv(k, v) VALUES('playbook_reset', 'claude_v1')"
            )

    async def ensure_alive(self) -> bool:
        """连接被外部因素关闭/失效时自动重建；返回是否发生了重建。

        aiosqlite 的 conn 可能对象还在但底层已关闭（Cannot operate on a closed
        database），所以用 SELECT 1 探活，不能只看 _conn is None。
        """
        conn = self._conn
        if conn is None:
            await self.connect()
            return True
        try:
            await conn.execute("SELECT 1")
            return False
        except Exception:
            try:
                await self.close()
            except Exception:
                pass
            await self.connect()
            return True

    async def close(self) -> None:
        if self._conn:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        assert self._conn is not None, "Database not connected"
        return self._conn

    async def execute(self, sql: str, params: Iterable[Any] = ()) -> None:
        async with self._lock:
            await self.conn.execute(sql, tuple(params))
            await self.conn.commit()

    async def fetchone(self, sql: str, params: Iterable[Any] = ()) -> dict | None:
        cur = await self.conn.execute(sql, tuple(params))
        row = await cur.fetchone()
        await cur.close()
        return dict(row) if row else None

    async def fetchall(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        cur = await self.conn.execute(sql, tuple(params))
        rows = await cur.fetchall()
        await cur.close()
        return [dict(r) for r in rows]


# 全局单例
db = Database()
