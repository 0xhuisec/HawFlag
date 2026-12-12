"""黑板：所有 agent 的共享状态真相源（SQLite）。

- challenges：题目及其状态/优先级/分派
- facts：共享知识（题内 or 全局跨题复用）
- events：执行轨迹
- flags：命中的 flag

设计原则："黑板是唯一真相源、agent 无共享内存只经黑板通信"。
CTF 规模用 SQLite 足够；所有读写在一个专用线程里串行执行，不阻塞事件循环。
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import functools
import sqlite3
import time
from typing import Optional

from .models import (FINDING_KINDS, INTERRUPT_REASONS, RESUMABLE_REASONS, Attempt, Challenge, Event, Fact,
                     Finding, Hint, Status)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    category TEXT DEFAULT 'unknown',
    difficulty TEXT DEFAULT 'unknown',
    description TEXT DEFAULT '',
    files_dir TEXT DEFAULT '',
    remote TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    priority INTEGER DEFAULT 0,
    assigned INTEGER DEFAULT 0,
    flag TEXT DEFAULT '',
    platform TEXT DEFAULT 'local',
    ext_id TEXT DEFAULT '',
    model_profile TEXT DEFAULT '',
    platform_conn TEXT DEFAULT '',
    created_at REAL,
    updated_at REAL
);
CREATE TABLE IF NOT EXISTS facts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER,              -- NULL = 全局
    kind TEXT DEFAULT 'note',
    content TEXT NOT NULL,
    source TEXT DEFAULT '',
    created_at REAL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER,
    agent TEXT DEFAULT '',
    type TEXT DEFAULT 'note',
    content TEXT NOT NULL,
    created_at REAL
);
CREATE TABLE IF NOT EXISTS flags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER,
    flag TEXT NOT NULL,
    verified INTEGER DEFAULT 0,
    created_at REAL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    source TEXT DEFAULT 'human',
    created_at REAL
);
CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER NOT NULL,
    agent TEXT DEFAULT '',
    model TEXT DEFAULT '',
    category TEXT DEFAULT '',
    started_at REAL,
    ended_at REAL DEFAULT 0,
    reason TEXT DEFAULT '',
    steps INTEGER DEFAULT 0,
    prompt_tokens INTEGER DEFAULT 0,
    completion_tokens INTEGER DEFAULT 0,
    cost_usd REAL DEFAULT 0,
    solved INTEGER DEFAULT 0,
    digest TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER NOT NULL,
    flag TEXT NOT NULL,
    status TEXT DEFAULT '',
    agent TEXT DEFAULT '',
    created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_sub_chal ON submissions(challenge_id);
CREATE TABLE IF NOT EXISTS notify_msgs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    challenge_id INTEGER,
    created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_notify_msgs ON notify_msgs(channel_id, message_id);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER,
    agent TEXT DEFAULT '',
    command TEXT NOT NULL,
    reason TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    decided_by TEXT DEFAULT '',
    created_at REAL,
    decided_at REAL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS writeups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER NOT NULL,
    lang TEXT NOT NULL,                 -- zh / en / ja / ko
    content TEXT DEFAULT '',            -- Markdown
    status TEXT DEFAULT 'ready',        -- generating / ready / failed
    error TEXT DEFAULT '',
    model TEXT DEFAULT '',
    source TEXT DEFAULT '',             -- auto / manual / edited
    prompt_tokens INTEGER DEFAULT 0,
    completion_tokens INTEGER DEFAULT 0,
    cost_usd REAL DEFAULT 0,            -- 历次生成累计花费（计入整场花费）
    created_at REAL,
    updated_at REAL,
    generated_at REAL DEFAULT 0,
    stale INTEGER DEFAULT 0,            -- 1=题目重置过，这份题解对应的是重置前的解法（不再列出、不导出，重新生成/编辑后清掉）
    UNIQUE(challenge_id, lang)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    confidence TEXT DEFAULT 'confirmed',
    agent TEXT DEFAULT '',
    attempt_id INTEGER DEFAULT 0,
    created_at REAL,
    updated_at REAL,
    UNIQUE(challenge_id, kind, key)
);
CREATE TABLE IF NOT EXISTS aux_costs (            -- 解题会话以外的模型花费：方向规划、审查……
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    challenge_id INTEGER DEFAULT 0,
    model TEXT DEFAULT '',
    prompt_tokens INTEGER DEFAULT 0,
    completion_tokens INTEGER DEFAULT 0,
    cost_usd REAL DEFAULT 0,
    created_at REAL
);
CREATE TABLE IF NOT EXISTS assists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER NOT NULL,
    attempt_id INTEGER DEFAULT 0,
    agent TEXT DEFAULT '',
    kind TEXT DEFAULT 'info',            -- info / cookie / file / other
    need TEXT NOT NULL,                   -- agent 描述需要什么人工协助
    status TEXT DEFAULT 'open',           -- open / answered / dismissed
    waiting INTEGER DEFAULT 0,            -- 1=有 agent 正阻塞等待这条回填
    answer TEXT DEFAULT '',               -- 人工回填的文本
    answer_files TEXT DEFAULT '',         -- 回填的文件（相对 files_dir，换行分隔）
    answered_by TEXT DEFAULT '',
    created_at REAL,
    answered_at REAL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_findings_chal ON findings(challenge_id);
CREATE INDEX IF NOT EXISTS idx_facts_chal ON facts(challenge_id);
CREATE INDEX IF NOT EXISTS idx_events_chal ON events(challenge_id);
CREATE INDEX IF NOT EXISTS idx_hints_chal ON hints(challenge_id);
CREATE INDEX IF NOT EXISTS idx_attempts_chal ON attempts(challenge_id);
CREATE INDEX IF NOT EXISTS idx_assists_chal ON assists(challenge_id);
CREATE INDEX IF NOT EXISTS idx_assists_status ON assists(status);
"""

_ATTEMPT_COLS = ("id", "challenge_id", "agent", "model", "category", "started_at", "ended_at",
                 "reason", "steps", "prompt_tokens", "completion_tokens", "cost_usd", "solved", "digest",
                 "resumed_from", "direction", "runner")


def _row_to_challenge(r: sqlite3.Row) -> Challenge:
    keys = r.keys()
    return Challenge(
        id=r["id"], name=r["name"], category=r["category"], difficulty=r["difficulty"],
        description=r["description"], files_dir=r["files_dir"], remote=r["remote"],
        status=r["status"], priority=r["priority"], assigned=r["assigned"],
        flag=r["flag"],
        platform=r["platform"] if "platform" in keys else "local",
        ext_id=r["ext_id"] if "ext_id" in keys else "",
        model_profile=r["model_profile"] if "model_profile" in keys else "",
        platform_conn=r["platform_conn"] if "platform_conn" in keys else "",
        cost_usd=float(r["cost_usd"] or 0) if "cost_usd" in keys else 0.0,
        tokens=int(r["tokens"] or 0) if "tokens" in keys else 0,
        solved_by=(r["solved_by"] or "") if "solved_by" in keys else "",
        points=int(r["points"] or 0) if "points" in keys else 0,
        solves=int(r["solves"]) if "solves" in keys and r["solves"] is not None else -1,
        created_at=r["created_at"], updated_at=r["updated_at"],
    )


def _row_to_fact(r: sqlite3.Row) -> Fact:
    return Fact(id=r["id"], challenge_id=r["challenge_id"], kind=r["kind"], content=r["content"],
                source=r["source"], created_at=r["created_at"],
                pinned=bool(r["pinned"]) if "pinned" in r.keys() else False)


def _row_to_event(r: sqlite3.Row) -> Event:
    return Event(id=r["id"], challenge_id=r["challenge_id"], agent=r["agent"],
                 type=r["type"], content=r["content"], created_at=r["created_at"])


def _row_to_attempt(r: sqlite3.Row) -> Attempt:
    d = {k: r[k] for k in _ATTEMPT_COLS}
    d["solved"] = bool(d["solved"])
    d["digest"] = d["digest"] or ""
    d["direction"] = d["direction"] or ""
    d["runner"] = d["runner"] or ""
    return Attempt(**d)


def _row_to_finding(r: sqlite3.Row) -> Finding:
    return Finding(id=r["id"], challenge_id=r["challenge_id"], kind=r["kind"], key=r["key"], value=r["value"],
                   confidence=r["confidence"] or "confirmed", agent=r["agent"] or "",
                   attempt_id=int(r["attempt_id"] or 0), created_at=r["created_at"] or 0.0,
                   updated_at=r["updated_at"] or 0.0)


# "上次重置之后的尝试"：按尝试 id 判断。时间戳不可靠——Windows 上 Python 3.12 及更早版本的 time.time() 只有约 16ms 精度，
# 重置和它之前刚结束的尝试可能落在同一刻，按 started_at>=reset_at 会把重置前的尝试也算进来。
# 升级前就重置过的老数据（reset_after=-1）没有 id 记录，退回按时间判断。
# 题目重置时写进已有题解的说明（页面上显示在"生成失败："后面）
WRITEUP_RESET_ERROR = "题目已重置，这份题解写的是重置前的解法；重新解出后请重新生成"

_AFTER_RESET = "(CASE WHEN c.reset_after>=0 THEN a.id>c.reset_after ELSE a.started_at>=c.reset_at END)"


def _offload(fn):
    @functools.wraps(fn)
    async def wrapper(self, *args, **kwargs):
        # 直接 submit 再 shield：等它的任务被取消（停止 / 中止 / 暂停会取消解题会话）时，已经排队的 SQL 照样执行。
        # 用 run_in_executor 的话，取消会把还在排队的写操作一起撤掉——"平台已判对、本地没记下来"就是这么丢的。
        fut = asyncio.wrap_future(self._pool.submit(functools.partial(fn, self, *args, **kwargs)))
        fut.add_done_callback(lambda f: f.cancelled() or f.exception())      # 没人等结果时也把异常取走，不刷警告
        return await asyncio.shield(fut)
    wrapper.sync = fn
    return wrapper


class Blackboard:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        try:   # WAL：读写互不阻塞，SSE/页面轮询不再拖慢 worker 写入
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.DatabaseError:
            pass
        self._conn.executescript(_SCHEMA)
        self._migrate()
        # 注意：这里不再把"生成中"的题解一律标成中断——CLI 的 status / add 等命令也会打开同一个库，
        # 那时控制台可能正在生成。生成中的任务会定时续约（writeup_touch），超过 WRITEUP_STALE 没续约的才算中断，
        # 读出来时显示成 failed/interrupted，也允许重新开始（见 _writeup_view / writeup_begin）。
        self._conn.commit()
        # 所有 SQL 都在这个专用单线程里执行（见 _offload）：不阻塞事件循环，且天然串行、不需要锁
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="blackboard")

    def _migrate(self) -> None:
        """幂等迁移：给老库补新列（重启即迁移）。"""
        acols = {r["name"] for r in self._conn.execute("PRAGMA table_info(attempts)")}
        for col, ddl in (("state", "TEXT DEFAULT ''"), ("resumed_from", "INTEGER DEFAULT 0"),
                         ("direction", "TEXT DEFAULT ''"), ("runner", "TEXT DEFAULT ''")):
            if col not in acols:
                self._conn.execute(f"ALTER TABLE attempts ADD COLUMN {col} {ddl}")
        fcols = {r["name"] for r in self._conn.execute("PRAGMA table_info(facts)")}
        if "pinned" not in fcols:
            self._conn.execute("ALTER TABLE facts ADD COLUMN pinned INTEGER DEFAULT 0")
        cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(challenges)")}
        for col, ddl in (("platform", "TEXT DEFAULT 'local'"), ("ext_id", "TEXT DEFAULT ''"),
                         ("model_profile", "TEXT DEFAULT ''"), ("platform_conn", "TEXT DEFAULT ''"),
                         ("cost_usd", "REAL DEFAULT 0"), ("tokens", "INTEGER DEFAULT 0"),
                         ("solved_by", "TEXT DEFAULT ''"), ("reset_at", "REAL DEFAULT 0"), ("solved_at", "REAL DEFAULT 0"),
                         ("reset_after", "INTEGER DEFAULT -1"), ("priority_manual", "INTEGER DEFAULT 0"),
                         ("points", "INTEGER DEFAULT 0"), ("solves", "INTEGER DEFAULT -1")):
            if col not in cols:
                self._conn.execute(f"ALTER TABLE challenges ADD COLUMN {col} {ddl}")
        wcols = {r["name"] for r in self._conn.execute("PRAGMA table_info(writeups)")}
        if "stale" not in wcols:
            self._conn.execute("ALTER TABLE writeups ADD COLUMN stale INTEGER DEFAULT 0")

    async def close(self):
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(self._pool, self._conn.close)
        self._pool.shutdown(wait=False)

    # ---- challenges ----
    @_offload
    def add_challenge(self, name: str, description: str = "", files_dir: str = "",
                            remote: str = "", category: str = "unknown",
                            platform: str = "local", ext_id: str = "",
                            model_profile: str = "", platform_conn: str = "",
                            points: int = 0, solves: int = -1) -> int:
        now = time.time()
        cur = self._conn.execute(
            "INSERT INTO challenges(name,category,description,files_dir,remote,status,"
            "platform,ext_id,model_profile,platform_conn,points,solves,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (name, category, description, files_dir, remote, Status.PENDING,
             platform, ext_id, model_profile, platform_conn, int(points or 0),
             int(solves) if solves is not None else -1, now, now),
        )
        self._conn.commit()
        return cur.lastrowid

    @_offload
    def find_by_ext(self, platform: str, ext_id: str) -> Optional[Challenge]:
        r = self._conn.execute(
            "SELECT * FROM challenges WHERE platform=? AND ext_id=?", (platform, ext_id)
        ).fetchone()
        return _row_to_challenge(r) if r else None

    @_offload
    def find_by_conn(self, platform_conn: str, ext_id: str) -> Optional[Challenge]:
        r = self._conn.execute(
            "SELECT * FROM challenges WHERE platform_conn=? AND ext_id=?", (platform_conn, ext_id)
        ).fetchone()
        return _row_to_challenge(r) if r else None

    @_offload
    def rename_platform_conn(self, renames: dict) -> int:
        """平台连接改名后，把已导入的题指向新名字（{旧: 新}）。分两步改，a↔b 互换名字也不会串。"""
        n = 0
        for old in renames:
            self._conn.execute("UPDATE challenges SET platform_conn=? WHERE platform_conn=?", ("\x00rename:" + old, old))
        for old, new in renames.items():
            n += self._conn.execute("UPDATE challenges SET platform_conn=? WHERE platform_conn=?",
                                    (new, "\x00rename:" + old)).rowcount
        self._conn.commit()
        return n

    @_offload
    def get_challenge(self, cid: int) -> Optional[Challenge]:
        r = self._conn.execute("SELECT * FROM challenges WHERE id=?", (cid,)).fetchone()
        return _row_to_challenge(r) if r else None

    @_offload
    def list_challenges(self, status: Optional[str] = None) -> list[Challenge]:
        if status:
            rows = self._conn.execute(
                "SELECT * FROM challenges WHERE status=? ORDER BY priority DESC, id ASC", (status,)
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM challenges ORDER BY priority DESC, id ASC"
            ).fetchall()
        return [_row_to_challenge(r) for r in rows]

    @_offload
    def update_challenge(self, cid: int, **fields) -> None:
        if not fields:
            return
        fields["updated_at"] = time.time()
        cols = ", ".join(f"{k}=?" for k in fields)
        self._conn.execute(f"UPDATE challenges SET {cols} WHERE id=?", (*fields.values(), cid))
        self._conn.commit()

    @_offload
    def apply_triage(self, cid: int, category: str, difficulty: str, priority: int) -> None:
        """写回三角测量结果。只有仍是 pending 的题才改成 triaged：等模型回复的这几秒里，
        题目可能已被 worker 领走（running）、被暂停或已解出，不能把状态改回去。"""
        self._conn.execute(
            # 等模型回复的这段时间里用户手动改过题型的：以用户的为准
            "UPDATE challenges SET category=CASE WHEN category IN('', 'unknown') THEN ? ELSE category END,"
            # 用户手动定过优先级的（priority_manual=1）：分类只补题型和难度，不动优先级
            " difficulty=?, priority=CASE WHEN priority_manual=1 THEN priority ELSE ? END, updated_at=?,"
            " status=CASE WHEN status='pending' THEN 'triaged' ELSE status END WHERE id=?",
            (category, difficulty, int(priority), time.time(), cid))
        self._conn.commit()

    @_offload
    def claim_challenge(self, cid: int) -> bool:
        """原子领取：pending/triaged/stuck -> running，assigned+1。返回是否领到。"""
        cur = self._conn.execute(
            "UPDATE challenges SET status='running', assigned=assigned+1, updated_at=?"
            " WHERE id=? AND status IN('pending','triaged','stuck')",
            (time.time(), cid),
        )
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def join_challenge(self, cid: int, cap: int = 2) -> bool:
        """增援：running 的题在 assigned<cap 时原子 +1。返回是否加成功。"""
        cur = self._conn.execute(
            "UPDATE challenges SET assigned=assigned+1, updated_at=?"
            " WHERE id=? AND status='running' AND assigned<?",
            (time.time(), cid, cap),
        )
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def release_challenge(self, cid: int, solved: bool, flag: str = "",
                                giveup: bool = False, solved_by: str = "") -> None:
        if solved:
            self._conn.execute(
                "UPDATE challenges SET solved_at=CASE WHEN status='solved' AND solved_at>0 THEN solved_at ELSE ? END,"
                " flag=CASE WHEN status='solved' AND flag!='' THEN flag ELSE ? END,"      # 已经解出的：保留先记下的 flag
                " status='solved', assigned=MAX(assigned-1,0),"
                " solved_by=CASE WHEN solved_by='' THEN ? ELSE solved_by END, updated_at=? WHERE id=?",
                (time.time(), flag, solved_by, time.time(), cid),
            )
        elif giveup:
            # 彻底放弃：写终态 giveup（不再被重领），_all_settled 才能成立
            self._conn.execute(
                "UPDATE challenges SET assigned=MAX(assigned-1,0),"
                " status=CASE WHEN status IN('solved','paused') THEN status ELSE 'giveup' END,"
                " updated_at=? WHERE id=?",
                (time.time(), cid),
            )
        else:
            # 若没有其他 worker 在打，落回 stuck，等增援/重试
            self._conn.execute(
                "UPDATE challenges SET assigned=MAX(assigned-1,0),"
                " status=CASE WHEN assigned-1<=0 AND status NOT IN('solved','paused','giveup')"
                " THEN 'stuck' ELSE status END,"
                " updated_at=? WHERE id=?",
                (time.time(), cid),
            )
        self._conn.commit()

    @_offload
    def reset_stale_running(self) -> int:
        """启动时调用：上次进程异常退出残留的 running/assigned 没有活着的 worker，
        复位为 stuck 让本轮可重领，否则它们既领不到也永远不收敛。返回复位条数。"""
        cur = self._conn.execute(
            "UPDATE challenges SET status=CASE WHEN status='running' THEN 'stuck' ELSE status END,"
            " assigned=0, updated_at=? WHERE status='running' OR assigned!=0",
            (time.time(),))
        self._conn.commit()
        return cur.rowcount

    @_offload
    def close_orphan_attempts(self) -> int:
        """启动时调用：上次进程崩溃 / 被强杀时还开着的尝试记录补上结束时间，原因记成 stopped（可续打）。
        否则它们在页面上永远显示"进行中"，存下来的会话存档也因为"还没结束"而用不上。"""
        cur = self._conn.execute("UPDATE attempts SET ended_at=?, reason='stopped' WHERE ended_at=0 OR ended_at IS NULL",
                                 (time.time(),))
        self._conn.commit()
        return cur.rowcount

    # ---- facts ----
    @_offload
    def add_fact(self, content: str, challenge_id: Optional[int] = None,
                       kind: str = "note", source: str = "", pinned: bool = False) -> int:
        cur = self._conn.execute(
            "INSERT INTO facts(challenge_id,kind,content,source,created_at,pinned) VALUES(?,?,?,?,?,?)",
            (challenge_id, kind, content, source, time.time(), 1 if pinned else 0),
        )
        self._conn.commit()
        return cur.lastrowid

    @_offload
    def search_facts(self, query: str = "", challenge_id: Optional[int] = None,
                           include_global: bool = True, limit: int = 50) -> list[Fact]:
        clauses, args = [], []
        if query:
            clauses.append("content LIKE ?")
            args.append(f"%{query}%")
        if challenge_id is not None:
            if include_global:
                clauses.append("(challenge_id=? OR challenge_id IS NULL)")
                args.append(challenge_id)
            else:
                clauses.append("challenge_id=?")
                args.append(challenge_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM facts{where} ORDER BY pinned DESC, id DESC LIMIT ?", (*args, limit)
        ).fetchall()
        return [_row_to_fact(r) for r in rows]

    @_offload
    def list_facts(self, query: str = "", challenge_id=None, kind: str = "", limit: int = 500) -> list:
        """页面"共享线索"用：challenge_id="global" 只看全局，数字看某题（不含全局），None 看全部。"""
        clauses, args = [], []
        if query:
            clauses.append("(content LIKE ? OR source LIKE ?)")
            args += [f"%{query}%", f"%{query}%"]
        if challenge_id == "global":
            clauses.append("challenge_id IS NULL")
        elif challenge_id is not None:
            clauses.append("challenge_id=?")
            args.append(int(challenge_id))
        if kind:
            clauses.append("kind=?")
            args.append(kind)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self._conn.execute(f"SELECT * FROM facts{where} ORDER BY pinned DESC, id DESC LIMIT ?",
                                  (*args, limit)).fetchall()
        return [_row_to_fact(r) for r in rows]

    @_offload
    def update_fact(self, fid: int, **fields) -> bool:
        allowed = {k: v for k, v in fields.items() if k in ("content", "kind", "pinned", "challenge_id")}
        if not allowed:
            return False
        if "pinned" in allowed:
            allowed["pinned"] = 1 if allowed["pinned"] else 0
        cols = ", ".join(f"{k}=?" for k in allowed)
        cur = self._conn.execute(f"UPDATE facts SET {cols} WHERE id=?", (*allowed.values(), fid))
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def delete_fact(self, fid: int) -> bool:
        cur = self._conn.execute("DELETE FROM facts WHERE id=?", (fid,))
        self._conn.commit()
        return cur.rowcount > 0

    # ---- events ----
    @_offload
    def add_event(self, agent: str, type: str, content: str,
                        challenge_id: Optional[int] = None) -> None:
        self._conn.execute(
            "INSERT INTO events(challenge_id,agent,type,content,created_at) VALUES(?,?,?,?,?)",
            (challenge_id, agent, type, content, time.time()),
        )
        self._conn.commit()

    @_offload
    def prune_events(self, max_rows: int = 0, max_age_days: float = 0) -> int:
        """活动记录保留：删掉超过天数的、以及超出条数上限的最旧记录（0=不限）。返回删除条数。"""
        n = 0
        if max_age_days and max_age_days > 0:
            n += self._conn.execute("DELETE FROM events WHERE created_at < ?",
                                    (time.time() - max_age_days * 86400,)).rowcount
        if max_rows and max_rows > 0:
            n += self._conn.execute(
                "DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?)",
                (int(max_rows),)).rowcount
        self._conn.commit()
        return n

    @_offload
    def count_events(self) -> int:
        return int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    @_offload
    def events_after(self, after_id: int = 0, limit: int = 200) -> list[Event]:
        """取 id 大于 after_id 的事件，升序（活动流/SSE 增量推送）。"""
        rows = self._conn.execute(
            "SELECT * FROM events WHERE id>? ORDER BY id ASC LIMIT ?",
            (after_id, limit)).fetchall()
        return [_row_to_event(r) for r in rows]

    @_offload
    def recent_events(self, challenge_id: Optional[int] = None, limit: int = 30) -> list[Event]:
        if challenge_id is not None:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE challenge_id=? ORDER BY id DESC LIMIT ?",
                (challenge_id, limit)).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [_row_to_event(r) for r in rows]

    @_offload
    def search_events(self, query: str = "", challenge_id: Optional[int] = None,
                            exclude_agent: str = "", types: tuple = (), limit: int = 40) -> list[Event]:
        """按关键词/题目/类型检索轨迹（新→旧）。search_traces 工具用。"""
        clauses, args = [], []
        if query:
            clauses.append("content LIKE ?")
            args.append(f"%{query}%")
        if challenge_id is not None:
            clauses.append("challenge_id=?")
            args.append(challenge_id)
        if exclude_agent:
            clauses.append("agent!=?")
            args.append(exclude_agent)
        if types:
            clauses.append("type IN (" + ",".join("?" * len(types)) + ")")
            args.extend(types)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM events{where} ORDER BY id DESC LIMIT ?", (*args, limit)).fetchall()
        return [_row_to_event(r) for r in rows]

    # ---- 人工控制 ----
    @_offload
    def pause_challenge(self, cid: int) -> bool:
        cur = self._conn.execute(
            "UPDATE challenges SET status='paused', updated_at=? WHERE id=? AND status NOT IN('solved','paused')",
            (time.time(), cid))
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def resume_challenge(self, cid: int) -> bool:
        cur = self._conn.execute(
            "UPDATE challenges SET status=CASE WHEN assigned>0 THEN 'running' ELSE 'triaged' END,"
            " updated_at=? WHERE id=? AND status='paused'", (time.time(), cid))
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def reset_challenge(self, cid: int) -> bool:
        """把放弃/卡住/已解（误判）的题拉回待打；清空 flag。在跑的不动。"""
        old = self._conn.execute("SELECT name, flag FROM challenges WHERE id=? AND assigned=0", (cid,)).fetchone()
        cur = self._conn.execute(
            "UPDATE challenges SET status='triaged', flag='', solved_by='', solved_at=0, reset_at=?, updated_at=?,"
            " reset_after=(SELECT COALESCE(MAX(id), 0) FROM attempts)"
            " WHERE id=? AND assigned=0 AND status IN('giveup','stuck','solved','paused','pending','triaged')",
            (time.time(), time.time(), cid))
        if cur.rowcount and old is not None and old["flag"]:
            # 重置 = 之前记下的 flag 不算数了：解出时写的那条全局线索（题《x》flag=…）要一起撤掉，
            # 否则下一次开打时它还会作为"已知线索"喂给 agent；flag 记录也不再算已确认
            self._conn.execute("DELETE FROM facts WHERE kind='flag' AND challenge_id IS NULL AND content=?",
                               (f"题《{old['name']}》flag={old['flag']}",))
            self._conn.execute("UPDATE flags SET verified=0 WHERE challenge_id=?", (cid,))
        if cur.rowcount:
            # 已有的题解写的是重置前（被判为误判）的解法：标成过期——不再出现在已有语言里、不导出，
            # 页面上显示原因；内容保留（可能是人工改过的），重新生成或人工保存后恢复
            self._conn.execute("UPDATE writeups SET stale=1, status=CASE WHEN status='generating' THEN status"
                               " ELSE 'failed' END, error=? WHERE challenge_id=?", (WRITEUP_RESET_ERROR, cid))
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def delete_challenge(self, cid: int) -> bool:
        """删除题目及其提示/本题线索；尝试记录和活动记录保留（战绩、复盘用）。正在打的题不能删。"""
        cur = self._conn.execute("DELETE FROM challenges WHERE id=? AND assigned=0", (cid,))
        if cur.rowcount:
            self._conn.execute("DELETE FROM hints WHERE challenge_id=?", (cid,))
            self._conn.execute("DELETE FROM facts WHERE challenge_id=?", (cid,))
            self._conn.execute("DELETE FROM findings WHERE challenge_id=?", (cid,))
        self._conn.commit()
        return cur.rowcount > 0

    # ---- 推送消息 ↔ 题目（回复推送消息即给这道题发提示）----
    @_offload
    def record_notify_msg(self, channel_id: str, message_id: str, challenge_id: int) -> None:
        self._conn.execute(
            "INSERT INTO notify_msgs(channel_id, message_id, challenge_id, created_at) VALUES(?,?,?,?)",
            (channel_id, str(message_id), challenge_id, time.time()))
        self._conn.commit()

    @_offload
    def challenge_for_notify(self, channel_id: str, message_id: str):
        r = self._conn.execute(
            "SELECT challenge_id FROM notify_msgs WHERE channel_id=? AND message_id=? ORDER BY id DESC LIMIT 1",
            (channel_id, str(message_id))).fetchone()
        return r["challenge_id"] if r else None

    # ---- 导出 / 指标 ----
    @_offload
    def export_rows(self, table: str) -> list:
        """导出用：整张表的行（attempts 不含会话存档）。"""
        cols = {"challenges": "*", "attempts": ", ".join(_ATTEMPT_COLS), "flags": "*", "facts": "*",
                "hints": "*", "submissions": "*", "approvals": "*", "writeups": "*"}
        if table not in cols:
            raise ValueError(table)
        return [dict(r) for r in self._conn.execute(f"SELECT {cols[table]} FROM {table} ORDER BY id").fetchall()]

    @_offload
    def metrics_snapshot(self) -> dict:
        q = self._conn.execute
        return {
            "status": {r["status"]: r["n"] for r in q("SELECT status, COUNT(*) AS n FROM challenges GROUP BY status")},
            "cost": float(q("SELECT COALESCE(SUM(cost_usd),0) FROM attempts").fetchone()[0]),
            "tokens": dict(q("SELECT COALESCE(SUM(prompt_tokens),0) AS prompt, COALESCE(SUM(completion_tokens),0)"
                             " AS completion FROM attempts").fetchone()),
            "attempts": [dict(r) for r in q(
                "SELECT model, CASE WHEN solved=1 THEN 'solved' WHEN reason IN ("
                + ",".join("?" * len(INTERRUPT_REASONS)) + ") THEN 'interrupted' ELSE 'failed' END AS result,"
                " COUNT(*) AS n FROM attempts WHERE ended_at>0 GROUP BY model, result", INTERRUPT_REASONS)],
            "submissions": {r["status"]: r["n"] for r in q("SELECT status, COUNT(*) AS n FROM submissions GROUP BY status")},
            "pending_approvals": int(q("SELECT COUNT(*) FROM approvals WHERE status='pending'").fetchone()[0]),
            "events": int(q("SELECT COUNT(*) FROM events").fetchone()[0]),
        }

    @_offload
    def mark_solved(self, cid: int, flag: str, solved_by: str) -> bool:
        """人工标记或平台同步（队友已解）。在打的 agent 会在下一步看到 solved 自行停下。"""
        cur = self._conn.execute(
            "UPDATE challenges SET status='solved', flag=?, solved_by=?, updated_at=?, solved_at=?"
            " WHERE id=? AND status!='solved'", (flag, solved_by, time.time(), time.time(), cid))
        self._conn.commit()
        return cur.rowcount > 0

    # ---- 平台提交记录（错误 flag 去重）----
    @_offload
    def record_submission(self, challenge_id: int, flag: str, status: str, agent: str = "") -> None:
        self._conn.execute(
            "INSERT INTO submissions(challenge_id,flag,status,agent,created_at) VALUES(?,?,?,?,?)",
            (challenge_id, flag, status, agent, time.time()))
        self._conn.commit()

    @_offload
    def submission_status(self, challenge_id: int, flag: str) -> str:
        """这个 flag 最近一次的平台判定（没提交过返回空串）。"""
        r = self._conn.execute(
            "SELECT status FROM submissions WHERE challenge_id=? AND flag=? ORDER BY id DESC LIMIT 1",
            (challenge_id, flag)).fetchone()
        return r["status"] if r else ""

    @_offload
    def rejected_flags(self, challenge_id: int, limit: int = 10) -> list:
        rows = self._conn.execute(
            "SELECT flag, MAX(id) AS last FROM submissions WHERE challenge_id=? AND status='incorrect'"
            " GROUP BY flag ORDER BY last DESC LIMIT ?", (challenge_id, limit)).fetchall()
        return [r["flag"] for r in rows]

    # ---- 高风险命令审批 ----
    @_offload
    def create_approval(self, challenge_id: int, agent: str, command: str, reason: str) -> int:
        cur = self._conn.execute(
            "INSERT INTO approvals(challenge_id, agent, command, reason, created_at) VALUES(?,?,?,?,?)",
            (challenge_id, agent, command, reason, time.time()))
        self._conn.commit()
        return cur.lastrowid

    @_offload
    def approval_status(self, approval_id: int) -> str:
        r = self._conn.execute("SELECT status FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return r["status"] if r else "missing"

    @_offload
    def decide_approval(self, approval_id: int, status: str, by: str = "") -> bool:
        """只能处理还在等待的审批（先到先得）。"""
        cur = self._conn.execute(
            "UPDATE approvals SET status=?, decided_by=?, decided_at=? WHERE id=? AND status='pending'",
            (status, by, time.time(), approval_id))
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def list_approvals(self, status: str = "", limit: int = 50) -> list:
        sql = ("SELECT a.*, c.name AS challenge FROM approvals a LEFT JOIN challenges c ON c.id=a.challenge_id"
               + (" WHERE a.status=?" if status else "") + " ORDER BY a.id DESC LIMIT ?")
        rows = self._conn.execute(sql, ((status, limit) if status else (limit,))).fetchall()
        return [dict(r) for r in rows]

    # ---- hints ----
    @_offload
    def add_hint(self, challenge_id: int, content: str, source: str = "human") -> int:
        cur = self._conn.execute(
            "INSERT INTO hints(challenge_id,content,source,created_at) VALUES(?,?,?,?)",
            (challenge_id, content, source, time.time()))
        self._conn.commit()
        return cur.lastrowid

    @_offload
    def hints_after(self, challenge_id: int, after_id: int = 0) -> list[Hint]:
        rows = self._conn.execute(
            "SELECT * FROM hints WHERE challenge_id=? AND id>? ORDER BY id ASC",
            (challenge_id, after_id)).fetchall()
        return [Hint(id=r["id"], challenge_id=r["challenge_id"], content=r["content"],
                     source=r["source"], created_at=r["created_at"]) for r in rows]

    @_offload
    def has_hint(self, challenge_id: int, content: str) -> bool:
        return self._conn.execute(
            "SELECT 1 FROM hints WHERE challenge_id=? AND content=? LIMIT 1",
            (challenge_id, content)).fetchone() is not None

    # ---- assists（人工协助台：agent 求助 → 人回填 cookie / 文件 / 信息）----
    @_offload
    def add_assist(self, challenge_id: int, agent: str, kind: str, need: str,
                   attempt_id: int = 0, waiting: bool = False) -> int:
        cur = self._conn.execute(
            "INSERT INTO assists(challenge_id,attempt_id,agent,kind,need,status,waiting,created_at)"
            " VALUES(?,?,?,?,?,'open',?,?)",
            (challenge_id, attempt_id, agent, (kind or "info"), need, 1 if waiting else 0, time.time()))
        self._conn.commit()
        return cur.lastrowid

    @_offload
    def set_assist_waiting(self, aid: int, waiting: bool) -> None:
        self._conn.execute("UPDATE assists SET waiting=? WHERE id=?", (1 if waiting else 0, aid))
        self._conn.commit()

    @_offload
    def assist_status(self, aid: int) -> str:
        r = self._conn.execute("SELECT status FROM assists WHERE id=?", (aid,)).fetchone()
        return r["status"] if r else ""

    @_offload
    def get_assist(self, aid: int) -> Optional[dict]:
        r = self._conn.execute(
            "SELECT a.*, c.name AS challenge, c.category AS category, c.status AS challenge_status,"
            " c.files_dir AS files_dir FROM assists a LEFT JOIN challenges c ON c.id=a.challenge_id"
            " WHERE a.id=?", (aid,)).fetchone()
        return dict(r) if r else None

    @_offload
    def list_assists(self, status: str = "open", limit: int = 300) -> list[dict]:
        sql = ("SELECT a.*, c.name AS challenge, c.category AS category, c.status AS challenge_status"
               " FROM assists a LEFT JOIN challenges c ON c.id=a.challenge_id"
               + (" WHERE a.status=?" if status else "")
               + " ORDER BY a.waiting DESC, a.id DESC LIMIT ?")
        rows = self._conn.execute(sql, ((status, limit) if status else (limit,))).fetchall()
        return [dict(r) for r in rows]

    @_offload
    def open_assist_count(self) -> int:
        return int(self._conn.execute("SELECT COUNT(*) FROM assists WHERE status='open'").fetchone()[0])

    @_offload
    def answer_assist(self, aid: int, answer: str, answer_files: str, answered_by: str) -> bool:
        cur = self._conn.execute(
            "UPDATE assists SET status='answered', waiting=0, answer=?, answer_files=?, answered_by=?,"
            " answered_at=? WHERE id=? AND status='open'",
            (answer, answer_files, answered_by, time.time(), aid))
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def dismiss_assist(self, aid: int, by: str = "") -> bool:
        cur = self._conn.execute(
            "UPDATE assists SET status='dismissed', waiting=0, answered_by=?, answered_at=?"
            " WHERE id=? AND status='open'", (by, time.time(), aid))
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def assists_for(self, challenge_id: int, status: str = "open") -> list[dict]:
        """某道题的求助（题目详情用）。status 为空=全部状态。"""
        sql = ("SELECT a.*, c.name AS challenge, c.category AS category, c.status AS challenge_status"
               " FROM assists a LEFT JOIN challenges c ON c.id=a.challenge_id"
               " WHERE a.challenge_id=?" + (" AND a.status=?" if status else "")
               + " ORDER BY a.waiting DESC, a.id DESC")
        rows = self._conn.execute(sql, ((challenge_id, status) if status else (challenge_id,))).fetchall()
        return [dict(r) for r in rows]

    # ---- attempts（会话记录：阶段总结 / 模型战绩 / 预算）----
    @_offload
    def start_attempt(self, challenge_id: int, agent: str, model: str, category: str,
                      runner: str = "", direction: str = "") -> int:
        cur = self._conn.execute(
            "INSERT INTO attempts(challenge_id,agent,model,category,started_at,runner,direction) VALUES(?,?,?,?,?,?,?)",
            (challenge_id, agent, model, category, time.time(), runner or "", direction or ""))
        self._conn.commit()
        return cur.lastrowid

    @_offload
    def finish_attempt(self, attempt_id: int, reason: str, steps: int, prompt_tokens: int,
                             completion_tokens: int, cost_usd: float, solved: bool,
                             digest: str = "", model: str = "") -> None:
        row = self._conn.execute("SELECT challenge_id FROM attempts WHERE id=?", (attempt_id,)).fetchone()
        self._conn.execute(
            "UPDATE attempts SET ended_at=?, reason=?, steps=?, prompt_tokens=?, completion_tokens=?,"
            " cost_usd=?, solved=?, digest=?, model=CASE WHEN ?!='' THEN ? ELSE model END,"
            " state=CASE WHEN ? THEN state ELSE '' END WHERE id=?",
            (time.time(), reason, steps, prompt_tokens, completion_tokens, cost_usd,
             1 if solved else 0, digest, model, model,
             1 if (reason in RESUMABLE_REASONS and not solved) else 0, attempt_id))
        if row:
            self._conn.execute(
                "UPDATE challenges SET cost_usd=cost_usd+?, tokens=tokens+? WHERE id=?",
                (cost_usd, prompt_tokens + completion_tokens, row["challenge_id"]))
        self._conn.commit()

    @_offload
    def total_cost(self) -> float:
        """整场比赛（当前工作区）已经花掉的估算费用：解题尝试 + 生成题解 + 方向规划 / 审查。
        删掉题目时这些记录都保留，钱也确实花了。"""
        return float(self._conn.execute(
            "SELECT (SELECT COALESCE(SUM(cost_usd),0) FROM attempts) + (SELECT COALESCE(SUM(cost_usd),0) FROM writeups)"
            " + (SELECT COALESCE(SUM(cost_usd),0) FROM aux_costs)"
        ).fetchone()[0])

    # ---- 解题会话以外的模型花费（方向规划、审查）----
    @_offload
    def add_aux_cost(self, kind: str, challenge_id: int, model: str, prompt_tokens: int,
                     completion_tokens: int, cost_usd: float) -> None:
        self._conn.execute(
            "INSERT INTO aux_costs(kind,challenge_id,model,prompt_tokens,completion_tokens,cost_usd,created_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (kind, int(challenge_id or 0), model or "", int(prompt_tokens or 0), int(completion_tokens or 0),
             float(cost_usd or 0), time.time()))
        if challenge_id:
            self._conn.execute("UPDATE challenges SET cost_usd=cost_usd+?, tokens=tokens+? WHERE id=?",
                               (float(cost_usd or 0), int(prompt_tokens or 0) + int(completion_tokens or 0),
                                challenge_id))
        self._conn.commit()

    @_offload
    def aux_cost_summary(self) -> dict:
        """按种类汇总：{kind: {"cost_usd":..., "tokens":..., "calls":...}}"""
        rows = self._conn.execute("SELECT kind, SUM(cost_usd) c, SUM(prompt_tokens+completion_tokens) t, COUNT(*) n"
                                  " FROM aux_costs GROUP BY kind").fetchall()
        return {r["kind"]: {"cost_usd": float(r["c"] or 0), "tokens": int(r["t"] or 0), "calls": int(r["n"])}
                for r in rows}

    # ---- 结构化记忆（每道题的已确认关键信息）----
    @_offload
    def upsert_finding(self, challenge_id: int, kind: str, key: str, value: str, confidence: str = "confirmed",
                       agent: str = "", attempt_id: int = 0) -> tuple:
        """按 (题, 种类, 名字) 新增或更新。返回 (id, created: bool, changed: bool)。"""
        kind = kind if kind in FINDING_KINDS else "other"
        key, value = (key or "").strip()[:200], (value or "").strip()[:4000]
        confidence = confidence if confidence in ("confirmed", "likely") else "confirmed"
        now = time.time()
        old = self._conn.execute("SELECT id, value, confidence FROM findings WHERE challenge_id=? AND kind=? AND key=?",
                                 (challenge_id, kind, key)).fetchone()
        if old:
            changed = old["value"] != value or old["confidence"] != confidence
            if changed:
                self._conn.execute("UPDATE findings SET value=?, confidence=?, agent=?, attempt_id=?, updated_at=?"
                                   " WHERE id=?", (value, confidence, agent, attempt_id, now, old["id"]))
                self._conn.commit()
            return old["id"], False, changed
        cur = self._conn.execute(
            "INSERT INTO findings(challenge_id,kind,key,value,confidence,agent,attempt_id,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)", (challenge_id, kind, key, value, confidence, agent, attempt_id, now, now))
        self._conn.commit()
        return cur.lastrowid, True, True

    @_offload
    def list_findings(self, challenge_id: int, kinds: Optional[list] = None) -> list[Finding]:
        q, args = "SELECT * FROM findings WHERE challenge_id=?", [challenge_id]
        if kinds:
            q += " AND kind IN (%s)" % ",".join("?" * len(kinds))
            args += list(kinds)
        rows = self._conn.execute(q + " ORDER BY kind, updated_at DESC", args).fetchall()
        return [_row_to_finding(r) for r in rows]

    @_offload
    def delete_finding(self, finding_id: int, challenge_id: Optional[int] = None) -> bool:
        if challenge_id is None:
            cur = self._conn.execute("DELETE FROM findings WHERE id=?", (finding_id,))
        else:
            cur = self._conn.execute("DELETE FROM findings WHERE id=? AND challenge_id=?", (finding_id, challenge_id))
        self._conn.commit()
        return cur.rowcount > 0

    # ---- 分工方向 ----
    @_offload
    def set_attempt_direction(self, attempt_id: int, direction: str) -> None:
        self._conn.execute("UPDATE attempts SET direction=? WHERE id=?", ((direction or "")[:1000], attempt_id))
        self._conn.commit()

    @_offload
    def live_directions(self, challenge_id: int) -> list[dict]:
        """这道题正在打的会话各自的方向：[{attempt_id, agent, model, runner, direction, started_at}]"""
        rows = self._conn.execute(
            "SELECT id, agent, model, runner, direction, started_at FROM attempts"
            " WHERE challenge_id=? AND (ended_at IS NULL OR ended_at=0) ORDER BY id", (challenge_id,)).fetchall()
        return [{"attempt_id": r["id"], "agent": r["agent"], "model": r["model"], "runner": r["runner"] or "",
                 "direction": r["direction"] or "", "started_at": r["started_at"]} for r in rows]

    @_offload
    def spent_since_reset(self, cid: int) -> float:
        """这道题自上次重置以来花掉的钱（单题预算按它算：重置就是让它再打一轮，预算也重新计）。"""
        return float(self._conn.execute(
            "SELECT COALESCE(SUM(a.cost_usd),0) FROM attempts a JOIN challenges c ON c.id=a.challenge_id"
            " WHERE a.challenge_id=? AND " + _AFTER_RESET, (cid,)).fetchone()[0])

    @_offload
    def attempt_counts(self) -> dict:
        """每道题自上次重置以来开打过几次（冲刺阶段用来跳过从没碰过的难题）。"""
        rows = self._conn.execute(
            "SELECT a.challenge_id AS cid, COUNT(*) AS n FROM attempts a JOIN challenges c ON c.id=a.challenge_id"
            " WHERE " + _AFTER_RESET + " GROUP BY a.challenge_id").fetchall()
        return {r["cid"]: r["n"] for r in rows}

    @_offload
    def save_attempt_state(self, attempt_id: int, state: str) -> None:
        """会话存档（每步结束时写一次）：被中断后下次领到这道题可以接着打。"""
        self._conn.execute("UPDATE attempts SET state=? WHERE id=?", (state, attempt_id))
        self._conn.commit()

    @_offload
    def take_resumable_state(self, challenge_id: int, new_attempt_id: int = 0):
        """取出最近一次可续打的会话存档：返回 (尝试 id, 结束原因, 存档) 或 None。
        存档从旧尝试挪到接手的新尝试（new_attempt_id）上，同一个 SQL 线程里完成：两个 worker 不会接手同一份存档；
        新会话要是还没存过档就又被中断（刚接手就点了停止 / 暂停），这份存档也还在，不会丢。"""
        marks = ",".join("?" * len(RESUMABLE_REASONS))
        r = self._conn.execute(
            "SELECT a.id, a.reason, a.state FROM attempts a JOIN challenges c ON c.id=a.challenge_id"
            f" WHERE a.challenge_id=? AND a.state!='' AND a.ended_at>0 AND a.reason IN ({marks})"
            " AND " + _AFTER_RESET + " ORDER BY a.id DESC LIMIT 1",
            (challenge_id, *RESUMABLE_REASONS)).fetchone()
        if not r:
            return None
        self._conn.execute("UPDATE attempts SET state='' WHERE id=?", (r["id"],))
        if new_attempt_id:
            self._conn.execute("UPDATE attempts SET state=? WHERE id=? AND state=''", (r["state"], new_attempt_id))
        self._conn.commit()
        return r["id"], r["reason"], r["state"]

    @_offload
    def set_attempt_resumed(self, attempt_id: int, from_id: int) -> None:
        self._conn.execute("UPDATE attempts SET resumed_from=? WHERE id=?", (from_id, attempt_id))
        self._conn.commit()

    @_offload
    def attempts_since_reset(self, challenge_id: int, limit: int = 500) -> list[Attempt]:
        """上次重置以来的尝试记录，新→旧（写题解时找解出那次会话及它接着的那几段）。"""
        rows = self._conn.execute(
            "SELECT a.* FROM attempts a JOIN challenges c ON c.id=a.challenge_id"
            " WHERE a.challenge_id=? AND " + _AFTER_RESET + " ORDER BY a.id DESC LIMIT ?",
            (challenge_id, limit)).fetchall()
        return [_row_to_attempt(r) for r in rows]

    @_offload
    def reset_time(self, challenge_id: int) -> float:
        """这道题上次重置的时间（没重置过为 0）。"""
        r = self._conn.execute("SELECT reset_at FROM challenges WHERE id=?", (challenge_id,)).fetchone()
        return float(r["reset_at"] or 0) if r else 0.0

    @_offload
    def attempts_for(self, challenge_id: int, limit: int = 20) -> list[Attempt]:
        rows = self._conn.execute(
            "SELECT * FROM attempts WHERE challenge_id=? ORDER BY id DESC LIMIT ?",
            (challenge_id, limit)).fetchall()
        return [_row_to_attempt(r) for r in rows]

    @_offload
    def failed_attempts(self, challenge_id: int) -> int:
        """自上次重置以来"打不出来"的次数（人工/系统中断的不算）。存在库里，重启服务、重新启动解题都不会清零。"""
        marks = ",".join("?" * len(INTERRUPT_REASONS))
        r = self._conn.execute(
            "SELECT COUNT(*) AS n FROM attempts a JOIN challenges c ON c.id=a.challenge_id"
            f" WHERE a.challenge_id=? AND a.ended_at>0 AND a.solved=0 AND a.reason NOT IN ({marks})"
            " AND " + _AFTER_RESET, (challenge_id, *INTERRUPT_REASONS)).fetchone()
        return int(r["n"] or 0)

    @_offload
    def model_stats(self, since: float = 0) -> list[dict]:
        """模型战绩：按 模型×题型 汇总尝试次数、解出数、步数、token、花费、耗时。"""
        rows = self._conn.execute(
            "SELECT model, category, COUNT(*) AS attempts, SUM(solved) AS solved,"
            " AVG(steps) AS avg_steps, SUM(prompt_tokens) AS prompt_tokens,"
            " SUM(completion_tokens) AS completion_tokens, SUM(cost_usd) AS cost_usd,"
            " AVG(CASE WHEN ended_at>0 THEN ended_at-started_at END) AS avg_seconds,"
            " SUM(CASE WHEN reason LIKE 'giveup%' THEN 1 ELSE 0 END) AS giveups"
            " FROM attempts WHERE ended_at>0 AND started_at>=?"
            " AND reason NOT IN (" + ",".join("?" * len(INTERRUPT_REASONS)) + ")"
            " GROUP BY model, category ORDER BY model, category", (since, *INTERRUPT_REASONS)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["solved"] = int(d["solved"] or 0)
            d["solve_rate"] = d["solved"] / d["attempts"] if d["attempts"] else 0.0
            d["cost_per_solve"] = (d["cost_usd"] / d["solved"]) if d["solved"] else None
            out.append(d)
        return out

    @_offload
    def timeline(self) -> dict:
        """总览页进度曲线：当前已解的每道题的解出时间 + 按分钟汇总的已结束尝试花费。

        解出时间取重置之后第一次解出的尝试结束时间；队友已解 / 人工标记没有尝试记录，用题目更新时间近似。
        花费按分钟合并，比赛再长点数也有限。
        """
        first = self._conn.execute("SELECT MIN(started_at) FROM attempts").fetchone()[0] or 0
        solves = []
        for r in self._conn.execute(
                "SELECT c.id, c.name, c.points, c.solved_by, c.updated_at, c.solved_at,"
                " (SELECT MIN(a.ended_at) FROM attempts a WHERE a.challenge_id=c.id AND a.solved=1"
                "  AND a.ended_at>0 AND " + _AFTER_RESET + ") AS t"
                " FROM challenges c WHERE c.status='solved'"):
            # 队友已解 / 人工标记没有尝试记录：用解出时间（老数据没有就用更新时间近似）
            solves.append({"t": r["t"] or r["solved_at"] or r["updated_at"], "id": r["id"], "name": r["name"],
                           "points": r["points"], "by": r["solved_by"]})
        solves.sort(key=lambda s: s["t"])
        spend = [[r[0], round(r[1], 6)] for r in self._conn.execute(
            "SELECT MAX(t), SUM(c) FROM ("
            " SELECT ended_at AS t, cost_usd AS c FROM attempts WHERE ended_at>0 AND cost_usd>0"
            " UNION ALL SELECT generated_at, cost_usd FROM writeups WHERE generated_at>0 AND cost_usd>0)"
            " GROUP BY CAST(t/60 AS INTEGER) ORDER BY 1")]
        starts = [t for t in [first] + [s["t"] for s in solves[:1]] + [p[0] for p in spend[:1]] if t]
        return {"start": min(starts) if starts else 0, "solves": solves, "spend": spend}

    # ---- 题解（writeup.py 生成 / 页面编辑）----
    WRITEUP_STALE = 180     # 秒：标成"生成中"超过这么久没续约（进程中途被杀 / 重启），就算中断，允许重新开始
    WRITEUP_HEARTBEAT = 30  # 秒：生成中的任务多久续约一次（writeup.run 里做）

    def _writeup_view(self, row) -> dict:
        """读出来给页面看：没续约的"生成中"显示成被中断（库里不改，免得和还在生成的另一个进程抢）。"""
        d = dict(row)
        if d.get("status") == "generating" and (d.get("updated_at") or 0) < time.time() - self.WRITEUP_STALE:
            d["status"], d["error"] = "failed", "interrupted"
        return d

    @_offload
    def writeup_begin(self, challenge_id: int, lang: str, source: str = "manual") -> bool:
        """占位并标成"生成中"。同一道题同一语言已经在生成时返回 False（防止重复花钱）。"""
        now = time.time()
        cur = self._conn.execute(
            "INSERT INTO writeups(challenge_id, lang, status, source, created_at, updated_at) VALUES(?,?,'generating',?,?,?)"
            " ON CONFLICT(challenge_id, lang) DO UPDATE SET status='generating', error='', updated_at=excluded.updated_at"
            " WHERE writeups.status!='generating' OR writeups.updated_at<?",
            (challenge_id, lang, source, now, now, now - self.WRITEUP_STALE))
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def writeup_touch(self, challenge_id: int, lang: str) -> None:
        """生成中续约：说明生成任务还活着，别的进程 / 页面不会把它当成中断。"""
        self._conn.execute("UPDATE writeups SET updated_at=? WHERE challenge_id=? AND lang=? AND status='generating'",
                           (time.time(), challenge_id, lang))
        self._conn.commit()

    @_offload
    def writeup_finish(self, challenge_id: int, lang: str, content: str, model: str = "", source: str = "",
                       prompt_tokens: int = 0, completion_tokens: int = 0, cost_usd: float = 0.0) -> None:
        now = time.time()
        self._conn.execute(
            "UPDATE writeups SET status='ready', error='', stale=0, content=?, model=?, source=?,"
            " prompt_tokens=prompt_tokens+?, completion_tokens=completion_tokens+?, cost_usd=cost_usd+?,"
            " updated_at=?, generated_at=? WHERE challenge_id=? AND lang=?",
            (content, model, source, int(prompt_tokens), int(completion_tokens), float(cost_usd), now, now,
             challenge_id, lang))
        self._conn.commit()

    @_offload
    def writeup_fail(self, challenge_id: int, lang: str, error: str) -> None:
        self._conn.execute("UPDATE writeups SET status='failed', error=?, updated_at=? WHERE challenge_id=? AND lang=?",
                           (str(error)[:500], time.time(), challenge_id, lang))
        self._conn.commit()

    @_offload
    def writeup_save(self, challenge_id: int, lang: str, content: str) -> bool:
        """人工编辑后保存。正在生成时不允许（生成结果会覆盖掉这次编辑）。"""
        now = time.time()
        cur = self._conn.execute(
            "INSERT INTO writeups(challenge_id, lang, content, status, source, created_at, updated_at)"
            " VALUES(?,?,?,'ready','edited',?,?)"
            " ON CONFLICT(challenge_id, lang) DO UPDATE SET content=excluded.content, status='ready', error='',"
            " source='edited', stale=0, updated_at=excluded.updated_at"
            " WHERE writeups.status!='generating' OR writeups.updated_at<?",
            (challenge_id, lang, content, now, now, now - self.WRITEUP_STALE))
        self._conn.commit()
        return cur.rowcount > 0

    @_offload
    def get_writeup(self, challenge_id: int, lang: str) -> Optional[dict]:
        r = self._conn.execute("SELECT * FROM writeups WHERE challenge_id=? AND lang=?", (challenge_id, lang)).fetchone()
        return self._writeup_view(r) if r else None

    @_offload
    def writeups_meta(self, challenge_id: int) -> dict:
        """这道题各语言题解的状态（不含正文）：{lang: {...}}。"""
        rows = self._conn.execute(
            "SELECT lang, status, error, model, source, cost_usd, updated_at, generated_at, stale,"
            " LENGTH(content) AS size FROM writeups WHERE challenge_id=?", (challenge_id,)).fetchall()
        return {r["lang"]: self._writeup_view(r) for r in rows}

    @_offload
    def writeup_langs(self) -> dict:
        """每道题已有（可看）的题解语言：{challenge_id: [lang, ...]}。只算已解题目、没过期（重置前写的）的题解。"""
        out: dict = {}
        for r in self._conn.execute(
                "SELECT w.challenge_id, w.lang FROM writeups w JOIN challenges c ON c.id=w.challenge_id"
                " WHERE w.content!='' AND w.stale=0 AND c.status='solved' ORDER BY w.lang"):
            out.setdefault(r["challenge_id"], []).append(r["lang"])
        return out

    @_offload
    def writeup_langs_for(self, challenge_id: int) -> list:
        return [r[0] for r in self._conn.execute(
            "SELECT w.lang FROM writeups w JOIN challenges c ON c.id=w.challenge_id"
            " WHERE w.challenge_id=? AND w.content!='' AND w.stale=0 AND c.status='solved' ORDER BY w.lang",
            (challenge_id,))]

    @_offload
    def has_events(self, challenge_id: int, types: tuple, since: float = 0) -> bool:
        marks = ",".join("?" * len(types))
        return self._conn.execute(
            f"SELECT 1 FROM events WHERE challenge_id=? AND type IN ({marks}) AND created_at>=? LIMIT 1",
            (challenge_id, *types, since or 0)).fetchone() is not None

    @_offload
    def export_writeups(self, lang: str) -> list:
        """导出用：某语言的全部题解，附题目信息；按题型、分值、题名排序。删掉的题、重置后还没解出的题、
        重置前写的过期题解不导出。"""
        rows = self._conn.execute(
            "SELECT w.challenge_id, w.content, w.model, w.source, w.updated_at, c.name, c.category, c.points,"
            " c.flag, c.status FROM writeups w JOIN challenges c ON c.id=w.challenge_id"
            " WHERE w.lang=? AND w.content!='' AND w.stale=0 AND c.status='solved' ORDER BY c.category, c.points, c.name, c.id", (lang,)).fetchall()
        return [dict(r) for r in rows]

    @_offload
    def events_between(self, challenge_id: int, agent: str = "", start: float = 0, end: float = 0,
                       limit: int = 2000) -> list:
        """某道题在一段时间内（可只看某个 agent）的活动记录，旧→新。写题解时取解出那次会话的过程。"""
        clauses, args = ["challenge_id=?"], [challenge_id]
        if agent:
            clauses.append("agent=?"); args.append(agent)
        if start:
            clauses.append("created_at>=?"); args.append(start)
        if end:
            clauses.append("created_at<=?"); args.append(end)
        rows = self._conn.execute(
            f"SELECT * FROM (SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT ?) ORDER BY id",
            (*args, limit)).fetchall()
        return [_row_to_event(r) for r in rows]

    # ---- settings（页面配置落库，存 JSON 字符串）----
    @_offload
    def get_setting(self, key: str) -> Optional[str]:
        r = self._conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return r["value"] if r else None

    @_offload
    def set_setting(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
        self._conn.commit()

    @_offload
    def all_settings(self) -> dict[str, str]:
        rows = self._conn.execute("SELECT key,value FROM settings").fetchall()
        return {r["key"]: r["value"] for r in rows}

    # ---- flags ----
    @_offload
    def add_flag(self, challenge_id: int, flag: str, verified: bool = False) -> None:
        self._conn.execute(
            "INSERT INTO flags(challenge_id,flag,verified,created_at) VALUES(?,?,?,?)",
            (challenge_id, flag, 1 if verified else 0, time.time()),
        )
        self._conn.commit()
