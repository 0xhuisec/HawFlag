"""多人账号、权限与操作记录（全局，存 <数据目录>/control.db，不随比赛工作区切换）。

- 默认必须登录：第一次打开控制台先"初始化"——设置管理员账号和密码（create_first_admin），之后所有页面和接口
  都要登录（HttpOnly Cookie），写操作还要带会话的 CSRF token。
- serve --no-login 时是"单人模式"（仅建议本机临时使用）：没有任何账号，页面注入每次启动随机生成的 token 即可操作；
  在「团队」页创建第一个管理员后同样启用登录。
- 角色：viewer（只读）< operator（可解题操作：启停、加题、发提示、人工干预、审批）< admin（配置、账号、工作区）。
- 密码 PBKDF2-SHA256 加盐；数据库里只存会话 token 的哈希；登录失败过多会被暂时拒绝。
- 操作记录：所有写请求（含登录）都记一条：谁、什么时候、从哪、做了什么、结果。
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import functools
import hashlib
import hmac
import secrets
import sqlite3
import time
from dataclasses import dataclass
from typing import Optional

ROLES = ("viewer", "operator", "admin")
_RANK = {r: i for i, r in enumerate(ROLES)}
SESSION_COOKIE = "ctfswarm_session"
SESSION_TTL = 7 * 86400
PBKDF2_ROUNDS = 200_000
LOGIN_MAX_FAILS = 8          # 同一来源对同一用户名在窗口期内最多失败次数
LOGIN_IP_MAX_FAILS = 30      # 同一来源（不管试的是哪个用户名）
LOGIN_USER_MAX_FAILS = 100   # 同一用户名（不管从哪里来）：防分布式猜密码，又不至于让别人 8 次就把管理员锁在门外
SETUP_MAX_FAILS = 8          # 同一来源输错初始化码
SETUP_GLOBAL_MAX_FAILS = 50  # 所有来源加起来：伪造来源地址也没法无限次猜初始化码
LOGIN_WINDOW = 600
MAX_FAIL_KEYS = 5000         # 限速表最多记这么多个键（防止拿随机用户名把内存撑满）

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pw_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer',
    disabled INTEGER DEFAULT 0,
    created_at REAL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    csrf TEXT NOT NULL,
    created_at REAL,
    expires_at REAL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL,
    username TEXT DEFAULT '',
    role TEXT DEFAULT '',
    ip TEXT DEFAULT '',
    method TEXT DEFAULT '',
    path TEXT DEFAULT '',
    status INTEGER DEFAULT 0,
    detail TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
"""


@dataclass
class User:
    id: int
    username: str
    role: str
    csrf: str = ""        # 当前会话的 CSRF token（只在会话上下文里有值）

    def can(self, need: str) -> bool:
        return role_ok(self.role, need)

    def public(self) -> dict:
        return {"id": self.id, "username": self.username, "role": self.role}


def role_ok(have: str, need: str) -> bool:
    return _RANK.get(have, -1) >= _RANK.get(need, 99)


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ROUNDS).hex()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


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


class ControlStore:
    def __init__(self, path: str):
        self.path = path
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.DatabaseError:
            pass
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="control")
        # (时间, 值)；None=没有缓存。注意 time.monotonic() 在有的平台从进程启动时的 0 开始计，不能拿 0 当"很久以前"
        self._enabled_cache: Optional[tuple] = None
        self._fails: dict = {}          # key -> [时间戳...]（登录失败限速，内存即可）

    # ---- 账号 ----
    def _invalidate(self) -> None:
        self._enabled_cache = None

    async def accounts_enabled(self) -> bool:
        if self._enabled_cache is not None and time.monotonic() - self._enabled_cache[0] < 2.0:
            return self._enabled_cache[1]
        val = await self._count_users() > 0
        self._enabled_cache = (time.monotonic(), val)
        return val

    @_offload
    def _count_users(self) -> int:
        return int(self._conn.execute("SELECT COUNT(*) FROM users WHERE disabled=0").fetchone()[0])

    @_offload
    def list_users(self) -> list:
        rows = self._conn.execute("SELECT id, username, role, disabled, created_at FROM users ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    @_offload
    def create_user(self, username: str, password: str, role: str = "viewer") -> int:
        username = (username or "").strip()
        if not username or len(username) > 64:
            raise ValueError("用户名不能为空，且不超过 64 个字符")
        if len(password or "") < 8:
            raise ValueError("密码至少 8 位")
        if role not in ROLES:
            raise ValueError(f"角色只能是 {', '.join(ROLES)}")
        salt = secrets.token_hex(16)
        try:
            cur = self._conn.execute(
                "INSERT INTO users(username, pw_hash, salt, role, created_at) VALUES(?,?,?,?,?)",
                (username, hash_password(password, salt), salt, role, time.time()))
        except sqlite3.IntegrityError:
            raise ValueError("用户名已存在") from None
        self._conn.commit()
        self._invalidate()
        return cur.lastrowid

    @_offload
    def create_first_admin(self, username: str, password: str) -> int:
        """首次初始化：只有还没有任何可用账号时才能创建管理员。
        检查和创建在同一个 SQL 线程里完成：两个人同时提交初始化，只有一个成功。"""
        if int(self._conn.execute("SELECT COUNT(*) FROM users WHERE disabled=0").fetchone()[0]) > 0:
            raise PermissionError("已经初始化过了，请直接登录")
        return ControlStore.create_user.sync(self, username, password, "admin")

    def setup_throttled(self, ip: str) -> bool:
        return self._throttled(f"setup:{ip}", SETUP_MAX_FAILS) or self._throttled("setup:*", SETUP_GLOBAL_MAX_FAILS)

    def setup_note_fail(self, ip: str) -> None:
        self._note_fail(f"setup:{ip}")
        self._note_fail("setup:*")

    def _admins_left(self, excluding: int) -> int:
        return int(self._conn.execute(
            "SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0 AND id!=?", (excluding,)).fetchone()[0])

    @_offload
    def update_user(self, uid: int, role: Optional[str] = None, disabled: Optional[bool] = None,
                    password: Optional[str] = None) -> None:
        row = self._conn.execute("SELECT role, disabled FROM users WHERE id=?", (uid,)).fetchone()
        if not row:
            raise KeyError("用户不存在")
        # 先把所有参数检查完再动数据库：以前是改到一半才发现密码太短，报了错但角色 / 停用已经改进去了
        if role is not None and role not in ROLES:
            raise ValueError(f"角色只能是 {', '.join(ROLES)}")
        if password is not None and (not isinstance(password, str) or len(password) < 8):
            raise ValueError("密码至少 8 位")
        demote = (role is not None and role != "admin") or bool(disabled)
        if row["role"] == "admin" and not row["disabled"] and demote and self._admins_left(uid) == 0:
            raise ValueError("至少要保留一个可用的管理员")
        try:
            if role is not None:
                self._conn.execute("UPDATE users SET role=? WHERE id=?", (role, uid))
            if disabled is not None:
                self._conn.execute("UPDATE users SET disabled=? WHERE id=?", (1 if disabled else 0, uid))
                if disabled:
                    self._conn.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
            if password is not None:
                salt = secrets.token_hex(16)
                self._conn.execute("UPDATE users SET pw_hash=?, salt=? WHERE id=?",
                                   (hash_password(password, salt), salt, uid))
                self._conn.execute("DELETE FROM sessions WHERE user_id=?", (uid,))   # 改密码后旧会话全部失效
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise
        self._invalidate()

    @_offload
    def delete_user(self, uid: int) -> None:
        row = self._conn.execute("SELECT role, disabled FROM users WHERE id=?", (uid,)).fetchone()
        if not row:
            raise KeyError("用户不存在")
        if row["role"] == "admin" and not row["disabled"] and self._admins_left(uid) == 0:
            raise ValueError("至少要保留一个可用的管理员")
        self._conn.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        self._conn.execute("DELETE FROM users WHERE id=?", (uid,))
        self._conn.commit()
        self._invalidate()

    # ---- 登录 / 会话 ----
    def _throttled(self, key: str, limit: int = LOGIN_MAX_FAILS) -> bool:
        now = time.time()
        fails = [t for t in self._fails.get(key, []) if now - t < LOGIN_WINDOW]
        if fails:
            self._fails[key] = fails
        else:
            self._fails.pop(key, None)
        return len(fails) >= limit

    def _note_fail(self, key: str) -> None:
        if key not in self._fails and len(self._fails) >= MAX_FAIL_KEYS:
            self._prune_fails()
        self._fails.setdefault(key, []).append(time.time())

    def _prune_fails(self) -> None:
        """限速表太大：先丢掉过期的，还是太大就丢掉最早的一半（只影响限速精度，不影响安全底线：全局键一直在）。"""
        now = time.time()
        for k in [k for k, v in self._fails.items() if not v or now - v[-1] >= LOGIN_WINDOW]:
            del self._fails[k]
        if len(self._fails) >= MAX_FAIL_KEYS:
            keep = sorted(self._fails.items(), key=lambda kv: kv[1][-1])[len(self._fails) // 2:]
            self._fails = dict(keep)

    @_offload
    def _user_row(self, username: str):
        return self._conn.execute(
            "SELECT id, username, role, pw_hash, salt FROM users WHERE username=? AND disabled=0",
            ((username or "").strip(),)).fetchone()

    async def _check_password(self, username: str, password: str) -> Optional[User]:
        row = await self._user_row(username)
        # 算哈希（约 0.1 秒）放到别的线程：不占着账号库的那一个线程，登录请求再多也不会拖慢已登录用户的每个请求。
        # 用户不存在时也算一次，避免靠耗时猜用户名。
        digest = await asyncio.to_thread(hash_password, password or "", row["salt"] if row else "x" * 32)
        if not row or not hmac.compare_digest(digest, row["pw_hash"]):
            return None
        return User(row["id"], row["username"], row["role"])

    async def login(self, username: str, password: str, ip: str = "") -> tuple:
        """返回 (User, 会话 token)；失败抛 PermissionError（含"太多次"限速）。"""
        name = (username or "").strip().lower()[:64]       # 用户名最长 64：限速表的键不能被超长输入撑大
        # 主要按"来源 + 用户名"限速：别人在别处乱试，不会把你锁在门外；单个来源、单个用户名另有更宽的上限
        limits = {f"ui:{ip}|{name}": LOGIN_MAX_FAILS, f"ip:{ip}": LOGIN_IP_MAX_FAILS, f"u:{name}": LOGIN_USER_MAX_FAILS}
        if any(self._throttled(k, n) for k, n in limits.items()):
            raise PermissionError("登录失败次数过多，请 10 分钟后再试")
        keys = list(limits)
        # 先记一次再去验密码：同时发来的一批请求也逐个计数。以前是验完才记，并发的请求全都能通过限速检查。
        for k in keys:
            self._note_fail(k)
        user = await self._check_password(username, password)
        if user is None:
            raise PermissionError("用户名或密码错误")
        # 这次请求预记的失败撤掉一条；"来源 + 用户名"清零。来源 / 用户名的累计不清：
        # 免得拿自己的账号登录一次就把喷洒式猜密码的计数清掉
        for k in keys:
            if self._fails.get(k):
                self._fails[k].pop()
                if not self._fails[k]:
                    del self._fails[k]
        self._fails.pop(keys[0], None)
        token = await self._new_session(user.id)
        return user, token

    @_offload
    def _new_session(self, uid: int) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        self._conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        self._conn.execute(
            "INSERT INTO sessions(token_hash, user_id, csrf, created_at, expires_at) VALUES(?,?,?,?,?)",
            (_token_hash(token), uid, secrets.token_urlsafe(24), now, now + SESSION_TTL))
        self._conn.commit()
        return token

    async def create_session(self, uid: int) -> str:
        return await self._new_session(uid)

    @_offload
    def session_user(self, token: Optional[str]) -> Optional[User]:
        if not token:
            return None
        row = self._conn.execute(
            "SELECT u.id, u.username, u.role, s.csrf FROM sessions s JOIN users u ON u.id=s.user_id"
            " WHERE s.token_hash=? AND s.expires_at>? AND u.disabled=0",
            (_token_hash(token), time.time())).fetchone()
        return User(row["id"], row["username"], row["role"], row["csrf"]) if row else None

    @_offload
    def logout(self, token: Optional[str]) -> None:
        if token:
            self._conn.execute("DELETE FROM sessions WHERE token_hash=?", (_token_hash(token),))
            self._conn.commit()

    async def change_password(self, user: User, old: str, new: str) -> None:
        if await self._check_password(user.username, old) is None:
            raise PermissionError("原密码不正确")
        await self.update_user(user.id, password=new)

    # ---- 操作记录 ----
    @_offload
    def add_audit(self, username: str, role: str, ip: str, method: str, path: str, status: int,
                  detail: str = "") -> None:
        self._conn.execute(
            "INSERT INTO audit(ts, username, role, ip, method, path, status, detail) VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), username, role, ip, method, (path or "")[:300], int(status or 0), (detail or "")[:500]))
        self._conn.commit()

    @_offload
    def list_audit(self, limit: int = 200, username: str = "") -> list:
        if username:
            rows = self._conn.execute("SELECT * FROM audit WHERE username=? ORDER BY id DESC LIMIT ?",
                                      (username, limit)).fetchall()
        else:
            rows = self._conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ---- 全局键值（如监控 token）----
    @_offload
    def get_kv(self, key: str) -> Optional[str]:
        r = self._conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return r["value"] if r else None

    @_offload
    def set_kv(self, key: str, value: str) -> None:
        self._conn.execute("INSERT INTO kv(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                           (key, value))
        self._conn.commit()


# 写请求需要的角色：默认 operator；这些前缀需要 admin
ADMIN_WRITE_PREFIXES = ("/api/config", "/api/models", "/api/platforms", "/api/notify", "/api/users",
                        "/api/workspaces", "/api/skills", "/api/security", "/api/sandbox", "/api/toolbox", "/api/vps")
# /api/agents：本机 CLI 的路径 / 版本，只给管理员看
ADMIN_READ_PREFIXES = ("/api/users", "/api/audit", "/api/security", "/api/agents")
SELF_SERVICE = ("/api/auth/logout", "/api/auth/password", "/api/auth/me")


def required_role(method: str, path: str) -> str:
    if path in SELF_SERVICE:
        return "viewer"
    if method in ("GET", "HEAD", "OPTIONS"):
        return "admin" if path.startswith(ADMIN_READ_PREFIXES) else "viewer"
    return "admin" if path.startswith(ADMIN_WRITE_PREFIXES) else "operator"
