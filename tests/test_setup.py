"""首次使用初始化（设置管理员账号密码）与"必须登录"：默认模式、初始化码、环境变量预置管理员、单人模式开关。"""
import re

import pytest
from fastapi.testclient import TestClient

from ctfswarm import cli
from ctfswarm.auth import ControlStore
from ctfswarm.server import TOKEN_HEADER, create_app

BASE = "http://127.0.0.1:8899"


def _page_token(c) -> str:
    m = re.search(r'name="ctfswarm-token" content="([^"]+)"', c.get("/").text)
    return m.group(1) if m else ""


def _local(app, **kw):
    """像在运行控制台的这台机器上用浏览器直接打开一样：对端是回环地址。"""
    return TestClient(app, base_url=BASE, client=("127.0.0.1", 50000), **kw)


def test_fresh_install_shows_setup_and_blocks_everything_else(data_dir):
    app = create_app(data_dir=data_dir)                        # 默认：必须登录
    c = _local(app)
    page = c.get("/")
    assert 'id="setupForm"' in page.text and 'name="ctfswarm-mode" content="setup"' in page.text
    assert 'name="ctfswarm-setup-code" content="1"' in page.text   # 本机打开也要初始化码（本机端口转发进来的请求也像"本机"）
    me = c.get("/api/auth/me").json()
    assert me == {"accounts_enabled": False, "user": None, "login_required": True, "setup_required": True,
                  "setup_code_required": True}
    assert c.get("/static/style.css").status_code == 200
    tok = {TOKEN_HEADER: app.state.api_token}
    for method, path in (("GET", "/api/challenges"), ("GET", "/api/config"), ("GET", "/api/events/recent"),
                         ("GET", "/metrics"), ("POST", "/api/swarm/start"), ("POST", "/api/users"),
                         ("POST", "/api/challenges")):
        r = c.request(method, path, headers=tok, json={} if method == "POST" else None)
        assert r.status_code == 401 and "初始化" in r.json()["error"], (method, path, r.status_code)


def test_local_setup_creates_admin_and_logs_in(data_dir):
    app = create_app(data_dir=data_dir)
    c = _local(app)
    tok = {TOKEN_HEADER: _page_token(c)}
    assert c.post("/api/auth/setup", json={"username": "root", "password": "x"}).status_code == 403      # 没带 token
    code = app.state.setup_code
    r = c.post("/api/auth/setup", json={"username": "root", "password": "short", "code": code}, headers=tok).json()
    assert not r["ok"] and "8" in r["error"]
    assert c.post("/api/auth/setup", content=b"[]", headers={**tok, "Content-Type": "application/json"}).status_code == 400
    assert c.post("/api/auth/setup", json={"username": "root", "password": "correct horse"}, headers=tok).status_code == 403
    r = c.post("/api/auth/setup", json={"username": "root", "password": "correct horse", "code": code}, headers=tok)
    assert r.json() == {"ok": True} and "ctfswarm_session" in r.cookies
    me = c.get("/api/auth/me").json()
    assert me["accounts_enabled"] and me["user"] == {"id": 1, "username": "root", "role": "admin"} and not me["setup_required"]
    assert 'id="setupForm" hidden' in c.get("/").text or 'id="nav"' in c.get("/").text    # 进到控制台
    c.headers[TOKEN_HEADER] = _page_token(c)                    # 登录后的写操作用会话的 CSRF token
    assert c.post("/api/challenges", json={"name": "c1"}).json()["ok"]
    assert c.post("/api/auth/setup", json={"username": "evil", "password": "another-pass"}).status_code == 409

    anon = _local(app)                                          # 没登录的人：只能看到登录页
    assert 'id="loginForm"' in anon.get("/").text and 'content="setup"' not in anon.get("/").text
    assert anon.get("/api/challenges").status_code == 401
    r = anon.post("/api/auth/login", json={"username": "root", "password": "correct horse"},
                  headers={TOKEN_HEADER: app.state.api_token})
    assert r.json()["ok"]
    audit = c.get("/api/audit").json()
    assert any("初始化：创建管理员 root" in a["detail"] for a in audit)


def test_username_defaults_to_admin(data_dir):
    app = create_app(data_dir=data_dir)
    c = _local(app)
    assert c.post("/api/auth/setup", json={"password": "long-enough-pw", "code": app.state.setup_code},
                  headers={TOKEN_HEADER: _page_token(c)}).json()["ok"]
    assert c.get("/api/auth/me").json()["user"]["username"] == "admin"


def test_remote_setup_needs_the_setup_code(data_dir):
    app = create_app(data_dir=data_dir, allowed_hosts=["ctf.example.com"])
    code = app.state.setup_code
    assert re.fullmatch(r"[0-9A-F]{4}-[0-9A-F]{4}", code)
    remote = TestClient(app, base_url=BASE, client=("203.0.113.9", 40000))          # 别的机器直接连过来
    proxied = TestClient(app, base_url="http://ctf.example.com", client=("127.0.0.1", 40000))   # 经本机反向代理
    for c in (remote, proxied):
        assert 'name="ctfswarm-setup-code" content="1"' in c.get("/").text
        assert c.get("/api/auth/me").json()["setup_code_required"]
        assert code not in c.get("/").text and code.replace("-", "") not in c.get("/").text      # 页面里不能带出初始化码
    tok = {TOKEN_HEADER: app.state.api_token}
    body = {"username": "boss", "password": "long-enough-pw"}
    r = remote.post("/api/auth/setup", json=body, headers=tok)
    assert r.status_code == 403 and "初始化码" in r.json()["error"]
    assert proxied.post("/api/auth/setup", json={**body, "code": "0000-0000"}, headers=tok).status_code == 403
    assert not remote.get("/api/auth/me").json()["accounts_enabled"]
    # 大小写、空格、少了横线都认
    r = remote.post("/api/auth/setup", json={**body, "code": f" {code.replace('-', '').lower()} "}, headers=tok)
    assert r.json() == {"ok": True}
    assert remote.get("/api/auth/me").json()["user"]["username"] == "boss"


def test_wrong_setup_codes_are_throttled(data_dir):
    app = create_app(data_dir=data_dir)
    c = TestClient(app, base_url=BASE, client=("203.0.113.9", 40000))
    tok = {TOKEN_HEADER: app.state.api_token}
    body = {"username": "boss", "password": "long-enough-pw", "code": "AAAA-AAAA"}
    codes = [c.post("/api/auth/setup", json=body, headers=tok).status_code for _ in range(10)]
    assert codes[:8] == [403] * 8 and codes[8:] == [429, 429]
    r = c.post("/api/auth/setup", json={**body, "code": app.state.setup_code}, headers=tok)
    assert r.status_code == 429                                   # 限速期间连正确的码也不收：不能靠穷举撞出来
    other = TestClient(app, base_url=BASE, client=("203.0.113.10", 40000))           # 别的来源不受影响
    assert other.post("/api/auth/setup", json={**body, "code": app.state.setup_code}, headers=tok).json() == {"ok": True}


async def test_only_one_first_admin_can_be_created(tmp_path):
    store = ControlStore(str(tmp_path / "control.db"))
    assert await store.create_first_admin("a", "password-1") == 1
    with pytest.raises(PermissionError):
        await store.create_first_admin("b", "password-2")
    assert [u["username"] for u in await store.list_users()] == ["a"]


def test_admin_can_be_preset_from_the_environment(data_dir, monkeypatch, capsys):
    monkeypatch.setenv("CTFSWARM_ADMIN_USER", "ops")
    monkeypatch.setenv("CTFSWARM_ADMIN_PASSWORD", "from-env-pass")
    app = create_app(data_dir=data_dir)
    with _local(app) as c:                                       # 启动时创建
        assert c.get("/api/auth/me").json()["accounts_enabled"]
        assert 'id="loginForm"' in c.get("/").text and 'content="setup"' not in c.get("/").text
        ok = c.post("/api/auth/login", json={"username": "ops", "password": "from-env-pass"},
                    headers={TOKEN_HEADER: app.state.api_token})
        assert ok.json()["ok"]
    assert "初始化码" not in capsys.readouterr().err              # 已经有管理员：不再提示初始化
    monkeypatch.setenv("CTFSWARM_ADMIN_PASSWORD", "changed-later")
    with _local(create_app(data_dir=data_dir)) as c:             # 已有账号：环境变量不会改掉现有密码
        bad = c.post("/api/auth/login", json={"username": "ops", "password": "changed-later"},
                     headers={TOKEN_HEADER: _page_token(c)})
        assert bad.status_code == 401


def test_too_short_preset_password_falls_back_to_setup(data_dir, monkeypatch, capsys):
    monkeypatch.setenv("CTFSWARM_ADMIN_PASSWORD", "short")
    app = create_app(data_dir=data_dir)
    with _local(app) as c:
        assert c.get("/api/auth/me").json()["setup_required"]
    err = capsys.readouterr().err
    assert "首次使用" in err and app.state.setup_code in err        # 启动时在控制台打印初始化码


def test_single_user_mode_is_an_explicit_opt_out(data_dir, monkeypatch):
    monkeypatch.setenv("CTFSWARM_ADMIN_PASSWORD", "ignored-in-no-login")
    app = create_app(data_dir=data_dir, require_login=False)
    with TestClient(app, base_url=BASE, headers={TOKEN_HEADER: app.state.api_token}) as c:
        assert c.get("/api/challenges").status_code == 200       # 不用登录
        me = c.get("/api/auth/me").json()
        assert not me["login_required"] and not me["setup_required"] and not me["accounts_enabled"]
        assert 'id="nav"' in c.get("/").text
        assert c.post("/api/auth/setup", json={"password": "long-enough-pw"}).status_code == 404
    args = cli.build_parser().parse_args(["serve"])
    assert args.no_login is False                                # 命令行默认必须登录
    assert cli.build_parser().parse_args(["serve", "--no-login"]).no_login is True


# ================= 第十轮：本机端口转发 / 限速 / 异常输入 =================
def test_port_forwarded_request_that_looks_local_still_needs_the_code(data_dir):
    # 本机上 socat / ssh -L / 不改 Host 的反向代理：对端是回环地址，Host 由访问者随便填
    app = create_app(data_dir=data_dir)
    c = TestClient(app, base_url=BASE, client=("127.0.0.1", 40000), headers={"Host": "127.0.0.1"})
    tok = {TOKEN_HEADER: app.state.api_token}
    r = c.post("/api/auth/setup", json={"username": "evil", "password": "long-enough-pw"}, headers=tok)
    assert r.status_code == 403                                          # 以前：直接创建了管理员
    assert not c.get("/api/auth/me").json()["accounts_enabled"]


def test_non_ascii_code_and_token_are_rejected_not_500(data_dir):
    app = create_app(data_dir=data_dir)
    c = TestClient(app, base_url=BASE, client=("203.0.113.9", 40000))
    tok = {TOKEN_HEADER: app.state.api_token}
    r = c.post("/api/auth/setup", json={"username": "a", "password": "long-enough-pw", "code": "初始化码码"}, headers=tok)
    assert r.status_code == 403                                          # 以前：500，而且不计入失败次数
    r = c.post("/api/auth/setup", json={"password": "long-enough-pw"}, headers={TOKEN_HEADER: "tökén".encode("latin-1")})
    assert r.status_code == 403


def test_setup_code_guessing_is_capped_across_spoofed_sources(data_dir, monkeypatch):
    from ctfswarm import auth
    monkeypatch.setattr(auth, "SETUP_GLOBAL_MAX_FAILS", 12)
    app = create_app(data_dir=data_dir)
    tok = {TOKEN_HEADER: app.state.api_token}
    body = {"username": "boss", "password": "long-enough-pw", "code": "AAAA-AAAA"}
    codes = []
    for i in range(14):                                                  # 每次换一个来源地址（伪造 X-Forwarded-For）
        c = TestClient(app, base_url=BASE, client=(f"198.51.100.{i}", 40000))
        codes.append(c.post("/api/auth/setup", json=body, headers=tok).status_code)
    assert codes[:12] == [403] * 12 and codes[12:] == [429, 429]


async def test_login_lockout_is_per_source_and_bounded(tmp_path):
    from ctfswarm import auth
    store = ControlStore(str(tmp_path / "c.db"))
    await store.create_user("root", "correct-horse", "admin")
    for _ in range(auth.LOGIN_MAX_FAILS):
        with pytest.raises(PermissionError):
            await store.login("root", "wrong", "6.6.6.6")
    with pytest.raises(PermissionError, match="次数过多"):
        await store.login("root", "correct-horse", "6.6.6.6")             # 攻击者那边被限速
    user, _ = await store.login("root", "correct-horse", "10.0.0.2")     # 管理员从自己的地址照样能登录（以前：8 次就锁死所有人）
    assert user.username == "root"
    for i in range(auth.MAX_FAIL_KEYS + 50):                              # 随机超长用户名：限速表不会无限长
        store._note_fail(f"u:{'x' * 10}{i}")
    assert len(store._fails) <= auth.MAX_FAIL_KEYS
    with pytest.raises(PermissionError):
        await store.login("y" * 100000, "pw", "7.7.7.7")
    assert all(len(k) < 200 for k in store._fails)


def test_anonymous_rejections_do_not_fill_the_audit_log(data_dir):
    app = create_app(data_dir=data_dir)
    with TestClient(app, base_url=BASE, client=("203.0.113.9", 40000)) as c:
        for _ in range(20):
            c.post("/api/challenges/" + "a" * 5000, json={})
        assert c.portal.call(app.state.control.list_audit) == []
