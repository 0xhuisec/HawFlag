"""平台接口自动识别（platforms/detect.py）：已知平台指纹、模型分析 + 实拉验证、安全边界、模板、接口。"""
import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from hawflag import webconfig
from hawflag.platforms import build_platform, detect as pd
from hawflag.platforms.generic import GenericPlatform

COOKIE = "sid=SECRET-COOKIE-VALUE"
HOME = """<html><head><title>Odd CTF</title><script src="/static/app.js"></script>
<script src="https://cdn.example.invalid/vendor.js"></script>
<script>window.init = {csrfNonce: "deadbeefdeadbeef"}</script></head><body></body></html>"""
APP_JS = """const api={list:"/odd/api/quests",one:id=>`/odd/api/quests/${id}`,logout:"/odd/api/logout"};
async function submitFlag(id, flag){return fetch("/odd/api/quests/"+id+"/answer",{method:"POST",body:JSON.stringify({answer:flag})})}
const img="/static/challenge.png";"""
QUESTS = [{"qid": 7, "title": "warmup", "kind": "web", "points": 100, "attachments": ["/dl/a.zip"], "done": False,
           "api_token": "LEAKY-TOKEN"},
          {"qid": 9, "title": "rsa2", "kind": "crypto", "points": 300, "attachments": [], "done": True}]


def _site(mode="odd"):
    hits = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json"):
            raw = body if isinstance(body, bytes) else (json.dumps(body) if not isinstance(body, str) else body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            hits.append((self.command, self.path, self.headers.get("Cookie", "")))
            authed = self.headers.get("Cookie") == COOKIE
            p = self.path
            if mode == "ctfd" and p == "/api/v1/challenges":
                return self._send(200, {"success": True, "data": [{"id": 1, "name": "a", "category": "web", "value": 50}]})
            if mode == "gzctf" and p == "/api/game":
                return self._send(200, [{"id": 3, "title": "Spring"}, {"id": 4, "title": "Autumn"}])
            if mode == "locked":
                return self._send(401, {"error": "login"})
            if p == "/":
                return self._send(200, HOME, "text/html")
            if p == "/static/app.js":
                return self._send(200, APP_JS, "application/javascript")
            if p == "/odd/api/quests":
                return self._send(200, {"ok": True, "result": {"quests": QUESTS}}) if authed else self._send(401, {"error": "login"})
            if p.startswith("/odd/api/quests/") and authed:
                q = next((x for x in QUESTS if str(x["qid"]) == p.rsplit("/", 1)[1]), None)
                return self._send(200, {"ok": True, "result": {**q, "body": "desc here"}}) if q else self._send(404, {})
            return self._send(404, "<html>not found</html>", "text/html")

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n).decode()
            hits.append((self.command, self.path, body))
            ok = json.loads(body or "{}").get("answer") == "flag{right}"
            self._send(200, {"verdict": "accepted" if ok else "rejected"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}", hits


@pytest.fixture
def site():
    made = []

    def make(mode="odd"):
        srv, url, hits = _site(mode)
        made.append(srv)
        return url, hits
    yield make
    for s in made:
        s.shutdown()


GOOD = {"list_path": "/odd/api/quests", "items_key": "result.quests", "id_field": "qid", "name_field": "title",
        "cat_field": "kind", "value_field": "points", "files_field": "attachments", "solved_field": "done",
        "desc_field": "body", "detail_path": "/odd/api/quests/{id}", "detail_items_key": "result",
        "submit_path": "/odd/api/quests/{id}/answer", "submit_body": {"answer": "{flag}"},
        "status_path": "verdict", "correct_values": ["accepted"], "wrong_values": ["rejected"]}


class FakeLLM:
    """按顺序吐回复；记下收到的全部消息。"""

    def __init__(self, replies):
        self.replies, self.seen = list(replies), []

    async def chat(self, messages, temperature=None):
        self.seen.append(json.dumps(messages, ensure_ascii=False))
        r = self.replies.pop(0)
        return SimpleNamespace(content=r if isinstance(r, str) else json.dumps(r), model="fake-model",
                               prompt_tokens=100, completion_tokens=20, cost_usd=0.01)


def run(coro):
    return asyncio.run(coro)


def test_known_platforms_need_no_model(site):
    url, _ = site("ctfd")
    r = run(pd.detect(url, COOKIE, client=None, use_ai=False))
    assert r.kind == "ctfd" and r.count == 1 and not r.used_ai and r.sample[0]["name"] == "a"
    url, _ = site("gzctf")
    r = run(pd.detect(url, COOKIE, client=None, use_ai=False))
    assert r.kind == "gzctf" and [g["id"] for g in r.games] == ["3", "4"]      # 多场比赛：列出来让用户选
    url, _ = site("odd")
    with pytest.raises(pd.DetectError) as e:
        run(pd.detect(url, COOKIE, client=None, use_ai=False))
    assert e.value.code == "unknown_platform"
    with pytest.raises(pd.DetectError) as e:
        run(pd.detect(url, COOKIE, client=None, use_ai=True))
    assert e.value.code == "no_model"
    with pytest.raises(pd.DetectError) as e:
        run(pd.detect("ftp://x", COOKIE))
    assert e.value.code == "bad_url"


def test_model_probes_then_config_is_verified_by_real_fetch(site):
    url, hits = site("odd")
    steps = []
    llm = FakeLLM([
        {"action": "probe", "paths": ["/odd/api/quests", "/odd/api/logout", "https://evil.example/x", "//evil/x"]},
        "好的，配置如下：\n```json\n" + json.dumps({"action": "config", "config": {**GOOD, "items_key": "result.wrong"}}) + "\n```",
        {"action": "config", "config": GOOD, "notes": "提交接口来自脚本片段"},
    ])
    r = run(pd.detect(url, COOKIE, client=llm, on_step=lambda k, n=0: steps.append(k)))
    assert r.kind == "generic" and r.used_ai and r.count == 2 and not r.submit_verified
    assert r.sample[0] == {"id": "7", "name": "warmup", "category": "web", "value": 100, "files": 1, "solved": False}
    assert r.config["submit_body"] == '{"answer": {flag}}'                       # 模板里的引号被修正
    assert "submit_method" not in r.config                                        # 和默认值一样的不存
    assert (r.prompt_tokens, r.completion_tokens, r.model) == (300, 60, "fake-model") and abs(r.cost_usd - 0.03) < 1e-9
    assert steps[:1] == ["fingerprint"] and "retry" in steps and steps.count("ask") == 3
    # 证据里有脚本里的接口和提交片段；Cookie、页面里的 nonce、响应里的 token 都没给模型
    first = llm.seen[0]
    assert "/odd/api/quests" in first and "answer" in first
    assert "/static/challenge.png" not in pd.extract_candidates(APP_JS)[0]         # 静态资源不算接口
    everything = "\n".join(llm.seen)
    for secret in ("SECRET-COOKIE-VALUE", "deadbeefdeadbeef", "LEAKY-TOKEN"):
        assert secret not in everything
    # 只发了 GET；没碰 logout，没出站
    assert {m for m, _, _ in hits} == {"GET"}
    assert not any("logout" in p for _, p, _ in hits)
    assert "不允许读这个地址" in llm.seen[1]
    # 识别出来的配置真的能用：拉题、详情、提交（{id} 在路径里）
    g = GenericPlatform(url, cookie=COOKIE, config=r.config)
    assert g.get_challenge("9").description == "desc here" and g.get_challenge("9").solved
    assert g.submit("7", "flag{right}").correct and g.submit("7", "flag{no}").status == "incorrect"
    assert hits[-1][1] == "/odd/api/quests/7/answer" and json.loads(hits[-1][2]) == {"answer": "flag{no}"}


def test_gives_up_after_bad_configs_and_reports_usage(site):
    url, _ = site("odd")
    llm = FakeLLM(["不是 JSON"] + [{"action": "config", "config": {"list_path": "/nope"}}] * 10)
    det = pd.Detector(url, COOKIE, client=llm)
    with pytest.raises(pd.DetectError) as e:
        run(det.run())
    assert e.value.code == "not_found" and "失败" in e.value.detail
    assert det.usage["prompt_tokens"] == 100 * pd.MAX_ROUNDS and len(llm.seen) == pd.MAX_ROUNDS


def test_all_unauthorized_stops_before_spending(site):
    url, _ = site("locked")
    llm = FakeLLM([])
    with pytest.raises(pd.DetectError) as e:
        run(pd.detect(url, "", client=llm))
    assert e.value.code == "need_login" and llm.seen == []


def test_clean_config_rejects_unsafe_values():
    ok = pd.clean_config({"list_path": "/a", "evil_key": 1, "submit_method": "put", "correct_values": "ok",
                          "detail_path": "", "items_key": ""})
    assert ok == {"list_path": "/a", "submit_method": "PUT", "correct_values": ["ok"], "detail_path": "", "items_key": ""}
    for bad in ({"list_path": "https://evil/x"}, {"list_path": "//evil/x"}, {"submit_path": "x"},
                {"submit_method": "DELETE"}, {"submit_body": '{"a": 1}'}, {"submit_body": "{flag"},
                {"id_field": 5}, {"detail_path": "/a b"}):
        with pytest.raises(ValueError):
            pd.clean_config(bad)
    with pytest.raises(ValueError):
        pd.clean_config("x")


def test_helpers():
    assert pd.safe_path("/api/x?page=1") == "/api/x?page=1"
    for bad in ("api/x", "//h/x", "/a\\b", "/a${b}", "/a\nb", 5, "/" + "a" * 400):
        assert pd.safe_path(bad) == ""
    assert pd.parse_reply('前言 {"action": "probe", "paths": ["/a{b}"]} 后记') == {"action": "probe", "paths": ["/a{b}"]}
    assert pd.parse_reply("没有 json") is None and pd.parse_reply("[1,2]") is None
    paths, snips = pd.extract_candidates('a="/api/v2/task/list";b=`/api/task/${id}/submit`;c="/img/logo.png";d="/about"')
    assert paths == ["/api/v2/task/list", "/api/task/{x}/submit"] and len(snips) == 1
    s = pd.summarize(200, "application/json; charset=utf-8", json.dumps({"data": [{"n": "x" * 500}] * 9, "token": "abc123"}))
    assert s["type"] == "application/json" and "数组共 9 项" in s["json"] and "abc123" not in s["json"] and "共 500 字符" in s["json"]
    assert pd.summarize(404, "text/html", "<html>x</html>")["html"] is True


# ---------------------------------------------------------------- 模板 + 接口
def _client(data_dir, **kw):
    from hawflag.server import TOKEN_HEADER, create_app
    app = create_app(data_dir=data_dir, **{"require_login": False, **kw})
    return app, TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token})


def _wait(c, jid):
    for _ in range(200):
        j = c.get(f"/api/platforms/detect/{jid}").json()
        if j["status"] != "running":
            return j
        time.sleep(0.05)
    raise AssertionError("识别任务没有结束")


def test_api_detect_saves_template_and_connection_uses_it(tmp_path, site, monkeypatch):
    url, hits = site("odd")
    host = url.split("//")[1]
    from hawflag import server
    llm = FakeLLM([{"action": "config", "config": GOOD}])
    monkeypatch.setattr(server, "PooledLLMClient", lambda clients: llm)
    with _client(str(tmp_path))[1] as c:
        assert c.post("/api/platforms/detect", json={"base_url": "nope"}).status_code == 400
        # 没配模型：识别失败并说明原因
        j = _wait(c, c.post("/api/platforms/detect", json={"base_url": url, "cookie": COOKIE}).json()["job"])
        assert j["status"] == "failed" and j["error"] == "no_model"
        c.post("/api/models", json={"profiles": [{"id": "m", "base_url": "http://127.0.0.1:1/v1", "model": "x", "api_key": "k"}],
                                    "routing": {"solver": "m"}})
        j = _wait(c, c.post("/api/platforms/detect", json={"base_url": url, "cookie": COOKIE}).json()["job"])
        assert j["status"] == "done", j
        res = j["result"]
        assert res["kind"] == "generic" and res["count"] == 2 and res["template_name"] == "Odd CTF" and "task" not in j
        assert [s["k"] for s in j["steps"]][-2:] == ["ask", "verify"] and j["usage"]["tokens"] == 120
        tid = res["template"]
        types = c.get("/api/platforms/types").json()
        t = next(x for x in types if x["id"] == tid)
        assert t["template"] and t["name"] == "Odd CTF" and t["host"] == host and t["config"]["list_path"] == "/odd/api/quests"
        assert [x["id"] for x in types[:3]] == ["ctfd", "gzctf", "generic"]
        # 用这个类型建连接：接口映射抄进连接里
        c.post("/api/platforms", json={"platforms": [{"id": "odd", "type": tid, "base_url": url, "cookie": COOKIE}]})
        conn = c.get("/api/platforms").json()[0]
        assert conn["type"] == tid and conn["config"]["id_field"] == "qid" and "cookie" not in conn
        assert c.post("/api/platforms/test", json={"conn_id": "odd"}).json()["ok"]
        # Cookie 留空再识别：用这条连接存着的（同一个站点才用）
        llm.replies.append({"action": "config", "config": GOOD})
        j = _wait(c, c.post("/api/platforms/detect", json={"base_url": url, "conn_id": "odd", "name": "我的平台"}).json()["job"])
        assert j["status"] == "done" and j["result"]["template"] == tid          # 同一个站点：覆盖，不新增
        tpls = [x for x in c.get("/api/platforms/types").json() if x.get("template")]
        assert len(tpls) == 1 and tpls[0]["name"] == "我的平台"                     # 用户填了名称就用它
        # 删掉模板：连接照样能用
        assert c.delete(f"/api/platforms/templates/{tid}").json()["ok"]
        assert c.delete(f"/api/platforms/templates/{tid}").status_code == 404
        c.post("/api/platforms", json={"platforms": [{"id": "odd", "orig_id": "odd", "type": tid, "base_url": url}]})
        assert c.get("/api/platforms").json()[0]["config"]["id_field"] == "qid"
        assert c.post("/api/platforms/test", json={"conn_id": "odd"}).json()["ok"]
    assert {m for m, _, _ in hits} == {"GET"}


def test_stored_cookie_not_sent_to_other_site(tmp_path, site, monkeypatch):
    url, _ = site("odd")
    other, other_hits = site("locked")
    with _client(str(tmp_path))[1] as c:
        c.post("/api/platforms", json={"platforms": [{"id": "odd", "type": "generic", "base_url": url, "cookie": COOKIE}]})
        j = _wait(c, c.post("/api/platforms/detect", json={"base_url": other, "conn_id": "odd", "use_ai": False}).json()["job"])
        assert j["status"] == "failed"
    assert other_hits and all(ck == "" for _, _, ck in other_hits)


def test_detect_cost_counts_toward_total(tmp_path, site, monkeypatch):
    url, _ = site("odd")
    from hawflag import server
    monkeypatch.setattr(server, "PooledLLMClient", lambda clients: FakeLLM([{"action": "config", "config": GOOD}]))
    app, c0 = _client(str(tmp_path))
    with c0 as c:
        c.post("/api/models", json={"profiles": [{"id": "m", "base_url": "http://127.0.0.1:1/v1", "model": "x", "api_key": "k"}],
                                    "routing": {"solver": "m"}})
        j = _wait(c, c.post("/api/platforms/detect", json={"base_url": url, "cookie": COOKIE}).json()["job"])
        assert j["status"] == "done" and j["usage"] == {"model": "fake-model", "tokens": 120, "cost_usd": 0.01}
        # 识别的花费记进了这场比赛的累计花费（接口里就是页面顶栏显示的那个数）
        assert abs(c.get("/api/stats").json()["cost_usd"] - 0.01) < 1e-9


def test_roles_and_unknown_template_falls_back_to_generic():
    from hawflag.auth import required_role
    assert required_role("POST", "/api/platforms/detect") == "admin"
    assert required_role("DELETE", "/api/platforms/templates/tpl:x") == "admin"
    assert isinstance(build_platform({"type": "tpl:gone", "base_url": "http://x", "config": {"list_path": "/a"}}), GenericPlatform)
    assert webconfig.TEMPLATE_PREFIX == "tpl:"
