import os

import pytest
from fastapi.testclient import TestClient

from ctfswarm.server import TOKEN_HEADER, create_app


def _app(data_dir, **kw):
    root = os.getcwd()
    return create_app(data_dir=data_dir, **{"require_login": False, **kw})


@pytest.fixture
def client(data_dir):
    """正常的同源前端：回环 Host + 带 token。"""
    app = _app(data_dir)
    return TestClient(app, base_url="http://127.0.0.1:8899",
                      headers={TOKEN_HEADER: app.state.api_token})


@pytest.fixture
def raw(data_dir):
    """不带 token 的客户端，模拟各种攻击者请求。"""
    app = _app(data_dir)
    return app, TestClient(app, base_url="http://127.0.0.1:8899")


def test_models_roundtrip_mask(client):
    assert client.get("/api/models").json()["routing"]["solver"] == "default"
    client.post("/api/models", json={"profiles": [
        {"id": "m1", "label": "m1", "base_url": "https://a/v1", "model": "x", "api_key": "sk-SECRET"}],
        "routing": {"solver": "m1"}})
    assert "sk-SECRET" not in client.get("/api/models").text
    assert client.get("/api/models").json()["profiles"][0]["api_key_set"]


def test_platform_save_mask_and_types(client):
    assert {t["id"] for t in client.get("/api/platforms/types").json()} == {"ctfd", "gzctf", "generic"}
    client.post("/api/platforms", json={"platforms": [
        {"id": "p1", "type": "ctfd", "base_url": "http://c", "cookie": "session=SECRET"}]})
    assert "session=SECRET" not in client.get("/api/platforms").text
    assert client.get("/api/platforms").json()[0]["cookie_set"]


def test_platform_import(client, mock_ctf):
    client.post("/api/platforms", json={"platforms": [
        {"id": "myctfd", "type": "ctfd", "base_url": mock_ctf, "cookie": "session=abc"}]})
    r = client.post("/api/platforms/import", json={"conn_id": "myctfd", "skip_solved": False}).json()
    assert r["ok"] and r["added"] == 1
    ch = client.get("/api/challenges").json()[0]
    assert ch["platform"] == "ctfd" and ch["platform_conn"] == "myctfd"
    # 再导应全跳过（按连接去重）
    assert client.post("/api/platforms/import", json={"conn_id": "myctfd", "skip_solved": False}).json()["skipped"] == 1


def test_challenge_upload_attachment(client):
    r = client.post("/api/challenges/upload",
                    data={"name": "x", "category": "pwn", "model_profile": "glm"},
                    files=[("files", ("a.bin", b"ELF", "application/octet-stream")),
                           ("files", ("../evil", b"y", "text/plain"))]).json()
    assert r["ok"] and r["files"] == 2
    ch = client.get("/api/challenges").json()[0]
    assert ch["model_profile"] == "glm"
    import os as _os
    saved = sorted(_os.listdir(ch["files_dir"]))
    assert saved == ["a.bin", "evil"]  # 目录穿越被 basename 消毒


def test_frontend_served(client):
    assert client.get("/").status_code == 200 and "模型库" in client.get("/").text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


# ---- 访问控制：跨站请求 / DNS rebinding ----
def test_write_without_token_rejected(raw):
    _app_, c = raw
    # 跨站页面可以发 no-cors 的 text/plain POST，但带不了自定义头
    r = c.post("/api/challenges", content='{"name":"evil"}', headers={"Content-Type": "text/plain"})
    assert r.status_code == 403
    assert c.post("/api/swarm/start").status_code == 403
    assert c.get("/api/challenges").json() == []


def test_wrong_token_and_cross_origin_rejected(raw):
    app, c = raw
    assert c.post("/api/challenges", json={"name": "x"},
                  headers={TOKEN_HEADER: "guess"}).status_code == 403
    good = {TOKEN_HEADER: app.state.api_token}
    assert c.post("/api/challenges", json={"name": "x"},
                  headers={**good, "Origin": "https://evil.example"}).status_code == 403
    assert c.post("/api/challenges", json={"name": "x"},
                  headers={**good, "Origin": "null"}).status_code == 403
    # 同源 Origin + 正确 token → 放行
    assert c.post("/api/challenges", json={"name": "x"},
                  headers={**good, "Origin": "http://127.0.0.1:8899"}).json()["ok"]


def test_dns_rebinding_host_rejected(raw):
    _app_, c = raw
    for path in ("/", "/api/config", "/api/flags", "/static/app.js"):
        assert c.get(path, headers={"Host": "evil.example:8899"}).status_code == 403
    assert "ctfswarm-token" not in c.get("/", headers={"Host": "evil.example"}).text


def test_loopback_variants_and_allow_host(data_dir):
    app = _app(data_dir, allowed_hosts=["192.168.1.5"])
    c = TestClient(app, base_url="http://127.0.0.1:8899")
    for h in ("localhost:8899", "127.0.0.1", "[::1]:8899", "192.168.1.5:8899"):
        assert c.get("/api/stats", headers={"Host": h}).status_code == 200, h
    assert c.get("/api/stats", headers={"Host": "192.168.1.6"}).status_code == 403


def test_token_injected_into_page(raw):
    app, c = raw
    html = c.get("/").text
    assert f'<meta name="ctfswarm-token" content="{app.state.api_token}">' in html
    assert c.get("/docs").status_code == 404   # 关掉自带的 API 文档页
