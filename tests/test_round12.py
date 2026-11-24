"""第十二轮：模型库"测试连接"不用先保存、获取模型列表。"""
from fastapi.testclient import TestClient

from ctfswarm import webconfig
from ctfswarm.llm import LLMClient
from ctfswarm.server import TOKEN_HEADER, create_app


def _client(data_dir):
    app = create_app(data_dir=data_dir, require_login=False)
    return app, TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token})


def _capture_chat(monkeypatch):
    seen = []

    async def fake_chat(self, messages, **kw):
        seen.append(self.ep)
        return type("R", (), {"content": "OK"})()
    monkeypatch.setattr(LLMClient, "chat", fake_chat)
    return seen


def test_unsaved_profile_can_be_tested(data_dir, monkeypatch):
    seen = _capture_chat(monkeypatch)
    app, c = _client(data_dir)
    with c:
        r = c.post("/api/models/test", json={"profile": {"id": "new", "base_url": "https://api.example.com/v1",
                                                          "model": "m-1", "api_key": "sk-typed"}}).json()
        assert r == {"ok": True, "model": "m-1", "reply": "OK"}
        assert seen[-1].api_key == "sk-typed" and seen[-1].base_url == "https://api.example.com/v1"
        assert not c.post("/api/models/test", json={"profile": {"id": "x", "base_url": "https://a.example/v1",
                                                                 "model": "", "api_key": "k"}}).json()["ok"]


def test_blank_key_reuses_the_saved_one_only_for_the_same_endpoint(data_dir, monkeypatch):
    seen = _capture_chat(monkeypatch)
    app, c = _client(data_dir)
    with c:
        assert c.post("/api/models", json={"profiles": [{"id": "main", "base_url": "https://api.example.com/v1",
                                                          "model": "m-1", "api_key": "sk-saved"}]}).status_code == 200
        r = c.post("/api/models/test", json={"profile": {"id": "main", "orig_id": "main", "model": "m-2",
                                                          "base_url": "https://api.example.com/v1/", "api_key": ""}}).json()
        assert r["ok"] and seen[-1].api_key == "sk-saved" and seen[-1].model == "m-2"     # 没保存的新 Model 名也能测
        r = c.post("/api/models/test", json={"profile": {"id": "main", "orig_id": "main", "model": "m-1",
                                                          "base_url": "https://evil.example/v1", "api_key": ""}}).json()
        assert not r["ok"] and "Base URL" in r["error"]                    # 改了地址：不能把已存的 Key 发出去
        assert seen[-1].api_key == "sk-saved" and len(seen) == 1
        # 本机的 Ollama / vLLM 不要求 Key
        r = c.post("/api/models/test", json={"profile": {"id": "local", "model": "qwen",
                                                          "base_url": "http://127.0.0.1:11434/v1", "api_key": ""}}).json()
        assert r["ok"]
        assert not c.post("/api/models/test", json={"profile": {"id": "far", "model": "x",
                                                                 "base_url": "https://far.example/v1", "api_key": ""}}).json()["ok"]


def test_model_list(data_dir, monkeypatch):
    calls = []

    async def fake_list(ep):
        calls.append(ep)
        return ["a-model", "b-model"]
    monkeypatch.setattr(webconfig, "list_remote_models", fake_list)
    app, c = _client(data_dir)
    with c:
        r = c.post("/api/models/list", json={"profile": {"id": "n", "base_url": "https://api.example.com/v1",
                                                          "api_key": "sk-x"}}).json()
        assert r == {"ok": True, "models": ["a-model", "b-model"]} and calls[-1].api_key == "sk-x"
        assert c.post("/api/models/list", json={}).status_code == 400

        async def broken(ep):
            raise RuntimeError("404 not found")
        monkeypatch.setattr(webconfig, "list_remote_models", broken)
        r = c.post("/api/models/list", json={"profile": {"base_url": "https://api.example.com/v1", "api_key": "k"}}).json()
        assert not r["ok"] and "手动填写" in r["error"]


def test_model_list_and_test_are_admin_only():
    from ctfswarm.auth import required_role
    assert required_role("POST", "/api/models/list") == "admin"
    assert required_role("POST", "/api/models/test") == "admin"
