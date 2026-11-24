from ctfswarm.config import LLMEndpoint, ModelProfile, Models, Routing
from ctfswarm import webconfig


def _ep(m):
    return LLMEndpoint("http://x/v1", "k", m)


def _models():
    return Models(
        profiles=[ModelProfile("claude", "Claude", _ep("claude")),
                  ModelProfile("ds", "DeepSeek", _ep("deepseek")),
                  ModelProfile("glm", "GLM", _ep("glm"))],
        routing=Routing(solver="claude", triage="ds",
                        by_category={"pwn": "glm"}, pool=["claude", "ds"]))


def test_resolve_default():
    assert _models().resolve(category="web")[0].model == "claude"


def test_resolve_by_category():
    r = _models().resolve(category="pwn")
    assert r[0].model == "glm" and {e.model for e in r} >= {"glm", "claude", "deepseek"}


def test_resolve_per_challenge_overrides_category():
    assert _models().resolve(category="pwn", challenge_pid="ds")[0].model == "deepseek"


def test_resolve_reinforcement_rotates_model():
    m = _models()
    assert m.resolve(category="web", worker_index=0)[0].model != m.resolve(category="web", worker_index=1)[0].model


def test_triage_and_single():
    assert _models().triage_endpoint().model == "deepseek"
    s = Models.single(_ep("solo"), _ep("tri"))
    assert s.resolve()[0].model == "solo" and s.triage_endpoint().model == "tri"


async def test_webconfig_bootstrap_and_mask(bb):
    pub = await webconfig.get_public_models(bb)
    assert pub["profiles"] and pub["routing"]["solver"] == "default"
    await webconfig.update_models(bb, {"profiles": [
        {"id": "claude", "label": "Claude", "base_url": "https://a/v1", "model": "claude", "api_key": "sk-C"}],
        "routing": {"solver": "claude"}})
    pub = await webconfig.get_public_models(bb)
    assert pub["profiles"][0]["api_key_set"] and "api_key" not in pub["profiles"][0]
    # 空密钥提交不覆盖
    await webconfig.update_models(bb, {"profiles": [
        {"id": "claude", "label": "改名", "base_url": "https://a/v1", "model": "m2", "api_key": ""}],
        "routing": {"solver": "claude"}})
    M = await webconfig.build_models(bb)
    assert M.get("claude").endpoint.api_key == "sk-C" and M.get("claude").endpoint.model == "m2"
