"""引擎路由：退避中（llm_unavailable）的模型端点排到最后（prioritize_live）。"""
from hawflag.engine import prioritize_live


class _E:
    def __init__(self, base_url, model):
        self.base_url, self.model = base_url, model

    def __repr__(self):
        return self.model


def _key(e):
    return (e.base_url, e.model)


def test_prioritize_live_moves_backed_off_last():
    a, b, c = _E("u", "a"), _E("u", "b"), _E("u", "c")
    now = 1000.0
    out = prioritize_live([a, b, c], {("u", "b"): now + 50}, now, _key)
    assert out == [a, c, b]                      # b 在退避 → 排最后，a/c 保持原序


def test_prioritize_live_all_down_keeps_order():
    a, b = _E("u", "a"), _E("u", "b")
    now = 1000.0
    down = {("u", "a"): now + 9, ("u", "b"): now + 9}
    assert prioritize_live([a, b], down, now, _key) == [a, b]      # 全坏不搁置，保持原样


def test_prioritize_live_expired_backoff_is_live():
    a, b = _E("u", "a"), _E("u", "b")
    now = 1000.0
    assert prioritize_live([a, b], {("u", "a"): now - 1}, now, _key) == [a, b]   # 退避过期=健康


def test_prioritize_live_stable_partition():
    a, b, c, d = _E("u", "a"), _E("u", "b"), _E("u", "c"), _E("u", "d")
    now = 1000.0
    down = {("u", "a"): now + 5, ("u", "c"): now + 5}
    assert prioritize_live([a, b, c, d], down, now, _key) == [b, d, a, c]   # 健康 b,d 先且保序；坏 a,c 殿后
