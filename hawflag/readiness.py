"""开打前的配置体检：根据模型 / 路由 / 解题设置，列出会拖垮解题成功率的坑。

纯函数、好单测；页面在仪表盘展示，告警文案在前端按 code 本地化（这里只返回结构化 code）。
每条：{"level": "error"|"warn", "code": ..., 可选 "n": 数字}。
"""
from __future__ import annotations

LOW_STEPS = 40          # 单会话步数上限低于此判为偏低（难题容易卡在步数墙）


def _usable(p: dict) -> bool:
    """这个模型能真正拿来解题吗。外部 agent 用订阅登录、不靠配置里的 Key；LLM 要填了 Key。"""
    if p.get("kind") == "agent":
        return True
    return bool(p.get("api_key_set"))


def _find(profiles: list, pid: str):
    for p in profiles:
        if p.get("id") == pid:
            return p
    return None


def check(profiles: list, routing: dict, swarm: dict) -> list[dict]:
    profiles = profiles or []
    routing = routing or {}
    swarm = swarm or {}
    out: list[dict] = []

    llm = [p for p in profiles if p.get("kind") != "agent"]
    usable = [p for p in profiles if _usable(p)]

    if not usable:
        out.append({"level": "error", "code": "no_usable_model"})
    else:
        # 默认解题模型解析：routing.solver（空=第一个 profile）。它不可用=开打后一直 llm_unavailable。
        solver_id = routing.get("solver") or (profiles[0].get("id") if profiles else "")
        sp = _find(profiles, solver_id)
        if sp is not None and not _usable(sp):
            out.append({"level": "error", "code": "solver_not_usable"})

    missing = [p for p in llm if not p.get("api_key_set")]
    if missing:
        out.append({"level": "warn", "code": "profiles_missing_key", "n": len(missing)})

    if not swarm.get("reinforce", True):
        out.append({"level": "warn", "code": "reinforce_off"})
    elif not (routing.get("pool") or []):
        out.append({"level": "warn", "code": "empty_pool"})

    try:
        ms = int(swarm.get("max_steps", 80))
    except (TypeError, ValueError):
        ms = 80
    if ms < LOW_STEPS:
        out.append({"level": "warn", "code": "low_max_steps", "n": ms})

    return out
