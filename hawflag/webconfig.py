"""页面配置 <-> 运行配置 的桥接。

所有可在 Web 页面上填的配置都以 JSON 存进 blackboard 的 settings 表，
这里负责：读库构建引擎要的 Config；给页面回显（密钥脱敏）；接收页面更新
（空密钥不覆盖已存值，避免手滑清空）。
"""
from __future__ import annotations

import json
import os
import time
from typing import Any
from urllib.parse import urlsplit

from . import secrets_store
from .blackboard import Blackboard
from .notify import DEFAULT_EVENTS
from .config import (AGENT_KINDS, AGENT_PERMISSIONS, AgentSpec, CTFdConfig, Config, LLMEndpoint, ModelProfile, Models,
                     Routing, RuntimeConfig, SandboxConfig, SecurityConfig, SwarmConfig, SyncConfig, WriteupConfig,
                     agent_endpoint)

# 分组默认值（页面留空时的兜底）
DEFAULTS: dict[str, dict] = {
    "llm_solver": {"provider": "openai", "base_url": "https://api.openai.com/v1", "api_key": "",
                   "model": "gpt-4o", "temperature": 0.2, "max_tokens": 4096, "timeout": 120},
    "llm_triage": {"provider": "", "base_url": "", "api_key": "", "model": "",
                   "temperature": 0.0, "max_tokens": 1024, "timeout": 60},
    "swarm": {"concurrency": 4, "max_steps": 80, "step_timeout": 90, "reinforce": True,
              "challenge_budget_usd": 0, "shell": "auto", "reinforce_step_bonus": 1.5,
              "multi_model_blitz": False,
              "events_max_rows": 200000, "events_max_days": 0, "history_tokens": 48000,
              "total_budget_usd": 0, "end_time": 0, "endgame_minutes": 30,
              "reinforce_after_minutes": 10, "reinforce_after_failures": 1, "schedule_by_points": True,
              "auto_extract": True,
              # 增援分方向 / 审查角色
              "agent_failover": True, "reinforce_max": 2,
              "reinforce_directions": True, "reviewer_enabled": True, "review_after_minutes": 8,
              "review_interval_minutes": 6, "review_min_steps": 12},
    "security": {"approval": "local", "approval_timeout": 600, "approval_rules": [], "injection_guard": True},
    "sandbox": {"mode": "off", "image": "hawflag:latest", "network": "full", "user": "", "cpus": "2",
                "memory": "2g", "pids": 512, "docker": "docker"},
    "sync": {"enabled": False, "interval": 120, "auto_import": True, "detail_budget": 5},
    "ctfd": {"base_url": "", "token": ""},
    "flag": {"regex": r"(flag|FLAG|ctf|CTF)\{[^}]{1,200}\}"},
    "writeup": {"auto": True, "langs": ["zh"]},
    "vps": {"enabled": False, "host": "", "port": 22, "user": "root", "ssh_key": "", "public_ip": "",
            "ports": "", "workdir": "/tmp/hawflag", "note": ""},
}
SECRET_FIELDS = {"api_key", "token", "ssh_key"}


def _scope(bb: Blackboard) -> str:
    """钥匙串里条目名的前缀：区分不同比赛工作区（按数据库路径）。"""
    import hashlib
    return hashlib.sha1(os.path.abspath(bb.db_path).encode("utf-8")).hexdigest()[:8]


def _keep(name: str, value: str) -> str:
    return secrets_store.store(name, value)


def _carry(value: str, renamed: bool) -> str:
    """沿用旧密钥。条目改了名字时，钥匙串里的那一条要跟着换成新名字（取出明文，由 _keep 按新名字重新存）：
    钥匙串条目是按名字起名的，不换的话以后新建一个叫旧名字的条目，就会把它的密钥覆盖掉。取不出来就保持原引用。"""
    if renamed and secrets_store.is_ref(value):
        return secrets_store.resolve(value) or value
    return value


def _own_ref(bb: Blackboard, value) -> bool:
    """是不是这个工作区自己的钥匙串条目。旧版本"沿用配置"新建的工作区里，引用可能指向原工作区的条目：
    那些条目别的工作区还在用，这边不能删。"""
    return secrets_store.is_ref(value) and value.startswith(f"{secrets_store.REF_PREFIX}{_scope(bb)}:")


def _drop_unused_refs(bb: Blackboard, old_items, new_items, fields) -> None:
    """配置项被删除/改名、密钥被换掉后，钥匙串里不再被引用的旧条目一并删除（只删本工作区自己的）。"""
    def refs(items):
        return {it.get(f) for it in items for f in fields if secrets_store.is_ref(it.get(f))}
    for ref in refs(old_items) - refs(new_items):
        if _own_ref(bb, ref):
            secrets_store.delete(ref)


def _plan_ids(items, prefix: str) -> list:
    """给页面提交的每一项定下最终名字（空名补默认、重名加后缀），返回 [(名字, 原名字, 这一项)]。"""
    out, seen = [], set()
    for i, c in enumerate(items or []):
        cid = (c.get("id") or "").strip() or f"{prefix}{i+1}"
        while cid in seen:
            cid += "_"
        seen.add(cid)
        out.append((cid, (c.get("orig_id") or "").strip(), c))
    return out


def _plan_secrets(rows: list, old: dict, fields) -> list:
    """算出每一项每个密钥字段要存的值：非空=页面新填的；空=沿用原来那一项的。

    必须先把所有要沿用的旧密钥都取出来，再统一写进钥匙串：两项互换名字时，边取边写会让
    第一项先把第二项还没取的条目覆盖掉，结果两项拿到同一个密钥（一个平台的 Token 被发给另一个平台）。
    没有原名字的新项，若它的名字正是另一项改名前的名字，不沿用那一项的密钥（那是别人的）。"""
    away = {orig for cid, orig, _ in rows if orig and orig != cid}
    plan = []
    for cid, orig, c in rows:
        src = orig or ("" if cid in away else cid)
        prev = old.get(src, {}) if src else {}
        plan.append({f: c.get(f) or _carry(prev.get(f, ""), src != cid) for f in fields})
    return plan


async def _group(bb: Blackboard, key: str) -> dict:
    raw = await bb.get_setting(key)
    merged = dict(DEFAULTS.get(key, {}))
    if raw:
        try:
            merged.update(json.loads(raw))
        except json.JSONDecodeError:
            pass
    return merged


def _env_key_for(base_url: str, env: str = "OPENAI_API_KEY") -> str:
    """模型没填 Key 时才回退到环境变量，而且只对 OpenAI 官方地址这样做：
    否则一个指向第三方中转的模型会把你本机的 OpenAI Key 发过去。"""
    host = (urlsplit(base_url or "").hostname or "").lower()
    return os.environ.get(env, "") if host == "api.openai.com" else ""


def _endpoint(d: dict, fallback_key_env: str = "OPENAI_API_KEY") -> LLMEndpoint:
    base = d.get("base_url") or DEFAULTS["llm_solver"]["base_url"]
    return LLMEndpoint(
        base_url=base,
        api_key=secrets_store.resolve(d.get("api_key")) or _env_key_for(base, fallback_key_env),
        model=d.get("model") or DEFAULTS["llm_solver"]["model"],
        temperature=float(d.get("temperature", 0.2)),
        max_tokens=int(d.get("max_tokens", 4096)),
        timeout=int(d.get("timeout", 120)),
    )


async def build_config(bb: Blackboard, workdir: str, db_path: str, skill_dir: str) -> Config:
    solver_d = await _group(bb, "llm_solver")
    triage_d = await _group(bb, "llm_triage")
    swarm_d = await _group(bb, "swarm")
    ctfd_d = await _group(bb, "ctfd")
    flag_d = await _group(bb, "flag")

    solver = _endpoint(solver_d)
    # triage 未填 base_url/model 则复用 solver
    triage = _endpoint(triage_d) if (triage_d.get("base_url") and triage_d.get("model")) else solver

    swarm = SwarmConfig(
        concurrency=int(swarm_d.get("concurrency", 4)),
        max_steps=int(swarm_d.get("max_steps", 80)),
        step_timeout=int(swarm_d.get("step_timeout", 90)),
        reinforce_step_bonus=max(1.0, _num(swarm_d.get("reinforce_step_bonus"), 1.5)),
        multi_model_blitz=_flag(swarm_d.get("multi_model_blitz"), False),
        reinforce=bool(swarm_d.get("reinforce", True)),
        challenge_budget_usd=float(swarm_d.get("challenge_budget_usd", 0) or 0),
        events_max_rows=int(_num(swarm_d.get("events_max_rows"), 200000)),
        history_tokens=int(_num(swarm_d.get("history_tokens"), 48000)),
        total_budget_usd=_num(swarm_d.get("total_budget_usd"), 0),
        end_time=_num(swarm_d.get("end_time"), 0),
        endgame_minutes=_num(swarm_d.get("endgame_minutes"), 30),
        reinforce_after_minutes=_num(swarm_d.get("reinforce_after_minutes"), 10),
        reinforce_after_failures=int(_num(swarm_d.get("reinforce_after_failures"), 1)),
        schedule_by_points=bool(swarm_d.get("schedule_by_points", True)),
        auto_extract=bool(swarm_d.get("auto_extract", True)),
        events_max_days=_num(swarm_d.get("events_max_days"), 0),
        reinforce_directions=_flag(swarm_d.get("reinforce_directions"), True),
        agent_failover=_flag(swarm_d.get("agent_failover"), True),
        reinforce_max=max(1, min(8, int(_num(swarm_d.get("reinforce_max"), 2) or 2))),
        reviewer_enabled=_flag(swarm_d.get("reviewer_enabled"), True),
        review_after_minutes=max(0.0, _num(swarm_d.get("review_after_minutes"), 8)),
        # 间隔太短会每轮都审查同一个会话、白烧钱：最短 1 分钟
        review_interval_minutes=max(1.0, _num(swarm_d.get("review_interval_minutes"), 6)),
        review_min_steps=max(0, int(_num(swarm_d.get("review_min_steps"), 12))),
    )
    runtime = RuntimeConfig(workdir=workdir, db_path=db_path, skill_dir=skill_dir,
                            shell=str(swarm_d.get("shell") or "auto"))
    sd = await _group(bb, "sync")
    sync = SyncConfig(enabled=bool(sd.get("enabled", False)),
                      interval=max(30, int(sd.get("interval", 120) or 120)),
                      auto_import=bool(sd.get("auto_import", True)),
                      detail_budget=max(0, int(_num(sd.get("detail_budget"), 5))))
    ctfd = None
    if ctfd_d.get("base_url"):
        token = secrets_store.resolve(ctfd_d.get("token")) or os.environ.get("CTFD_TOKEN", "")
        ctfd = CTFdConfig(base_url=ctfd_d["base_url"], token=token)

    return Config(solver=solver, triage=triage, swarm=swarm, runtime=runtime,
                  flag_regex=flag_d.get("regex") or DEFAULTS["flag"]["regex"], ctfd=ctfd,
                  sync=sync, security=await build_security(bb), sandbox=await build_sandbox(bb), notify=await notify_channels(bb),
                  writeup=await build_writeup(bb), vps=await build_vps(bb))


async def build_vps(bb: Blackboard):
    from .vps import VpsConfig
    d = await _group(bb, "vps")
    return VpsConfig(
        enabled=bool(d.get("enabled", False)), host=str(d.get("host") or "").strip(),
        port=int(_num(d.get("port"), 22) or 22), user=str(d.get("user") or "root").strip() or "root",
        ssh_key=secrets_store.resolve(d.get("ssh_key")) or "",
        public_ip=str(d.get("public_ip") or "").strip(), ports=str(d.get("ports") or "").strip(),
        workdir=str(d.get("workdir") or "/tmp/hawflag").strip() or "/tmp/hawflag", note=str(d.get("note") or "").strip())


async def build_writeup(bb: Blackboard) -> WriteupConfig:
    from .writeup import LANGS
    d = await _group(bb, "writeup")
    raw = d.get("langs")
    langs = [x for x in (raw if isinstance(raw, list) else []) if x in LANGS]
    return WriteupConfig(auto=bool(d.get("auto", True)), langs=list(dict.fromkeys(langs)))


async def build_security(bb: Blackboard) -> SecurityConfig:
    d = await _group(bb, "security")
    rules = [r for r in (d.get("approval_rules") or []) if isinstance(r, dict) and r.get("pattern")]
    return SecurityConfig(
        approval=d.get("approval") if d.get("approval") in ("off", "local", "always") else "local",
        approval_timeout=max(10, int(_num(d.get("approval_timeout"), 600))),
        approval_rules=rules, injection_guard=bool(d.get("injection_guard", True)))


async def build_sandbox(bb: Blackboard) -> SandboxConfig:
    d = await _group(bb, "sandbox")
    return SandboxConfig(
        mode=d.get("mode") if d.get("mode") in ("off", "docker") else "off",
        image=str(d.get("image") or "hawflag:latest"),
        network=d.get("network") if d.get("network") in ("none", "full", "target") else "full",
        user=str(d.get("user") or ""), cpus=str(d.get("cpus") or "2"), memory=str(d.get("memory") or "2g"),
        pids=max(32, int(_num(d.get("pids"), 512))), docker=str(d.get("docker") or "docker"))


async def get_public_config(bb: Blackboard) -> dict:
    """给页面回显：密钥不回传明文，只回传是否已设置。"""
    out: dict[str, Any] = {}
    for key in DEFAULTS:
        g = await _group(bb, key)
        pub = {}
        for k, v in g.items():
            if k in SECRET_FIELDS:
                pub[k + "_set"] = bool(v)   # 只告诉前端"已配置"
            else:
                pub[k] = v
        out[key] = pub
    return out


async def update_config(bb: Blackboard, payload: dict) -> None:
    """接收页面提交并落库。密钥字段：空/缺省=保留原值，非空=更新。"""
    for key, incoming in payload.items():
        if key not in DEFAULTS or not isinstance(incoming, dict):
            continue
        current = await _group(bb, key)
        for k, v in incoming.items():
            if k.endswith("_set"):
                continue
            if k in SECRET_FIELDS and (v is None or v == ""):
                continue  # 不覆盖已存密钥
            if k in SECRET_FIELDS:
                v = _keep(f"{_scope(bb)}:cfg:{key}:{k}", v)
            current[k] = v
        await bb.set_setting(key, json.dumps(current))


# ========== 模型库 + 路由（多模型） ==========
PROFILE_DEFAULT = {"id": "default", "label": "默认模型", "provider": "openai",
                   "base_url": "https://api.openai.com/v1", "api_key": "", "model": "gpt-4o",
                   "temperature": 0.2, "max_tokens": 4096, "timeout": 120,
                   "price_in": 0, "price_out": 0, "vision": False, "param_style": "auto"}


def _num(v, default=0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _flag(v, default: bool) -> bool:
    """开关字段：缺省用默认值；脚本 / 旧客户端传来的 "false" / "0" 字符串也认成关。"""
    if v is None or v == "":
        return default
    if isinstance(v, str):
        return v.strip().lower() not in ("false", "0", "off", "no")
    return bool(v)


async def _profiles(bb: Blackboard) -> list[dict]:
    """读模型库；为空则从旧的 llm_solver/llm_triage 自举一份，保证总有可用模型。"""
    raw = await bb.get_setting("model_profiles")
    if raw:
        try:
            lst = json.loads(raw)
            if isinstance(lst, list) and lst:
                return lst
        except json.JSONDecodeError:
            pass
    # 自举
    s = await _group(bb, "llm_solver")
    boot = [{**PROFILE_DEFAULT, "id": "default", "label": "默认模型",
             "provider": s.get("provider", "openai"), "base_url": s.get("base_url", ""),
             "api_key": s.get("api_key", ""), "model": s.get("model", ""),
             "temperature": s.get("temperature", 0.2), "max_tokens": s.get("max_tokens", 4096),
             "timeout": s.get("timeout", 120)}]
    t = await _group(bb, "llm_triage")
    if t.get("base_url") and t.get("model"):
        boot.append({**PROFILE_DEFAULT, "id": "triage", "label": "分类模型",
                     "provider": t.get("provider", ""), "base_url": t.get("base_url", ""),
                     "api_key": t.get("api_key", ""), "model": t.get("model", "")})
    return boot


def _profile_endpoint(d: dict) -> LLMEndpoint:
    base = d.get("base_url") or PROFILE_DEFAULT["base_url"]
    return LLMEndpoint(
        base_url=base,
        api_key=secrets_store.resolve(d.get("api_key")) or _env_key_for(base),
        model=d.get("model") or PROFILE_DEFAULT["model"],
        temperature=float(d.get("temperature", 0.2)),
        max_tokens=int(d.get("max_tokens", 4096)),
        timeout=int(d.get("timeout", 120)),
        price_in=_num(d.get("price_in")), price_out=_num(d.get("price_out")),
        vision=bool(d.get("vision", False)),
        param_style=str(d.get("param_style") or "auto"),
        max_concurrency=int(_num(d.get("max_concurrency"), 0)),
    )


def _same_base(a: str, b: str) -> bool:
    norm = lambda u: (u or PROFILE_DEFAULT["base_url"]).strip().rstrip("/").lower()   # noqa: E731
    return norm(a) == norm(b)


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url or "").hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost")


async def draft_endpoint(bb: Blackboard, d: dict) -> LLMEndpoint:
    """页面上还没保存的模型（测试连接、获取模型列表用）：按页面上填的参数建 endpoint。
    API Key 留空时沿用已保存的同一个模型（按原名字找）的 Key，但只在接口地址没改的时候——
    否则改一下 Base URL 就能把已存的 Key 发到别的服务器上。抛 ValueError 表示参数不够。"""
    base = str(d.get("base_url") or "").strip() or PROFILE_DEFAULT["base_url"]
    key = str(d.get("api_key") or "").strip()
    if not key:
        saved = None
        for name in (str(d.get("orig_id") or ""), str(d.get("id") or "")):
            if name:
                saved = next((p for p in await _profiles(bb) if p.get("id") == name), None)
                if saved:
                    break
        if saved and saved.get("api_key"):
            if not _same_base(saved.get("base_url", ""), base):
                raise ValueError("Base URL 改过了，请重新填写 API Key 再测试")
            key = secrets_store.resolve(saved.get("api_key")) or ""
        key = key or _env_key_for(base)
    if not key:
        if not _is_loopback_url(base):
            raise ValueError("请先填写 API Key")
        key = "EMPTY"                       # 本机的 Ollama / vLLM 一般不需要 Key
    return _profile_endpoint({**d, "base_url": base, "api_key": key})


async def list_remote_models(ep: LLMEndpoint) -> list[str]:
    """调接口的 /models 取模型列表（OpenAI 兼容）。"""
    from openai import AsyncOpenAI
    client = AsyncOpenAI(base_url=ep.base_url, api_key=ep.api_key, timeout=20, max_retries=0)
    try:
        page = await client.models.list()
        ids = sorted({str(getattr(m, "id", "") or "") for m in page.data} - {""})
    finally:
        await client.close()
    return ids[:500]


def _pid(v) -> str:
    """路由里的 profile id：只收字符串（空=复用 triage / solver；不存在的 id 解析时同样回退）。"""
    return v.strip() if isinstance(v, str) else ""


AGENT_PROFILE_DEFAULT = {"kind": "agent", "agent": "claude-code", "command": "", "model": "", "extra_args": "",
                         "timeout_minutes": 30, "max_budget_usd": 0, "permission": "workdir", "api_key": "",
                         "in_sandbox": False, "price_in": 0, "price_out": 0}


def is_agent_profile(d: dict) -> bool:
    return isinstance(d, dict) and d.get("kind") == "agent"


def clean_agent_profile(p: dict) -> dict:
    """校验 / 规整外部 agent 条目的字段（不含 id / label / api_key）。extra_args 拆不开时抛 ValueError。"""
    import shlex
    agent = p.get("agent") if p.get("agent") in AGENT_KINDS else "claude-code"
    extra = str(p.get("extra_args") or "").strip()
    try:
        shlex.split(extra)
    except ValueError as e:
        raise ValueError(f"额外参数解析不了（引号没配对？）：{e}") from None
    command = str(p.get("command") or "").strip()
    if "\n" in command or "\x00" in command:
        raise ValueError("命令路径不能包含换行")
    return {
        "kind": "agent", "agent": agent, "command": command,
        "model": str(p.get("model") or "").strip(), "extra_args": extra,
        # 最短 1 分钟、最长 1 天：太短的超时只会让每次尝试都白白开个头
        "timeout_minutes": min(1440.0, max(1.0, _num(p.get("timeout_minutes"), 30) or 30)),
        "max_budget_usd": max(0.0, _num(p.get("max_budget_usd"), 0)),
        "permission": p.get("permission") if p.get("permission") in AGENT_PERMISSIONS else "workdir",
        "in_sandbox": _flag(p.get("in_sandbox"), False),
        "price_in": max(0.0, _num(p.get("price_in"))), "price_out": max(0.0, _num(p.get("price_out"))),
    }


def _agent_spec(d: dict) -> AgentSpec:
    c = clean_agent_profile({**d, "extra_args": ""})        # 读的时候不因为参数坏了抛错，运行时再报
    return AgentSpec(agent=c["agent"], command=c["command"], model=c["model"],
                     extra_args=str(d.get("extra_args") or ""), timeout_minutes=c["timeout_minutes"],
                     max_budget_usd=c["max_budget_usd"], permission=c["permission"],
                     api_key=secrets_store.resolve(d.get("api_key")) or "", in_sandbox=c["in_sandbox"],
                     price_in=c["price_in"], price_out=c["price_out"])


def _model_profile(d: dict) -> ModelProfile:
    label = d.get("label") or d["id"]
    if is_agent_profile(d):
        spec = _agent_spec(d)
        return ModelProfile(id=d["id"], label=label, endpoint=agent_endpoint(spec), kind="agent", agent=spec)
    return ModelProfile(id=d["id"], label=label, endpoint=_profile_endpoint(d))


async def build_models(bb: Blackboard) -> Models:
    profs_raw = await _profiles(bb)
    profiles = [_model_profile(d) for d in profs_raw]
    r = await bb.get_setting("routing")
    rd = {}
    if r:
        try:
            rd = json.loads(r)
        except json.JSONDecodeError:
            rd = {}
    routing = Routing(
        solver=rd.get("solver") or (profiles[0].id if profiles else ""),
        triage=rd.get("triage", "") or "",
        by_category=rd.get("by_category", {}) or {},
        pool=rd.get("pool", []) or [],
        auto=rd.get("auto") if rd.get("auto") in ("off", "suggest", "auto") else "off",
        auto_goal=rd.get("auto_goal") if rd.get("auto_goal") in ("rate", "value") else "rate",
        auto_min_attempts=max(1, int(_num(rd.get("auto_min_attempts"), 3))),
        writeup=rd.get("writeup", "") or "",
        planner=_pid(rd.get("planner")),
        reviewer=_pid(rd.get("reviewer")),
    )
    return Models(profiles=profiles, routing=routing)


async def get_public_models(bb: Blackboard) -> dict:
    out = []
    for d in await _profiles(bb):
        pub = {k: v for k, v in d.items() if k != "api_key"}
        pub["api_key_set"] = bool(d.get("api_key"))
        out.append(pub)
    r = await bb.get_setting("routing")
    rd = {}
    if r:
        try:
            rd = json.loads(r)
        except json.JSONDecodeError:
            rd = {}
    if not rd.get("solver") and out:
        rd["solver"] = out[0]["id"]
    return {"profiles": out, "routing": {
        "solver": rd.get("solver", ""), "triage": rd.get("triage", ""),
        "by_category": rd.get("by_category", {}) or {}, "pool": rd.get("pool", []) or [],
        "auto": rd.get("auto", "off") or "off", "auto_goal": rd.get("auto_goal", "rate") or "rate",
        "auto_min_attempts": rd.get("auto_min_attempts", 3) or 3, "writeup": rd.get("writeup", "") or "",
        "planner": _pid(rd.get("planner")), "reviewer": _pid(rd.get("reviewer"))}}


async def update_models(bb: Blackboard, payload: dict) -> None:
    old = {d["id"]: d for d in await _profiles(bb)}
    clean: list[dict] = []
    rows = _plan_ids(payload.get("profiles", []), "m")
    for pid, _, p in rows:              # 先全部校验，有一项不对就整体不保存（不留半截配置）
        if is_agent_profile(p):
            try:
                clean_agent_profile(p)
            except ValueError as e:
                raise ValueError(f"模型「{pid}」：{e}") from None
    # 改过名字时按原名字找：否则留空的 Key 会被当成"删除"；空=保留原密钥
    keys = _plan_secrets(rows, old, ("api_key",))
    for (pid, _, p), sec in zip(rows, keys):
        key = sec["api_key"]
        if is_agent_profile(p):
            # 外部 agent（Claude Code / Codex CLI）：Key 和 LLM 条目一样存（可进系统钥匙串），空=用 CLI 自己的登录
            clean.append({"id": pid, "label": p.get("label") or pid, **clean_agent_profile(p),
                          "api_key": _keep(f"{_scope(bb)}:model:{pid}:api_key", key)})
            continue
        clean.append({
            "id": pid, "label": p.get("label") or pid, "provider": p.get("provider", ""),
            "base_url": p.get("base_url", ""), "api_key": _keep(f"{_scope(bb)}:model:{pid}:api_key", key),
            "model": p.get("model", ""),
            "temperature": p.get("temperature", 0.2),
            "max_tokens": max(256, int(_num(p.get("max_tokens"), 4096) or 4096)),
            "timeout": p.get("timeout", 120),
            "price_in": _num(p.get("price_in")), "price_out": _num(p.get("price_out")),
            "vision": bool(p.get("vision", False)),
            "param_style": p.get("param_style") if p.get("param_style") in ("auto", "standard", "reasoning") else "auto",
            "max_concurrency": max(0, int(_num(p.get("max_concurrency"), 0)))})
    if clean:
        await bb.set_setting("model_profiles", json.dumps(clean))
        _drop_unused_refs(bb, list(old.values()), clean, ("api_key",))
    if isinstance(payload.get("routing"), dict):
        routing = dict(payload["routing"])
        # 没带规划 / 审查模型字段（旧页面 / 脚本）时沿用已存的，不要因为页面还没这两个下拉框就清空
        prev_raw = await bb.get_setting("routing")
        try:
            prev = json.loads(prev_raw) if prev_raw else {}
        except json.JSONDecodeError:
            prev = {}
        for k in ("planner", "reviewer"):
            routing[k] = _pid(routing[k]) if k in routing else _pid((prev or {}).get(k))
        await bb.set_setting("routing", json.dumps(routing))


# ========== CTF 平台连接（多平台 / Cookie） ==========
PLAT_SECRETS = {"cookie", "token"}


async def _platforms(bb: Blackboard) -> list[dict]:
    """读平台连接；为空则从旧的单一 ctfd 配置自举一条。"""
    raw = await bb.get_setting("platforms")
    if raw:
        try:
            lst = json.loads(raw)
            if isinstance(lst, list):
                return lst
        except json.JSONDecodeError:
            pass
    old = await _group(bb, "ctfd")
    if old.get("base_url"):
        return [{"id": "ctfd", "type": "ctfd", "name": "CTFd", "base_url": old["base_url"],
                 "cookie": "", "token": old.get("token", ""), "game_id": "", "config": {}}]
    return []


# ---- 自定义平台模板：AI 识别成功的接口映射，存下来当一种"平台类型"选 ----
TEMPLATE_PREFIX = "tpl:"
MAX_TEMPLATES = 40


async def platform_templates(bb: Blackboard) -> list:
    raw = await bb.get_setting("platform_templates")
    try:
        lst = json.loads(raw) if raw else []
    except json.JSONDecodeError:
        lst = []
    return [t for t in lst if isinstance(t, dict) and t.get("id") and isinstance(t.get("config"), dict)] \
        if isinstance(lst, list) else []


async def save_platform_template(bb: Blackboard, name: str, config: dict, host: str = "", model: str = "") -> dict:
    """存一个模板。同一个站点再识别一次 = 覆盖原来的（id 不变，已经在用它的连接不受影响）。"""
    lst = await platform_templates(bb)
    host = (host or "").lower()[:120]
    name = (name or host or "custom").strip()[:60]
    old = next((t for t in lst if host and t.get("host") == host), None)
    rec = {"id": old["id"] if old else "t" + os.urandom(4).hex(), "name": name, "host": host,
           "config": config, "model": (model or "")[:80], "created_at": time.time()}
    lst = [t for t in lst if t["id"] != rec["id"]] + [rec]
    await bb.set_setting("platform_templates", json.dumps(lst[-MAX_TEMPLATES:]))
    return rec


async def delete_platform_template(bb: Blackboard, tid: str) -> bool:
    lst = await platform_templates(bb)
    keep = [t for t in lst if t["id"] != tid]
    if len(keep) == len(lst):
        return False
    await bb.set_setting("platform_templates", json.dumps(keep))
    return True


async def platform_type_list(bb: Blackboard, builtin: list) -> list:
    """页面「平台类型」下拉：内置类型 + 识别出来的自定义平台。"""
    out = list(builtin)
    for t in await platform_templates(bb):
        out.append({"id": TEMPLATE_PREFIX + t["id"], "name": t["name"], "fields": ["base_url", "cookie", "token"],
                    "hint": "", "template": True, "host": t.get("host", ""), "config": t["config"]})
    return out


async def build_platforms(bb: Blackboard) -> dict:
    """返回 {conn_id: 连接原始配置(含解析后的密钥)}，供后端实例化平台适配器。"""
    out = {}
    for c in await _platforms(bb):
        if c.get("id"):
            out[c["id"]] = {**c, **{k: secrets_store.resolve(c.get(k)) for k in PLAT_SECRETS}}
    return out


async def get_public_platforms(bb: Blackboard) -> list:
    out = []
    for c in await _platforms(bb):
        pub = {k: v for k, v in c.items() if k not in PLAT_SECRETS}
        pub["cookie_set"] = bool(c.get("cookie"))
        pub["token_set"] = bool(c.get("token"))
        out.append(pub)
    return out


async def update_platforms(bb: Blackboard, items: list) -> None:
    old = {c["id"]: c for c in await _platforms(bb)}
    clean = []
    renames: dict = {}
    # 原名字没变、仍在用的连接（它们的题不动）。只认带着原名字提交的那一项：
    # 没有原名字的是新加的连接，哪怕它正好用了另一项改名前的名字，也不是原来那个平台
    kept: set = set()
    rows = _plan_ids(items, "p")
    # 非空=更新；空=保留原连接已存的密钥（避免编辑时手滑清空）
    secrets = _plan_secrets(rows, old, tuple(PLAT_SECRETS))
    templates = {TEMPLATE_PREFIX + t["id"]: t["config"] for t in await platform_templates(bb)}
    for (cid, orig, c), sec_vals in zip(rows, secrets):
        # 选的是识别出来的自定义平台：把它的接口映射抄进连接里。之后模板被删，这条连接照样能用
        if str(c.get("type", "")).startswith(TEMPLATE_PREFIX):
            tpl = templates.get(c["type"])
            c = {**c, "config": tpl if tpl is not None else (old.get(orig) or {}).get("config") or c.get("config") or {}}
        if orig == cid:
            kept.add(cid)
        elif orig in old:
            renames.setdefault(orig, cid)
        rec = {"id": cid, "type": c.get("type", "ctfd"), "name": c.get("name") or cid,
               "base_url": (c.get("base_url") or "").rstrip("/"),
               "game_id": c.get("game_id", ""), "config": c.get("config") or {},
               "submit_interval": _num(c.get("submit_interval"), 6.0),
               "max_download_mb": _num(c.get("max_download_mb"), 512.0) or 512.0}
        for sec in PLAT_SECRETS:
            rec[sec] = _keep(f"{_scope(bb)}:platform:{cid}:{sec}", sec_vals[sec])
        clean.append(rec)
    await bb.set_setting("platforms", json.dumps(clean))
    # 连接改了名字：已导入的题跟着改过去。否则下次同步按新名字一道都找不到，会把所有题重新导入一遍，
    # 原来的题也因为找不到连接而不再向平台提交。（原名字的那一项也原样留着 = 这是复制出来的新连接，不算改名）
    renames = {o: n for o, n in renames.items() if o not in kept}
    if renames:
        await bb.rename_platform_conn(renames)
    _drop_unused_refs(bb, list(old.values()), clean, tuple(PLAT_SECRETS))



# ========== 推送渠道 ==========
NOTIFY_SECRETS = {"url", "secret", "bot_token"}


async def notify_channels(bb: Blackboard) -> list:
    """推送渠道（密钥已解析，用于真正发送）。"""
    return [{**c, **{k: secrets_store.resolve(c.get(k)) for k in NOTIFY_SECRETS}} for c in await _notify_raw(bb)]


async def _notify_raw(bb: Blackboard) -> list:
    raw = await bb.get_setting("notify_channels")
    if raw:
        try:
            lst = json.loads(raw)
            if isinstance(lst, list):
                return lst
        except json.JSONDecodeError:
            pass
    return []


def _url_hint(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        u = urlsplit(url or "")
        # 只给主机和端口：netloc 里可能带着 用户名:密码@
        host = (u.hostname or "") + (f":{u.port}" if u.port else "")
        return f"{u.scheme}://{host}/…" if host else ""
    except ValueError:
        return ""


async def get_public_notify(bb: Blackboard) -> list:
    out = []
    for c in await notify_channels(bb):
        pub = {k: v for k, v in c.items() if k not in NOTIFY_SECRETS}
        for k in NOTIFY_SECRETS:
            pub[k + "_set"] = bool(c.get(k))
        pub["url_hint"] = _url_hint(c.get("url", ""))
        out.append(pub)
    return out


async def update_notify(bb: Blackboard, items: list) -> None:
    old = {c.get("id"): c for c in await _notify_raw(bb)}
    clean = []
    rows = _plan_ids(items, "n")
    secrets = _plan_secrets(rows, old, tuple(NOTIFY_SECRETS))
    for (cid, _, c), sec_vals in zip(rows, secrets):
        rec = {"id": cid, "type": c.get("type", "webhook"), "enabled": bool(c.get("enabled", True)),
               "chat_id": str(c.get("chat_id", "") or ""),
               # 没带 events（脚本 / 旧客户端）= 用默认事件；带了空列表 = 用户取消了全部事件，什么都不推
               "events": ([e for e in c["events"] if isinstance(e, str)] if isinstance(c.get("events"), list)
                          else list(DEFAULT_EVENTS)),
               "include_flag": bool(c.get("include_flag", True)),
               "inbound": bool(c.get("inbound", False))}
        for sec in NOTIFY_SECRETS:
            rec[sec] = _keep(f"{_scope(bb)}:notify:{cid}:{sec}", sec_vals[sec])
        clean.append(rec)
    await bb.set_setting("notify_channels", json.dumps(clean))
    _drop_unused_refs(bb, list(old.values()), clean, tuple(NOTIFY_SECRETS))



# ========== 密钥存储迁移（数据库 ⇄ 系统钥匙串） ==========
async def migrate_secrets(bb: Blackboard, to_backend: str, failed: list | None = None, rehome: bool = False) -> int:
    """把当前工作区里所有密钥迁到目标后端：keyring=明文移进钥匙串、库里只留引用；db=从钥匙串取回明文。
    返回迁移的条数。钥匙串读不出来的条目保持原样（引用还在，以后还能取），名字记进 failed。
    rehome=True（新建工作区时沿用配置）：复制过来的引用指向原工作区的钥匙串条目，改成这个工作区自己的一份，
    否则两个工作区共用同一条，一边改配置 / 删条目，另一边的密钥就没了。"""
    scope = _scope(bb)
    moved = 0
    drop: list = []            # 明文已经落库之后才删钥匙串里的旧条目

    def convert(name: str, value):
        nonlocal moved
        if not value:
            return value
        if rehome:
            if not secrets_store.is_ref(value) or value == secrets_store.REF_PREFIX + name:
                return value
            try:
                plain = secrets_store.resolve_strict(value)
            except Exception:  # noqa: BLE001
                if failed is not None:
                    failed.append(name)
                return ""                       # 取不到就留空让用户重填，不能和原工作区共用一条
            moved += 1
            return secrets_store.store(name, plain)
        if to_backend == "keyring" and not secrets_store.is_ref(value):
            moved += 1
            return secrets_store.store(name, value)
        if to_backend == "db" and secrets_store.is_ref(value):
            try:
                plain = secrets_store.resolve_strict(value)
            except Exception:  # noqa: BLE001 - 钥匙串锁着 / 后端不可用：不能把密钥换成空串
                if failed is not None:
                    failed.append(name)
                return value
            if value.startswith(f"{secrets_store.REF_PREFIX}{scope}:"):
                # 只删本工作区自己的条目：旧版本"沿用配置"建的工作区，引用可能指向原工作区的条目，
                # 那边还在用（删掉的话原工作区的 Key 就没了，而且找不回来）
                drop.append(value)
            moved += 1
            return plain
        return value

    lists = (("model_profiles", ("api_key",), "model"), ("platforms", tuple(PLAT_SECRETS), "platform"),
             ("notify_channels", tuple(NOTIFY_SECRETS), "notify"))
    for key, fields, kind in lists:
        raw = await bb.get_setting(key)
        if not raw:
            continue
        try:
            items = json.loads(raw)
        except json.JSONDecodeError:
            continue
        for it in items if isinstance(items, list) else []:
            for f in fields:
                it[f] = convert(f"{scope}:{kind}:{it.get('id', '')}:{f}", it.get(f))
        await bb.set_setting(key, json.dumps(items))
    for group in ("llm_solver", "llm_triage", "ctfd"):
        raw = await bb.get_setting(group)
        if not raw:
            continue
        try:
            g = json.loads(raw)
        except json.JSONDecodeError:
            continue
        for f in SECRET_FIELDS:
            if f in g:
                g[f] = convert(f"{scope}:cfg:{group}:{f}", g.get(f))
        await bb.set_setting(group, json.dumps(g))
    for ref in drop:
        secrets_store.delete(ref)
    return moved
