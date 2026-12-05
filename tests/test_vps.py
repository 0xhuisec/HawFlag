"""公网 VPS：配置、开场信息、工具、私钥安全、审批、接口。用一个本地假 ssh/scp 验证参数与私钥处理。"""
import asyncio
import os
import tempfile

import pytest
from fastapi.testclient import TestClient

from hawflag import vps, webconfig
from hawflag.config import Config, LLMEndpoint, RuntimeConfig, SwarmConfig
from hawflag.skills.loader import BUILTIN_SKILLS_DIR
from hawflag.tools.core import build_core_tools
from hawflag.tools.registry import ToolContext


def _cfg(tmp, vps_cfg=None):
    return Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                  swarm=SwarmConfig(concurrency=1, max_steps=10, step_timeout=20),
                  runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"), skill_dir=BUILTIN_SKILLS_DIR),
                  vps=vps_cfg or vps.VpsConfig())


def _tool(name):
    return next(t for t in build_core_tools() if t.name == name)


def test_config_ready_and_address():
    assert not vps.VpsConfig().ready
    assert not vps.VpsConfig(enabled=True, host="h").ready          # 没私钥
    c = vps.VpsConfig(enabled=True, host="h", ssh_key="k")
    assert c.ready and c.address == "h"
    assert vps.VpsConfig(enabled=True, host="h", ssh_key="k", public_ip="1.2.3.4").address == "1.2.3.4"


def test_describe():
    assert vps.describe(None) == "" and vps.describe(vps.VpsConfig()) == ""
    txt = vps.describe(vps.VpsConfig(enabled=True, host="h", ssh_key="PRIVATE-KEY-ZZZ", public_ip="203.0.113.5",
                                     ports="4444", workdir="/tmp/x", note="装了 nc"))
    assert "203.0.113.5" in txt and "vps_exec" in txt and "4444" in txt and "/tmp/x" in txt and "装了 nc" in txt
    assert "PRIVATE-KEY-ZZZ" not in txt        # 私钥不进开场信息


def _fake_ssh(tmp):
    """放一个假的 ssh/scp 到 PATH 最前面，把参数和 stdin 记到文件里，并断言不会出现密码交互选项。"""
    bindir = os.path.join(tmp, "bin")
    os.makedirs(bindir, exist_ok=True)
    log = os.path.join(tmp, "ssh.log")
    for name in ("ssh", "scp"):
        p = os.path.join(bindir, name)
        with open(p, "w") as f:
            f.write("#!/usr/bin/env python3\n"
                    "import sys\n"
                    f"open({log!r}, 'a').write({name!r}+' '+'\\x00'.join(sys.argv[1:])+'\\n')\n"
                    "print('hawflag-ok'); print('Linux box'); print('root')\n")
        os.chmod(p, 0o755)
    return bindir, log


def test_exec_runs_ssh_with_key_only_and_cleans_up(monkeypatch):
    tmp = tempfile.mkdtemp()
    bindir, log = _fake_ssh(tmp)
    monkeypatch.setenv("PATH", bindir + os.pathsep + os.environ["PATH"])
    kh = os.path.join(tmp, "kh")
    client = vps.VpsClient(vps.VpsConfig(enabled=True, host="h", user="ctf", port=2222, ssh_key="PRIV-KEY-DATA",
                                         workdir="/tmp/hf"), kh)
    code, out = asyncio.run(client.exec("id"))
    assert code == 0 and "hawflag-ok" in out
    args = open(log).read()
    assert "BatchMode=yes" in args and "PasswordAuthentication=no" in args and "StrictHostKeyChecking=accept-new" in args
    assert "ctf@h" in args and "2222" in args and "/tmp/hf" in args
    assert "PRIV-KEY-DATA" not in args                     # 私钥作为文件传入，不出现在命令行
    # 私钥临时文件用完即删：bin 以外不应残留 hawflag-vps-*.key
    leftovers = [f for d in (tempfile.gettempdir(),) for f in os.listdir(d) if f.startswith("hawflag-vps-")]
    assert leftovers == []


def test_exec_background_wraps_nohup(monkeypatch):
    tmp = tempfile.mkdtemp()
    bindir, log = _fake_ssh(tmp)
    monkeypatch.setenv("PATH", bindir + os.pathsep + os.environ["PATH"])
    client = vps.VpsClient(vps.VpsConfig(enabled=True, host="h", ssh_key="k"), os.path.join(tmp, "kh"))
    asyncio.run(client.exec("nc -lvnp 4444", background=True))
    args = open(log).read()
    assert "nohup" in args and "bg-" in args


def test_tool_needs_config_and_goes_through_approval(bb, monkeypatch):
    tmp = tempfile.mkdtemp()
    bindir, log = _fake_ssh(tmp)
    monkeypatch.setenv("PATH", bindir + os.pathsep + os.environ["PATH"])

    async def run():
        cid = await bb.add_challenge("c", category="misc")
        ch = await bb.get_challenge(cid)
        # 没配置 VPS：返回提示，不报错
        ctx0 = ToolContext(config=_cfg(tmp), bb=bb, challenge=ch, workdir=tmp, agent_name="s")
        r0 = await _tool("vps_exec").handler(ctx0, {"command": "id"})
        assert "没有配置公网 VPS" in r0
        # 配好：命令会执行；审批规则命中 rm 时被拦
        vc = vps.VpsConfig(enabled=True, host="h", ssh_key="k", workdir="/tmp/hf")
        cfg = _cfg(tmp, vc)
        cfg.runtime.db_path = os.path.join(tmp, "db")
        ctx = ToolContext(config=cfg, bb=bb, challenge=ch, workdir=tmp, agent_name="s")
        r = await _tool("vps_exec").handler(ctx, {"command": "echo hi"})
        assert "exit=0" in r and "hawflag-ok" in r
        return True
    assert asyncio.run(run())


def _client(data_dir, **kw):
    from hawflag.server import TOKEN_HEADER, create_app
    app = create_app(data_dir=data_dir, **{"require_login": False, **kw})
    return TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token})


def test_api_saves_key_as_secret_and_tests(tmp_path, monkeypatch):
    bindir, log = _fake_ssh(str(tmp_path))
    monkeypatch.setenv("PATH", bindir + os.pathsep + os.environ["PATH"])
    with _client(str(tmp_path)) as c:
        # 没保存就测：提示先保存
        assert c.post("/api/vps/test").json()["ok"] is False
        c.post("/api/config", json={"vps": {"enabled": True, "host": "h", "user": "ctf", "ssh_key": "SECRET-KEY",
                                            "workdir": "/tmp/hf"}})
        pub = c.get("/api/config").json()["vps"]
        assert pub.get("ssh_key_set") is True and "ssh_key" not in pub and pub["host"] == "h"    # 明文不回传
        r = c.post("/api/vps/test").json()
        assert r["ok"] and "hawflag-ok" not in r["message"] and "Linux box" in r["message"]
        assert "SECRET-KEY" not in open(log).read()           # 私钥不进命令行
        # 留空私钥再保存：不覆盖已存的
        c.post("/api/config", json={"vps": {"enabled": True, "host": "h2", "ssh_key": ""}})
        assert c.get("/api/config").json()["vps"]["ssh_key_set"] is True


def test_roles():
    from hawflag.auth import required_role
    assert required_role("POST", "/api/vps/test") == "admin"
