"""工具库：清单、检测、安装计划、自定义工具包、给 solver 的说明、API。"""
import asyncio
import io
import os
import stat
import sys
import tarfile
import types
import zipfile

import pytest
from fastapi.testclient import TestClient

from hawflag import toolbox
from hawflag.toolbox import BY_ID, CATALOG, Toolbox, ToolboxError


@pytest.fixture(autouse=True)
def _fresh():
    toolbox.reset()
    yield
    toolbox.reset()


def _zip(path, files, modes=None):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in files.items():
            zi = zipfile.ZipInfo(name)
            zi.external_attr = ((modes or {}).get(name, 0o644) | stat.S_IFREG) << 16
            z.writestr(zi, data)
    return path


# ---------------- 清单 ----------------
def test_catalog_is_well_formed():
    ids = [t.id for t in CATALOG]
    assert len(ids) == len(set(ids)) and len(ids) >= 60
    for t in CATALOG:
        assert t.cat in toolbox.CATEGORIES and t.name and t.desc
        assert t.cmds or t.py, t.id                                     # 必须有办法检测
        assert t.apt or t.brew or t.pip or t.gem or t.manual, t.id      # 必须有办法装，或者有说明
        for pkg in (*t.apt, *t.brew, *t.pip, *t.gem, *t.cmds, t.py):
            assert pkg == "" or all(c.isalnum() or c in "._+-" for c in pkg), (t.id, pkg)   # 包名进命令行：不能有怪字符


def test_plan_by_platform():
    tb = Toolbox()
    linux = {"apt": True, "brew": False, "pip": True, "gem": False, "python": "python3"}
    mac = {"apt": False, "brew": True, "pip": True, "gem": True, "python": "python3"}
    win = {"apt": False, "brew": False, "pip": True, "gem": False, "python": "python"}
    assert tb.plan(BY_ID["nmap"], linux) == [("apt", ["nmap"])]
    assert tb.plan(BY_ID["nmap"], mac) == [("brew", ["nmap"])]
    assert tb.plan(BY_ID["nmap"], win) == []                              # Windows 上没有自动安装办法
    assert tb.plan(BY_ID["sqlmap"], win) == [("pip", ["sqlmap"])]         # 有 pip 备选的走 pip
    assert tb.plan(BY_ID["angr"], linux) == [("pip", ["angr"])]
    # gem 工具：没有 gem 时先装 ruby
    assert tb.plan(BY_ID["zsteg"], linux) == [("apt", ["ruby", "ruby-dev", "build-essential"]), ("gem", ["zsteg"])]
    assert tb.plan(BY_ID["zsteg"], mac) == [("gem", ["zsteg"])]
    assert tb.plan(BY_ID["zsteg"], win) == []
    assert tb.plan(BY_ID["sage"], linux) == [] and BY_ID["sage"].manual   # 只能手动


# ---------------- 检测 ----------------
async def test_host_inventory_and_prompt(tmp_path, monkeypatch):
    tb = Toolbox(root=str(tmp_path / "tb"))
    inv = await tb.inventory(None)
    assert inv["scope"] == "host" and set(inv["have"]) == {t.id for t in CATALOG}
    assert inv["have"]["requests"] is True or inv["have"]["requests"] is False
    # 结果有缓存：不刷新就不再检测
    monkeypatch.setattr(tb, "_probe_host", lambda: (_ for _ in ()).throw(AssertionError("不应该再检测")))
    assert (await tb.inventory(None)) is inv
    tb.inv["host"] = {"scope": "host", "at": 1, "have": {"nmap": True, "requests": True}, "error": ""}
    text = await tb.prompt_block(None)
    assert "已安装的命令：nmap" in text and "已安装的 Python 库：requests" in text
    assert "没有安装（不要直接调用）" in text and "sqlmap" in text and "现装很慢" in text


async def test_prompt_block_in_restricted_sandbox_and_failed_probe(tmp_path, monkeypatch):
    tb = Toolbox(root=str(tmp_path / "tb"))
    cfg = types.SimpleNamespace(mode="docker", image="img:1", docker="docker")
    box = types.SimpleNamespace(cfg=cfg, network="none")
    monkeypatch.setattr(tb, "_probe_image", lambda docker, image: {"gdb": True})
    text = await tb.prompt_block(box)
    assert "已安装的命令：gdb" in text and "装不了软件" in text
    assert "image:img:1" in tb.inv
    # 检测失败：不给清单，也不报错（不能影响解题）
    tb2 = Toolbox()
    monkeypatch.setattr(tb2, "_probe_host", lambda: (_ for _ in ()).throw(OSError("boom")))
    assert await tb2.prompt_block(None) == ""
    assert tb2.inv["host"]["error"]


# ---------------- 自定义工具包 ----------------
def test_custom_zip_flatten_exec_bits_and_path(tmp_path):
    tb = toolbox.activate(str(tmp_path / "tb"))
    z = _zip(str(tmp_path / "t.zip"), {"mytool-1.0/bin/run.sh": "#!/bin/sh\necho hi\n", "mytool-1.0/README": "x",
                                       "mytool-1.0/lib/a.py": "A=1"})
    meta = tb.add_custom("My Tool", "做某事", "run.sh <file>", "t.zip", z)
    assert meta["id"] == "my-tool" and meta["files"] == 3
    d = os.path.join(tb.custom_root, "my-tool")
    assert sorted(os.listdir(d)) == ["README", "bin", "lib"]                 # 去掉了唯一的顶层目录
    if os.name != "nt":
        assert os.stat(os.path.join(d, "bin", "run.sh")).st_mode & 0o111     # zip 丢了的可执行位补上了
    env = toolbox.apply_env({"PATH": "/usr/bin"})
    assert env["PATH"].split(os.pathsep)[:2] == [d, os.path.join(d, "bin")] and env["PATH"].endswith("/usr/bin")
    assert tb.sandbox_mount() == os.path.abspath(tb.custom_root)
    # 重新打开：还在；改说明；删掉
    tb2 = Toolbox(root=tb.root)
    assert [c["id"] for c in tb2.custom_list()] == ["my-tool"] and tb2.custom_list()[0]["top"] == ["README", "bin", "lib"]
    assert tb2.update_custom("my-tool", "新说明", "") and tb2.custom_list()[0]["desc"] == "新说明"
    assert tb2.remove_custom("my-tool") and not os.path.exists(d) and tb2.sandbox_mount() == ""
    assert not tb2.remove_custom("my-tool")


def test_custom_rejects_traversal_links_and_duplicates(tmp_path):
    tb = Toolbox(root=str(tmp_path / "tb"))
    z = _zip(str(tmp_path / "evil.zip"), {"../../escape.txt": "x", "/abs.txt": "x", "ok/a.txt": "fine", "top.txt": "t"})
    tb.add_custom("evil", "", "", "evil.zip", z)
    d = os.path.join(tb.custom_root, "evil")
    assert sorted(os.listdir(d)) == ["ok", "top.txt"]
    assert not os.path.exists(tmp_path / "escape.txt") and not os.path.exists(os.path.join(tb.root, "escape.txt"))
    # tar 里的链接不解
    tp = str(tmp_path / "l.tar.gz")
    with tarfile.open(tp, "w:gz") as tf:
        info = tarfile.TarInfo("pkg/real"); data = b"#!/bin/sh\n"; info.size = len(data); info.mode = 0o755
        tf.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("pkg/passwd"); link.type = tarfile.SYMTYPE; link.linkname = "/etc/passwd"
        tf.addfile(link)
        other = tarfile.TarInfo("pkg/x"); other.size = 1
        tf.addfile(other, io.BytesIO(b"1"))
    tb.add_custom("tarred", "", "", "l.tar.gz", tp)
    assert sorted(os.listdir(os.path.join(tb.custom_root, "tarred"))) == ["real", "x"]
    with pytest.raises(ToolboxError):
        tb.add_custom("evil", "", "", "evil.zip", z)            # 重名
    with pytest.raises(ToolboxError):
        tb.add_custom("nmap", "", "", "evil.zip", z)            # 和内置工具重名
    with pytest.raises(ToolboxError):
        tb.add_custom("！！！", "", "", "evil.zip", z)           # 名称清洗后是空的


def test_custom_single_file_and_prompt(tmp_path):
    tb = Toolbox(root=str(tmp_path / "tb"))
    src = tmp_path / "solver bin"
    src.write_bytes(b"\x7fELF....")
    tb.add_custom("onefile", "单个程序", "onefile -h", "solver bin", str(src))
    d = os.path.join(tb.custom_root, "onefile")
    assert os.listdir(d) == ["solver_bin"]
    tb.inv["host"] = {"scope": "host", "at": 1, "have": {}, "error": ""}
    text = asyncio.run(tb.prompt_block(None))
    assert "onefile" in text and d in text and "用法：onefile -h" in text and "已在 PATH 里" in text
    box = types.SimpleNamespace(cfg=types.SimpleNamespace(mode="docker", image="i", docker="docker"), network="full")
    tb.inv["image:i"] = {"scope": "image:i", "at": 1, "have": {}, "error": ""}
    assert "/opt/hawflag-tools/onefile" in asyncio.run(tb.prompt_block(box))


def test_extract_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(toolbox, "MAX_EXTRACT", 10)
    tb = Toolbox(root=str(tmp_path / "tb"))
    z = _zip(str(tmp_path / "big.zip"), {"a": "x" * 50})
    with pytest.raises(ToolboxError):
        tb.add_custom("big", "", "", "big.zip", z)
    assert not os.path.exists(os.path.join(tb.custom_root, "big")) and tb.custom_list() == []


# ---------------- 安装（不真的装：把执行换掉）----------------
async def test_install_job_success_failure_and_restore(tmp_path, monkeypatch):
    tb = Toolbox(root=str(tmp_path / "tb"))
    mg = {"apt": True, "brew": False, "pip": True, "gem": False, "python": sys.executable}
    monkeypatch.setattr(tb, "managers", lambda: mg)
    ran, have = [], {"nmap": False, "ffuf": False}

    async def fake_exec(job, argv, env):
        ran.append(argv)
        job.log += " ".join(argv)
        if "ffuf" in argv:
            return 100, "E: Unable to locate package"
        if "nmap" in argv:
            have["nmap"] = True
        return 0, ""
    monkeypatch.setattr(tb, "_exec", fake_exec)
    monkeypatch.setattr(tb, "_probe_host", lambda: dict(have))
    assert tb.install(["nmap", "ffuf", "sage", "nope"]) == ["nmap", "ffuf"]      # 装不了的 / 不存在的不排队
    assert tb.install(["nmap"]) == []                                            # 已在队列里
    await tb._worker
    assert ran[0] == ["apt-get", "update"] and ran[1][:3] == ["apt-get", "install", "-y"] and "nmap" in ran[1]
    assert sum(1 for a in ran if a == ["apt-get", "update"]) == 1                # update 只跑一次
    assert tb.jobs["nmap"].status == "ok" and tb.jobs["ffuf"].status == "failed" and "退出码 100" in tb.jobs["ffuf"].error
    assert Toolbox(root=tb.root).state["installed"] == ["nmap"]                  # 记下来了
    snap = await tb.snapshot(None)
    row = {t["id"]: t for t in snap["tools"]}
    assert row["nmap"]["installed"] and row["nmap"]["managed"] and row["ffuf"]["job"]["status"] == "failed"
    assert row["sage"]["installable"] is False and row["sage"]["manual"]
    # 容器重建后（工具又不在了）：启动时自动补装；关掉开关就不装
    tb2 = Toolbox(root=tb.root)
    monkeypatch.setattr(tb2, "managers", lambda: mg)
    monkeypatch.setattr(tb2, "_exec", fake_exec)
    have["nmap"] = False
    monkeypatch.setattr(tb2, "_probe_host", lambda: dict(have))
    assert await tb2.restore() == ["nmap"]
    await tb2._worker
    assert tb2.jobs["nmap"].status == "ok"
    tb3 = Toolbox(root=tb.root)
    tb3.set_auto_restore(False)
    monkeypatch.setattr(tb3, "_probe_host", lambda: {"nmap": False})
    assert await tb3.restore() == []
    tb3.forget("nmap")
    assert Toolbox(root=tb.root).state["installed"] == []


async def test_pip_retries_for_externally_managed(tmp_path, monkeypatch):
    tb = Toolbox(root=str(tmp_path / "tb"))
    monkeypatch.setattr(tb, "managers", lambda: {"apt": False, "brew": False, "pip": True, "gem": False, "python": "py"})
    calls = []

    async def fake_exec(job, argv, env):
        calls.append(argv)
        return (1, "error: externally-managed-environment") if "--user" not in argv else (0, "")
    monkeypatch.setattr(tb, "_exec", fake_exec)
    seen = []

    async def fake_remember(python, env):
        seen.append(python)
    monkeypatch.setattr(tb, "_remember_user_bin", fake_remember)
    await tb._run_step(toolbox.Job(tool="sqlmap"), "pip", ["sqlmap"])
    assert calls[1][-2:] == ["--user", "--break-system-packages"] and calls[0][:4] == ["py", "-m", "pip", "install"]
    assert seen == ["py"]                      # 记下用户目录的 bin，之后加进 PATH


async def test_user_bin_is_remembered_and_added_to_path(tmp_path):
    tb = toolbox.activate(str(tmp_path / "tb"))
    await tb._remember_user_bin(sys.executable, dict(os.environ))
    extra = Toolbox(root=tb.root).state["path_extra"]
    assert len(extra) == 1 and os.path.basename(extra[0]) in ("bin", "Scripts")
    os.makedirs(extra[0], exist_ok=True) if str(tmp_path) in extra[0] else None
    if os.path.isdir(extra[0]):
        assert extra[0] in toolbox.apply_env({"PATH": "x"})["PATH"].split(os.pathsep)


# ---------------- API ----------------
def _client(data_dir, **kw):
    from hawflag.server import TOKEN_HEADER, create_app
    app = create_app(data_dir=data_dir, **{"require_login": False, **kw})
    return app, TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token})


def test_api_list_upload_edit_delete(data_dir, tmp_path):
    app, c = _client(data_dir)
    d = c.get("/api/toolbox").json()
    assert d["scope"] == "host" and len(d["tools"]) == len(CATALOG) and d["custom"] == [] and d["auto_restore"] is True
    assert {"id", "name", "cat", "desc", "installed", "installable", "how", "manual", "basic", "job"} <= set(d["tools"][0])
    z = _zip(str(tmp_path / "t.zip"), {"run.sh": "#!/bin/sh\n"})
    with open(z, "rb") as f:
        r = c.post("/api/toolbox/custom", data={"name": "mine", "desc": "d", "usage": "run.sh"}, files={"file": ("t.zip", f)})
    assert r.status_code == 200 and r.json()["tool"]["id"] == "mine"
    assert not [n for n in os.listdir(os.path.join(data_dir, "toolbox")) if n.startswith(".upload-")]   # 临时文件清掉了
    assert c.get("/api/toolbox").json()["custom"][0]["top"] == ["run.sh"]
    with open(z, "rb") as f:
        assert c.post("/api/toolbox/custom", data={"name": "mine"}, files={"file": ("t.zip", f)}).status_code == 400
    assert c.post("/api/toolbox/custom/mine", json={"desc": "新", "usage": ""}).json()["ok"]
    assert c.get("/api/toolbox").json()["custom"][0]["desc"] == "新"
    assert c.post("/api/toolbox/custom/none", json={}).status_code == 404
    assert c.delete("/api/toolbox/custom/mine").json()["ok"] and c.delete("/api/toolbox/custom/mine").status_code == 404
    assert c.post("/api/toolbox/settings", json={"auto_restore": False}).json()["ok"]
    assert c.get("/api/toolbox").json()["auto_restore"] is False
    assert c.post("/api/toolbox/refresh").json()["ok"]
    assert c.post("/api/toolbox/install", json={"ids": ["no-such-tool"]}).status_code == 400


def test_api_install_blocked_when_docker_sandbox_and_roles(data_dir, monkeypatch):
    from hawflag import auth
    assert auth.required_role("POST", "/api/toolbox/install") == "admin"
    assert auth.required_role("POST", "/api/toolbox/custom") == "admin"
    assert auth.required_role("DELETE", "/api/toolbox/custom/x") == "admin"
    assert auth.required_role("GET", "/api/toolbox") == "viewer"
    app, c = _client(data_dir)
    tb = toolbox.get()
    monkeypatch.setattr(tb, "_probe_image", lambda docker, image: {"gdb": True})
    assert c.post("/api/config", json={"sandbox": {"mode": "docker", "image": "img:9"}}).status_code == 200
    d = c.get("/api/toolbox").json()
    assert d["scope"] == "image:img:9" and not any(t["installable"] for t in d["tools"])
    assert next(t for t in d["tools"] if t["id"] == "gdb")["installed"]
    r = c.post("/api/toolbox/install", json={"ids": ["nmap"]})
    assert r.status_code == 400 and "沙箱" in r.json()["error"]


async def test_solver_prompt_and_sandbox_mount_use_toolbox(tmp_path):
    from hawflag.sandbox import DockerSandbox
    tb = toolbox.activate(str(tmp_path / "tb"))
    z = _zip(str(tmp_path / "t.zip"), {"x.sh": "#!/bin/sh\n"})
    tb.add_custom("mine", "", "", "t.zip", z)
    box = DockerSandbox(types.SimpleNamespace(image="i", network="none", docker="docker", user=""), "n", str(tmp_path))
    seen = {}

    async def fake_run(args, timeout=0):
        seen["args"] = args
        return 0, ""
    import hawflag.sandbox as sb
    orig, sb._run = sb._run, fake_run
    try:
        await box.start()
    finally:
        sb._run = orig
    i = seen["args"].index(f"{os.path.abspath(tb.custom_root)}:/opt/hawflag-tools:ro")
    assert seen["args"][i - 1] == "-v"


def test_install_all_button_wired():
    """「一键全部安装」：页面有按钮，点了只提交能自动装、还没装的工具。"""
    web = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "hawflag", "web")
    html = open(os.path.join(web, "index.html"), encoding="utf-8").read()
    js = open(os.path.join(web, "app.js"), encoding="utf-8").read()
    assert 'id="tbAllBtn"' in html and 'onclick="installAllTools()"' in html
    body = js.split("async function installAllTools()", 1)[1].split("\n}", 1)[0]
    assert "!t.installed" in body and "t.installable" in body and "uiConfirm" in body
    assert len(toolbox.CATALOG) <= 100          # 接口一次最多收 100 个 id，全部安装不能被截断
