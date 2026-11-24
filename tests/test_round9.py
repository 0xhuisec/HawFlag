"""第九轮：上一轮留下的问题 + 这一轮审查发现的问题（逐条回归）。"""
import asyncio
import io
import os
import struct
import zipfile
from types import SimpleNamespace as NS

import pytest

from ctfswarm import attachments
from ctfswarm.guard import DEFAULT_RULES, match_rule
from ctfswarm.server import create_app


# ================= 审批规则：只拦对本机动手的 =================
@pytest.mark.parametrize("cmd", [
    "mkfs.ext4 /dev/sdb1", "fdisk /dev/sda", "wipefs -a /dev/nvme0n1", "dd if=x of=/dev/sda bs=1M", "reboot",
    "sudo shutdown -h now", "ls; reboot", "true && poweroff", "(halt)", "cat /etc/shadow", "cat ~/.ssh/id_rsa",
    "ls /home/bob/.ssh", "cat /root/.aws/credentials", "type C:\\Users\\bob\\.ssh\\id_rsa",
])
def test_host_targets_still_need_approval(cmd):
    assert match_rule(cmd, DEFAULT_RULES), cmd


@pytest.mark.parametrize("cmd", [
    "fdisk -l disk.img", "fdisk -l /dev/sda", "mkfs.ext4 disk.img", "parted image.bin print", "dd if=a of=/dev/null",
    "dd if=a of=/dev/stdout bs=1", "grep reboot syslog", "strings fw.bin | grep -i shutdown", "cat rootfs/etc/shadow",
    "cat ./squashfs-root/etc/shadow", "ls extracted/home/user/.ssh/", "john --wordlist=rockyou.txt _fw.extracted/etc/shadow",
    "cat dump/Users/bob/.aws/credentials", "echo halt",
])
def test_forensics_on_images_and_extracted_trees_is_not_held_up(cmd):
    assert match_rule(cmd, DEFAULT_RULES) is None, cmd       # 以前：这些都要等人批准（默认 10 分钟超时后被拒）


# ================= zip：条目数自己数，不信压缩包里写的那个数字 =================
def _zip_with(n: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(n):
            zf.writestr(f"f{i}.txt", "x")
    return buf.getvalue()


def test_zip_entry_count_walks_the_directory(tmp_path, monkeypatch):
    raw = _zip_with(40)
    p = tmp_path / "a.zip"
    p.write_bytes(raw)
    assert attachments.zip_entry_count(str(p)) == 40
    # 把结束记录里的两个"条目数"字段都改成 1：zipfile 照样会读出 40 条
    i = raw.rfind(b"PK\x05\x06")
    forged = raw[:i + 8] + struct.pack("<HH", 1, 1) + raw[i + 12:]
    q = tmp_path / "forged.zip"
    q.write_bytes(forged)
    assert len(zipfile.ZipFile(str(q)).namelist()) == 40
    assert attachments.zip_entry_count(str(q)) == 40                # 以前：返回 1，上限检查被绕过
    monkeypatch.setattr(attachments, "MAX_ZIP_ENTRIES", 10)
    assert attachments._zip_too_big(str(q))
    assert attachments.list_archive(str(q))[0][0].startswith("（条目超过")
    (tmp_path / "sfx.zip").write_bytes(b"MZ" + b"\x00" * 5000 + raw)    # 前面带别的数据（自解压包）
    assert attachments.zip_entry_count(str(tmp_path / "sfx.zip")) == 40
    (tmp_path / "junk.zip").write_bytes(b"not a zip at all")
    assert attachments.zip_entry_count(str(tmp_path / "junk.zip")) == -1
    huge = raw[:i + 12] + struct.pack("<I", 0x7FFFFFFF) + raw[i + 16:]   # 声称中央目录有 2GB
    (tmp_path / "huge.zip").write_bytes(huge)
    assert attachments.zip_entry_count(str(tmp_path / "huge.zip")) == 1 << 30


# ================= 分类不覆盖用户手动定的优先级 =================
async def test_triage_keeps_a_priority_the_user_set(bb):
    manual = await bb.add_challenge("manual")
    auto = await bb.add_challenge("auto")
    await bb.update_challenge(manual, priority=77, priority_manual=1)      # 批量操作"改优先级"写的就是这两列
    await bb.apply_triage(manual, "web", "easy", 30)
    await bb.apply_triage(auto, "web", "easy", 30)
    m, a = await bb.get_challenge(manual), await bb.get_challenge(auto)
    assert (m.priority, m.category, m.difficulty) == (77, "web", "easy")    # 以前：被分类结果改成 30
    assert a.priority == 30


def test_set_priority_action_marks_it_manual(data_dir):
    from fastapi.testclient import TestClient
    from ctfswarm.server import TOKEN_HEADER
    app = create_app(data_dir=data_dir, require_login=False)
    with TestClient(app, base_url="http://127.0.0.1:8899", headers={TOKEN_HEADER: app.state.api_token}) as c:
        cid = c.post("/api/challenges", json={"name": "c"}).json()["id"]
        assert c.post("/api/challenges/batch", json={"ids": [cid], "action": "set_priority", "value": 91}).json()["ok"]
        c.portal.call(app.state.bb.apply_triage, cid, "pwn", "hard", 10)
        ch = c.get(f"/api/challenges/{cid}").json()["challenge"]
        assert (ch["priority"], ch["category"]) == (91, "pwn")


# ================= 实时流：切换比赛 / 登录失效时通知页面 =================
class _Req:
    def __init__(self, body=None, headers=None, cookies=None, scope=None):
        self._body, self.headers, self.cookies, self.scope = body or {}, headers or {}, cookies or {}, scope or {}

    async def json(self):
        return self._body


async def test_stream_tells_clients_when_the_workspace_is_switched(data_dir):
    app = create_app(data_dir=data_dir, require_login=False)
    routes = {r.path: r.endpoint for r in app.routes if hasattr(r, "endpoint")}
    old_bb = app.state.bb
    await old_bb.add_event("a", "note", "old-1")
    it = (await routes["/api/events/stream"](request=_Req(), after=0)).body_iterator
    assert (await it.__anext__()).startswith("retry")
    assert "old-1" in await asyncio.wait_for(it.__anext__(), 5)
    wid = (await routes["/api/workspaces"](_Req({"name": "second", "copy_settings": False})))["id"]
    assert (await routes["/api/workspaces/switch"](_Req({"id": wid})))["ok"]
    await app.state.bb.add_event("a", "note", "new-workspace-event")          # 新比赛里的事件，编号从 1 开始
    frame = await asyncio.wait_for(it.__anext__(), 5)
    assert frame.startswith("event: workspace") and "new-workspace-event" not in frame
    with pytest.raises(StopAsyncIteration):
        await asyncio.wait_for(it.__anext__(), 5)


async def test_stream_says_auth_expired_before_closing(data_dir, monkeypatch):
    import ctfswarm.server as server_mod
    monkeypatch.setattr(server_mod, "SSE_RECHECK", 0)
    app = create_app(data_dir=data_dir)
    control = app.state.control
    uid = await control.create_first_admin("root", "correct-horse")
    tok = await control.create_session(uid)
    routes = {r.path: r.endpoint for r in app.routes if hasattr(r, "endpoint")}
    req = _Req(cookies={"ctfswarm_session": tok}, scope={"state": {"user": await control.session_user(tok)}})
    it = (await routes["/api/events/stream"](request=req, after=0)).body_iterator
    assert (await it.__anext__()).startswith("retry")
    await control.logout(tok)
    assert (await asyncio.wait_for(it.__anext__(), 5)).startswith("event: auth")
    with pytest.raises(StopAsyncIteration):
        await asyncio.wait_for(it.__anext__(), 5)


# ================= 忘记密码：命令行重置 =================
def test_reset_password_from_the_command_line(data_dir, monkeypatch, capsys):
    from ctfswarm import cli
    from ctfswarm.auth import ControlStore

    async def make():
        st = ControlStore(os.path.join(data_dir, "control.db"))
        uid = await st.create_first_admin("Root", "old-password-1")
        await st.create_user("other-admin", "other-password", "admin")
        await st.update_user(uid, disabled=True)
    asyncio.run(make())
    monkeypatch.setenv("CTFSWARM_NEW_PASSWORD", "brand-new-pass")
    cli.main(["reset-password", "root", "--data", data_dir])
    assert "已重置 Root" in capsys.readouterr().out

    async def check():
        st = ControlStore(os.path.join(data_dir, "control.db"))
        user, _ = await st.login("Root", "brand-new-pass")
        assert user.role == "admin"                                     # 停用的账号也重新启用
    asyncio.run(check())
    monkeypatch.setenv("CTFSWARM_NEW_PASSWORD", "short")
    with pytest.raises(SystemExit):
        cli.main(["reset-password", "root", "--data", data_dir])
    with pytest.raises(SystemExit):
        cli.main(["reset-password", "nobody", "--data", data_dir])
    assert "现有用户" in capsys.readouterr().err
