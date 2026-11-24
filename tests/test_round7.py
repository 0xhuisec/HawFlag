"""第七轮：Windows 实机测试发现的问题（逐条回归，跨平台部分）。Windows 专项见 test_windows.py。"""
import asyncio
import os
import sys
import time

import pytest

from ctfswarm import attachments, sysenv
from tests.test_round4 import _ctx


# ================= 1. PowerShell：开头是带引号的程序路径时自动补调用运算符 & =================
@pytest.mark.parametrize("cmd, fixed", [
    ('"C:/x/python.exe" -u echo.py', '& "C:/x/python.exe" -u echo.py'),
    ("  'C:\\Program Files\\Git\\bin\\bash.exe' -c ls", "& 'C:\\Program Files\\Git\\bin\\bash.exe' -c ls"),
    ('"C:/x/tool.EXE"', '& "C:/x/tool.EXE"'),
    ('"C:/x/a.exe"|Out-Null', '& "C:/x/a.exe"|Out-Null'),
    ('"$env:ProgramFiles\\x\\run.ps1" -v', '& "$env:ProgramFiles\\x\\run.ps1" -v'),
])
def test_ps_call_fix_adds_the_call_operator(cmd, fixed):
    assert sysenv.ps_call_fix(cmd) == fixed
    argv = sysenv.ShellSpec("powershell", "powershell.exe").argv(cmd)
    assert argv[-1].endswith(";" + fixed)


@pytest.mark.parametrize("cmd", [
    '& "C:/x/python.exe" a.py',          # 已经写对了
    '"a-b-c" -replace "-", "+"',         # 普通字符串表达式
    '"C:/data/notes.txt"',               # 不是可执行文件
    '"C:/x/a.exe".Length',               # 字符串上的成员访问
    'python -c "print(1)"',
    "Get-ChildItem",
])
def test_ps_call_fix_leaves_other_commands_alone(cmd):
    assert sysenv.ps_call_fix(cmd) == cmd


# ================= 2. spawn：统一的启动入口（列表 / cmd 用的整条字符串） =================
async def test_spawn_runs_argv_lists_and_whole_command_strings(tmp_path):
    py = sys.executable
    proc = await sysenv.spawn([py, "-c", "print('from-list')"], stdout=asyncio.subprocess.PIPE)
    out, _ = await proc.communicate()
    assert proc.returncode == 0 and b"from-list" in out
    quoted = f'"{py}" -c "print(6*7)"'
    proc = await sysenv.spawn(quoted, cwd=str(tmp_path), stdout=asyncio.subprocess.PIPE)
    out, _ = await proc.communicate()
    assert proc.returncode == 0 and b"42" in out
    sysenv.release_job(proc)


# ================= 3. 给模型看的路径一律用 /（Git Bash 不认反斜杠路径） =================
async def test_listing_paths_use_forward_slashes(bb):
    from ctfswarm.tools.core import _list_files
    ctx = await _ctx(bb)
    os.makedirs(os.path.join(ctx.workdir, "sub", "deeper"))
    with open(os.path.join(ctx.workdir, "sub", "deeper", "x.txt"), "w") as f:
        f.write("hi")
    out = await _list_files(ctx, {})
    assert "sub/deeper/x.txt (2B)" in out, out
    paths = [it["path"] for it in attachments.describe_dir(ctx.workdir)]
    assert "sub/deeper/x.txt" in paths, paths


# ================= 4. "重置之后"按尝试 id 判断：时钟粗（Windows 上 Python 3.12 约 16ms）也分得清先后 =================
async def test_reset_separates_attempts_even_within_one_clock_tick(bb, monkeypatch):
    import ctfswarm.blackboard as bbmod
    monkeypatch.setattr(bbmod.time, "time", lambda: 1_000_000.0)        # 所有操作都落在同一刻
    cid = await bb.add_challenge("c", category="web")
    for _ in range(2):
        aid = await bb.start_attempt(cid, "a", "m", "web")
        await bb.finish_attempt(aid, "max_steps", 40, 0, 0, 0.5, False)
    await bb.save_attempt_state(aid, "{}")
    assert await bb.failed_attempts(cid) == 2 and await bb.spent_since_reset(cid) == 1.0
    assert await bb.reset_challenge(cid)
    assert await bb.failed_attempts(cid) == 0                           # 以前：同一刻的旧尝试还算在里面
    assert await bb.spent_since_reset(cid) == 0
    assert cid not in await bb.attempt_counts()
    assert await bb.take_resumable_state(cid) is None                   # 重置前的存档不再续打
    aid = await bb.start_attempt(cid, "a", "m", "web")                   # 重置之后（还是同一刻）新开的照常计入
    await bb.finish_attempt(aid, "max_steps", 40, 0, 0, 0.25, False)
    assert await bb.failed_attempts(cid) == 1 and await bb.spent_since_reset(cid) == 0.25
    assert (await bb.attempt_counts())[cid] == 1


async def test_resets_from_before_the_upgrade_still_use_the_timestamp(bb):
    cid = await bb.add_challenge("c", category="web")
    aid = await bb.start_attempt(cid, "a", "m", "web")
    await bb.finish_attempt(aid, "max_steps", 40, 0, 0, 0.0, False)

    def old_reset():                                                     # 升级前的重置：只记了时间
        bb._conn.execute("UPDATE challenges SET reset_at=?, reset_after=-1 WHERE id=?", (time.time() + 5, cid))
        bb._conn.commit()
    await asyncio.get_running_loop().run_in_executor(bb._pool, old_reset)
    assert await bb.failed_attempts(cid) == 0
    fresh = await bb.add_challenge("never reset", category="web")       # 从没重置过的题：全部计入
    aid = await bb.start_attempt(fresh, "a", "m", "web")
    await bb.finish_attempt(aid, "max_steps", 40, 0, 0, 0.0, False)
    assert await bb.failed_attempts(fresh) == 1
