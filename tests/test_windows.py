"""Windows 专项：命令的整个进程树（包括 shell 已经退出后留下的后台进程）都能被跟踪和结束；
PowerShell / cmd.exe 的引号与调用语法。非 Windows 跳过。"""
import asyncio
import os
import shutil
import subprocess
import sys
import time

import pytest

from ctfswarm import sysenv
from tests.test_round4 import _ctx

win_only = pytest.mark.skipif(not sysenv.IS_WINDOWS, reason="只在 Windows 上测")

# 孙进程：脱离控制台、不继承我们的管道，模拟 start / Start-Process 留下的后台程序
_DETACHED = ("import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)  # {m}'], "
             "creationflags=8, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)")


def _count(marker: str) -> int:
    """命令行里带 marker 的进程数。查询命令里把 marker 拆开拼，免得把查询进程自己也算进去。"""
    half = len(marker) // 2
    ps = (f"$m = '{marker[:half]}' + '{marker[half:]}'; "
          "(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like ('*' + $m + '*') } | Measure-Object).Count")
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                         capture_output=True, text=True, timeout=90).stdout.strip()
    return int(out or 0)


def _wait_for(marker: str, ok, timeout: float = 15.0) -> int:
    """等到带 marker 的进程数满足 ok(n)，返回最后一次的数量。
    venv 里的 python.exe 是个启动器，会再起一个真正的解释器，所以"在跑"时数到的是 1 或 2 个。"""
    end = time.time() + timeout
    n = _count(marker)
    while not ok(n) and time.time() < end:
        time.sleep(0.5)
        n = _count(marker)
    return n


def _running(n):
    return n >= 1


def _gone(n):
    return n == 0


def _py_cmd(shell, code: str) -> str:
    exe = sys.executable
    if shell.kind == "powershell":
        return f"& '{exe}' -c \"{code}\""
    if shell.kind == "cmd":
        return f'"{exe}" -c "{code}"'
    return f"'{exe.replace(chr(92), '/')}' -c \"{code}\""


@win_only
async def test_job_tracks_and_kills_processes_left_by_an_exited_parent():
    marker = f"csjobA{os.getpid()}"
    # sys.executable 在 venv 里是启动器：一起来就派生真正的解释器，正好验证"先挂起、放进 Job 再运行"
    proc = await sysenv.spawn([sys.executable, "-c", _DETACHED.format(m=marker)], stdout=asyncio.subprocess.DEVNULL)
    assert sysenv._job(proc)
    await proc.wait()                                    # 父进程（相当于 shell）已经退出
    assert _wait_for(marker, _running) >= 1              # 后台进程还在跑
    assert sysenv.group_alive(proc)                      # 以前这里会误判为"已结束"，后台进程就再也没人管
    await sysenv.kill_tree(proc)
    assert _wait_for(marker, _gone) == 0


@win_only
async def test_run_shell_cleanup_ends_detached_background_programs(bb):
    from ctfswarm.tools.core import _run_shell, cleanup_processes
    ctx = await _ctx(bb)
    marker = f"csjobB{os.getpid()}"
    out = await _run_shell(ctx, {"command": _py_cmd(sysenv.detect_shell("auto"), _DETACHED.format(m=marker))})
    assert out.startswith("[exit=0]"), out
    assert _wait_for(marker, _running) >= 1
    assert len(ctx.procs) == 1                           # 命令结束了，但后台程序还在，继续跟踪
    await cleanup_processes(ctx)                         # 一次解题会话结束
    assert _wait_for(marker, _gone) == 0
    assert ctx.procs == []


@win_only
async def test_timeout_kills_the_whole_tree(bb):
    from ctfswarm.tools.core import _run_shell
    ctx = await _ctx(bb)
    marker = f"csjobC{os.getpid()}"
    code = ("import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', "
            f"'import time; time.sleep(120)  # {marker}']); time.sleep(120)")
    out = await _run_shell(ctx, {"command": _py_cmd(sysenv.detect_shell("auto"), code), "timeout": 4})
    assert out.startswith("[timeout]"), out
    assert _wait_for(marker, _gone) == 0


@win_only
def test_detect_shell_and_env_text():
    sh = sysenv.detect_shell("auto")
    assert sh.kind in ("bash", "powershell", "cmd") and os.path.exists(sh.exe)
    text = sysenv.describe_env(sh)
    assert "Windows" in text
    if sh.kind == "powershell" and sh.exe.lower().endswith("powershell.exe"):
        assert "5.1" in text


@win_only
@pytest.mark.skipif(not (shutil.which("powershell") or shutil.which("pwsh")), reason="没有 PowerShell")
async def test_powershell_runs_a_quoted_program_path(bb):
    """模型常按 cmd/bash 的习惯写 "C:/x/python.exe" 参数——PowerShell 里这是语法错误，现在自动补 &。"""
    from ctfswarm.tools.core import _run_shell
    ctx = await _ctx(bb)
    ctx.shell = sysenv.ShellSpec("powershell", shutil.which("powershell") or shutil.which("pwsh"))
    py = sys.executable.replace("\\", "/")
    out = await _run_shell(ctx, {"command": f'"{py}" -c "print(6*7)"'})
    assert out.startswith("[exit=0]") and "42" in out, out
    out = await _run_shell(ctx, {"command": f"'{sys.executable}' -c 'print(6*7)'; echo done"})
    assert "42" in out and "done" in out, out
    out = await _run_shell(ctx, {"command": '"a-b-c" -replace "-", "+"'})      # 普通字符串表达式不受影响
    assert "a+b+c" in out, out


@win_only
async def test_cmd_keeps_quotes_in_commands(bb):
    """cmd.exe：带引号的命令以前会被 Python 转义成 \\"，cmd 不认，整条命令被拆坏。"""
    from ctfswarm.tools.core import _run_shell
    ctx = await _ctx(bb)
    ctx.shell = sysenv.ShellSpec("cmd", os.environ.get("COMSPEC", "cmd.exe"))
    out = await _run_shell(ctx, {"command": f'"{sys.executable}" -c "print(6*7)"'})
    assert out.startswith("[exit=0]") and "42" in out, out
    out = await _run_shell(ctx, {"command": 'echo "a b" & echo done'})
    assert '"a b"' in out and "done" in out, out
