"""跨平台运行时适配：Windows / macOS / Linux。

集中处理各平台差异，其余模块只调这里的函数：
- 选 shell（POSIX：bash→sh；Windows：Git Bash→PowerShell→cmd），并把命令包成 argv；
- 子进程起在独立进程组，超时能连子孙进程一起杀（POSIX killpg / Windows Job Object，退回 taskkill /T）；
- 输出解码（UTF-8 优先，失败回退本地编码，如中文 Windows 的 GBK）；
- 给模型的运行环境描述（让它写对应语法的命令）；
- 跨平台安全文件名。
"""
from __future__ import annotations

import asyncio
import locale
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
from dataclasses import dataclass
from typing import Optional

IS_WINDOWS = os.name == "nt"
IS_MAC = sys.platform == "darwin"

SHELL_CHOICES = ("auto", "bash", "sh", "powershell", "cmd")

# 开头是加了引号的可执行文件路径："C:/x/python.exe" ... / 'C:\Program Files\Git\bin\bash.exe' ...
_PS_QUOTED_EXE = re.compile(r"""\s*(["'])[^"'\r\n]*\.(?:exe|com|bat|cmd|ps1)\1(?=\s|;|\||$)""", re.IGNORECASE)


def ps_call_fix(command: str) -> str:
    """PowerShell 把开头的 "C:/x/tool.exe" 当成字符串表达式，后面再跟参数就是语法错误（Unexpected token），
    必须写成 & "C:/x/tool.exe" 参数。模型常按 cmd/bash 的习惯写，这里自动补上调用运算符 &。
    只在开头是带引号、以可执行扩展名结尾的路径时才补，普通字符串表达式（"abc" -replace ...）不动。"""
    return "& " + command.lstrip() if _PS_QUOTED_EXE.match(command) else command


@dataclass(frozen=True)
class ShellSpec:
    kind: str          # bash / sh / powershell / cmd
    exe: str           # 可执行文件路径

    def argv(self, command: str):
        """把命令包成交给 spawn() 的启动参数：一般是 argv 列表。

        cmd.exe 例外，返回整条命令字符串：按列表传参时 Python 会把命令里的双引号转义成 \\"，
        cmd 不认这种转义，"C:\\x\\a.exe" -v 之类带引号的命令就被拆坏了；spawn() 会把字符串交给 cmd /c 原样解析。"""
        if self.kind == "powershell":
            # 强制 UTF-8 输出，否则中文 Windows 下是 GBK、且管道里中文会乱码
            prefix = "[Console]::OutputEncoding=[Text.Encoding]::UTF8;$OutputEncoding=[Text.Encoding]::UTF8;"
            return [self.exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-Command", prefix + ps_call_fix(command)]
        if self.kind == "cmd":
            return command
        return [self.exe, "-c", command]

    @property
    def label(self) -> str:
        return {"bash": "bash", "sh": "POSIX sh", "powershell": "PowerShell", "cmd": "cmd.exe"}[self.kind]


def _is_wsl_launcher(path: str) -> bool:
    """Windows 自带的 System32\\bash.exe 会进 WSL（另一套文件系统），不能当本机 shell 用。"""
    p = path.lower().replace("/", "\\")
    return "\\windows\\system32\\" in p or "\\windowsapps\\" in p


def _find_git_bash() -> Optional[str]:
    cand = shutil.which("bash")
    if cand and not _is_wsl_launcher(cand):
        return cand
    for base in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                 os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                 os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs")):
        p = os.path.join(base, "Git", "bin", "bash.exe")
        if base and os.path.isfile(p):
            return p
    return None


def detect_shell(preference: str = "auto") -> ShellSpec:
    """按偏好选 shell；偏好的不可用时回退到本平台的自动选择。"""
    pref = (preference or "auto").lower()
    if pref == "bash":
        exe = _find_git_bash() if IS_WINDOWS else shutil.which("bash")
        if exe:
            return ShellSpec("bash", exe)
    elif pref == "sh" and not IS_WINDOWS:
        return ShellSpec("sh", shutil.which("sh") or "/bin/sh")
    elif pref == "powershell":
        exe = shutil.which("pwsh") or shutil.which("powershell")
        if exe:
            return ShellSpec("powershell", exe)
    elif pref == "cmd" and IS_WINDOWS:
        return ShellSpec("cmd", os.environ.get("COMSPEC", "cmd.exe"))

    if IS_WINDOWS:
        exe = _find_git_bash()
        if exe:
            return ShellSpec("bash", exe)
        exe = shutil.which("pwsh") or shutil.which("powershell")
        if exe:
            return ShellSpec("powershell", exe)
        return ShellSpec("cmd", os.environ.get("COMSPEC", "cmd.exe"))
    exe = shutil.which("bash")
    if exe:
        return ShellSpec("bash", exe)
    return ShellSpec("sh", shutil.which("sh") or "/bin/sh")


def os_label() -> str:
    if IS_WINDOWS:
        rel = platform.release()                     # 服务器版返回 "2022Server" 这样的值
        m = re.fullmatch(r"(\d+)Server", rel or "")
        name = f"Server {m.group(1)}" if m else rel
        return f"Windows {name} ({platform.machine()})"
    if IS_MAC:
        return f"macOS {platform.mac_ver()[0] or platform.release()} ({platform.machine()})"
    return f"Linux {platform.release()} ({platform.machine()})"


def describe_env(shell: ShellSpec) -> str:
    """给 solver 的运行环境说明：OS + shell + 常见坑，避免它写错平台语法。"""
    lines = [f"运行环境：{os_label()}，run_shell 使用 {shell.label}（{shell.exe}）。"]
    if shell.kind == "powershell":
        lines.append("注意：这是 PowerShell，不是 bash——用 Get-ChildItem/Select-String/& 等 PowerShell 语法；"
                     "复杂逻辑优先写成 Python 脚本再执行。")
        if re.split(r"[\\/]", shell.exe)[-1].lower().startswith("powershell"):
            # Windows PowerShell 5.1 的老问题（7.3 起才修）：python -c "print(\"x\")" 这类命令会被拆坏
            lines.append("这是 Windows PowerShell 5.1：传给外部程序的参数里的双引号会被吞掉——"
                         "python -c 这类内联代码里只用单引号，或者先 write_file 写成脚本文件再运行；"
                         "路径带空格的程序要用 & '路径' 调用。")
    elif shell.kind == "cmd":
        lines.append("注意：这是 cmd.exe，语法能力有限；复杂逻辑优先写成 Python 脚本再执行；"
                     "命令里的路径用反斜杠 \\（cmd 会把 / 开头的部分当成开关参数）。")
    elif IS_WINDOWS:
        lines.append("注意：这是 Windows 上的 Git Bash，可用常见 Unix 命令，但部分 Linux 专属工具可能不存在。")
    elif IS_MAC:
        lines.append("注意：macOS 自带的是 BSD 版 sed/grep/base64 等，参数与 GNU 版略有不同。")
    return "\n".join(lines)


def popen_kwargs() -> dict:
    """子进程起在独立进程组/会话，超时时能整组杀掉。"""
    if IS_WINDOWS:
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


_TASKKILLS: list = []     # Windows：已发起、还没结束的 taskkill 进程

# ---- Windows：用 Job Object 管住一条命令的整个进程树 ----
# taskkill /T 只能沿父子关系找：shell 退出后，它用 start / Start-Process 留下的后台进程就找不到了。
# 进了同一个 Job 的进程（包括孙子进程）一直可查、可一次性结束；Job 句柄关闭时里面的进程也会被结束，
# 所以即使服务本身意外退出也不会留下孤儿进程。
_k32 = None
if IS_WINDOWS:
    try:
        import ctypes
        from ctypes import wintypes

        class _IoCounters(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in ("ReadOperationCount", "WriteOperationCount",
                        "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class _BasicLimit(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class _ExtendedLimit(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", _BasicLimit), ("IoInfo", _IoCounters),
                        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

        class _Accounting(ctypes.Structure):
            _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                        ("ThisPeriodTotalUserTime", ctypes.c_int64), ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                        ("TotalPageFaultCount", wintypes.DWORD), ("TotalProcesses", wintypes.DWORD),
                        ("ActiveProcesses", wintypes.DWORD), ("TotalTerminatedProcesses", wintypes.DWORD)]

        _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _k32.CreateJobObjectW.restype = wintypes.HANDLE
        _k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        _k32.SetInformationJobObject.restype = wintypes.BOOL
        _k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        _k32.AssignProcessToJobObject.restype = wintypes.BOOL
        _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        _k32.TerminateJobObject.restype = wintypes.BOOL
        _k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        _k32.QueryInformationJobObject.restype = wintypes.BOOL
        _k32.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                   wintypes.DWORD, ctypes.c_void_p]
        _k32.CloseHandle.restype = wintypes.BOOL
        _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    except Exception:  # noqa: BLE001 - 拿不到就退回 taskkill
        _k32 = None

# 挂起启动的进程放进 Job 之后用它恢复运行（psutil 的 resume() 也是用这个）；拿不到就不挂起启动
_nt_resume = None
if _k32 is not None:
    try:
        _nt_resume = ctypes.WinDLL("ntdll").NtResumeProcess
        _nt_resume.restype = ctypes.c_long
        _nt_resume.argtypes = [wintypes.HANDLE]
    except Exception:  # noqa: BLE001
        _nt_resume = None

_JOB_KILL_ON_CLOSE = 0x2000          # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
_JOB_EXTENDED_LIMIT_INFO = 9         # JobObjectExtendedLimitInformation
_JOB_BASIC_ACCOUNTING_INFO = 1       # JobObjectBasicAccountingInformation
_CREATE_SUSPENDED = 0x4


def _proc_handle(proc):
    transport = getattr(proc, "_transport", None)
    popen = transport.get_extra_info("subprocess") if transport is not None else None
    return getattr(popen, "_handle", None)


async def spawn(argv, **kwargs) -> "asyncio.subprocess.Process":
    """启动一条命令（run_shell / 会话都走这里）：独立进程组；Windows 上整个进程树放进一个新的 Job。

    argv 是列表时逐个参数传；是字符串时（只有 Windows 的 cmd.exe，见 ShellSpec.argv）交给 cmd /c 原样解析。
    Windows 上先挂起启动、放进 Job 之后再恢复运行：Git 自带的 bin\\bash.exe、venv 里的 python.exe 这类
    启动器一起来就派生真正干活的子进程，要是等它跑起来再放进 Job，赶在前面派生的进程就不受 Job 管了。
    """
    opts = {**popen_kwargs(), **kwargs}
    suspended = IS_WINDOWS and _k32 is not None and _nt_resume is not None
    if suspended:
        opts["creationflags"] = opts.get("creationflags", 0) | _CREATE_SUSPENDED
    if isinstance(argv, str):
        proc = await asyncio.create_subprocess_shell(argv, **opts)
    else:
        proc = await asyncio.create_subprocess_exec(*argv, **opts)
    if IS_WINDOWS:
        try:
            attach_job(proc)
        finally:
            # 放不进 Job 也要恢复运行（之后退回 taskkill 兜底），否则命令会一直挂着
            if suspended:
                handle = _proc_handle(proc)
                if handle is None or _nt_resume(int(handle)) != 0:
                    kill_tree_nowait(proc)
                    raise OSError("进程已创建，但无法恢复运行（NtResumeProcess 失败）")
    return proc


def attach_job(proc: "asyncio.subprocess.Process") -> bool:
    """Windows：把刚启动的命令放进一个新的 Job（之后它派生的进程都会在里面）。其它系统什么都不做。

    用 spawn() 启动的命令是先挂起、放进 Job 后才开始运行的，不会有进程漏在 Job 外面。
    """
    if _k32 is None:
        return False
    handle = _proc_handle(proc)
    if handle is None or proc.returncode is not None:
        return False
    job = _k32.CreateJobObjectW(None, None)
    if not job:
        return False
    info = _ExtendedLimit()
    info.BasicLimitInformation.LimitFlags = _JOB_KILL_ON_CLOSE
    _k32.SetInformationJobObject(job, _JOB_EXTENDED_LIMIT_INFO, ctypes.byref(info), ctypes.sizeof(info))
    if not _k32.AssignProcessToJobObject(job, int(handle)):
        _k32.CloseHandle(job)
        return False
    proc._ctfswarm_job = job
    return True


def _job(proc):
    return getattr(proc, "_ctfswarm_job", None)


def _job_active(job) -> int:
    info = _Accounting()
    ok = _k32.QueryInformationJobObject(job, _JOB_BASIC_ACCOUNTING_INFO, ctypes.byref(info), ctypes.sizeof(info), None)
    return int(info.ActiveProcesses) if ok else 0


def release_job(proc: "asyncio.subprocess.Process") -> None:
    """关闭 Job 句柄（里面还有进程的话会一并结束）。不再跟踪这个命令时调用。"""
    job = _job(proc)
    if job:
        proc._ctfswarm_job = None
        _k32.CloseHandle(job)


def kill_group(pid: int, wait: bool = True) -> None:
    """同步杀掉以 pid 为组长的整个进程组（POSIX）/ 进程树（Windows）；不存在则忽略。

    POSIX 下子进程用 start_new_session 启动，进程组号 = 组长 pid；组里还有成员时这个组号不会被系统复用，
    所以即使组长（shell）已经退出，也能用它杀掉仍在运行的后台子进程。
    """
    if IS_WINDOWS:
        try:
            cmd = ["taskkill", "/F", "/T", "/PID", str(pid)]
            if wait:
                subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            else:
                # 在事件循环里（取消路径）不能阻塞等 taskkill：只发起，留个引用，下次调用时回收
                _TASKKILLS[:] = [p for p in _TASKKILLS if p.poll() is None]
                _TASKKILLS.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        except Exception:  # noqa: BLE001
            pass
    else:
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def kill_tree_nowait(proc: "asyncio.subprocess.Process") -> None:
    """不等待地立即杀掉进程树。用在任务被取消的路径上：这里不能指望后续的 await 一定能跑到。"""
    job = _job(proc)
    if job:
        _k32.TerminateJobObject(job, 1)  # 一次结束 Job 里的所有进程（含 shell 已退出后留下的后台进程），不阻塞
    elif IS_WINDOWS:
        if proc.returncode is None:      # Windows 的 PID 会很快被复用，只对仍在运行的进程用 taskkill
            kill_group(proc.pid, wait=False)
            # 先让 taskkill 沿进程树结束子孙进程：立刻结束父进程的话 taskkill 就找不到这棵树了
            try:
                asyncio.get_running_loop().call_later(3, _kill_if_running, proc)
                return
            except RuntimeError:
                pass                     # 没有事件循环：直接结束父进程
    else:
        kill_group(proc.pid)
    if proc.returncode is None:
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass


def _kill_if_running(proc) -> None:
    if proc.returncode is None:
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass


async def kill_tree(proc: "asyncio.subprocess.Process") -> None:
    """杀掉进程及其所有子孙进程，并回收，避免僵尸/孤儿。"""
    if IS_WINDOWS and not _job(proc) and proc.returncode is None:
        try:
            await asyncio.to_thread(kill_group, proc.pid)   # 没有 Job 时退回 taskkill（阻塞调用，放线程里）
        except Exception:  # noqa: BLE001
            pass
    kill_tree_nowait(proc)
    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
    except Exception:  # noqa: BLE001
        pass
    release_job(proc)


def group_alive(proc: "asyncio.subprocess.Process") -> bool:
    """这个命令启动的进程组里是否还有进程在跑（含组长已退出、后台子进程还在的情况）。"""
    job = _job(proc)
    if job:
        return _job_active(job) > 0
    if IS_WINDOWS:
        return proc.returncode is None
    try:
        os.killpg(proc.pid, 0)
        return True
    except (ProcessLookupError, PermissionError, OSError):
        return False


def decode_output(data: bytes) -> str:
    """UTF-8 优先；不是合法 UTF-8 时回退本地编码（如 GBK），最后兜底替换非法字节。"""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    enc = locale.getpreferredencoding(False) or "utf-8"
    if enc.lower().replace("-", "") not in ("utf8",):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            pass
    return data.decode("utf-8", errors="replace")


_BAD_FS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def safe_filename(name: str, default: str = "file", max_len: int = 80) -> str:
    """生成在 Windows/macOS/Linux 都合法的文件名（去非法字符、保留名、尾部点空格）。"""
    s = _BAD_FS.sub("_", str(name or "")).strip().rstrip(". ")
    if not s:
        s = default
    if s.split(".")[0].upper() in _RESERVED:
        s = "_" + s
    return s[:max_len]


def same_or_inside(path: str, base: str) -> bool:
    """path 是否等于 base 或位于其内（大小写不敏感的平台按规范化比较）。"""
    p = os.path.normcase(os.path.realpath(path))
    b = os.path.normcase(os.path.realpath(base))
    return p == b or p.startswith(b.rstrip(os.sep) + os.sep)


def setup_console_utf8() -> None:
    """Windows 控制台默认 GBK，打印 emoji/部分中文会抛 UnicodeEncodeError；统一改成 UTF-8 + 替换。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
