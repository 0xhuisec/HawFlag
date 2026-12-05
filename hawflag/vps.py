"""公网 VPS：有些题需要一个有公网地址的服务（接收回连数据、托管文件、临时搭服务）。
配一台 VPS 后，agent 可以通过 SSH 用它来完成这类需要公网出口的步骤。

- 只用密钥登录（BatchMode，不会卡在密码提示上）；私钥每次写进一个 0600 的临时文件，用完就删，不进日志、不进提示词。
- 主机指纹：第一次连接时记下（accept-new），之后变了就拒绝连接，防止被中间人冒充。
- 每条命令和本机命令一样走高风险命令审批规则。
- agent 的工具：vps_exec（执行命令，可放后台长期运行）、vps_upload（把工作目录里的文件传上去）。
"""
from __future__ import annotations

import asyncio
import os
import shlex
import tempfile
from dataclasses import dataclass
from typing import Optional

from . import sysenv

MAX_TIMEOUT = 600
OUTPUT_LIMIT = 20000
MAX_UPLOAD = 50 * 1024 * 1024


@dataclass
class VpsConfig:
    enabled: bool = False
    host: str = ""
    port: int = 22
    user: str = "root"
    ssh_key: str = ""          # 私钥内容（OpenSSH 格式）
    public_ip: str = ""        # 给 agent 用的公网地址（留空=host）
    ports: str = ""            # 可以监听的端口范围，如 "8000-8100,4444"
    workdir: str = "/tmp/hawflag"
    note: str = ""             # 给 agent 的补充说明（装了什么、域名等）

    @property
    def ready(self) -> bool:
        return bool(self.enabled and self.host and self.ssh_key)

    @property
    def address(self) -> str:
        return self.public_ip or self.host


def describe(cfg: Optional[VpsConfig]) -> str:
    """写进 agent 开场信息的一段。没配置时返回空。"""
    if cfg is None or not cfg.ready:
        return ""
    lines = [
        f"公网 VPS：有一台带公网地址的服务器可用（地址 {cfg.address}）。用 vps_exec 在上面执行命令、"
        "vps_upload 上传文件。需要题目服务器从外部连回来、或需要一个公网可达的服务时用它，"
        "比如接收带外回连的数据、托管一个文件让题目去取、临时起一个 HTTP / DNS 服务做验证。",
        f"在 VPS 上把文件放在 {cfg.workdir} 下。长期运行的监听进程（如起一个服务等它被访问）用 vps_exec 的 "
        "background=true，之后再用 vps_exec 查看它写的日志文件看有没有数据进来。",
    ]
    if cfg.ports:
        lines.append(f"可以监听的端口：{cfg.ports}（其它端口可能被防火墙挡住，外部访问不到）。")
    if cfg.note:
        lines.append(f"这台机器的备注：{cfg.note}")
    return "\n".join(lines)


def _ssh_base(cfg: VpsConfig, key_file: str, known_hosts: str) -> list:
    return [
        "ssh", "-T",
        "-o", "BatchMode=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "ConnectTimeout=15",
        "-i", key_file,
        "-p", str(cfg.port or 22),
        f"{cfg.user or 'root'}@{cfg.host}",
    ]


class VpsClient:
    """一个 VPS 连接。known_hosts 在整个解题运行期间复用，持久化在工作区里，用于指纹固定。"""

    def __init__(self, cfg: VpsConfig, known_hosts: str):
        self.cfg = cfg
        self.known_hosts = known_hosts

    def _write_key(self) -> str:
        fd, path = tempfile.mkstemp(prefix="hawflag-vps-", suffix=".key")
        with os.fdopen(fd, "w") as f:
            f.write(self.cfg.ssh_key if self.cfg.ssh_key.endswith("\n") else self.cfg.ssh_key + "\n")
        os.chmod(path, 0o600)
        return path

    async def _run(self, argv: list, stdin: bytes = b"", timeout: float = 60) -> tuple:
        try:
            proc = await sysenv.spawn(argv, stdin=asyncio.subprocess.PIPE,
                                      stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        except Exception as e:  # noqa: BLE001
            return 255, f"无法启动 ssh/scp：{e}"
        try:
            out, _ = await asyncio.wait_for(proc.communicate(stdin), timeout=timeout)
        except asyncio.TimeoutError:
            await sysenv.kill_tree(proc)
            return 255, f"[timeout] 操作超过 {int(timeout)}s"
        return proc.returncode, sysenv.decode_output(out or b"")

    async def exec(self, command: str, timeout: float = 60, background: bool = False) -> tuple:
        """在 VPS 上执行一条命令。background=True 时用 nohup 放后台、立即返回。"""
        key = self._write_key()
        try:
            wd = shlex.quote(self.cfg.workdir or "/tmp/hawflag")
            if background:
                log = f"{self.cfg.workdir or '/tmp/hawflag'}/bg-$$.log"
                remote = (f"mkdir -p {wd} && cd {wd} && nohup sh -c {shlex.quote(command)} "
                          f"> {shlex.quote(log)} 2>&1 & echo \"后台进程已启动 pid=$!，日志：{log}\"")
            else:
                remote = f"mkdir -p {wd} && cd {wd} && {command}"
            argv = _ssh_base(self.cfg, key, self.known_hosts) + [remote]
            code, out = await self._run(argv, timeout=min(timeout, MAX_TIMEOUT))
            if len(out) > OUTPUT_LIMIT:
                out = out[:OUTPUT_LIMIT] + f"\n…（输出已截断，共 {len(out)} 字符）"
            return code, out
        finally:
            _rm(key)

    async def upload(self, local_path: str, remote_name: str) -> tuple:
        key = self._write_key()
        try:
            dest = f"{self.cfg.workdir or '/tmp/hawflag'}/{remote_name}"
            # 先确保目标目录存在
            mk = _ssh_base(self.cfg, key, self.known_hosts) + [f"mkdir -p {shlex.quote(self.cfg.workdir or '/tmp/hawflag')}"]
            code, out = await self._run(mk, timeout=30)
            if code != 0:
                return code, out or "无法在 VPS 上创建目标目录"
            argv = [
                "scp", "-B",
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", f"UserKnownHostsFile={self.known_hosts}",
                "-o", "ConnectTimeout=15",
                "-i", key,
                "-P", str(self.cfg.port or 22),
                local_path,
                f"{self.cfg.user or 'root'}@{self.cfg.host}:{dest}",
            ]
            code, out = await self._run(argv, timeout=180)
            return code, (out or f"已上传到 {dest}" if code == 0 else out)
        finally:
            _rm(key)

    async def test(self) -> tuple:
        """连通性测试：返回 (ok, message)。"""
        code, out = await self.exec("echo hawflag-ok; uname -a; whoami", timeout=25)
        if code == 0 and "hawflag-ok" in out:
            info = out.replace("hawflag-ok", "").strip()
            return True, f"连接成功。{info[:200]}"
        return False, (out.strip() or f"退出码 {code}")[:400]


def _rm(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass
