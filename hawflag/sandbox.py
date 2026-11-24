"""命令沙箱（Docker）：每次解题尝试一个容器，命令都在容器里执行，和运行本框架的机器隔离。

- 工作目录挂到 /work（read_file / write_file 用的就是它），附件只读挂到 /attachments；
- 网络三种：none（断网）/ full（不限）/ target（只能连题目给的目标地址）。target 模式的防火墙规则放在
  单独的"网络容器"里（带 NET_ADMIN），解题容器共享它的网络但没有 NET_ADMIN：就算命令以 root 执行也改不了规则；
- 限制 CPU / 内存 / 进程数，no-new-privileges；本机环境变量不会带进容器；
- 每条命令在容器里起独立进程组，超时或被中断时只杀这一组；尝试结束时删除容器（顺带清掉所有后台进程）。
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import shlex
import socket
import subprocess
import uuid

from . import toolbox
from typing import Optional
from urllib.parse import urlsplit

log = logging.getLogger("hawflag.sandbox")

NETWORK_MODES = ("none", "full", "target")
LABEL = "hawflag"

# 包一层：记下进程组号（超时/中断时按组杀），有 bash 用 bash，否则 sh
# setsid -w：在新进程组里跑并等它结束、带回真实退出码（不加 -w 时 setsid 可能先 fork 后立刻以 0 退出）
_WRAPPER = (
    'f="$0"; c="$1"; '
    'if setsid -w true >/dev/null 2>&1; then '
    'exec setsid -w sh -c \'echo $$ > "$0"; if command -v bash >/dev/null 2>&1; then exec bash -c "$1"; '
    'else exec sh -c "$1"; fi\' "$f" "$c"; '
    'else echo $$ > "$f"; if command -v bash >/dev/null 2>&1; then exec bash -c "$c"; else exec sh -c "$c"; fi; fi'
)


class SandboxError(RuntimeError):
    pass


def workspace_key(db_path: str) -> str:
    return hashlib.sha1(db_path.encode("utf-8")).hexdigest()[:8]


def parse_targets(remote: str) -> list:
    """从题目的远程地址里解析 (主机, 端口)：支持 host:port / nc host port / http(s)://host[:port]/…"""
    out = []
    text = (remote or "").strip()
    for m in re.finditer(r"[a-z][a-z0-9+.-]*://[^\s\"'<>]+", text, re.I):
        # 描述里的网址后面常粘着括号、句号、中文标点；端口也可能是占位符（http://host:PORT/）。解析不了就跳过这一个，
        # 不能抛异常：这里出错会让整道题开打不了。
        raw = m.group(0).rstrip(").,;:!?]}>，。；：！？）】》、")
        try:
            u = urlsplit(raw)
            host, port = u.hostname, u.port
        except ValueError:
            continue
        if host:
            out.append((host, port or (443 if u.scheme == "https" else 80)))
    # nc / ncat / telnet 后面同一行的参数里，找第一对"主机 端口"：长选项（ncat --ssl）、大写（NC host port）都认；
    # 带值的选项（nc -w 5 host port、--proxy p:8080）里的值不会被当成主机——主机不能以 - 开头、不能是纯数字。
    for m in re.finditer(r"\b(?:nc|ncat|netcat|telnet)\b(?=((?:[ \t]+\S+){1,12}))", text, re.I):
        args = m.group(1).split()            # 先行断言不吃掉后面的文字：紧跟着的下一条 nc 命令还能单独匹配
        for host, port in zip(args, args[1:]):
            if (re.fullmatch(r"[A-Za-z0-9][\w.-]*", host) and not host.isdigit()
                    and re.fullmatch(r"\d{1,5}", port) and 0 < int(port) < 65536):
                out.append((host, int(port)))
                break
    for m in re.finditer(r"(?<![/\w.-])([a-z0-9][\w.-]*\.[a-z0-9-]+|\d{1,3}(?:\.\d{1,3}){3}|localhost):(\d{1,5})\b",
                         text, re.I):
        out.append((m.group(1), int(m.group(2))))
    seen, uniq = set(), []
    for h, p in out:
        if not (0 < int(p) < 65536):
            continue
        if (h, p) not in seen:
            seen.add((h, p))
            uniq.append((h, p))
    return uniq


def resolve_ips(targets: list) -> tuple:
    """在本机解析目标主机名 → (ipv4 列表, ipv6 列表, {主机名: ip})；只返回合法 IP，防止注入防火墙脚本。"""
    v4, v6, hosts = [], [], {}
    for host, _port in targets:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            continue
        for fam, *_rest, addr in infos:
            try:
                ip = ipaddress.ip_address(addr[0])
            except ValueError:
                continue
            (v4 if ip.version == 4 else v6).append(str(ip))
            hosts.setdefault(host, str(ip))
    return sorted(set(v4)), sorted(set(v6)), hosts


def firewall_script(v4: list, v6: list) -> str:
    """target 网络模式：只放行回环、已建立的连接和目标 IP，其余出站全部丢弃。"""
    for ip in v4 + v6:
        ipaddress.ip_address(ip)          # 只接受合法 IP
    lines = [
        "set -e",
        "iptables -F OUTPUT",
        "iptables -A OUTPUT -o lo -j ACCEPT",
        "iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null"
        " || iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
    ]
    lines += [f"iptables -A OUTPUT -d {ip} -j ACCEPT" for ip in v4]
    lines.append("iptables -P OUTPUT DROP")
    lines += ["ip6tables -F OUTPUT 2>/dev/null || true", "ip6tables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true"]
    lines += [f"ip6tables -A OUTPUT -d {ip} -j ACCEPT 2>/dev/null || true" for ip in v6]
    lines.append("ip6tables -P OUTPUT DROP 2>/dev/null || true")
    return "\n".join(lines)


async def _run(argv: list, timeout: float = 120) -> tuple:
    try:
        proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.STDOUT,
                                                    stdin=asyncio.subprocess.DEVNULL)
    except (OSError, ValueError) as e:
        return 127, str(e)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, "超时"
    return proc.returncode, (out or b"").decode("utf-8", "replace").strip()


async def docker_status(docker: str = "docker", image: str = "") -> dict:
    """检查 Docker 是否可用、镜像是否已在本地。"""
    rc, out = await _run([docker, "version", "--format", "{{.Server.Version}}"], timeout=15)
    if rc != 0:
        return {"ok": False, "error": f"Docker 不可用：{out[:300]}"}
    res = {"ok": True, "version": out.splitlines()[-1] if out else ""}
    if image:
        rc2, _ = await _run([docker, "image", "inspect", image], timeout=15)
        res["image"] = image
        res["image_present"] = rc2 == 0
    return res


async def remove_leftovers(docker: str, key: str) -> int:
    """删掉这个工作区以前残留的沙箱容器（只删带本框架标签的）。"""
    rc, out = await _run([docker, "ps", "-aq", "--filter", f"label={LABEL}.ws={key}"], timeout=30)
    ids = out.split() if rc == 0 else []
    if ids:
        await _run([docker, "rm", "-f", *ids], timeout=60)
    return len(ids)


class DockerSandbox:
    def __init__(self, cfg, name: str, workdir: str, files_dir: str = "", targets=(), ws_key: str = ""):
        self.cfg = cfg
        self.name = name
        self.workdir = workdir
        self.files_dir = files_dir
        self.targets = list(targets)
        self.ws_key = ws_key
        self.docker = getattr(cfg, "docker", "docker") or "docker"
        self.network = getattr(cfg, "network", "full")
        self.user = (getattr(cfg, "user", "") or "").strip()
        self.allowed: list = []
        self.started = False
        self.net_name = f"{name}-net"      # target 模式的网络容器（持有防火墙规则）
        self._touched = False              # 起过容器（哪怕失败）：close 时要清理

    # ---- 生命周期 ----
    async def start(self) -> None:
        image = getattr(self.cfg, "image", "") or "hawflag:latest"
        labels = ["--label", f"{LABEL}=1", "--label", f"{LABEL}.ws={self.ws_key}"]
        args = [self.docker, "run", "-d", "--name", self.name, *labels, "-w", "/work", "-v", f"{self.workdir}:/work"]
        if self.files_dir:
            args += ["-v", f"{self.files_dir}:/attachments:ro"]
        tools_dir = toolbox.get().sandbox_mount()       # 管理员上传的自定义工具包：只读挂进容器
        if tools_dir:
            args += ["-v", f"{tools_dir}:{toolbox.SANDBOX_MOUNT}:ro"]
        args += ["--cpus", str(getattr(self.cfg, "cpus", "2") or "2"),
                 "--memory", str(getattr(self.cfg, "memory", "2g") or "2g"),
                 "--pids-limit", str(int(getattr(self.cfg, "pids", 512) or 512)),
                 "--security-opt", "no-new-privileges",
                 "--cap-drop", "MKNOD"]          # 不让容器里造设备文件（工作目录是和本机共用的）
        self._touched = True
        if self.network == "none":
            args += ["--network", "none", "--hostname", "ctf"]
        elif self.network == "target":
            await self._start_firewall(image, labels)
            args += ["--network", f"container:{self.net_name}"]    # 共享网络容器的网络（含 hostname / hosts）
        else:
            args += ["--hostname", "ctf"]
        args += [image, "sleep", "infinity"]
        rc, out = await _run(args, timeout=180)
        if rc != 0:
            await self.close()
            raise SandboxError(f"启动沙箱容器失败：{out[:400]}")
        self.started = True

    async def _start_firewall(self, image: str, labels: list) -> None:
        """target 模式：先起一个只负责网络的小容器，在里面用 iptables 只放行目标地址。

        解题容器用 --network container:<它> 共享这个网络，自己不带 NET_ADMIN，
        所以就算命令以 root 执行（镜像默认用户常常是 root）也改不了防火墙。
        """
        v4, v6, hosts = await asyncio.to_thread(resolve_ips, self.targets)
        self.allowed = v4 + v6
        nargs = [self.docker, "run", "-d", "--name", self.net_name, *labels, "--hostname", "ctf",
                 "--cap-add", "NET_ADMIN", "--security-opt", "no-new-privileges",
                 "--cpus", "0.2", "--memory", "64m", "--pids-limit", "16"]
        for host, ip in hosts.items():
            if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+", host):
                nargs += ["--add-host", f"{host}:{ip}"]      # 不需要 DNS 也能按主机名连目标
        nargs += [image, "sleep", "infinity"]
        rc, out = await _run(nargs, timeout=180)
        if rc != 0:
            await self.close()
            raise SandboxError(f"启动沙箱网络容器失败：{out[:400]}")
        rc, out = await _run([self.docker, "exec", "-u", "0", self.net_name, "sh", "-c", firewall_script(v4, v6)],
                             timeout=60)
        if rc != 0:
            await self.close()
            raise SandboxError("target 网络模式需要镜像里有 iptables（用项目自带的 Dockerfile 构建的镜像即可）："
                               + out[:300])

    async def close(self) -> None:
        if self._touched or self.started:
            names = [self.name] + ([self.net_name] if self.network == "target" else [])
            await _run([self.docker, "rm", "-f", *names], timeout=60)
            self.started = False
            self._touched = False

    # ---- 执行 ----
    def _exec_base(self, interactive: bool) -> list:
        args = [self.docker, "exec"]
        if interactive:
            args.append("-i")
        if self.user:
            args += ["-u", self.user]
        return args + ["-w", "/work", "-e", "TERM=xterm", "-e", "PYTHONUNBUFFERED=1", "-e", "PYTHONIOENCODING=utf-8",
                       self.name]

    def exec_argv(self, command: str, token: str, interactive: bool = False) -> list:
        return self._exec_base(interactive) + ["sh", "-c", _WRAPPER, f"/tmp/.cs_{token}", command]

    def tcp_argv(self, host: str, port: int, tls: bool, token: str) -> list:
        """在容器里连远程服务（走容器的网络策略）：优先 socat，其次 openssl / nc。"""
        if not re.fullmatch(r"[A-Za-z0-9._:\[\]-]{1,253}", host or "") or not (0 < int(port) < 65536):
            raise SandboxError(f"非法的目标地址：{host}:{port}")
        host, port = shlex.quote(host), int(port)
        if tls:
            cmd = (f"command -v socat >/dev/null 2>&1 && exec socat - OPENSSL:{host}:{port},verify=0 "
                   f"|| exec openssl s_client -quiet -connect {host}:{port}")
        else:
            cmd = (f"command -v socat >/dev/null 2>&1 && exec socat - TCP:{host}:{port} "
                   f"|| exec nc {host} {port}")
        return self.exec_argv(cmd, token, interactive=True)

    def _kill_argv(self, token: str) -> list:
        script = (f'p=$(cat /tmp/.cs_{token} 2>/dev/null); '
                  f'if [ -n "$p" ]; then kill -9 -"$p" 2>/dev/null || kill -9 "$p" 2>/dev/null; fi; '
                  f'rm -f /tmp/.cs_{token}; true')
        return [self.docker, "exec", "-u", "0", self.name, "sh", "-c", script]

    async def kill(self, token: str) -> None:
        await _run(self._kill_argv(token), timeout=30)

    def kill_nowait(self, token: str) -> None:
        """不等待地杀掉容器里的那组进程（用在任务被取消的路径上）。"""
        try:
            subprocess.Popen(self._kill_argv(token), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL)
        except OSError:
            pass

    @staticmethod
    def new_token() -> str:
        return uuid.uuid4().hex[:12]

    def describe(self) -> str:
        net = {"none": "已断网", "full": "可以访问网络",
               "target": "只能连题目给的目标地址" + (f"（{', '.join(self.allowed)}）" if self.allowed else "（没解析到地址，相当于断网）")
               }.get(self.network, self.network)
        image = getattr(self.cfg, "image", "") or "hawflag:latest"
        return (f"运行环境：命令在 Docker 沙箱容器里执行（镜像 {image}，Linux{('，用户 ' + self.user) if self.user else ''}），"
                f"{net}。工作目录是 /work（read_file / write_file 用的就是它），附件在 /attachments（只读）。"
                "装软件请用 pip install --user 或在 /work 里放脚本；容器在这次尝试结束后会被删除，文件要放在 /work 里才会保留。")


def map_container_path(path: str, workdir: str, files_dir: str) -> Optional[tuple]:
    """把模型写的容器路径（/work/x、/attachments/y）映射成 (相对路径, 本机目录)；不是容器路径返回 None。"""
    p = (path or "").replace("\\", "/")
    for prefix, base in (("/work", workdir), ("/attachments", files_dir)):
        if base and (p == prefix or p.startswith(prefix + "/")):
            rest = p[len(prefix):].lstrip("/")
            return rest, base
    return None
