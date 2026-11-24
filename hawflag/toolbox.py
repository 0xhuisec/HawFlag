"""工具库：解题用的第三方工具清单、已装 / 未装检测、一键安装、用户上传的自定义工具包。

- 清单（CATALOG）写死在代码里：安装只会执行清单里写好的包名（apt / brew / pip / gem），页面传不进任意命令。
- 检测的是"命令实际执行的地方"：没开命令沙箱 = HawFlag 所在的这台机器 / 容器；开了 Docker 沙箱 = 沙箱镜像。
- 安装装在 HawFlag 所在的机器 / 容器里。Docker 部署时容器重建后 apt / pip 装的东西会丢：
  装过的工具记在 <数据目录>/toolbox/state.json，启动时发现不在了就自动补装（可关）。
- 自定义工具包解压到 <数据目录>/toolbox/custom/<id>/，目录加进命令的 PATH；Docker 沙箱里只读挂到 /opt/hawflag-tools。
- solver / 外部 agent 的开场信息里带一段"已安装 / 未安装 / 自定义工具"，免得它去试没有的命令或现装。
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import zipfile
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("hawflag.toolbox")

IS_WINDOWS = os.name == "nt"
IS_MAC = sys.platform == "darwin"
SANDBOX_MOUNT = "/opt/hawflag-tools"
MAX_UPLOAD = 300 * 1024 * 1024           # 上传的工具包上限
MAX_EXTRACT = 2 * 1024 * 1024 * 1024     # 解压后总大小上限
MAX_ENTRIES = 50000
JOB_TIMEOUT = 45 * 60
LOG_CAP = 20000
CATEGORIES = ("general", "web", "crypto", "pwn", "reverse", "forensics")


@dataclass(frozen=True)
class Tool:
    id: str
    name: str
    cat: str
    desc: str
    cmds: tuple = ()        # 命令名（任意一个存在就算已装）
    py: str = ""            # Python 模块名（能 import 就算已装）
    apt: tuple = ()
    brew: tuple = ()
    pip: tuple = ()
    gem: tuple = ()
    basic: bool = False     # 默认镜像自带
    size: str = ""          # 大概体积（给用户看）
    manual: str = ""        # 没有自动安装办法时的说明


def _t(id, name, cat, desc, **kw) -> Tool:
    for k in ("cmds", "apt", "brew", "pip", "gem"):
        if k in kw and isinstance(kw[k], str):
            kw[k] = (kw[k],)
    return Tool(id=id, name=name, cat=cat, desc=desc, **kw)


CATALOG: tuple = (
    # ---- 通用 ----
    _t("curl", "curl", "general", "HTTP 请求", cmds="curl", apt="curl", brew="curl", basic=True),
    _t("git", "git", "general", "拉取代码 / 还原 .git 泄露", cmds="git", apt="git", brew="git", basic=True),
    _t("gcc", "gcc", "general", "编译 C 代码", cmds="gcc", apt="build-essential", basic=True),
    _t("socat", "socat", "general", "端口转发 / 连远程服务", cmds="socat", apt="socat", brew="socat", basic=True),
    _t("netcat", "nc", "general", "连远程服务", cmds=("nc", "ncat"), apt="netcat-openbsd", brew="netcat", basic=True),
    _t("jq", "jq", "general", "处理 JSON", cmds="jq", apt="jq", brew="jq", basic=True),
    _t("7z", "7z", "general", "解各种压缩包", cmds=("7z", "7zz", "7za"), apt="p7zip-full", brew="p7zip", basic=True),
    _t("java", "Java", "general", "运行 jar（ysoserial、反编译器等）", cmds="java", apt="default-jre-headless",
       brew="openjdk", size="200MB"),
    _t("node", "Node.js", "general", "运行 JS / 复现前端逻辑", cmds="node", apt="nodejs", brew="node", size="100MB"),
    _t("php", "PHP", "general", "本地复现 PHP 代码 / 反序列化", cmds="php", apt="php-cli", brew="php", size="30MB"),
    _t("ruby", "Ruby", "general", "运行 Ruby 脚本（也是 zsteg / one_gadget 的依赖）", cmds="ruby",
       apt=("ruby", "ruby-dev"), brew="ruby", size="60MB"),
    _t("requests", "requests", "general", "Python HTTP 库", py="requests", pip="requests", basic=True),
    _t("numpy", "numpy", "general", "数值计算", py="numpy", pip="numpy", basic=True),
    # ---- web ----
    _t("nmap", "nmap", "web", "端口扫描 / 服务识别", cmds="nmap", apt="nmap", brew="nmap", basic=True),
    _t("sqlmap", "sqlmap", "web", "SQL 注入自动化", cmds="sqlmap", apt="sqlmap", brew="sqlmap", pip="sqlmap", basic=True),
    _t("ffuf", "ffuf", "web", "目录 / 参数爆破", cmds="ffuf", apt="ffuf", brew="ffuf", size="10MB"),
    _t("gobuster", "gobuster", "web", "目录 / 子域名爆破", cmds="gobuster", apt="gobuster", brew="gobuster", size="10MB"),
    _t("dirsearch", "dirsearch", "web", "目录扫描（自带字典）", cmds="dirsearch", pip="dirsearch", size="20MB"),
    _t("nikto", "nikto", "web", "Web 漏洞扫描", cmds="nikto", brew="nikto",
       manual="Debian 源里没有：git clone https://github.com/sullo/nikto 后把目录打包上传成自定义工具"),
    _t("bs4", "BeautifulSoup", "web", "解析 HTML", py="bs4", pip="beautifulsoup4", basic=True),
    _t("lxml", "lxml", "web", "解析 XML / HTML", py="lxml", pip="lxml", basic=True),
    _t("pyjwt", "PyJWT", "web", "伪造 / 校验 JWT", py="jwt", pip="pyjwt", basic=True),
    _t("flask_unsign", "flask-unsign", "web", "破解 / 伪造 Flask session", cmds="flask-unsign", pip="flask-unsign"),
    # ---- crypto ----
    _t("pycryptodome", "pycryptodome", "crypto", "常用密码算法", py="Crypto", pip="pycryptodome", basic=True),
    _t("gmpy2", "gmpy2", "crypto", "大数运算", py="gmpy2", pip="gmpy2", basic=True),
    _t("sympy", "sympy", "crypto", "符号计算 / 分解", py="sympy", pip="sympy", basic=True),
    _t("z3", "z3", "crypto", "约束求解", py="z3", pip="z3-solver", basic=True),
    _t("openssl", "openssl", "crypto", "证书 / 密钥 / 加解密", cmds="openssl", apt="openssl", brew="openssl", basic=True),
    _t("john", "John the Ripper", "crypto", "口令 / 哈希破解", cmds="john", apt="john", brew="john-jumbo", basic=True),
    _t("hashcat", "hashcat", "crypto", "哈希破解（容器里一般只能用 CPU）", cmds="hashcat", apt="hashcat", brew="hashcat",
       size="80MB"),
    _t("fpylll", "fpylll", "crypto", "格基约化（LLL / BKZ）", py="fpylll", pip="fpylll", size="40MB"),
    _t("factordb", "factordb-pycli", "crypto", "查 factordb 上已知的分解（要联网）", cmds="factordb", pip="factordb-pycli"),
    _t("sage", "SageMath", "crypto", "椭圆曲线 / 格 / 多项式（很大）", cmds="sage", size="2GB+",
       manual="Debian 13 的源里没有：建议用 conda（conda install -c conda-forge sage）装好后，把 sage 所在目录加进 PATH"),
    # ---- pwn ----
    _t("pwntools", "pwntools", "pwn", "漏洞利用框架（含 checksec / cyclic）", py="pwn", pip="pwntools", basic=True),
    _t("gdb", "gdb", "pwn", "调试", cmds="gdb", apt="gdb", basic=True),
    _t("ropgadget", "ROPgadget", "pwn", "找 ROP gadget", cmds="ROPgadget", pip="ROPgadget", basic=True),
    _t("patchelf", "patchelf", "pwn", "给 ELF 换 libc / 解释器", cmds="patchelf", apt="patchelf", brew="patchelf", basic=True),
    _t("strace", "strace / ltrace", "pwn", "跟踪系统调用 / 库调用", cmds=("strace", "ltrace"), apt=("strace", "ltrace"),
       basic=True),
    _t("ropper", "ropper", "pwn", "找 gadget（支持更多架构）", cmds="ropper", pip="ropper", size="30MB"),
    _t("one_gadget", "one_gadget", "pwn", "找 libc 里一步到位的 execve gadget", cmds="one_gadget", gem="one_gadget"),
    _t("seccomp_tools", "seccomp-tools", "pwn", "查看 seccomp 沙箱规则", cmds="seccomp-tools", gem="seccomp-tools"),
    _t("gdb_multiarch", "gdb-multiarch", "pwn", "调试 ARM / MIPS 等架构", cmds="gdb-multiarch", apt="gdb-multiarch",
       size="40MB"),
    _t("qemu_user", "qemu-user", "pwn", "运行 ARM / MIPS 等架构的程序", cmds=("qemu-aarch64", "qemu-arm"),
       apt="qemu-user", brew="qemu", size="100MB"),
    # ---- reverse ----
    _t("binutils", "binutils", "reverse", "objdump / readelf / strings / nm", cmds="objdump", apt="binutils", brew="binutils",
       basic=True),
    _t("capstone", "capstone", "reverse", "反汇编库", py="capstone", pip="capstone", basic=True),
    _t("upx", "upx", "reverse", "脱 UPX 壳", cmds="upx", apt="upx-ucl", brew="upx", basic=True),
    _t("radare2", "radare2", "reverse", "反汇编 / 分析框架（r2）", cmds=("r2", "radare2"), brew="radare2", size="60MB",
       manual="Debian 13 的源里没有：git clone https://github.com/radareorg/radare2 && radare2/sys/install.sh"),
    _t("angr", "angr", "reverse", "符号执行（很大）", py="angr", pip="angr", size="1GB"),
    _t("keystone", "keystone", "reverse", "汇编库", py="keystone", pip="keystone-engine"),
    _t("unicorn", "unicorn", "reverse", "CPU 模拟", py="unicorn", pip="unicorn", basic=True),
    _t("uncompyle6", "uncompyle6", "reverse", "反编译 .pyc（Python 3.8 及以下）", cmds="uncompyle6", pip="uncompyle6"),
    _t("pyinstxtractor", "pyinstxtractor-ng", "reverse", "解包 PyInstaller 程序", cmds="pyinstxtractor-ng",
       pip="pyinstxtractor-ng"),
    _t("apktool", "apktool", "reverse", "解包 / 重打包 APK", cmds="apktool", apt="apktool", brew="apktool", size="250MB"),
    _t("wabt", "wabt", "reverse", "WebAssembly 反汇编（wasm2wat）", cmds="wasm2wat", apt="wabt", brew="wabt"),
    _t("jadx", "jadx", "reverse", "反编译 APK / dex 成 Java", cmds="jadx", brew="jadx", size="150MB",
       manual="到 https://github.com/skylot/jadx/releases 下载 zip，上传成自定义工具（需要先装 Java）"),
    _t("ghidra", "Ghidra", "reverse", "反编译（analyzeHeadless 无界面模式）", cmds=("analyzeHeadless", "ghidra"), size="1GB",
       manual="到 https://github.com/NationalSecurityAgency/ghidra/releases 下载，上传成自定义工具（需要先装 Java）"),
    # ---- 取证 / 隐写 / misc ----
    _t("binwalk", "binwalk", "forensics", "分析 / 提取文件里嵌的文件", cmds="binwalk", apt="binwalk", brew="binwalk", basic=True),
    _t("exiftool", "exiftool", "forensics", "读元数据", cmds="exiftool", apt="libimage-exiftool-perl", brew="exiftool",
       basic=True),
    _t("zbar", "zbarimg", "forensics", "识别二维码 / 条码", cmds="zbarimg", apt="zbar-tools", brew="zbar", basic=True),
    _t("file", "file / xxd", "forensics", "识别文件类型 / 十六进制查看", cmds=("file", "xxd"), apt=("file", "xxd"), basic=True),
    _t("pillow", "Pillow", "forensics", "图像处理（LSB、拼图、通道）", py="PIL", pip="pillow", basic=True),
    _t("scapy", "scapy", "forensics", "解析 / 构造网络包", py="scapy", pip="scapy", basic=True),
    _t("tshark", "tshark", "forensics", "命令行版 Wireshark，分析 pcap", cmds="tshark", apt="tshark", brew="wireshark",
       basic=True),
    _t("steghide", "steghide", "forensics", "JPEG / WAV 隐写", cmds="steghide", apt="steghide", basic=True,
       manual="Homebrew 里没有 steghide：建议用 Docker 部署，或自行编译后上传成自定义工具"),
    _t("foremost", "foremost", "forensics", "按文件头切出文件", cmds="foremost", apt="foremost", brew="foremost", basic=True),
    _t("pngcheck", "pngcheck", "forensics", "检查 PNG 结构 / CRC", cmds="pngcheck", apt="pngcheck", brew="pngcheck", basic=True),
    _t("pdftotext", "poppler-utils", "forensics", "提取 PDF 文字 / 图片", cmds="pdftotext", apt="poppler-utils", brew="poppler",
       basic=True),
    _t("zsteg", "zsteg", "forensics", "PNG / BMP 的 LSB 隐写检测", cmds="zsteg", gem="zsteg"),
    _t("outguess", "outguess", "forensics", "JPEG 隐写", cmds="outguess", apt="outguess", brew="outguess"),
    _t("volatility3", "volatility3", "forensics", "内存取证", cmds=("vol", "volatility3"), pip="volatility3", size="60MB"),
    _t("sleuthkit", "sleuthkit", "forensics", "磁盘镜像取证（fls / icat）", cmds="fls", apt="sleuthkit", brew="sleuthkit"),
    _t("qpdf", "qpdf", "forensics", "解密 / 拆解 PDF", cmds="qpdf", apt="qpdf", brew="qpdf"),
    _t("fcrackzip", "fcrackzip", "forensics", "爆破 zip 口令", cmds="fcrackzip", apt="fcrackzip", brew="fcrackzip"),
    _t("imagemagick", "ImageMagick", "forensics", "图片转换 / 拼接", cmds=("magick", "convert"), apt="imagemagick",
       brew="imagemagick", size="100MB"),
    _t("tesseract", "tesseract", "forensics", "OCR 文字识别", cmds="tesseract", apt="tesseract-ocr", brew="tesseract",
       size="60MB"),
    _t("opencv", "OpenCV", "forensics", "图像 / 视频处理", py="cv2", pip="opencv-python-headless", size="150MB"),
    _t("ffmpeg", "ffmpeg", "forensics", "音视频转换 / 抽帧", cmds="ffmpeg", apt="ffmpeg", brew="ffmpeg", size="400MB"),
    _t("sox", "sox", "forensics", "音频处理 / 频谱图", cmds="sox", apt="sox", brew="sox"),
    _t("minimodem", "minimodem", "forensics", "解调音频里的数据（FSK）", cmds="minimodem", apt="minimodem", brew="minimodem"),
)
BY_ID = {t.id: t for t in CATALOG}

_PY_PROBE = ("import sys,importlib.util as u\n"
             "for m in sys.argv[1:]:\n"
             "    try:\n"
             "        if u.find_spec(m) is not None: print('P '+m)\n"
             "    except Exception: pass\n")


def _base_env() -> dict:
    """和 run_shell 一样的环境（去掉形似密钥的变量，带上自定义工具的 PATH）。"""
    from .tools.core import _child_env      # 延迟导入：tools.core 也会用到本模块
    return _child_env()


def _find_python(path: Optional[str]) -> str:
    """solver 敲 python3 / python 时实际会用到的解释器。"""
    for name in ("python3", "python"):
        p = shutil.which(name, path=path)
        if p and not (IS_WINDOWS and "WindowsApps" in p):      # Windows 商店的占位程序不算
            return p
    return sys.executable or ""


def _slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9_-]+", "-", (name or "").strip().lower()).strip("-")
    return s[:40]


def _dir_size(path: str) -> tuple:
    total = files = 0
    for root, _dirs, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(root, n)).st_size
                files += 1
            except OSError:
                pass
    return total, files


class ToolboxError(Exception):
    pass


# ---------------- 解压（防目录穿越 / 链接 / 压缩炸弹）----------------

def _safe_member(dest: str, name: str) -> Optional[str]:
    name = (name or "").replace("\\", "/")
    if not name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    return os.path.join(dest, *parts)


def _extract_zip(src: str, dest: str) -> None:
    total = 0
    with zipfile.ZipFile(src) as z:
        infos = z.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ToolboxError("压缩包里的文件太多")
        for zi in infos:
            mode = (zi.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                continue                                  # 链接不解（可能指向包外）
            target = _safe_member(dest, zi.filename)
            if target is None:
                continue
            if zi.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            total += zi.file_size
            if total > MAX_EXTRACT:
                raise ToolboxError("解压后太大")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(zi) as fi, open(target, "wb") as fo:
                shutil.copyfileobj(fi, fo, 1 << 20)
            if mode & 0o111:
                os.chmod(target, 0o755)


def _extract_tar(src: str, dest: str) -> None:
    total = n = 0
    with tarfile.open(src) as tf:
        for m in tf:
            n += 1
            if n > MAX_ENTRIES:
                raise ToolboxError("压缩包里的文件太多")
            target = _safe_member(dest, m.name)
            if target is None:
                continue
            if m.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            if not m.isfile():
                continue                                  # 链接 / 设备文件不解
            total += m.size
            if total > MAX_EXTRACT:
                raise ToolboxError("解压后太大")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            fi = tf.extractfile(m)
            if fi is None:
                continue
            with fi, open(target, "wb") as fo:
                shutil.copyfileobj(fi, fo, 1 << 20)
            if m.mode & 0o111:
                os.chmod(target, 0o755)


def _mark_executables(root: str) -> None:
    """zip 经常丢可执行位：顶层和 bin/ 里的文件统一补上。"""
    for d in (root, os.path.join(root, "bin")):
        if not os.path.isdir(d):
            continue
        for n in os.listdir(d):
            p = os.path.join(d, n)
            if os.path.isfile(p) and not os.path.islink(p):
                try:
                    os.chmod(p, os.stat(p).st_mode | 0o755)
                except OSError:
                    pass


def unpack(src: str, filename: str, dest: str) -> None:
    """把上传的文件放进 dest：zip / tar(.gz/.bz2/.xz) 解压，其它当成单个程序原样放进去。"""
    os.makedirs(dest, exist_ok=True)
    low = (filename or "").lower()
    if zipfile.is_zipfile(src) and not low.endswith((".jar", ".apk", ".whl", ".pyz")):
        _extract_zip(src, dest)
    elif low.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")) and tarfile.is_tarfile(src):
        _extract_tar(src, dest)
    else:
        safe = re.sub(r"[^A-Za-z0-9._+-]", "_", os.path.basename((filename or "tool").replace("\\", "/"))) or "tool"
        shutil.copyfile(src, os.path.join(dest, safe))
    # 压缩包里只有一个顶层目录时去掉这一层：<id>/tool-1.2/bin → <id>/bin
    entries = os.listdir(dest)
    if len(entries) == 1 and os.path.isdir(os.path.join(dest, entries[0])):
        inner = os.path.join(dest, entries[0])
        tmp = dest + ".flat"
        os.rename(inner, tmp)
        os.rmdir(dest)
        os.rename(tmp, dest)
    _mark_executables(dest)


# ---------------- 工具库 ----------------

@dataclass
class Job:
    tool: str
    status: str = "queued"       # queued / running / ok / failed
    log: str = ""
    started: float = 0.0
    ended: float = 0.0
    error: str = ""

    def public(self) -> dict:
        return {"status": self.status, "log": self.log[-4000:], "started": self.started, "ended": self.ended,
                "error": self.error}


@dataclass
class Toolbox:
    root: str = ""                                   # <数据目录>/toolbox；空 = 只检测（命令行直接跑时）
    state: dict = field(default_factory=dict)
    inv: dict = field(default_factory=dict)          # scope -> {"at": 时间, "have": {id: bool}, "error": str}
    jobs: dict = field(default_factory=dict)         # tool id -> Job
    _queue: Optional[asyncio.Queue] = None
    _worker: Optional[asyncio.Task] = None
    _apt_updated: float = 0.0
    _detect_locks: dict = field(default_factory=dict)

    def __post_init__(self):
        self.state = {"installed": [], "auto_restore": True, "custom": {}, "path_extra": []}
        if self.root:
            os.makedirs(self.custom_root, exist_ok=True)
            try:
                with open(self._state_path, encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    self.state.update({k: d[k] for k in self.state if k in d})
            except (OSError, ValueError):
                pass
            # 目录被手动删掉的自定义工具不再列出
            self.state["custom"] = {k: v for k, v in (self.state.get("custom") or {}).items()
                                    if isinstance(v, dict) and os.path.isdir(os.path.join(self.custom_root, k))}

    # ---- 路径 / 状态 ----
    @property
    def custom_root(self) -> str:
        return os.path.join(self.root, "custom") if self.root else ""

    @property
    def _state_path(self) -> str:
        return os.path.join(self.root, "state.json")

    def _save(self) -> None:
        if not self.root:
            return
        tmp = self._state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.state, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self._state_path)

    def custom_dirs(self) -> list:
        """要加进 PATH 的目录：每个自定义工具的目录和它的 bin/。"""
        out = [d for d in (self.state.get("path_extra") or []) if isinstance(d, str) and os.path.isdir(d)]
        for cid in sorted(self.state.get("custom") or {}):
            d = os.path.join(self.custom_root, cid)
            if os.path.isdir(d):
                out.append(d)
                if os.path.isdir(os.path.join(d, "bin")):
                    out.append(os.path.join(d, "bin"))
        return out

    def sandbox_mount(self) -> str:
        """Docker 沙箱要只读挂进去的目录（没有自定义工具时返回空）。"""
        return os.path.abspath(self.custom_root) if self.root and self.state.get("custom") else ""

    # ---- 能用哪些安装方式 ----
    def managers(self) -> dict:
        path = _base_env().get("PATH")
        root = (not IS_WINDOWS) and hasattr(os, "geteuid") and os.geteuid() == 0
        apt = bool(sys.platform.startswith("linux") and root and shutil.which("apt-get", path=path))
        brew = bool((not root) and shutil.which("brew", path=path))
        py = _find_python(path)
        return {"apt": apt, "brew": brew, "pip": bool(py), "gem": bool(shutil.which("gem", path=path)), "python": py}

    def plan(self, tool: Tool, mg: Optional[dict] = None) -> list:
        """这个工具在本机怎么装：[(方式, [包名...])...]；装不了返回空列表。"""
        mg = mg or self.managers()
        steps = []
        if mg["apt"] and tool.apt:
            steps.append(("apt", list(tool.apt)))
        elif mg["brew"] and tool.brew:
            steps.append(("brew", list(tool.brew)))
        if tool.gem:
            if not mg["gem"]:
                if not mg["apt"] and not mg["brew"]:
                    return []
                steps.append(("apt", ["ruby", "ruby-dev", "build-essential"]) if mg["apt"] else ("brew", ["ruby"]))
            steps.append(("gem", list(tool.gem)))
        if not steps and tool.pip and mg["pip"]:
            steps.append(("pip", list(tool.pip)))
        return steps

    # ---- 检测 ----
    def _probe_host(self) -> dict:
        env = _base_env()
        path = env.get("PATH")
        have = {t.id: any(shutil.which(c, path=path) for c in t.cmds) for t in CATALOG if t.cmds}
        mods = [t for t in CATALOG if t.py]
        py = _find_python(path)
        found = set()
        if py and mods:
            try:
                p = subprocess.run([py, "-c", _PY_PROBE, *[t.py for t in mods]], capture_output=True, text=True,
                                   timeout=60, env=env, stdin=subprocess.DEVNULL)
                found = {ln[2:].strip() for ln in p.stdout.splitlines() if ln.startswith("P ")}
            except (OSError, subprocess.SubprocessError) as e:
                log.warning("检测 Python 库失败: %s", e)
        for t in mods:
            have[t.id] = have.get(t.id, False) or t.py in found
        return have

    def _probe_image(self, docker: str, image: str) -> dict:
        cmds = sorted({c for t in CATALOG for c in t.cmds})
        mods = sorted({t.py for t in CATALOG if t.py})
        script = ("for c in " + " ".join(cmds) + '; do command -v "$c" >/dev/null 2>&1 && echo "C $c"; done; '
                  'PY=$(command -v python3 || command -v python); '
                  'if [ -n "$PY" ]; then "$PY" -c "$0" ' + " ".join(mods) + "; fi; echo DONE")
        p = subprocess.run([docker, "run", "--rm", "--network", "none", "--entrypoint", "sh", image, "-c", script, _PY_PROBE],
                           capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        if "DONE" not in p.stdout:
            raise ToolboxError((p.stderr or p.stdout or "docker run 失败").strip()[:300])
        got_c = {ln[2:].strip() for ln in p.stdout.splitlines() if ln.startswith("C ")}
        got_p = {ln[2:].strip() for ln in p.stdout.splitlines() if ln.startswith("P ")}
        return {t.id: bool(set(t.cmds) & got_c) or (bool(t.py) and t.py in got_p) for t in CATALOG}

    async def inventory(self, sandbox_cfg=None, refresh: bool = False) -> dict:
        """当前"命令执行环境"里每个工具装没装。sandbox_cfg：Docker 沙箱的配置（没开沙箱传 None）。"""
        if sandbox_cfg is not None and getattr(sandbox_cfg, "mode", "") == "docker":
            image = getattr(sandbox_cfg, "image", "") or "hawflag:latest"
            docker = getattr(sandbox_cfg, "docker", "docker") or "docker"
            scope, probe = f"image:{image}", (lambda: self._probe_image(docker, image))
        else:
            scope, probe = "host", self._probe_host
        lock = self._detect_locks.setdefault(scope, asyncio.Lock())
        async with lock:
            cur = self.inv.get(scope)
            if cur is not None and not refresh:
                return cur
            try:
                have = await asyncio.get_running_loop().run_in_executor(None, probe)
                cur = {"scope": scope, "at": time.time(), "have": have, "error": ""}
            except Exception as e:  # noqa: BLE001 - 检测失败不能影响解题
                log.warning("工具检测失败（%s）: %s", scope, e)
                cur = {"scope": scope, "at": time.time(), "have": {}, "error": str(e)[:300]}
            self.inv[scope] = cur
            return cur

    # ---- 安装 ----
    def install(self, ids: list) -> list:
        """排队安装；返回真正排上队的 id。"""
        if not self.root:
            raise ToolboxError("当前没有数据目录，不能安装")
        mg = self.managers()
        queued = []
        for tid in ids:
            tool = BY_ID.get(tid)
            cur = self.jobs.get(tid)
            if tool is None or not self.plan(tool, mg) or (cur and cur.status in ("queued", "running")):
                continue
            self.jobs[tid] = Job(tool=tid)
            if self._queue is None:
                self._queue = asyncio.Queue()
            self._queue.put_nowait(tid)
            queued.append(tid)
        if queued and (self._worker is None or self._worker.done()):
            self._worker = asyncio.get_running_loop().create_task(self._work())
        return queued

    async def _work(self) -> None:
        while self._queue is not None and not self._queue.empty():
            tid = self._queue.get_nowait()
            job, tool = self.jobs[tid], BY_ID[tid]
            job.status, job.started = "running", time.time()
            try:
                for kind, pkgs in self.plan(tool):
                    await self._run_step(job, kind, pkgs)
                inv = await self.inventory(None, refresh=True)
                if inv["have"].get(tid):
                    job.status = "ok"
                    if tid not in self.state["installed"]:
                        self.state["installed"].append(tid)
                        self._save()
                else:
                    job.status, job.error = "failed", "安装命令执行完了，但还是检测不到这个工具"
            except asyncio.CancelledError:
                job.status, job.error = "failed", "已取消"
                raise
            except Exception as e:  # noqa: BLE001
                job.status, job.error = "failed", str(e)[:400]
            finally:
                job.ended = time.time()

    def _argv(self, kind: str, pkgs: list, mg: dict) -> list:
        if kind == "apt":
            return ["apt-get", "install", "-y", "--no-install-recommends", *pkgs]
        if kind == "brew":
            return ["brew", "install", *pkgs]
        if kind == "gem":
            return ["gem", "install", "--no-document", *pkgs]
        return [mg["python"], "-m", "pip", "install", "--disable-pip-version-check", *pkgs]

    async def _exec(self, job: Job, argv: list, env: dict) -> tuple:
        job.log = (job.log + f"\n$ {' '.join(argv)}\n")[-LOG_CAP:]
        proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                                                    stdin=asyncio.subprocess.DEVNULL, env=env)
        out = []

        async def pump():
            assert proc.stdout is not None
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                text = line.decode("utf-8", "replace")
                out.append(text)
                job.log = (job.log + text)[-LOG_CAP:]
        try:
            await asyncio.wait_for(pump(), timeout=JOB_TIMEOUT)
            rc = await proc.wait()
        except (asyncio.TimeoutError, asyncio.CancelledError):
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            raise ToolboxError("安装超时") from None
        return rc, "".join(out)

    async def _run_step(self, job: Job, kind: str, pkgs: list) -> None:
        mg = self.managers()
        env = dict(_base_env(), DEBIAN_FRONTEND="noninteractive", HOMEBREW_NO_AUTO_UPDATE="1", PIP_NO_INPUT="1")
        if kind == "apt" and time.time() - self._apt_updated > 3600:
            rc, _ = await self._exec(job, ["apt-get", "update"], env)
            if rc != 0:
                raise ToolboxError("apt-get update 失败（容器能联网吗？）")
            self._apt_updated = time.time()
        argv = self._argv(kind, pkgs, mg)
        rc, out = await self._exec(job, argv, env)
        if rc != 0 and kind == "pip" and "externally-managed-environment" in out:
            # 系统 Python 不让直接 pip install（PEP 668）：装到用户目录
            rc, out = await self._exec(job, argv + ["--user", "--break-system-packages"], env)
            if rc == 0:
                await self._remember_user_bin(mg["python"], env)
        if rc != 0:
            raise ToolboxError(f"{argv[0]} 退出码 {rc}")

    async def _remember_user_bin(self, python: str, env: dict) -> None:
        """pip --user 装的命令在"用户目录/bin"里，通常不在 PATH 上：记下来，之后命令的 PATH 里带上它。"""
        try:
            p = await asyncio.create_subprocess_exec(python, "-m", "site", "--user-base", stdout=asyncio.subprocess.PIPE,
                                                     stderr=asyncio.subprocess.DEVNULL, env=env)
            out, _ = await asyncio.wait_for(p.communicate(), timeout=30)
        except (OSError, asyncio.TimeoutError):
            return
        base = out.decode("utf-8", "replace").strip()
        d = os.path.join(base, "Scripts" if IS_WINDOWS else "bin") if base else ""
        if d and d not in self.state["path_extra"]:
            self.state["path_extra"].append(d)
            self._save()

    async def restore(self) -> list:
        """启动时：以前通过工具库装过、现在又不在了的工具（Docker 容器重建后）自动补装。"""
        if not self.root or not self.state.get("auto_restore") or not self.state.get("installed"):
            return []
        inv = await self.inventory(None)
        missing = [t for t in self.state["installed"] if t in BY_ID and not inv["have"].get(t)]
        return self.install(missing) if missing else []

    def set_auto_restore(self, on: bool) -> None:
        self.state["auto_restore"] = bool(on)
        self._save()

    def forget(self, tid: str) -> None:
        """不再自动补装这个工具（不卸载）。"""
        if tid in self.state["installed"]:
            self.state["installed"].remove(tid)
            self._save()

    # ---- 自定义工具包 ----
    def add_custom(self, name: str, desc: str, usage: str, filename: str, src_path: str) -> dict:
        if not self.root:
            raise ToolboxError("当前没有数据目录，不能上传")
        cid = _slug(name)
        if not cid:
            raise ToolboxError("名称只能用字母、数字、- 和 _")
        if cid in BY_ID or cid in self.state["custom"]:
            raise ToolboxError("已经有同名的工具了")
        dest = os.path.join(self.custom_root, cid)
        if os.path.exists(dest):
            shutil.rmtree(dest, ignore_errors=True)
        try:
            unpack(src_path, filename, dest)
        except (ToolboxError, OSError, zipfile.BadZipFile, tarfile.TarError) as e:
            shutil.rmtree(dest, ignore_errors=True)
            raise ToolboxError(f"解压失败：{e}") from None
        size, files = _dir_size(dest)
        meta = {"id": cid, "name": name.strip()[:60], "desc": (desc or "").strip()[:500], "usage": (usage or "").strip()[:500],
                "file": os.path.basename((filename or "").replace("\\", "/"))[:120], "size": size, "files": files,
                "created": time.time()}
        self.state["custom"][cid] = meta
        self._save()
        return meta

    def update_custom(self, cid: str, desc: str, usage: str) -> bool:
        meta = self.state["custom"].get(cid)
        if meta is None:
            return False
        meta["desc"], meta["usage"] = (desc or "").strip()[:500], (usage or "").strip()[:500]
        self._save()
        return True

    def remove_custom(self, cid: str) -> bool:
        if cid not in self.state["custom"]:
            return False
        self.state["custom"].pop(cid)
        self._save()
        shutil.rmtree(os.path.join(self.custom_root, cid), ignore_errors=True)
        return True

    def custom_list(self) -> list:
        out = []
        for cid, meta in sorted(self.state["custom"].items()):
            d = os.path.join(self.custom_root, cid)
            try:
                top = sorted(os.listdir(d))[:30]
            except OSError:
                top = []
            out.append({**meta, "path": d, "top": top})
        return out

    # ---- 给页面 / 给 solver ----
    async def snapshot(self, sandbox_cfg=None) -> dict:
        inv = await self.inventory(sandbox_cfg)
        mg = self.managers()
        in_image = inv["scope"].startswith("image:")
        tools = []
        for t in CATALOG:
            steps = [] if in_image else self.plan(t, mg)
            job = self.jobs.get(t.id)
            tools.append({"id": t.id, "name": t.name, "cat": t.cat, "desc": t.desc, "basic": t.basic, "size": t.size,
                          "installed": bool(inv["have"].get(t.id)), "installable": bool(steps),
                          "how": " + ".join(f"{k} {' '.join(p)}" for k, p in steps), "manual": t.manual,
                          "managed": t.id in self.state["installed"], "job": job.public() if job else None})
        return {"scope": inv["scope"], "detected_at": inv["at"], "error": inv["error"], "can_write": bool(self.root),
                "platform": "windows" if IS_WINDOWS else ("macos" if IS_MAC else "linux"),
                "managers": {k: bool(v) for k, v in mg.items() if k != "python"},
                "auto_restore": bool(self.state.get("auto_restore")), "tools": tools, "custom": self.custom_list(),
                "busy": any(j.status in ("queued", "running") for j in self.jobs.values())}

    async def prompt_block(self, sandbox=None) -> str:
        """给 solver / 外部 agent 的"工具库"说明。sandbox：这次尝试的 DockerSandbox（命令在本机执行时传 None）。"""
        try:
            inv = await asyncio.wait_for(self.inventory(getattr(sandbox, "cfg", None)), timeout=150)
        except asyncio.TimeoutError:
            return ""
        have = inv.get("have") or {}
        lines = []
        if have:
            yes_c = [t.name for t in CATALOG if have.get(t.id) and t.cmds]
            yes_p = [t.name for t in CATALOG if have.get(t.id) and not t.cmds]
            no = [t.name for t in CATALOG if not have.get(t.id)]
            lines.append("--- 工具库（已经检测过这个环境）---")
            if yes_c:
                lines.append("已安装的命令：" + "、".join(yes_c))
            if yes_p:
                lines.append("已安装的 Python 库：" + "、".join(yes_p))
            if no:
                net = getattr(sandbox, "network", "full") if sandbox is not None else "full"
                how = ("当前环境装不了软件（网络受限）" if net != "full"
                       else "现装很慢（几十秒到几分钟），只有确实绕不开、且是 pip 能装的小工具才装")
                lines.append("没有安装（不要直接调用）：" + "、".join(no) + f"。{how}；优先用已安装的工具或自己写 Python 实现。")
        custom = self.custom_list()
        if custom:
            lines.append("管理员上传的自定义工具（已在 PATH 里）：" if sandbox is None
                         else "管理员上传的自定义工具（只读，用完整路径调用）：")
            for c in custom:
                where = c["path"] if sandbox is None else f"{SANDBOX_MOUNT}/{c['id']}"
                extra = "；".join(x for x in (c.get("desc", ""), ("用法：" + c["usage"]) if c.get("usage") else "") if x)
                lines.append(f"- {c['name']}（目录 {where}）" + (f"：{extra}" if extra else ""))
        return "\n".join(lines)


# ---------------- 进程内的当前工具库 ----------------

_active: Optional[Toolbox] = None


def activate(root: str) -> Toolbox:
    """控制台启动时调用：root = <数据目录>/toolbox。"""
    global _active
    _active = Toolbox(root=root)
    return _active


def get() -> Toolbox:
    global _active
    if _active is None:
        _active = Toolbox(root="")       # 命令行直接跑：只检测，不安装 / 不上传
    return _active


def reset() -> None:
    """测试用。"""
    global _active
    _active = None


def apply_env(env: dict) -> dict:
    """把自定义工具的目录加到命令环境的 PATH 最前面。"""
    if _active is not None:
        dirs = _active.custom_dirs()
        if dirs:
            env["PATH"] = os.pathsep.join(dirs + [env.get("PATH", "")])
    return env
