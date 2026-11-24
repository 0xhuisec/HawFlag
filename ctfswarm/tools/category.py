"""题型专用工具：按题型注册，只给对应题型的 solver 看见（registry.specs(category) 过滤）。

设计原则（和 run_shell 一致）：
- 需要「执行外部程序」的工具（ROPgadget / gdb / binwalk / objdump / exiftool 等）统一经 _run_shell，
  复用沙箱（有沙箱时在容器里跑）、工作目录限制、审批规则、超时、输出截断、Windows 兼容。
  依赖的程序不存在时返回清楚的中文提示（不崩）。
- 纯「读字节 / 纯计算」的工具（ELF 头解析、strings、识别编码、RSA 攻击、分解、cyclic、carve 签名扫描）
  直接在进程内做：不执行题目二进制，只读它的字节，安全且不依赖外部程序，跨平台稳定。
- 网络工具（http_request）默认进程内发请求；有沙箱时改走容器里的 curl，受沙箱网络策略约束。

所有工具的文件路径都经 core._resolve 限定在本题工作目录 / 附件目录内。
"""
from __future__ import annotations

import asyncio
import base64 as _b64
import binascii
import json
import os
import re
import shutil
import shlex
import struct
import time

from .registry import Tool, ToolContext
from .core import _resolve, _run_shell, _shell_for, clip_middle, scan_flags
from ..models import CATEGORIES  # noqa: F401  (保持与题型常量同源)


# ================= 通用小工具 =================

def _limit(ctx: ToolContext) -> int:
    return int(getattr(ctx.config.runtime, "shell_output_limit", 12000) or 12000)


def _clip(ctx: ToolContext, text: str) -> str:
    return clip_middle(text, _limit(ctx))


def _flag_hint(ctx: ToolContext, text: str) -> str:
    hits = scan_flags(ctx, text)
    return (f"\n[swarm] ⚑ 疑似 flag：{', '.join(hits)}（确认后 submit_flag）" if hits else "")


def _load_bytes(ctx: ToolContext, path: str, cap: int = 32 * 1024 * 1024):
    """读本题工作目录 / 附件目录里的文件字节（路径越界或不存在时返回提示）。返回 (data, err)。"""
    p = str(path or "").strip()
    if not p:
        return None, "[error] path 为空"
    full = _resolve(ctx, p)
    if not full or not os.path.isfile(full):
        return None, "[error] 文件不存在或路径越界（只能访问本题工作目录与附件目录）"
    try:
        with open(full, "rb") as f:
            return f.read(cap + 1), ""
    except OSError as e:  # noqa: BLE001
        return None, f"[error] 读取失败: {e}"


async def _run_tool(ctx: ToolContext, command: str, needs=(), timeout: int | None = None) -> str:
    """经 run_shell 的执行路径跑一条命令（沙箱 / 审批 / 超时 / 截断 / Windows 全复用）。
    needs=[(程序名, 安装提示)]：缺失时给清楚提示，不去白跑一趟。"""
    shell = _shell_for(ctx)
    posix = ctx.sandbox is not None or shell.kind in ("bash", "sh")
    if needs:
        if posix:
            guard = "".join(
                f'command -v {p} >/dev/null 2>&1 || {{ echo "[缺少工具] 当前环境没有 {p}；{hint}"; exit 127; }}\n'
                for p, hint in needs)
            command = guard + command
        else:   # PowerShell / cmd：直接在本机查，缺了就不跑
            miss = [(p, hint) for p, hint in needs if not shutil.which(p)]
            if miss:
                return "\n".join(f"[缺少工具] 当前环境没有 {p}；{hint}" for p, hint in miss)
    args: dict = {"command": command}
    if timeout:
        args["timeout"] = int(timeout)
    return await _run_shell(ctx, args)


def _q(s: str) -> str:
    """POSIX/容器 shell 用的安全引用（外部程序工具都在 bash/sh 或容器里跑）。"""
    return shlex.quote(str(s))


# ================= ELF 解析（纯 Python，不执行二进制）=================

_EM = {0x03: "x86 (i386)", 0x3E: "x86-64 (amd64)", 0x28: "ARM", 0xB7: "AArch64 (ARM64)",
       0x08: "MIPS", 0x14: "PowerPC", 0x15: "PPC64", 0x2B: "SPARCv9", 0xF3: "RISC-V", 0x16: "S390"}
_ET = {1: "REL (可重定位)", 2: "EXEC (可执行，非 PIE)", 3: "DYN (共享对象 / PIE)", 4: "CORE"}
_DANGER = ("system", "execve", "execl", "popen", "gets", "strcpy", "strcat", "sprintf", "scanf",
           "read", "memcpy", "printf", "fprintf", "snprintf", "mprotect", "__isoc99_scanf",
           "syscall", "setuid", "fgets", "puts", "malloc", "free")


class _ELF:
    """够用的 ELF 解析：类别 / 架构 / 类型 / 入口 / 解释器 / 段保护 / 动态符号。解析失败各部分独立降级。"""

    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF":
            raise ValueError("不是 ELF 文件（魔数不符）")
        self.data = data
        self.is64 = data[4] == 2
        self.le = data[5] != 2
        self.ei_class = "ELF64" if self.is64 else "ELF32"
        e = "<" if self.le else ">"
        self._e = e
        self.etype = struct.unpack_from(e + "H", data, 16)[0]
        self.machine = struct.unpack_from(e + "H", data, 18)[0]
        if self.is64:
            self.entry, self.phoff, self.shoff = struct.unpack_from(e + "QQQ", data, 24)
            self.phentsize, self.phnum = struct.unpack_from(e + "HH", data, 54)
            self.shentsize, self.shnum, self.shstrndx = struct.unpack_from(e + "HHH", data, 58)
        else:
            self.entry, self.phoff, self.shoff = struct.unpack_from(e + "III", data, 24)
            self.phentsize, self.phnum = struct.unpack_from(e + "HH", data, 42)
            self.shentsize, self.shnum, self.shstrndx = struct.unpack_from(e + "HHH", data, 46)
        self.phdrs = self._parse_ph()
        self.sections = self._parse_sh()

    def _parse_ph(self) -> list:
        out = []
        e = self._e
        for i in range(self.phnum):
            off = self.phoff + i * self.phentsize
            if off + self.phentsize > len(self.data):
                break
            if self.is64:
                p_type, p_flags = struct.unpack_from(e + "II", self.data, off)
                p_offset, p_vaddr = struct.unpack_from(e + "QQ", self.data, off + 8)
            else:
                p_type = struct.unpack_from(e + "I", self.data, off)[0]
                p_offset, p_vaddr = struct.unpack_from(e + "II", self.data, off + 4)
                p_flags = struct.unpack_from(e + "I", self.data, off + 24)[0]
            out.append({"type": p_type, "flags": p_flags, "offset": p_offset, "vaddr": p_vaddr})
        return out

    def _cstr(self, base: int, off: int) -> str:
        s = base + off
        end = self.data.find(b"\x00", s)
        if end < 0:
            end = len(self.data)
        return self.data[s:end].decode("latin-1", "replace")

    def _parse_sh(self) -> dict:
        e = self._e
        secs: dict = {}
        if not self.shoff or self.shnum == 0 or self.shstrndx >= self.shnum:
            return secs
        # 段名字符串表
        off = self.shoff + self.shstrndx * self.shentsize
        try:
            if self.is64:
                strtab_off = struct.unpack_from(e + "Q", self.data, off + 24)[0]
            else:
                strtab_off = struct.unpack_from(e + "I", self.data, off + 16)[0]
        except struct.error:
            return secs
        for i in range(self.shnum):
            o = self.shoff + i * self.shentsize
            if o + self.shentsize > len(self.data):
                break
            name_idx, s_type = struct.unpack_from(e + "II", self.data, o)
            if self.is64:
                _flags, addr, s_off, s_size = struct.unpack_from(e + "QQQQ", self.data, o + 8)
                link, info = struct.unpack_from(e + "II", self.data, o + 40)
                entsize = struct.unpack_from(e + "Q", self.data, o + 56)[0]
            else:
                _flags, addr, s_off, s_size = struct.unpack_from(e + "IIII", self.data, o + 8)
                link, info = struct.unpack_from(e + "II", self.data, o + 24)
                entsize = struct.unpack_from(e + "I", self.data, o + 36)[0]
            name = self._cstr(strtab_off, name_idx)
            secs[name] = {"type": s_type, "addr": addr, "offset": s_off, "size": s_size,
                          "link": link, "info": info, "entsize": entsize}
        return secs

    # ---- 保护机制 ----
    def nx(self) -> bool:
        gnu_stack = [p for p in self.phdrs if p["type"] == 0x6474E551]
        if not gnu_stack:
            return True   # 没有 GNU_STACK，现代工具链默认 NX 开
        return not any(p["flags"] & 0x1 for p in gnu_stack)   # 栈段不可执行 → NX 开

    def relro(self) -> str:
        has_relro = any(p["type"] == 0x6474E552 for p in self.phdrs)   # GNU_RELRO
        if not has_relro:
            return "No RELRO"
        return "Full RELRO" if self._bind_now() else "Partial RELRO"

    def _bind_now(self) -> bool:
        dyn = self.sections.get(".dynamic")
        if not dyn:
            return False
        e, off, size = self._e, dyn["offset"], dyn["size"]
        step = 16 if self.is64 else 8
        fmt = (e + "Qq") if self.is64 else (e + "Ii")
        for p in range(off, min(off + size, len(self.data) - step + 1), step):
            try:
                tag, val = struct.unpack_from(fmt, self.data, p)
            except struct.error:
                break
            if tag == 24:                       # DT_BIND_NOW
                return True
            if tag == 0x6ffffffb and val & 0x8:  # DT_FLAGS & DF_BIND_NOW
                return True
            if tag == 0:
                break
        return False

    def pie(self) -> bool:
        # ET_DYN + 有 PT_INTERP（解释器）→ 可执行 PIE；纯库也是 DYN，这里按常见情况判
        return self.etype == 3 and any(p["type"] == 3 for p in self.phdrs)

    def interp(self) -> str:
        for p in self.phdrs:
            if p["type"] == 3:                  # PT_INTERP
                return self._cstr(p["offset"], 0)
        return ""

    def dyn_symbols(self) -> list:
        return self._symbols(".dynsym", ".dynstr") or self._symbols(".symtab", ".strtab")

    def _symbols(self, symsec: str, strsec: str) -> list:
        sym, strt = self.sections.get(symsec), self.sections.get(strsec)
        if not sym or not strt:
            return []
        e = self._e
        entsize = sym["entsize"] or (24 if self.is64 else 16)
        names = []
        count = sym["size"] // entsize if entsize else 0
        for i in range(min(count, 4000)):
            o = sym["offset"] + i * entsize
            try:
                name_idx = struct.unpack_from(e + "I", self.data, o)[0]
            except struct.error:
                break
            n = self._cstr(strt["offset"], name_idx)
            if n:
                names.append(n)
        return names

    def canary(self) -> bool:
        return any("__stack_chk_fail" in s or "__stack_chk_guard" in s for s in self.dyn_symbols())

    def checksec(self) -> dict:
        return {"Arch": _EM.get(self.machine, f"0x{self.machine:x}") + ("/64" if self.is64 else "/32"),
                "RELRO": self.relro(), "Canary": "Canary found" if self.canary() else "No canary found",
                "NX": "NX enabled" if self.nx() else "NX disabled (栈可执行！)",
                "PIE": "PIE enabled" if self.pie() else ("No PIE (0x%x)" % self.entry)}


def _is_elf(ctx: ToolContext, path: str):
    data, err = _load_bytes(ctx, path)
    if err:
        return None, err
    if data[:4] != b"\x7fELF":
        return None, ("not_elf", data)
    return data, ""


# ================= pwn 工具 =================

async def _checksec(ctx: ToolContext, args: dict) -> str:
    data, err = _is_elf(ctx, args.get("path", ""))
    if err and isinstance(err, str):
        return err
    if err and isinstance(err, tuple):   # 不是 ELF，退回 checksec 命令（可能是 PE / Mach-O）
        return await _run_tool(ctx, f"checksec --file={_q(args.get('path'))} 2>&1 || checksec {_q(args.get('path'))} 2>&1",
                               needs=[("checksec", "pip install checksec.py 或 apt install checksec，也可用 elf_info")], timeout=30)
    try:
        cs = _ELF(data).checksec()
    except Exception as e:  # noqa: BLE001
        return f"[error] ELF 解析失败: {e}"
    return "保护机制（checksec）：\n" + "\n".join(f"  {k:8}: {v}" for k, v in cs.items())


async def _elf_info(ctx: ToolContext, args: dict) -> str:
    data, err = _is_elf(ctx, args.get("path", ""))
    if err and isinstance(err, str):
        return err
    if err and isinstance(err, tuple):
        return "[error] 不是 ELF 文件（PE/Mach-O 等用 run_shell 的 file / objdump 看）"
    try:
        e = _ELF(data)
    except Exception as ex:  # noqa: BLE001
        return f"[error] ELF 解析失败: {ex}"
    out = [f"类别: {e.ei_class}（{'小端' if e.le else '大端'}）",
           f"架构: {_EM.get(e.machine, hex(e.machine))}",
           f"类型: {_ET.get(e.etype, hex(e.etype))}",
           f"入口: 0x{e.entry:x}"]
    interp = e.interp()
    if interp:
        out.append(f"解释器: {interp}")
    cs = e.checksec()
    out.append("保护: " + "  ".join(f"{k}={v.split(' (')[0].split(' 0x')[0]}" for k, v in cs.items()))
    # PLT/GOT
    sects = [s for s in (".plt", ".plt.sec", ".got", ".got.plt", ".bss", ".data", ".text") if s in e.sections]
    if sects:
        out.append("关键段: " + "  ".join(f"{s}@0x{e.sections[s]['addr']:x}" for s in sects))
    syms = e.dyn_symbols()
    danger = [s for s in syms if any(s == d or s.endswith("@" + d) or s.lstrip("_") == d for d in _DANGER)]
    danger = sorted(set(danger))[:30]
    if danger:
        out.append("危险 / 关注函数: " + ", ".join(danger))
    if any(s in ("win", "backdoor", "shell", "getflag", "flag", "vuln") for s in syms):
        out.append("👀 可疑符号: " + ", ".join(s for s in syms if s in ("win", "backdoor", "shell", "getflag", "flag", "vuln")))
    return "\n".join(out)


# ---- cyclic（de Bruijn，和 pwntools 兼容）----

def _de_bruijn(alphabet: bytes, n: int):
    k = len(alphabet)
    a = [0] * (k * n)
    seq: list = []

    def db(t: int, p: int) -> None:
        if t > n:
            if n % p == 0:
                seq.extend(a[1:p + 1])
        else:
            a[t] = a[t - p]
            db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                db(t + 1, t)
    db(1, 1)
    for i in seq:
        yield alphabet[i]


_CYCLIC_ALPHABET = b"abcdefghijklmnopqrstuvwxyz"


def _cyclic_bytes(length: int, n: int = 4) -> bytes:
    out = bytearray()
    for c in _de_bruijn(_CYCLIC_ALPHABET, n):
        out.append(c)
        if len(out) >= length:
            break
    return bytes(out)


async def _cyclic(ctx: ToolContext, args: dict) -> str:
    try:
        length = int(args.get("length", 200))
    except (TypeError, ValueError):
        return "[error] length 必须是整数"
    length = max(1, min(length, 200000))
    n = int(args.get("n", 4) or 4)
    s = _cyclic_bytes(length, n).decode("latin-1")
    return (f"cyclic({length}, n={n})（de Bruijn，和 pwntools 一致；溢出后用 cyclic_find 定位偏移）：\n{s}")


async def _cyclic_find(ctx: ToolContext, args: dict) -> str:
    value = args.get("value", "")
    n = int(args.get("n", 4) or 4)
    if isinstance(value, int):
        sub = value.to_bytes((value.bit_length() + 7) // 8 or 1, "little").rstrip(b"\x00") or b"\x00"
    else:
        v = str(value).strip()
        if re.fullmatch(r"0x[0-9a-fA-F]+", v):
            iv = int(v, 16)
            sub = iv.to_bytes((iv.bit_length() + 7) // 8 or 1, "little").rstrip(b"\x00") or b"\x00"
        elif re.fullmatch(r"[0-9]+", v) and len(v) > 4:
            iv = int(v)
            sub = iv.to_bytes((iv.bit_length() + 7) // 8 or 1, "little").rstrip(b"\x00") or b"\x00"
        else:
            sub = v.encode("latin-1", "replace")
    if not sub:
        return "[error] value 为空"
    sub = sub[:n] if len(sub) >= n else sub
    full = _cyclic_bytes(26 ** n, n)
    idx = full.find(sub)
    if idx < 0:
        return f"未在 cyclic(n={n}) 序列里找到 {sub!r}（确认它来自同一 cyclic 模式、字节序正确）"
    return f"偏移 = {idx}（即覆盖返回地址 / 目标前需要 {idx} 字节填充；子串 {sub!r}）"


async def _rop_gadgets(ctx: ToolContext, args: dict) -> str:
    path = args.get("path", "")
    if not _resolve(ctx, str(path or "")):
        return "[error] 文件不存在或路径越界"
    query = str(args.get("query", "") or "").strip()
    filt = f" | grep -i -- {_q(query)}" if query else ""
    # ROPgadget 优先；没有时用 pwntools 的 ROP.dump 兜底
    cmd = (f"if command -v ROPgadget >/dev/null 2>&1; then ROPgadget --binary {_q(path)}{filt} | head -n 300; "
           f"elif python3 -c 'import ropgadget' 2>/dev/null; then python3 -m ropgadget --binary {_q(path)}{filt} | head -n 300; "
           f"else echo '[缺少工具] 没有 ROPgadget；pip install ROPgadget'; exit 127; fi")
    out = await _run_tool(ctx, cmd, timeout=120)
    return out


async def _gdb_batch(ctx: ToolContext, args: dict) -> str:
    path = str(args.get("path", "") or "")
    if path and not _resolve(ctx, path):
        return "[error] 文件不存在或路径越界"
    cmds = args.get("commands", [])
    if isinstance(cmds, str):
        cmds = [c for c in cmds.splitlines() if c.strip()]
    if not cmds:
        return "[error] commands 为空（给一组 gdb 命令，如 ['break main','run','info registers']）"
    ex = " ".join(f"-ex {_q(str(c))}" for c in cmds[:40])
    stdin = str(args.get("stdin", "") or "")
    feed = f"printf %s {_q(stdin)} | " if stdin else ""
    target = _q(path) if path else ""
    cmd = f"{feed}gdb -q -batch -nx {ex} {target} 2>&1 | head -n 400"
    return await _run_tool(ctx, cmd, needs=[("gdb", "apt install gdb（Windows 装 WinGDB / 用 pwndbg 镜像）")],
                           timeout=int(args.get("timeout", 90) or 90))


# ================= reverse 工具 =================

async def _disasm(ctx: ToolContext, args: dict) -> str:
    path = args.get("path", "")
    target = str(args.get("symbol_or_addr", "") or "").strip()
    count = max(1, min(int(args.get("count", 60) or 60), 400))
    data, err = _is_elf(ctx, path)
    if isinstance(err, str) and err:
        return err
    # 先用 capstone（进程内，不执行二进制）；拿不到再退回 objdump
    cap = _disasm_capstone(data if not (isinstance(err, tuple)) else err[1], target, count)
    if cap is not None:
        return cap
    where = ""
    if re.fullmatch(r"(0x)?[0-9a-fA-F]+", target):
        addr = target if target.startswith("0x") else "0x" + target
        where = f"--start-address={addr} --stop-address=$(( {addr} + {count * 8} ))"
        cmd = f"objdump -d -M intel {where} {_q(path)} 2>&1 | head -n {count + 10}"
    elif target:
        # 按符号：反汇编全程序再截取该符号附近
        cmd = (f"objdump -d -M intel {_q(path)} 2>&1 | awk '/<{re.escape(target)}>:/{{f=1}} f' | head -n {count + 2}")
    else:
        cmd = f"objdump -d -M intel {_q(path)} 2>&1 | head -n {count + 10}"
    return await _run_tool(ctx, cmd, needs=[("objdump", "apt install binutils；或 pip install capstone 用进程内反汇编")],
                           timeout=60)


def _disasm_capstone(data: bytes, target: str, count: int):
    """capstone 可用则在进程内反汇编（只读字节，不执行）。拿不到返回 None。"""
    try:
        import capstone  # type: ignore
    except ImportError:
        return None
    try:
        elf = _ELF(data)
    except Exception:  # noqa: BLE001
        return None
    arch_map = {0x3E: (capstone.CS_ARCH_X86, capstone.CS_MODE_64), 0x03: (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
                0xB7: (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM), 0x28: (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)}
    if elf.machine not in arch_map:
        return None
    arch, mode = arch_map[elf.machine]
    # 定位起始地址：符号 or 地址；默认入口
    addr = elf.entry
    if target:
        if re.fullmatch(r"(0x)?[0-9a-fA-F]+", target):
            addr = int(target, 16)
        else:
            found = _sym_addr(elf, target)
            if found is None:
                return None
            addr = found
    # 地址 → 文件偏移（用包含它的段 / .text）
    off = _vaddr_to_off(elf, addr)
    if off is None:
        return None
    md = capstone.Cs(arch, mode)
    code = data[off:off + count * 16]
    lines = [f"反汇编 @ 0x{addr:x}（capstone，进程内，只读）："]
    for i, ins in enumerate(md.disasm(code, addr)):
        if i >= count:
            break
        lines.append(f"  0x{ins.address:x}:\t{ins.mnemonic}\t{ins.op_str}")
    return "\n".join(lines) if len(lines) > 1 else None


def _sym_addr(elf: "_ELF", name: str):
    for symsec, strsec in ((".symtab", ".strtab"), (".dynsym", ".dynstr")):
        sym, strt = elf.sections.get(symsec), elf.sections.get(strsec)
        if not sym or not strt:
            continue
        e = elf._e
        entsize = sym["entsize"] or (24 if elf.is64 else 16)
        for i in range(sym["size"] // entsize if entsize else 0):
            o = sym["offset"] + i * entsize
            try:
                name_idx = struct.unpack_from(e + "I", elf.data, o)[0]
                if elf.is64:
                    value = struct.unpack_from(e + "Q", elf.data, o + 8)[0]
                else:
                    value = struct.unpack_from(e + "I", elf.data, o + 4)[0]
            except struct.error:
                break
            if elf._cstr(strt["offset"], name_idx) == name and value:
                return value
    return None


def _vaddr_to_off(elf: "_ELF", vaddr: int):
    for p in elf.phdrs:
        if p["type"] == 1 and p["vaddr"] <= vaddr:   # PT_LOAD
            # 用 .text 段做兜底映射
            pass
    text = elf.sections.get(".text")
    if text and text["addr"] <= vaddr < text["addr"] + text["size"]:
        return text["offset"] + (vaddr - text["addr"])
    for p in elf.phdrs:
        if p["type"] == 1 and p["vaddr"] <= vaddr:
            cand = p["offset"] + (vaddr - p["vaddr"])
            if 0 <= cand < len(elf.data):
                return cand
    return None


async def _strings_grep(ctx: ToolContext, args: dict) -> str:
    data, err = _load_bytes(ctx, args.get("path", ""))
    if err:
        return err
    pattern = str(args.get("pattern", "") or "")
    try:
        min_len = max(1, min(int(args.get("min_len", 4) or 4), 100))
    except (TypeError, ValueError):
        min_len = 4
    try:
        rx = re.compile(pattern) if pattern else None
    except re.error as e:
        return f"[error] pattern 不是合法正则: {e}"
    runs = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    out, n = [], 0
    for r in runs:
        s = r.decode("latin-1")
        if rx is None or rx.search(s):
            out.append(s)
            n += 1
            if n >= 2000:
                break
    body = "\n".join(out) or "(没有匹配的可打印字符串)"
    return _clip(ctx, f"strings（min_len={min_len}{'，匹配 ' + pattern if pattern else ''}）共 {n} 条：\n" + body) + _flag_hint(ctx, body)


# ================= crypto 工具 =================

async def _crypto_identify(ctx: ToolContext, args: dict) -> str:
    text = str(args.get("text", "") or "").strip()
    if not text:
        return "[error] text 为空"
    guesses: list = []
    t = text
    if re.fullmatch(r"[0-9a-fA-F]+", t) and len(t) % 2 == 0:
        guesses.append(f"十六进制（{len(t)} 位 = {len(t) // 2} 字节）")
        hl = len(t)
        guesses += [f"  → 可能是 {name} 摘要" for n, name in
                    ((32, "MD5"), (40, "SHA-1"), (56, "SHA-224"), (64, "SHA-256"), (96, "SHA-384"), (128, "SHA-512"))
                    if hl == n]
        try:
            dec = bytes.fromhex(t)
            if all(32 <= b < 127 for b in dec):
                guesses.append(f"  → hex 解码为可见文本：{dec.decode('latin-1')[:200]}")
        except ValueError:
            pass
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", t) and len(t) % 4 == 0 and len(t) >= 8:
        try:
            dec = _b64.b64decode(t, validate=True)
            vis = dec.decode("latin-1") if all(9 <= b < 127 or b in (10, 13) for b in dec) else dec.hex()
            guesses.append(f"Base64 → {vis[:200]}")
        except (binascii.Error, ValueError):
            pass
    if re.fullmatch(r"[A-Za-z0-9\-_]+={0,2}", t) and ("-" in t or "_" in t):
        try:
            dec = _b64.urlsafe_b64decode(t + "=" * (-len(t) % 4))
            guesses.append(f"Base64url → {dec.decode('latin-1', 'replace')[:200]}")
        except (binascii.Error, ValueError):
            pass
    if re.fullmatch(r"[A-Z2-7]+=*", t) and len(t) >= 8:
        try:
            dec = _b64.b32decode(t + "=" * (-len(t) % 8))
            guesses.append(f"Base32 → {dec.decode('latin-1', 'replace')[:200]}")
        except (binascii.Error, ValueError):
            pass
    if t.count(".") == 2 and re.fullmatch(r"[A-Za-z0-9\-_.]+", t):
        guesses.append("形似 JWT（header.payload.signature，三段 base64url）；解 base64url 读前两段")
    if re.fullmatch(r"[.\-/ ]+", t) and ("-" in t or "." in t):
        guesses.append("形似摩斯电码（. 和 -）")
    if re.fullmatch(r"[01\s]+", t) and len(t.replace(" ", "")) % 8 == 0:
        guesses.append("形似二进制位串（每 8 位一个字节）")
    if re.fullmatch(r"[0-9]+", t) and len(t) > 20:
        guesses.append("大整数（可能是 RSA 的 n/c，或某种数值编码）")
    if not guesses:
        guesses.append("没识别出常见编码 / 哈希格式；可能是密文、自定义编码或已是明文")
    return "识别结果：\n" + "\n".join(f"- {g}" for g in guesses)


def _iroot(x: int, n: int) -> int:
    """整数 n 次方根（下取整）。"""
    if x < 0:
        return 0
    if x == 0:
        return 0
    hi = 1 << ((x.bit_length() + n - 1) // n + 1)
    lo = 0
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** n <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _egcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    g, x, y = _egcd(b, a % b)
    return g, y, x - (a // b) * y


def _invmod(a: int, m: int):
    g, x, _ = _egcd(a % m, m)
    return x % m if g == 1 else None


def _pollard_rho(n: int, budget: float = 3.0):
    if n % 2 == 0:
        return 2
    import random
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        x = random.randrange(2, n - 1)
        y, c, d = x, random.randrange(1, n - 1), 1
        while d == 1:
            if time.monotonic() > deadline:
                return None
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = _gcd(abs(x - y), n)
        if d != n:
            return d
    return None


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def _factorize(n: int, budget: float = 5.0) -> list:
    """返回质因子列表（可能不完整）。sympy 可用优先用它。"""
    try:
        import sympy  # type: ignore
        return sorted(sympy.factorint(n).keys())
    except Exception:  # noqa: BLE001
        pass
    factors: list = []
    for p in range(2, 100000):
        while n % p == 0:
            factors.append(p)
            n //= p
        if n == 1:
            break
    deadline = time.monotonic() + budget
    stack = [n] if n > 1 else []
    while stack and time.monotonic() < deadline:
        m = stack.pop()
        if m == 1:
            continue
        if _is_probable_prime(m):
            factors.append(m)
            continue
        d = _pollard_rho(m, budget=min(2.0, deadline - time.monotonic()))
        if d is None or d == m:
            factors.append(m)   # 没分解出来，原样留着
            continue
        stack += [d, m // d]
    return sorted(factors)


def _is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    import random
    for _ in range(12):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _int_arg(args: dict, key: str, default=None):
    v = args.get(key, default)
    if v in (None, ""):
        return default
    try:
        if isinstance(v, str):
            v = v.strip()
            return int(v, 16) if v.lower().startswith("0x") else int(v)
        return int(v)
    except (TypeError, ValueError):
        return default


def _fermat(n: int, rounds: int = 200000):
    a = _iroot(n, 2)
    if a * a < n:
        a += 1
    for _ in range(rounds):
        b2 = a * a - n
        b = _iroot(b2, 2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


def _wiener(n: int, e: int):
    """连分数逼近 e/n 还原小私钥 d。"""
    def contfrac(x, y):
        while y:
            a = x // y
            yield a
            x, y = y, x - a * y
    convs = []
    num0, num1, den0, den1 = 0, 1, 1, 0
    for a in contfrac(e, n):
        num0, num1 = num1, a * num1 + num0
        den0, den1 = den1, a * den1 + den0
        convs.append((num1, den1))     # (k, d)
    for k, d in convs:
        if k == 0:
            continue
        if (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        # 解 x^2 - (n-phi+1)x + n = 0
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc < 0:
            continue
        s = _iroot(disc, 2)
        if s * s == disc and (b + s) % 2 == 0:
            return d
    return None


def _decrypt_rsa(n, e, c, p, q) -> str:
    phi = (p - 1) * (q - 1)
    d = _invmod(e, phi)
    out = [f"分解成功：\n  p = {p}\n  q = {q}"]
    if d is None:
        out.append("但 e 与 φ(n) 不互素，无法直接求 d（可能要处理多解 / CRT）")
        return "\n".join(out)
    out.append(f"  d = {d}")
    if c:
        m = pow(c, d, n)
        out.append(f"  m = {m}")
        out.append(f"  m(hex) = {m:x}")
        try:
            mb = m.to_bytes((m.bit_length() + 7) // 8 or 1, "big")
            out.append(f"  m(bytes) = {mb!r}")
        except (OverflowError, ValueError):
            pass
    return "\n".join(out)


async def _rsa_attack(ctx: ToolContext, args: dict) -> str:
    n = _int_arg(args, "n")
    e = _int_arg(args, "e", 65537)
    c = _int_arg(args, "c")
    extra = args.get("extra") or {}
    if not isinstance(extra, dict):
        extra = {}
    results: list = []

    def run_sync():
        out: list = []
        # 已知因子
        kp = _int_arg(extra, "p") or _int_arg(extra, "q")
        if n and kp and n % kp == 0:
            out.append(_decrypt_rsa(n, e, c, kp, n // kp))
            return out
        # 共模攻击（same n, 两组 e/c）
        e2, c2 = _int_arg(extra, "e2"), _int_arg(extra, "c2")
        if n and c and e2 and c2:
            g, a, b = _egcd(e, e2)
            if g == 1:
                m = (pow(c, a, n) * pow(c2, b, n)) % n if a >= 0 and b >= 0 else None
                if m is None:
                    c1i = _invmod(c, n) if a < 0 else c
                    c2i = _invmod(c2, n) if b < 0 else c2
                    if c1i and c2i:
                        m = (pow(c1i, abs(a), n) * pow(c2i, abs(b), n)) % n
                if m:
                    out.append(f"共模攻击成功：\n  m = {m}\n  m(hex) = {m:x}")
                    try:
                        out.append(f"  m(bytes) = {m.to_bytes((m.bit_length() + 7)//8 or 1,'big')!r}")
                    except (OverflowError, ValueError):
                        pass
                    return out
        if not n:
            out.append("[提示] 没给 n，只能处理共模 / 低指数等特例；一般攻击请给 n")
        # 低指数直接开根（无填充，m^e < n）
        if n and c and e and e <= 10:
            r = _iroot(c, e)
            if r ** e == c:
                mb = r.to_bytes((r.bit_length() + 7) // 8 or 1, "big")
                out.append(f"低指数开 {e} 次方根成功（m^e < n）：\n  m = {r}\n  m(bytes) = {mb!r}")
                return out
        if n:
            # Fermat（p,q 接近）
            fr = _fermat(n)
            if fr:
                out.append("Fermat（p、q 相近）" )
                out.append(_decrypt_rsa(n, e, c, *fr))
                return out
            # Wiener（d 小）
            if e > 1:
                d = _wiener(n, e)
                if d:
                    out.append(f"Wiener 攻击成功：d = {d}")
                    if c:
                        m = pow(c, d, n)
                        out.append(f"  m = {m}\n  m(hex) = {m:x}")
                    return out
            # 小因子 / Pollard
            facs = _factorize(n, budget=4.0)
            if len(facs) >= 2 and all(_is_probable_prime(f) for f in facs[:2]) and facs[0] * facs[-1] == n:
                out.append(_decrypt_rsa(n, e, c, facs[0], n // facs[0]))
                return out
            if len(facs) > 1:
                out.append("部分分解出因子：" + " * ".join(str(f) for f in facs) +
                            "（若不是两个素数之积，可能是多素数 RSA，需要 CRT）")
                return out
        out.append("常见攻击都没奏效：确认是否共模 / 多素数 / 有填充（OAEP）/ LSB oracle 等，或把参数给 factor / sympy。")
        return out

    results = await asyncio.to_thread(run_sync)
    text = "\n".join(results)
    return _clip(ctx, text) + _flag_hint(ctx, text)


async def _factor(ctx: ToolContext, args: dict) -> str:
    n = _int_arg(args, "n")
    if not n or n < 2:
        return "[error] n 必须是 ≥2 的整数"
    try:
        budget = max(1.0, min(float(args.get("budget", 5.0) or 5.0), 20.0))
    except (TypeError, ValueError):
        budget = 5.0
    facs = await asyncio.to_thread(_factorize, n, budget)
    if len(facs) == 1 and facs[0] == n:
        return f"{n} 在 {budget:.0f}s 内没能分解（可能是大素数或需要专门算法 / sympy / yafu）"
    prod = 1
    for f in facs:
        prod *= f
    note = "" if prod == n else f"（注意：列出的因子乘积 {prod} ≠ n，分解不完整）"
    return f"{n} = " + " * ".join(str(f) for f in facs) + note


# ================= web 工具 =================

_HTTP_HISTORY = "http_history.jsonl"


def _parse_curl_i(raw: str):
    """解析 curl -i 的输出（可能含多段重定向头）：返回 (status, headers_text, body)。取最后一段响应。"""
    blocks = re.split(r"\r?\n\r?\n", raw, maxsplit=0)
    headers_idx = -1
    for i, b in enumerate(blocks):
        if b.startswith("HTTP/"):
            headers_idx = i
    if headers_idx < 0:
        return 0, "", raw
    headers = blocks[headers_idx]
    body = "\n\n".join(blocks[headers_idx + 1:])
    m = re.match(r"HTTP/\S+\s+(\d+)", headers)
    return (int(m.group(1)) if m else 0), headers, body


async def _http_request(ctx: ToolContext, args: dict) -> str:
    method = str(args.get("method", "GET") or "GET").upper()
    url = str(args.get("url", "") or "").strip()
    headers = args.get("headers", {}) or {}
    body = args.get("body", "") or ""
    follow = bool(args.get("follow", False))
    if not re.match(r"https?://", url, re.I):
        return "[error] 只允许 http/https 的 URL"
    if not isinstance(headers, dict):
        headers = {}
    timeout = int(args.get("timeout", 20) or 20)

    if ctx.sandbox is not None:
        res = await _http_via_curl(ctx, method, url, headers, body, follow, timeout)
    else:
        res = await asyncio.to_thread(_http_via_urllib, method, url, headers, body, follow, timeout)
    status, headers_text, resp_body, err = res
    if err:
        _append_history(ctx, {"method": method, "url": url, "status": 0, "error": err[:200]})
        return f"[error] 请求失败：{err}"
    _append_history(ctx, {"method": method, "url": url, "status": status, "resp_len": len(resp_body)})
    shown = clip_middle(resp_body, max(1000, _limit(ctx) - len(headers_text) - 200))
    out = f"{method} {url}\n状态: {status}\n--- 响应头 ---\n{headers_text.strip()}\n--- 正文（截断）---\n{shown}"
    return _clip(ctx, out) + _flag_hint(ctx, resp_body)


def _http_via_urllib(method, url, headers, body, follow, timeout):
    import urllib.request
    import urllib.error
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data or None, method=method,
                                 headers={str(k): str(v) for k, v in headers.items()})

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect)
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:   # 4xx/5xx 也要读出来
        resp = e
    except Exception as ex:  # noqa: BLE001
        return 0, "", "", str(ex)
    try:
        raw = resp.read(4 * 1024 * 1024)
    except Exception as ex:  # noqa: BLE001
        return 0, "", "", str(ex)
    status = getattr(resp, "status", None) or getattr(resp, "code", 0) or 0
    hdrs = getattr(resp, "headers", {})
    headers_text = "\n".join(f"{k}: {v}" for k, v in (hdrs.items() if hasattr(hdrs, "items") else []))
    body_text = raw.decode("utf-8", "replace")
    return status, headers_text, body_text, ""


async def _http_via_curl(ctx, method, url, headers, body, follow, timeout):
    parts = ["curl", "-sS", "-i", "-X", _q(method), "--max-time", str(timeout)]
    if follow:
        parts.append("-L")
    for k, v in headers.items():
        parts += ["-H", _q(f"{k}: {v}")]
    feed = ""
    if body:
        b64 = _b64.b64encode(body.encode("utf-8") if isinstance(body, str) else body).decode()
        feed = f"printf %s {b64} | base64 -d > .http_body_$$; "
        parts += ["--data-binary", "@.http_body_$$"]
    parts.append(_q(url))
    cmd = feed + " ".join(parts) + ("; rm -f .http_body_$$" if body else "")
    raw = await _run_tool(ctx, cmd, needs=[("curl", "apt install curl")], timeout=timeout + 10)
    raw = re.sub(r"^\[exit=-?\d+\]\n", "", raw)
    if raw.startswith("[缺少工具]") or raw.startswith("[timeout]") or raw.startswith("[denied]"):
        return 0, "", "", raw.strip()
    status, headers_text, body_text = _parse_curl_i(raw)
    return status, headers_text, body_text, ""


def _append_history(ctx: ToolContext, rec: dict) -> None:
    rec = {"ts": round(time.time(), 2), **rec}
    try:
        with open(os.path.join(ctx.workdir, _HTTP_HISTORY), "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


async def _http_history(ctx: ToolContext, args: dict) -> str:
    filt = str(args.get("filter", "") or "")
    try:
        limit = max(1, min(int(args.get("limit", 20) or 20), 200))
    except (TypeError, ValueError):
        limit = 20
    path = os.path.join(ctx.workdir, _HTTP_HISTORY)
    if not os.path.isfile(path):
        return "(本题还没有 http_request 历史)"
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    except OSError as e:
        return f"[error] 读取历史失败: {e}"
    recs = []
    for ln in lines:
        ln = ln.strip()
        if ln and (not filt or filt in ln):
            recs.append(ln)
    recs = recs[-limit:]
    if not recs:
        return "(没有匹配的历史记录)"
    out = []
    for ln in recs:
        try:
            r = json.loads(ln)
            out.append(f"[{r.get('status', '?')}] {r.get('method', '')} {r.get('url', '')}"
                       + (f"  ({r['resp_len']}B)" if "resp_len" in r else "")
                       + (f"  错误:{r['error']}" if r.get("error") else ""))
        except json.JSONDecodeError:
            out.append(ln)
    return "\n".join(out)


# ================= misc 工具 =================

_CARVE_SIGS = [
    (b"PK\x03\x04", "ZIP / 现代 Office / APK / JAR"),
    (b"\x1f\x8b\x08", "GZIP"),
    (b"BZh", "BZIP2"),
    (b"\xfd7zXZ\x00", "XZ"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF8", "GIF"),
    (b"%PDF", "PDF"),
    (b"\x7fELF", "ELF"),
    (b"MZ", "PE / DOS 可执行"),
    (b"ustar", "TAR"),
    (b"OggS", "OGG"),
    (b"ID3", "MP3(ID3)"),
    (b"RIFF", "RIFF (WAV/AVI/WEBP)"),
    (b"SQLite format 3\x00", "SQLite 数据库"),
]


async def _carve(ctx: ToolContext, args: dict) -> str:
    data, err = _load_bytes(ctx, args.get("path", ""))
    if err:
        return err
    found: list = []
    for sig, name in _CARVE_SIGS:
        start = 0
        while True:
            idx = data.find(sig, start)
            if idx < 0:
                break
            # 偏移 0 的那个是文件本身，>0 的才是"藏在里面的"
            found.append((idx, name))
            start = idx + 1
            if len(found) > 400:
                break
    found.sort()
    embedded = [(o, n) for o, n in found if o > 0]
    head = [f"文件大小 {len(data)} 字节。签名扫描（offset → 类型）："]
    head += [f"  0x{o:x} ({o})  {n}" for o, n in found[:200]]
    if embedded:
        head.append(f"\n👀 共发现 {len(embedded)} 处非起始位置的文件签名（可能是附加 / 嵌入数据）：")
        head.append("  可用 run_shell：dd if=<文件> of=out.bin bs=1 skip=<offset> 提取，或 binwalk -e。")
    else:
        head.append("\n（除文件头外没发现其他已知文件签名；可试 binwalk / foremost 做熵分析）")
    # binwalk 可用则附一段（走沙箱 / run_shell）
    return _clip(ctx, "\n".join(head))


async def _stego_scan(ctx: ToolContext, args: dict) -> str:
    path = args.get("path", "")
    data, err = _load_bytes(ctx, path)
    if err:
        return err
    out: list = []
    mime = ""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        mime = "png"
        end = data.find(b"IEND")
        if end >= 0:
            trailer = data[end + 8:]   # IEND + 4 字节 CRC 之后
            if trailer.strip(b"\x00"):
                out.append(f"PNG 的 IEND 之后有 {len(trailer)} 字节附加数据（offset 0x{end + 8:x}）：")
                out.append("  " + repr(trailer[:200]))
    elif data[:3] == b"\xff\xd8\xff":
        mime = "jpeg"
        end = data.rfind(b"\xff\xd9")
        if end >= 0 and end + 2 < len(data):
            trailer = data[end + 2:]
            if trailer.strip(b"\x00"):
                out.append(f"JPEG 的 EOI(FFD9) 之后有 {len(trailer)} 字节附加数据（offset 0x{end + 2:x}）：")
                out.append("  " + repr(trailer[:200]))
    # 嵌入的压缩包签名（最常见的 stego：图片后面接 zip/rar）
    for sig, name in ((b"PK\x03\x04", "ZIP"), (b"Rar!\x1a\x07", "RAR"), (b"7z\xbc\xaf\x27\x1c", "7z"),
                      (b"\x1f\x8b\x08", "GZIP")):
        idx = data.find(sig, 8)
        if idx > 0:
            out.append(f"内嵌 {name} 签名 @ 0x{idx:x}（dd skip=一下或 binwalk -e 提取；zip 可直接 unzip 原文件）")
    # 外部工具可用就附上 exiftool（元数据里常藏注释 / 坐标）
    ext = ""
    if ctx.sandbox is not None or shutil.which("exiftool"):
        ext = await _run_tool(ctx, f"exiftool {_q(path)} 2>&1 | head -n 60",
                              needs=[("exiftool", "apt install libimage-exiftool-perl")], timeout=30)
        if ext and not ext.startswith("[缺少工具]"):
            out.append("\n--- exiftool 元数据 ---\n" + re.sub(r"^\[exit=-?\d+\]\n", "", ext))
    tips = []
    if mime == "png":
        tips.append("zsteg（LSB/通道隐写）：zsteg -a <文件>")
    if mime in ("png", "jpeg"):
        tips.append("steghide（带口令的隐写）：steghide extract -sf <文件>")
    tips.append("binwalk -e、strings、foremost 也常用")
    out.append("\n建议后续（用 run_shell）：" + "；".join(tips))
    body = "\n".join(out) if out else "没发现明显的附加数据；用 zsteg / steghide / binwalk / stegsolve 进一步分析。"
    return _clip(ctx, body) + _flag_hint(ctx, body)


# ================= 注册 =================

def build_category_tools() -> list[Tool]:
    P = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
    return [
        # ---- pwn ----
        Tool("checksec", "查看二进制的保护机制（RELRO/Canary/NX/PIE，纯解析 ELF，不执行它）。决定利用手法。",
             P, _checksec, categories=["pwn"]),
        Tool("elf_info", "解析 ELF：架构、类型、入口、解释器、保护、关键段（PLT/GOT）、危险 / 可疑函数（不执行二进制）。",
             P, _elf_info, categories=["pwn", "reverse"]),
        Tool("cyclic", "生成 de Bruijn 序列（和 pwntools 一致）用于定位溢出偏移。",
             {"type": "object", "properties": {
                 "length": {"type": "integer"}, "n": {"type": "integer", "description": "每组字节数，默认 4"}},
              "required": ["length"]}, _cyclic, categories=["pwn"]),
        Tool("cyclic_find", "根据溢出时覆盖到的值（EIP/RSP 里看到的 4/8 字节，支持 0x 十六进制或字符串）反查偏移。",
             {"type": "object", "properties": {
                 "value": {"type": "string"}, "n": {"type": "integer"}}, "required": ["value"]},
             _cyclic_find, categories=["pwn"]),
        Tool("rop_gadgets", "用 ROPgadget 搜 ROP gadget（query 过滤，如 'pop rdi'、'syscall'；结果已截断）。",
             {"type": "object", "properties": {
                 "path": {"type": "string"}, "query": {"type": "string"}}, "required": ["path"]},
             _rop_gadgets, categories=["pwn"]),
        Tool("gdb_batch", "用 gdb -batch 跑一组命令（会执行二进制，受沙箱约束）。commands 为命令数组，可带 stdin。",
             {"type": "object", "properties": {
                 "path": {"type": "string"},
                 "commands": {"type": "array", "items": {"type": "string"}},
                 "stdin": {"type": "string"}, "timeout": {"type": "integer"}}, "required": ["commands"]},
             _gdb_batch, categories=["pwn"]),
        # ---- reverse ----
        Tool("disasm", "反汇编某符号 / 地址附近的指令（优先 capstone 进程内，否则 objdump；不执行二进制）。",
             {"type": "object", "properties": {
                 "path": {"type": "string"},
                 "symbol_or_addr": {"type": "string", "description": "函数名或地址（如 main、0x1149）"},
                 "count": {"type": "integer", "description": "指令条数，默认 60"}},
              "required": ["path", "symbol_or_addr"]}, _disasm, categories=["reverse", "pwn"]),
        Tool("strings_grep", "在文件里抽取可打印字符串并按正则过滤（纯读字节，min_len 控制最短长度）。",
             {"type": "object", "properties": {
                 "path": {"type": "string"}, "pattern": {"type": "string"},
                 "min_len": {"type": "integer"}}, "required": ["path"]},
             _strings_grep, categories=["reverse", "misc", "pwn"]),
        # ---- crypto ----
        Tool("crypto_identify", "识别一段文本是什么编码 / 哈希 / 密文格式（hex/base64/base32/JWT/摩斯/大整数…）。",
             {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
             _crypto_identify, categories=["crypto", "misc"]),
        Tool("rsa_attack",
             "对 RSA 跑常见攻击：低指数开根、Fermat（p≈q）、Wiener（d 小）、共模（extra 带 e2/c2）、"
             "已知因子（extra 带 p 或 q）、小因子 / Pollard 分解。n/e/c 为十进制或 0x 十六进制字符串。",
             {"type": "object", "properties": {
                 "n": {"type": "string"}, "e": {"type": "string"}, "c": {"type": "string"},
                 "extra": {"type": "object", "description": "可选：p/q/e2/c2 等（共模、已知因子场景）"}},
              "required": []}, _rsa_attack, categories=["crypto"]),
        Tool("factor", "分解整数（试除 + Pollard rho，sympy 可用时用它；budget 秒限时）。",
             {"type": "object", "properties": {
                 "n": {"type": "string"}, "budget": {"type": "number"}}, "required": ["n"]},
             _factor, categories=["crypto", "misc"]),
        # ---- web ----
        Tool("http_request",
             "发一个 HTTP(S) 请求，返回状态 / 响应头 / 截断正文，并记入本题 http_history。"
             "method/url 必填，headers 为对象，body 为字符串，follow=true 跟随重定向。",
             {"type": "object", "properties": {
                 "method": {"type": "string"}, "url": {"type": "string"},
                 "headers": {"type": "object"}, "body": {"type": "string"},
                 "follow": {"type": "boolean"}, "timeout": {"type": "integer"}},
              "required": ["method", "url"]}, _http_request, categories=["web"]),
        Tool("http_history", "查看本题 http_request 的历史（filter 子串过滤，limit 条数）。",
             {"type": "object", "properties": {
                 "filter": {"type": "string"}, "limit": {"type": "integer"}}},
             _http_history, categories=["web"]),
        # ---- misc ----
        Tool("carve", "扫描文件里内嵌的已知文件签名（zip/png/elf/pdf… 的 offset），找附加 / 隐藏数据。",
             P, _carve, categories=["misc", "reverse"]),
        Tool("stego_scan", "图片隐写快查：IEND/EOI 之后的附加数据、内嵌压缩包、exiftool 元数据，并给后续工具建议。",
             P, _stego_scan, categories=["misc"]),
    ]
