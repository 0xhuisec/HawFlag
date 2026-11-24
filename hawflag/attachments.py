"""附件预处理：按文件头识别类型、列出压缩包内容、（有上限地）自动解压。

目的是省掉 agent 开场几步"file / unzip -l / strings | head"的摸索，并把结果放进开场信息和页面的题目详情。
只用标准库；解压只处理 zip / tar，带总大小、文件数上限与路径穿越防护，不跟随符号链接。
"""
from __future__ import annotations

import os
import stat
import struct
import tarfile
import zipfile

MAX_LIST = 50                      # 每个压缩包最多列出多少项
MAX_EXTRACT_BYTES = 200 * 1024 * 1024
MAX_EXTRACT_FILES = 2000
MAX_SCAN_ENTRIES = 8000            # 解压时最多看多少个条目（目录 / 链接这类跳过的也算）
MAX_ZIP_ENTRIES = 50000            # 条目数超过这个的 zip 不展开：打开 zip 时整个中央目录会一次读进内存


MAX_ZIP_DIR_BYTES = 32 * 1024 * 1024      # 中央目录本身超过这么大就不看了（正常的几万个文件的 zip 只有几 MB）


def zip_entry_count(path: str) -> int:
    """zip 里实际有多少条目；读不到返回 -1，zip64 / 目录异常大按"很多"（1<<30）处理。

    结束记录里的"条目总数"是压缩包自己写的，zipfile 根本不看它：它按"中央目录大小"把整个目录读进内存、
    每条记录建一个对象。所以这里也不信那个数字，自己沿着中央目录的记录走一遍数出来（只读目录，不解压）。"""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            tail_at = max(0, size - 66000)      # 结束记录 22 字节 + 最长 64KB 的注释
            f.seek(tail_at)
            tail = f.read()
            i = tail.rfind(b"PK\x05\x06")
            if i < 0 or i + 22 > len(tail):
                return -1
            total, dir_size = struct.unpack("<H", tail[i + 10:i + 12])[0], struct.unpack("<I", tail[i + 12:i + 16])[0]
            if total == 0xFFFF or dir_size == 0xFFFFFFFF or dir_size > MAX_ZIP_DIR_BYTES:
                return 1 << 30
            start = tail_at + i - dir_size      # 中央目录紧挨在结束记录前面（文件头部另有数据的自解压包也一样）
            if start < 0:
                return -1
            f.seek(start)
            cd = f.read(dir_size)
    except OSError:
        return -1
    n, pos = 0, 0
    while pos + 46 <= len(cd) and cd[pos:pos + 4] == b"PK\x01\x02":
        name_len, extra_len, comment_len = struct.unpack("<HHH", cd[pos + 28:pos + 34])
        pos += 46 + name_len + extra_len + comment_len
        n += 1
        if n > MAX_ZIP_ENTRIES:
            break
    return max(n, total)


def _zip_too_big(path: str) -> bool:
    return zip_entry_count(path) > MAX_ZIP_ENTRIES

_ELF_MACHINES = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS", 243: "RISC-V", 20: "PowerPC",
                 21: "PowerPC64", 2: "SPARC", 43: "SPARC64"}
_ELF_TYPES = {1: "可重定位(.o)", 2: "可执行", 3: "PIE/共享库", 4: "core dump"}
_PE_MACHINES = {0x14C: "x86", 0x8664: "x86-64", 0xAA64: "ARM64", 0x1C0: "ARM"}

_MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "PNG 图片"), (b"\xff\xd8\xff", "JPEG 图片"), (b"GIF8", "GIF 图片"),
    (b"%PDF", "PDF 文档"), (b"SQLite format 3\x00", "SQLite 数据库"), (b"\x1f\x8b", "gzip 压缩"),
    (b"BZh", "bzip2 压缩"), (b"\xfd7zXZ\x00", "xz 压缩"), (b"7z\xbc\xaf\x27\x1c", "7z 压缩包"),
    (b"Rar!\x1a\x07", "RAR 压缩包"), (b"\x00asm", "WebAssembly"), (b"dex\n", "Android DEX"),
    (b"\x0a\x0d\x0d\x0a", "pcapng 抓包"), (b"\xd4\xc3\xb2\xa1", "pcap 抓包"), (b"\xa1\xb2\xc3\xd4", "pcap 抓包"),
    (b"\x4d\x3c\xb2\xa1", "pcap 抓包（纳秒）"), (b"-----BEGIN", "PEM（证书/密钥）"), (b"RIFF", "RIFF（WAV/AVI/WEBP）"),
    (b"ID3", "MP3 音频"), (b"OggS", "Ogg 音频"), (b"fLaC", "FLAC 音频"), (b"\xca\xfe\xd0\x0d", "Java pack200"),
    (b"MSCF", "Windows CAB"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE（老版 Office/MSI）"),
]


def _elf(head: bytes) -> str:
    if len(head) < 20:
        return "ELF"
    bits = {1: "32 位", 2: "64 位"}.get(head[4], "")
    end = "<" if head[5] == 1 else ">"
    etype, machine = struct.unpack(end + "HH", head[16:20])
    return " ".join(x for x in ("ELF", bits, _ELF_MACHINES.get(machine, f"machine={machine}"),
                                _ELF_TYPES.get(etype, "")) if x)


def _pe(data: bytes) -> str:
    try:
        off = struct.unpack("<I", data[0x3C:0x40])[0]
        if data[off:off + 4] != b"PE\x00\x00":
            return "DOS 可执行(MZ)"
        machine, = struct.unpack("<H", data[off + 4:off + 6])
        chars, = struct.unpack("<H", data[off + 22:off + 24])
        kind = "DLL" if chars & 0x2000 else "EXE"
        return f"PE {kind} {_PE_MACHINES.get(machine, hex(machine))}"
    except (struct.error, IndexError):
        return "DOS 可执行(MZ)"


def sniff_bytes(data: bytes) -> str:
    """根据文件开头的字节判断类型（返回中文描述；认不出返回空串）。"""
    if data.startswith(b"\x7fELF"):
        return _elf(data)
    if data.startswith(b"MZ"):
        return _pe(data)
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "Mach-O 可执行"
    if data.startswith(b"\xca\xfe\xba\xbe") and len(data) >= 8:
        n = struct.unpack(">I", data[4:8])[0]
        return "Mach-O 通用二进制" if n < 30 else "Java class"
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return "zip 压缩包"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar 归档"
    for magic, desc in _MAGIC:
        if data.startswith(magic):
            if magic == b"RIFF" and data[8:12] == b"WEBP":
                return "WEBP 图片"
            return desc
    if data.startswith(b"BM") and len(data) > 14:
        return "BMP 图片"
    if len(data) >= 16 and data[2:4] == b"\r\n":
        return "Python 字节码(.pyc)"
    return ""


def _text_preview(data: bytes) -> str:
    if not data:
        return "空文件"
    if b"\x00" in data[:4096]:
        return ""
    try:
        text = data[:4096].decode("utf-8")
    except UnicodeDecodeError:
        return ""
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    if printable / max(1, len(text)) < 0.9:
        return ""
    first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    return f"文本，首行：{first[:80]}" if first else "文本"


def list_archive(path: str, limit: int = MAX_LIST) -> list:
    """列出 zip / tar 内容：[(名称, 大小, 备注)]；其它格式返回空列表。"""
    out = []
    try:
        if zipfile.is_zipfile(path):
            if _zip_too_big(path):
                return [(f"（条目超过 {MAX_ZIP_ENTRIES} 个，未展开）", 0, "")]
            with zipfile.ZipFile(path) as z:
                for info in z.infolist()[:limit]:
                    note = "加密" if info.flag_bits & 0x1 else ""
                    out.append((info.filename, info.file_size, note))
        elif tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                # 逐个读成员、够数就停：getmembers() 会把整个归档（.tar.gz 要整个解压）读一遍
                for m in t:
                    if len(out) >= limit:
                        break
                    note = "目录" if m.isdir() else ("链接" if (m.issym() or m.islnk()) else "")
                    out.append((m.name, m.size, note))
    except Exception:  # noqa: BLE001 - 只是探测：损坏的压缩包（3.9 上 gzip 会抛 zlib.error）当作不是压缩包
        return []
    return out


def describe_file(path: str, rel: str = "") -> dict:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError as e:
        return {"path": rel or path, "size": -1, "type": f"无法读取: {e}", "entries": []}
    kind = sniff_bytes(head) or _text_preview(head) or "未知二进制"
    entries = list_archive(path) if kind in ("zip 压缩包", "tar 归档", "gzip 压缩") else []
    if kind == "zip 压缩包" and entries:
        names = [e[0] for e in entries]
        if "AndroidManifest.xml" in names:
            kind = "APK（Android 安装包）"
        elif any(n.startswith("word/") for n in names):
            kind = "Word 文档(.docx)"
        elif any(n.startswith("META-INF/") for n in names) and any(n.endswith(".class") for n in names):
            kind = "JAR"
        if any(e[2] == "加密" for e in entries):
            kind += "（有加密条目）"
    return {"path": rel or os.path.basename(path), "size": size, "type": kind, "entries": entries}


def describe_dir(base: str, max_files: int = 100) -> list:
    out: list = []
    if not base or not os.path.isdir(base):
        return out
    for root, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for fn in sorted(files):
            if len(out) >= max_files:
                return out
            full = os.path.join(root, fn)
            try:
                if not stat.S_ISREG(os.lstat(full).st_mode):
                    continue        # 符号链接、命名管道、设备、套接字：不打开（没有写端的 FIFO 一打开就卡死，线程也取消不掉）
            except OSError:
                continue
            out.append(describe_file(full, os.path.relpath(full, base).replace(os.sep, "/")))
    return out


def _fmt_size(n: int) -> str:
    if n < 0:
        return "?"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n}B"


def summarize(items: list, max_chars: int = 3000) -> str:
    """给模型看的附件概览（文字）。"""
    lines = []
    for it in items:
        lines.append(f"- {it['path']}（{_fmt_size(it['size'])}）：{it['type']}")
        for name, size, note in it.get("entries", [])[:20]:
            lines.append(f"    · {name}（{_fmt_size(size)}{'，' + note if note else ''}）")
        if len(it.get("entries", [])) > 20:
            lines.append(f"    · …共 {len(it['entries'])}+ 项")
    text = "\n".join(lines)
    return text if len(text) <= max_chars else text[:max_chars] + "\n…（更多文件省略，用 list_files 查看）"


def _inside(base: str, target: str) -> bool:
    base = os.path.realpath(base)
    target = os.path.realpath(target)
    return target == base or target.startswith(base + os.sep)


def safe_extract(path: str, dest: str, max_bytes: int = MAX_EXTRACT_BYTES, max_files: int = MAX_EXTRACT_FILES) -> int:
    """安全解压 zip / tar 到 dest：跳过加密条目、绝对路径、../ 穿越、符号/硬链接和设备文件；
    超过总大小或文件数上限就停止。返回解出的文件数。"""
    os.makedirs(dest, exist_ok=True)
    n, total = 0, 0
    if zipfile.is_zipfile(path):
        if _zip_too_big(path):
            raise ValueError(f"zip 条目超过 {MAX_ZIP_ENTRIES} 个，不自动解压")
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.is_dir() or info.flag_bits & 0x1:
                    continue
                target = os.path.join(dest, info.filename)
                if os.path.isabs(info.filename) or not _inside(dest, target):
                    continue
                if n >= max_files or total + info.file_size > max_bytes:
                    break
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with z.open(info) as src, open(target, "wb") as out:
                    remaining = max_bytes - total
                    while True:
                        chunk = src.read(1 << 16)
                        if not chunk:
                            break
                        remaining -= len(chunk)
                        if remaining < 0:            # 声明大小和实际不符（压缩炸弹）
                            raise ValueError("解压内容超过上限")
                        out.write(chunk)
                total += info.file_size
                n += 1
    elif tarfile.is_tarfile(path):
        with tarfile.open(path) as t:
            # 逐个读成员、看够就停：getmembers() 会先把成千上万个条目全读进内存（tar 炸弹）
            for i, m in enumerate(t):
                if i >= MAX_SCAN_ENTRIES:
                    break
                if not m.isfile():
                    continue                         # 不解目录项、链接、设备文件
                target = os.path.join(dest, m.name)
                if os.path.isabs(m.name) or not _inside(dest, target):
                    continue
                if n >= max_files or total + m.size > max_bytes:
                    break
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src = t.extractfile(m)
                if src is None:
                    continue
                with src, open(target, "wb") as out:
                    while True:
                        chunk = src.read(1 << 16)
                        if not chunk:
                            break
                        out.write(chunk)
                total += m.size
                n += 1
    return n
