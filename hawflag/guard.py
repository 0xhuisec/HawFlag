"""高风险命令审批：命中规则的命令先暂停，等人在页面（或 Telegram）批准后才执行。

目的是保护运行本框架的这台机器：题目描述或目标服务可能诱导 agent 去删文件、改系统、读本机凭据。
默认只在"命令直接在本机执行"时启用（沙箱模式下命令跑在容器里，风险已隔离）。
"""
from __future__ import annotations

import asyncio
import re
import time
from typing import Optional

# ---- 几条"命令词 + 同一段里还得出现某些东西"的规则 ----
# 直接写成一个正则（命令词后面用 [^分隔符]*? 一路扫）在一行里堆很多个命令词时会退化成平方甚至立方时间，
# 而匹配是在事件循环里同步跑的：一条几 KB 的命令就能把整个控制台卡住几十秒。所以这几条规则另外用代码做线性匹配：
# 按分隔符切段，每段只看第一个命令词（它后面的内容包含了后面所有命令词后面的内容，结果等价），
# 再在它后面各搜一遍需要的东西。规则表里仍放等价的正则文字，页面展示和自定义规则照旧。
_RM_VERB = r"\brm(?=\s)"
_RM_TARGET = (r"""(?<=\s)["']?(?:/|~|\$\{?HOME\}?|/root|/home(?:/[^/\s"']+)?|/Users(?:/[^/\s"']+)?)["']?"""
              r"""(?:/?\*|/\.\*|/)?["']?(?=$|[\s;&|)])""")
_RM_RULE = _RM_VERB + r"(?=[^\n|;&]*?" + _RM_TARGET + ")"

_WIN_DEL_VERB = r"\b(?:Remove-Item|rm|ri|del|erase|rd|rmdir)\b"
_WIN_RECURSE = r"(?:-Recurse|-r|-rf|-fr|/s)\b"
_WIN_TARGET = (r"""(?<![\w.:\\/-])["']?(?:[A-Za-z]:(?:[\\/]Users(?:[\\/][^\\/\s"']+)?)?|\$HOME"""
               r"""|\$env:(?:USERPROFILE|SystemRoot|windir|SystemDrive)|%(?:USERPROFILE|SystemRoot|windir|SystemDrive)%|~)"""
               r"""(?:[\\/]+\*?)?["']?(?=$|[\s;&|)])""")
_WIN_DEL_RULE = _WIN_DEL_VERB + r"(?=[^\n|;&]*?" + _WIN_RECURSE + r")(?=[^\n|;&]*?" + _WIN_TARGET + ")"

_DL_VERB = r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|curl|wget)\b"
_PIPE_IEX = r"\|\s*(?:iex|Invoke-Expression)\b"
_IEX_VERB = r"\b(?:iex|Invoke-Expression)\b"
_DL_MARK = r"(?:DownloadString|DownloadData|\biwr\b|\birm\b|Invoke-WebRequest|Invoke-RestMethod)"
_IEX_RULE = _DL_VERB + r"[^\n;]*" + _PIPE_IEX + "|" + _IEX_VERB + r"[^\n;]*" + _DL_MARK


_MKFS_VERB = r"\b(?:mkfs(?:\.\w+)?|fdisk|parted|wipefs)\b"
_MKFS_LIST = r"\s(?:-l|--list|print)\b"
_MKFS_DEV = r"\s/dev/"
_DISKUTIL = r"\bdiskutil\s+(?:erase\w*|partition\w*)"
_MKFS_RULE = _MKFS_VERB + r"(?![^\n|;&]*" + _MKFS_LIST + r")[^\n|;&]*" + _MKFS_DEV + "|" + _DISKUTIL

_DD_VERB = r"\bdd\b"
_DD_OF = r"\bof=/dev/(?!null\b|zero\b|std(?:out|err)\b|tty\b|fd/)"
_DD_REDIR = r">\s*/dev/(?:sd[a-z]|nvme\d|disk\d)"
_DD_RULE = _DD_VERB + r"[^\n|;&]*" + _DD_OF + "|" + _DD_REDIR

_CURL_VERB = r"\b(?:curl|wget)\b"
_TO_SH = r"\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
_CURL_SH_RULE = _CURL_VERB + r"[^\n|;]*\|" + _TO_SH

_SVC_PLAIN = (r"\b(?:crontab|systemctl|launchctl|schtasks|Register-ScheduledTask|New-Service)\b|\breg(?:\.exe)?\s+(?:add|delete)\b"
              r"|\bsc(?:\.exe)?\s+(?:create|config|delete)\b")
_REG_VERB = r"\b(?:Set|New|Remove)-Item(?:Property)?\b"
_REG_HIVE = r"\bHK(?:LM|CU|CR):"
_SVC_RULE = _SVC_PLAIN + "|" + _REG_VERB + r"[^\n|;]*" + _REG_HIVE

_KILL_ALL = r"\bkill\s+(?:-s\s+\w+\s+|-\w+\s+|--\s+)*-1(?=\s*(?:$|[;&|)]))"
_PKILL_VERB = r"\b(?:killall|pkill)\b"
_PKILL_USER = r"\s-u\b"
_KILL_RULE = _KILL_ALL + "|" + _PKILL_VERB + r"[^\n|;&]*" + _PKILL_USER

_RUNAS_VERB = r"\bStart-Process\b"
_RUNAS_FLAG = r"-Verb\s+RunAs\b"
_RUNAS_PLAIN = r"(?:^|[\s;&|(])runas(?:\.exe)?\s"
_RUNAS_RULE = _RUNAS_VERB + r"[^\n|;]*" + _RUNAS_FLAG + "|" + _RUNAS_PLAIN


class _ClauseRule:
    """线性匹配，提供和正则一样的 search()。命中条件（任一成立）：
    - plain 里的正则在全文里搜到（这些正则本身没有"往后一路扫"的部分，本来就是线性的）；
    - 按 sep 切出的某一段里，clauses 的某一条 (命令词, [后面要出现的...], 后面不能出现的) 成立。
      "后面不能出现"的：从这一段里它最后一次出现之后找第一个命令词，再看后面有没有要的东西（同样等价）。
    - pipe=True 时 needs 只有一条，要求命令词所在的那一截（按 | 切）的下一截开头就是它（curl … | sh）。"""

    def __init__(self, sep: str, clauses=(), plain=(), pipe: bool = False):
        c = lambda p: re.compile(p, re.I)  # noqa: E731
        self.sep = re.compile(sep)
        self.plain = [c(p) for p in plain]
        self.clauses = [(c(v), [c(n) for n in needs], c(unless) if unless else None)
                        for v, needs, unless in clauses]
        self.pipe = pipe

    def search(self, text: str):
        text = text or ""
        for rx in self.plain:
            m = rx.search(text)
            if m:
                return m
        for seg in self.sep.split(text):
            for verb, needs, unless in self.clauses:
                if self.pipe:
                    pieces = seg.split("|")
                    for i, piece in enumerate(pieces[:-1]):
                        m = verb.search(piece)
                        if m and needs[0].match(pieces[i + 1]):
                            return m
                    continue
                start = 0
                if unless is not None:
                    for u in unless.finditer(seg):
                        start = u.start() + 1
                m = verb.search(seg, start)
                if m and all(n.search(seg, m.end()) for n in needs):
                    return m
        return None


_SEP = r"[\n|;&]"
_FAST = {
    _RM_RULE: _ClauseRule(_SEP, [(_RM_VERB, [_RM_TARGET], None)]),
    _WIN_DEL_RULE: _ClauseRule(_SEP, [(_WIN_DEL_VERB, [_WIN_RECURSE, _WIN_TARGET], None)]),
    _IEX_RULE: _ClauseRule(r"[\n;]", [(_DL_VERB, [_PIPE_IEX], None), (_IEX_VERB, [_DL_MARK], None)]),
    _MKFS_RULE: _ClauseRule(_SEP, [(_MKFS_VERB, [_MKFS_DEV], _MKFS_LIST)], plain=[_DISKUTIL]),
    _DD_RULE: _ClauseRule(_SEP, [(_DD_VERB, [_DD_OF], None)], plain=[_DD_REDIR]),
    _CURL_SH_RULE: _ClauseRule(r"[\n;]", [(_CURL_VERB, [_TO_SH], None)], pipe=True),
    _SVC_RULE: _ClauseRule(r"[\n|;]", [(_REG_VERB, [_REG_HIVE], None)], plain=[_SVC_PLAIN]),
    _KILL_RULE: _ClauseRule(_SEP, [(_PKILL_VERB, [_PKILL_USER], None)], plain=[_KILL_ALL]),
    _RUNAS_RULE: _ClauseRule(r"[\n|;]", [(_RUNAS_VERB, [_RUNAS_FLAG], None)], plain=[_RUNAS_PLAIN]),
}

# (正则, 说明)。只关注对"本机"有破坏性或会碰本机隐私的操作，不影响正常解题命令。
DEFAULT_RULES = [
    # 目标是 / ~ $HOME ${HOME} /root /home /Users（及其下一级 /home/x /Users/x）本身，或它下面的全部内容（/* ~/* ~/.*），
    # 可带引号；看 rm 后面同一段里的每个参数（rm -rf ./build / 这种手滑的第二个参数也算）。
    # 参数必须以空白开头，所以 ./rootfs/home/x、build/ 这种相对路径不算。线性实现见上面 _FAST。
    (_RM_RULE, "删除根目录或家目录"),
    # 只拦对真实设备（/dev/…）动手的：对着镜像文件做 fdisk -l / mkfs disk.img 是取证和出题的日常操作，不拦
    (_MKFS_RULE, "格式化或分区磁盘"),
    (_DD_RULE, "直接写磁盘设备"),
    # 只认出现在"命令位置"的（行首、; & | ( 之后，可带 sudo）：grep reboot syslog 这种把它当参数的不拦
    (r"(?:^|[;&|(\n])\s*(?:sudo\s+)?(?:shutdown|reboot|poweroff|halt)(?=$|[\s;&|)])", "关机或重启"),
    (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", "fork 炸弹"),
    (_CURL_SH_RULE, "下载内容直接交给 shell 执行"),
    (r"(?:^|[\s;&|(])sudo\s", "sudo 提权"),
    # 绝对路径才算本机的：解包出来的固件 / rootfs 里的 ./rootfs/home/x/.ssh、squashfs-root/etc/shadow 是题目数据
    (r"(?:~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%|(?<![\w./-])(?:/root|/home/[^/\s]+|/Users/[^/\s]+)"
     r"|(?<![\w.-])[A-Za-z]:[\\/]Users[\\/][^\\/\s]+)"
     r"[\\/]\.(?:ssh|aws|gnupg|kube|docker|azure|config[\\/]gcloud)\b", "访问本机凭据目录"),
    (_SVC_RULE, "修改计划任务、系统服务或注册表"),
    (r"(?:>>?|\btee\b(?:\s+-a)?)\s*(?:~|\$HOME)/\.(?:bashrc|zshrc|profile|bash_profile)\b", "修改登录脚本"),
    (r"\bchmod\s+(?:-R\s+)?0?777\s+/(?=$|\s)", "把根目录权限改成 777"),
    (r"(?<![\w./-])/etc/(?:shadow|sudoers)\b", "读写系统账号文件"),
    (_KILL_RULE, "结束本机所有进程"),
    # ---- Windows（PowerShell / cmd）----
    # 同一段（不跨 | ; & 换行）里：删除命令 + 递归开关 + 目标是整个盘 / 用户目录（C:\\、C:\\Users、C:\\Users\\x、$HOME、
    # $env:USERPROFILE、%USERPROFILE%、~ 等），开关和目标前后顺序不限。线性实现见上面 _FAST。
    (_WIN_DEL_RULE, "递归删除整个盘或用户目录"),
    (r"\b(?:Format-Volume|Clear-Disk|Initialize-Disk|Remove-Partition|diskpart)\b|\bformat(?:\.com)?\s+[A-Za-z]:",
     "格式化或分区磁盘"),
    (r"\b(?:Stop-Computer|Restart-Computer)\b", "关机或重启"),
    (_IEX_RULE, "下载内容直接执行"),
    (_RUNAS_RULE, "提权运行"),
    (r"\bvssadmin(?:\.exe)?\s+delete\b|\bbcdedit\b|\bcipher(?:\.exe)?\s+/w", "删除系统还原点或改启动配置"),
]
_COMPILED: dict = {}


def _compile(pattern: str):
    rx = _COMPILED.get(pattern)
    if rx is None and pattern in _FAST:
        rx = _COMPILED[pattern] = _FAST[pattern]
    if rx is None:
        try:
            rx = re.compile(pattern, re.I)
        except re.error:
            rx = False
        _COMPILED[pattern] = rx
    return rx


def rules_for(security) -> list:
    extra = []
    for r in (getattr(security, "approval_rules", None) or []):
        if isinstance(r, dict) and r.get("pattern"):
            extra.append((str(r["pattern"]), str(r.get("reason") or "自定义规则")))
    return DEFAULT_RULES + extra


def match_rule(command: str, rules: list) -> Optional[str]:
    for pattern, reason in rules:
        rx = _compile(pattern)
        if rx and rx.search(command or ""):
            return reason
    return None


async def require_approval(ctx, command: str) -> Optional[str]:
    """命中规则则创建审批并等待。返回 None=可以执行；返回字符串=拒绝/超时（作为工具结果给模型）。"""
    sec = getattr(ctx.config, "security", None)
    mode = getattr(sec, "approval", "local") if sec is not None else "local"
    if mode == "off" or (mode == "local" and getattr(ctx, "sandbox", None) is not None):
        return None
    reason = match_rule(command, rules_for(sec))
    if not reason:
        return None
    timeout = float(getattr(sec, "approval_timeout", 600) or 600)
    aid = await ctx.bb.create_approval(ctx.challenge.id, ctx.agent_name, command, reason)
    await ctx.bb.add_event(ctx.agent_name, "approval", f"#{aid} 等待批准（{reason}）：{command[:300]}",
                           ctx.challenge.id)
    if ctx.notify is not None:
        try:
            await ctx.notify("approval", f"《{ctx.challenge.name}》有命令等待批准 #{aid}",
                             f"{reason}\n$ {command[:500]}")
        except Exception:  # noqa: BLE001
            pass
    deadline = time.monotonic() + timeout
    try:
        while True:
            status = await ctx.bb.approval_status(aid)
            if status != "pending":
                break
            if time.monotonic() >= deadline:
                await ctx.bb.decide_approval(aid, "expired", "timeout")
                status = "expired"
                break
            await asyncio.sleep(1.0)
    except asyncio.CancelledError:
        await ctx.bb.decide_approval(aid, "cancelled", "system")    # 会话被中断：这条审批作废
        raise
    if status == "approved":
        await ctx.bb.add_event(ctx.agent_name, "approval", f"#{aid} 已批准，开始执行", ctx.challenge.id)
        return None
    why = {"denied": "被人工拒绝", "expired": "等待批准超时"}.get(status, "审批已作废")
    return (f"[denied] 这条命令命中高风险规则（{reason}），{why}，没有执行。"
            "请换一种不碰本机系统、账号和凭据的方法。")
