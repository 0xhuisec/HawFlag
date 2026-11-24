"""CTF 平台抽象层：统一的拉题 / 下附件 / 提交 flag 接口。

认证以 **Cookie** 为主（从浏览器 devtools 复制整条 cookie），兼容 token。
各平台只需实现几个方法；工厂按连接配置实例化对应适配器。只用标准库 urllib。
"""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("ctfswarm.platforms")


@dataclass
class PlatformChallenge:
    ext_id: str
    name: str
    category: str = ""
    value: int = 0
    description: str = ""
    connection_info: str = ""
    files: list = field(default_factory=list)   # 可下载的绝对/相对 URL
    solved: bool = False
    hints: list = field(default_factory=list)   # 平台官方 hint（已解锁/免费的文本）
    solves: int = -1                             # 平台上已解出的队伍数（-1=平台没给）


def solve_count(d: dict, *keys) -> int:
    """从平台返回里取"已解出队伍数"，兼容不同字段名；拿不到返回 -1。"""
    for k in keys or ("solves", "solvedCount", "solved_count", "solveCount"):
        v = d.get(k) if isinstance(d, dict) else None
        if isinstance(v, bool):
            continue
        if isinstance(v, (int, float)):
            return max(-1, int(v))
        if isinstance(v, str) and v.strip().isdigit():
            return int(v.strip())
    return -1


def parse_hints(raw) -> list:
    """兼容各平台 hint 形状：["文本"] 或 [{"content": "..."}]；未解锁（无 content）的跳过。"""
    out = []
    if isinstance(raw, (str, dict)):          # 有的平台 hints 字段就是一句话 / 一个对象：别拆成一个个字符
        raw = [raw]
    elif not isinstance(raw, (list, tuple)):
        raw = []
    for h in raw:
        if isinstance(h, str):
            txt = h
        elif isinstance(h, dict):
            txt = h.get("content") or h.get("hint") or h.get("text") or ""
        else:
            txt = ""
        txt = str(txt).strip()
        if txt and txt not in out:
            out.append(txt)
    return out


@dataclass
class SubmitResult:
    # correct / incorrect / already_solved / ratelimited / pending / locked（平台拒收：次数用完、比赛暂停等）/ error
    status: str
    message: str = ""

    @property
    def correct(self) -> bool:
        """平台确认"这个 flag 是对的"。already_solved 不算：队伍已解出之后，很多平台（如 CTFd）
        不管交什么都回 already_solved，不能据此认定这次交的字符串就是 flag。"""
        return self.status == "correct"

    @property
    def team_solved(self) -> bool:
        return self.status == "already_solved"


# 平台类型元数据：驱动前端表单（需要哪些字段）
PLATFORM_TYPES = [
    {"id": "ctfd", "name": "CTFd", "fields": ["base_url", "cookie", "token"],
     "hint": "cookie 从浏览器复制整条（含 session=…）；或用 Settings→Access Tokens 的 token。"},
    {"id": "gzctf", "name": "GZCTF", "fields": ["base_url", "cookie", "game_id"],
     "hint": "cookie 含 GZCTF_Token=…；game_id 为比赛 id（URL 里的数字）。"},
    {"id": "generic", "name": "自定义 (通用 JSON API)", "fields": ["base_url", "cookie", "token", "config"],
     "hint": "适配任意有 JSON 接口的平台：在 config 里填接口路径与字段映射（默认按 CTFd 形状）。"},
]


DEFAULT_SUBMIT_INTERVAL = 6.0     # CTFd 默认每分钟最多 10 次提交
DEFAULT_MAX_DOWNLOAD_MB = 512.0


def _num(v, default: float) -> float:
    if v is None or v == "":
        return default
    try:
        return max(0.0, float(v))
    except (TypeError, ValueError):
        return default


def _unique_name(name: str, taken: set) -> str:
    """同一批附件里重名（如 a/flag.zip 与 b/flag.zip）时加序号，避免互相覆盖。"""
    if name not in taken:
        return name
    stem, ext = os.path.splitext(name)
    i = 1
    while f"{stem}_{i}{ext}" in taken:
        i += 1
    return f"{stem}_{i}{ext}"


def _origin(url: str) -> tuple:
    """(scheme, host, port)：判断两个 URL 是不是同一个站点。"""
    u = urllib.parse.urlsplit(url)
    port = u.port or {"http": 80, "https": 443}.get(u.scheme)
    return (u.scheme.lower(), (u.hostname or "").lower(), port)


class RateLimited(RuntimeError):
    """平台返回 HTTP 429（限流）。同步据此判断"这一轮别再请求这个平台"，不再从错误文字里找 "429"。"""


class _StripAuthOnCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    """跟随重定向时，目标换了站点就去掉 Cookie / Authorization。

    urllib 默认会把请求头原样带到重定向目标：平台把附件 302 到 S3 / 出题人的网盘时，队伍的
    会话 cookie 和 token 会一起发过去（S3 还会因为多了 Authorization 头拒绝预签名链接）。
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and _origin(newurl) != _origin(req.full_url):
            for h in ("Authorization", "Cookie"):
                new.remove_header(h)
        return new


_OPENER = urllib.request.build_opener(_StripAuthOnCrossHostRedirect)


class Platform:
    """平台适配器基类。子类实现 list_challenges / get_challenge / submit。"""

    def __init__(self, base_url: str, cookie: str = "", token: str = "",
                 timeout: int = 30, **extra):
        self.base = (base_url or "").rstrip("/")
        self.cookie = cookie or ""
        self.token = token or ""
        self.timeout = timeout
        self.extra = extra
        # 同一平台两次 flag 提交的最小间隔（秒，0=不限）；附件单个文件大小上限
        self.submit_interval = _num(extra.get("submit_interval"), DEFAULT_SUBMIT_INTERVAL)
        self.max_download_bytes = int(_num(extra.get("max_download_mb"), DEFAULT_MAX_DOWNLOAD_MB) * 1024 * 1024)

    # ---- 通用 HTTP（子类复用）----
    def _headers(self, json_body: bool = False, accept_json: bool = True) -> dict:
        h = {}
        if accept_json:
            h["Accept"] = "application/json"
        if self.token:
            h["Authorization"] = f"Token {self.token}"
        if self.cookie:
            h["Cookie"] = self.cookie
        if json_body:
            h["Content-Type"] = "application/json"
        return h

    def _request(self, method: str, path: str, headers: Optional[dict] = None,
                 body: Optional[bytes] = None) -> tuple[int, str]:
        url = path if path.startswith("http") else f"{self.base}{path}"
        req = urllib.request.Request(url, data=body, method=method)
        for k, v in (headers or self._headers()).items():
            if k.lower() in ("cookie", "authorization") and not self._same_site(url):
                continue                      # 凭据只发给平台自己
            req.add_header(k, v)
        try:
            with _OPENER.open(req, timeout=self.timeout) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", errors="replace")

    def _same_site(self, url: str) -> bool:
        return bool(self.base) and _origin(url) == _origin(self.base)

    def _get_json(self, path: str) -> dict:
        code, text = self._request("GET", path, self._headers())
        if code == 429:
            raise RateLimited(f"HTTP {code}: {text[:200]}")
        if code >= 400:
            raise RuntimeError(f"HTTP {code}: {text[:200]}")
        return json.loads(text) if text.strip() else {}

    def _attachment_url(self, furl) -> str:
        """附件链接 → 可以请求的绝对地址。按浏览器的规则解析相对地址（/ctf/files/x 不会再拼一遍前缀），
        路径和查询串里的空格、中文做百分号编码（已经编码过的 %XX 保持原样）。"""
        full = urllib.parse.urljoin(self.base + "/", str(furl).strip())
        u = urllib.parse.urlsplit(full)
        if u.scheme not in ("http", "https") or not u.netloc:
            raise ValueError(f"不支持的附件链接: {str(furl)[:120]}")
        path = urllib.parse.quote(u.path, safe="/%:@!$&'()*+,;=~")
        query = urllib.parse.quote(u.query, safe="=&%:@!$'()*+,;/?~")
        return urllib.parse.urlunsplit((u.scheme, u.netloc, path, query, ""))

    def download_files(self, ch: PlatformChallenge, dest_dir: str) -> list:
        """带 cookie/token 下载 ch.files 里的 URL：边下边写盘、超过大小上限放弃该文件、同名文件自动改名。
        某个链接有问题（格式不对、下载失败）只跳过这一个文件，不影响其它文件和其它题。"""
        from .. import sysenv   # 延迟导入，避免平台模块与运行时模块互相依赖
        os.makedirs(dest_dir, exist_ok=True)
        limit = self.max_download_bytes
        saved, taken = [], set()
        for furl in ch.files:
            tmp = None
            try:
                full = self._attachment_url(furl)
                raw = urllib.parse.unquote(os.path.basename(urllib.parse.urlsplit(full).path))
                name = _unique_name(sysenv.safe_filename(raw, "file.bin"), taken)
                path = os.path.join(dest_dir, name)
                req = urllib.request.Request(full)
                # 附件可能放在别的站点（出题人的网盘、对象存储）：只有平台自己的地址才带 cookie / token
                if self._same_site(full):
                    for k, v in self._headers(accept_json=False).items():
                        req.add_header(k, v)
                tmp = path + ".part"
                with _OPENER.open(req, timeout=self.timeout) as resp:
                    clen = resp.headers.get("Content-Length", "")
                    if clen.isdigit() and int(clen) > limit:
                        raise ValueError(f"文件 {int(clen)} 字节，超过上限 {limit} 字节")
                    size = 0
                    with open(tmp, "wb") as f:
                        while True:
                            chunk = resp.read(1 << 16)
                            if not chunk:
                                break
                            size += len(chunk)
                            if size > limit:
                                raise ValueError(f"文件超过上限 {limit} 字节")
                            f.write(chunk)
                os.replace(tmp, path)
                taken.add(name)
                saved.append(path)
            except Exception as e:  # noqa: BLE001
                log.warning("下载附件失败 %s: %s", str(furl)[:200], e)
                if tmp:
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
        return saved

    # ---- 子类实现 ----
    def list_challenges(self) -> list:
        raise NotImplementedError

    def get_challenge(self, ext_id: str) -> PlatformChallenge:
        raise NotImplementedError

    def submit(self, ext_id: str, flag: str) -> SubmitResult:
        raise NotImplementedError

    def test(self) -> tuple[bool, str]:
        """连通性测试：默认尝试拉一次题目列表。"""
        try:
            n = len(self.list_challenges())
            return True, f"连接成功，读到 {n} 道题"
        except Exception as e:  # noqa: BLE001
            return False, str(e)
