"""CTFd 适配器：支持 Cookie 或 Access Token。

- Token：请求头 Authorization: Token <token>，提交无需 CSRF。
- Cookie：请求头 Cookie: <整条>；提交(POST)需要 CSRF nonce——从首页 HTML 的
  `csrfNonce` 里抓，作为 CSRF-Token 头带上。
"""
from __future__ import annotations

import json
import re

from .base import Platform, PlatformChallenge, SubmitResult, parse_hints, solve_count


class CTFdPlatform(Platform):
    def _csrf(self) -> str:
        if self.token:
            return ""
        code, html = self._request("GET", "/", {"Cookie": self.cookie} if self.cookie else {})
        m = re.search(r'csrfNonce[\'"]?\s*[:=]\s*[\'"]([0-9a-fA-F]+)', html)
        return m.group(1) if m else ""

    def list_challenges(self) -> list:
        res = self._get_json("/api/v1/challenges")
        out = []
        for c in res.get("data", []):
            out.append(PlatformChallenge(
                ext_id=str(c["id"]), name=c.get("name", ""), category=c.get("category", ""),
                value=c.get("value", 0) or 0, solved=bool(c.get("solved_by_me", False)),
                solves=solve_count(c)))
        return out

    def get_challenge(self, ext_id: str) -> PlatformChallenge:
        d = self._get_json(f"/api/v1/challenges/{ext_id}").get("data", {})
        return PlatformChallenge(
            ext_id=str(d.get("id", ext_id)), name=d.get("name", ""), category=d.get("category", ""),
            value=d.get("value", 0) or 0, description=d.get("description", "") or "",
            connection_info=d.get("connection_info", "") or "",
            files=list(d.get("files", []) or []), solved=bool(d.get("solved_by_me", False)),
            hints=parse_hints(d.get("hints")))

    def submit(self, ext_id: str, flag: str) -> SubmitResult:
        headers = self._headers(json_body=True)
        if self.cookie and not self.token:
            nonce = self._csrf()
            if nonce:
                headers["CSRF-Token"] = nonce
        body = json.dumps({"challenge_id": int(ext_id), "submission": flag}).encode()
        try:
            code, text = self._request("POST", "/api/v1/challenges/attempt", headers, body)
            try:
                parsed = json.loads(text) if text.strip() else {}
            except ValueError:
                parsed = {}                         # 403 时可能是 HTML 错误页
            data = (parsed.get("data") if isinstance(parsed, dict) else None) or {}
        except Exception as e:  # noqa: BLE001
            return SubmitResult("error", str(e))
        status = str(data.get("status") or "").strip().lower()
        message = str(data.get("message") or "")
        if code == 429 or status == "ratelimited":
            return SubmitResult("ratelimited", message)
        # 提交次数用完后 CTFd 对任何提交都回 403 + status=incorrect（"You have 0 tries remaining"）；比赛暂停、
        # 没登录也是 403。这些都不是"这个 flag 错了"：记成 incorrect 的话，正确的 flag 以后也交不上去了。
        # 只认 403：普通的错误提交是 200 + "You have N tries remaining."（N=10、20… 以及用掉最后一次的
        # "0 tries remaining" 都是），那是平台判过的错 flag，必须记成 incorrect。
        if code == 403:
            return SubmitResult("locked", message or f"HTTP {code}")
        if status in ("correct", "incorrect", "already_solved"):
            return SubmitResult(status, message)
        return SubmitResult("error", message or f"HTTP {code}: {text[:160]}")
