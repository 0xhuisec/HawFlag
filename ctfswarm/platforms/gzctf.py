"""GZCTF 适配器：Cookie（GZCTF_Token=…）+ game_id。

GZCTF 提交是异步的：POST 提交后拿到 submissionId，再轮询 status 端点。
不同版本接口略有差异，这里做尽量稳健的解析与兜底。
"""
from __future__ import annotations

import json
import time

from .base import Platform, PlatformChallenge, SubmitResult, parse_hints, solve_count

_STATUS_MAP = {
    "accepted": "correct", "solvedbyothers": "correct",
    "wronganswer": "incorrect", "wrong": "incorrect",
    "cheatdetected": "incorrect", "invalid": "error",
}


class GZCTFPlatform(Platform):
    @property
    def gid(self) -> str:
        return str(self.extra.get("game_id", "")).strip()

    def _game(self, path: str) -> str:
        return f"/api/game/{self.gid}{path}"

    def list_challenges(self) -> list:
        if not self.gid:
            raise RuntimeError("GZCTF 需要 game_id")
        res = self._get_json(self._game("/challenges"))
        out = []
        # 形如 {category: [ {id,title,category,score,solved} ]}
        groups = res.get("data", res) if isinstance(res, dict) else {}
        if isinstance(groups, dict):
            for cat, items in groups.items():
                for c in (items or []):
                    out.append(PlatformChallenge(
                        ext_id=str(c.get("id")), name=c.get("title", ""),
                        category=c.get("category", cat) or cat, value=c.get("score", 0) or 0,
                        solved=bool(c.get("solved", False)),
                        solves=solve_count(c, "solvedCount", "solved_count", "solves")))
        elif isinstance(groups, list):
            for c in groups:
                out.append(PlatformChallenge(
                    ext_id=str(c.get("id")), name=c.get("title", ""),
                    category=c.get("category", ""), value=c.get("score", 0) or 0,
                    solved=bool(c.get("solved", False))))
        return out

    def get_challenge(self, ext_id: str) -> PlatformChallenge:
        d = self._get_json(self._game(f"/challenges/{ext_id}"))
        d = d.get("data", d)
        ctx = d.get("context", {}) or {}
        files = []
        if ctx.get("url"):
            files.append(ctx["url"])
        return PlatformChallenge(
            ext_id=str(ext_id), name=d.get("title", ""), category=d.get("category", ""),
            value=d.get("score", 0) or 0,
            description=(d.get("content", "") or "") + _hints(d.get("hints")),
            connection_info=ctx.get("instanceEntry", "") or "", files=files,
            solved=bool(d.get("solved", False)), hints=parse_hints(d.get("hints")))

    def submit(self, ext_id: str, flag: str) -> SubmitResult:
        try:
            code, text = self._request("POST", self._game(f"/challenges/{ext_id}"),
                                       self._headers(json_body=True),
                                       json.dumps(flag).encode())  # body 是裸 JSON 字符串
            if code >= 400:
                return SubmitResult("error", f"HTTP {code}: {text[:160]}")
            parsed = json.loads(text) if text.strip() else {}
            sid = parsed.get("data", parsed) if isinstance(parsed, dict) else parsed
        except Exception as e:  # noqa: BLE001
            return SubmitResult("error", str(e))
        # 轮询状态
        for _ in range(8):
            try:
                st = self._get_json(self._game(f"/challenges/{ext_id}/status/{sid}"))
                raw = st.get("data", st) if isinstance(st, dict) else st
                if isinstance(raw, dict):   # 某些版本返回 {"status": "..."}
                    raw = raw.get("status") or raw.get("Status") or ""
                status = str(raw).strip().lower().replace("_", "")
                if status in _STATUS_MAP:
                    return SubmitResult(_STATUS_MAP[status], raw if isinstance(raw, str) else "")
                if status in ("flagsubmitted", "pending", "queued", ""):
                    time.sleep(1)
                    continue
                time.sleep(1)
            except Exception as e:  # noqa: BLE001
                return SubmitResult("error", str(e))
        return SubmitResult("pending", "提交已受理，状态未在限定时间内确定，可稍后重试")


def _hints(hints) -> str:
    if not hints:
        return ""
    if isinstance(hints, list):
        return "\n\n提示:\n" + "\n".join(f"- {h}" for h in hints)
    return ""
