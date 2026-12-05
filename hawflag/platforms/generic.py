"""自定义平台适配器：用一份 JSON config 适配任意有 JSON 接口的平台。

默认按 CTFd 形状，所有字段可覆盖。config 示例（全部可选）：
{
  "list_path": "/api/v1/challenges",
  "items_key": "data",                      // 响应里数组所在的点分路径，""=响应本身是数组
  "id_field": "id", "name_field": "name", "cat_field": "category",
  "desc_field": "description", "files_field": "files", "value_field": "value",
  "detail_path": "/api/v1/challenges/{id}", // ""=不单独取详情
  "detail_items_key": "data",
  "submit_path": "/api/v1/challenges/attempt",
  "submit_method": "POST",
  "submit_body": "{\"challenge_id\": {id}, \"submission\": {flag}}",  // 模板，{id}{flag}
  "submit_body_raw": false,                 // true=body 直接是 flag 的裸 JSON 串
  "status_path": "data.status",             // 提交响应里状态的点分路径
  "correct_values": ["correct","already_solved"],
  "wrong_values": ["incorrect","wrong"]
}
"""
from __future__ import annotations

import json
import urllib.parse

from .base import Platform, PlatformChallenge, SubmitResult, parse_hints, solve_count

_DEF = {
    "list_path": "/api/v1/challenges", "items_key": "data",
    "id_field": "id", "name_field": "name", "cat_field": "category",
    "desc_field": "description", "files_field": "files", "value_field": "value",
    "solved_field": "solved_by_me", "hints_field": "hints", "solves_field": "solves",
    "detail_path": "/api/v1/challenges/{id}", "detail_items_key": "data",
    "submit_path": "/api/v1/challenges/attempt", "submit_method": "POST",
    "submit_body": '{"challenge_id": {id}, "submission": {flag}}',
    "submit_body_raw": False, "status_path": "data.status",
    "correct_values": ["correct"], "wrong_values": ["incorrect", "wrong"],
    "solved_values": ["already_solved"],      # "队伍已经解出"：不代表这次交的 flag 对
}


def _norm(v) -> str:
    """状态值统一成小写字符串再比较：false / 0 这类"假值"也要保留下来（很多平台用 {"correct": false} 表示答错）。"""
    if v is None:
        return ""
    if isinstance(v, bool):                    # 先判断 bool：它也是 int
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    return str(v).strip().lower()


def _vals(x) -> list:
    if x is None:
        return []
    if not isinstance(x, (list, tuple, set)):
        x = [x]                                # 配置里写成单个值（"correct_values": "ok"）时别按字符拆开
    return [_norm(i) for i in x]


def _dig(obj, path: str):
    if not path:
        return obj
    cur = obj
    for key in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(key)
        else:
            return None
    return cur


class GenericPlatform(Platform):
    def _cfg(self, k):
        c = self.extra.get("config") or {}
        return c.get(k, _DEF[k])

    def _to_chal(self, c: dict) -> PlatformChallenge:
        return PlatformChallenge(
            ext_id=str(c.get(self._cfg("id_field"))), name=c.get(self._cfg("name_field"), "") or "",
            category=c.get(self._cfg("cat_field"), "") or "", value=c.get(self._cfg("value_field"), 0) or 0,
            description=c.get(self._cfg("desc_field"), "") or "",
            files=list(c.get(self._cfg("files_field"), []) or []),
            solved=bool(c.get(self._cfg("solved_field"), False)),
            hints=parse_hints(c.get(self._cfg("hints_field"))),
            solves=solve_count(c, self._cfg("solves_field")))

    def list_challenges(self) -> list:
        res = self._get_json(self._cfg("list_path"))
        items = _dig(res, self._cfg("items_key"))
        if isinstance(items, dict):  # 可能是 {category:[...]}
            flat = []
            for v in items.values():
                flat += v or []
            items = flat
        return [self._to_chal(c) for c in (items or [])]

    def get_challenge(self, ext_id: str) -> PlatformChallenge:
        dp = self._cfg("detail_path")
        if not dp:
            for c in self.list_challenges():
                if c.ext_id == str(ext_id):
                    return c
            raise RuntimeError(f"未找到题目 {ext_id}")
        res = self._get_json(dp.replace("{id}", str(ext_id)))
        obj = _dig(res, self._cfg("detail_items_key")) or {}
        ch = self._to_chal(obj)
        ch.connection_info = obj.get("connection_info", "") or ""
        return ch

    def submit(self, ext_id: str, flag: str) -> SubmitResult:
        headers = self._headers(json_body=True)
        if self._cfg("submit_body_raw"):
            body = json.dumps(flag).encode()
        else:
            # {id} -> 数字或带引号字符串；{flag} -> 带引号的 JSON 字符串
            jid = str(int(ext_id)) if str(ext_id).isdigit() else json.dumps(str(ext_id))
            body = self._cfg("submit_body").replace("{id}", jid).replace("{flag}", json.dumps(flag)).encode()
        try:
            path = self._cfg("submit_path").replace("{id}", urllib.parse.quote(str(ext_id), safe=""))
            code, text = self._request(self._cfg("submit_method"), path, headers, body)
            if code >= 400:
                return SubmitResult("error", f"HTTP {code}: {text[:160]}")
            res = json.loads(text) if text.strip() else {}
        except Exception as e:  # noqa: BLE001
            return SubmitResult("error", str(e))
        status = _norm(_dig(res, self._cfg("status_path")))
        if status and status in _vals(self._cfg("solved_values")):
            return SubmitResult("already_solved", status)
        if status and status in _vals(self._cfg("correct_values")):
            return SubmitResult("correct", status)
        if status and status in _vals(self._cfg("wrong_values")):
            return SubmitResult("incorrect", status)
        if "ratelimit" in status or "too many" in status:
            return SubmitResult("ratelimited", status)
        return SubmitResult("error", f"未识别的状态: {status or text[:120]}")
