"""推送通知：解出 / 放弃 / 求助 / 平台新题 / 运行结束 等事件推到 IM。

渠道配置（页面「配置 → 推送」里填，存 settings.notify_channels）：
  {id, type, enabled, url, secret, bot_token, chat_id, events: [...], include_flag}
支持：feishu（飞书，可选签名）/ dingtalk（钉钉，可选加签）/ wecom（企业微信）/ telegram /
      slack / discord / bark / serverchan（Server酱）/ webhook（通用 JSON）。
只用标准库 urllib；发送在线程里跑，失败只记日志，绝不影响解题。
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import re
import logging
import time
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger("ctfswarm.notify")

EVENTS = {
    "solved": "解出",
    "giveup": "放弃",
    "help": "求助",
    "new_challenge": "平台新题",
    "team_solved": "队友已解",
    "run_end": "运行结束",
    "halted": "自动停止（时间/预算）",
    "approval": "命令等待批准",
    "injection": "疑似提示注入",
}
DEFAULT_EVENTS = ["solved"]

CHANNEL_TYPES = [
    {"id": "feishu", "name": "飞书", "fields": ["url", "secret"],
     "hint": "群机器人 Webhook 地址；开启了签名校验则填 secret。"},
    {"id": "dingtalk", "name": "钉钉", "fields": ["url", "secret"],
     "hint": "群机器人 Webhook 地址；安全设置选「加签」则填 SEC 开头的 secret。"},
    {"id": "wecom", "name": "企业微信", "fields": ["url"], "hint": "群机器人 Webhook 地址。"},
    {"id": "telegram", "name": "Telegram", "fields": ["bot_token", "chat_id", "url"],
     "hint": "填 Bot Token 与 chat_id；url 可留空（自建 API 代理时填 https://host）。"},
    {"id": "slack", "name": "Slack", "fields": ["url"], "hint": "Incoming Webhook 地址。"},
    {"id": "discord", "name": "Discord", "fields": ["url"], "hint": "频道 Webhook 地址。"},
    {"id": "bark", "name": "Bark (iOS)", "fields": ["url"], "hint": "形如 https://api.day.app/<你的 key>。"},
    {"id": "serverchan", "name": "Server酱", "fields": ["url"], "hint": "形如 https://sctapi.ftqq.com/<SendKey>.send。"},
    {"id": "webhook", "name": "通用 Webhook", "fields": ["url", "secret"],
     "hint": "POST JSON {event,title,text,challenge,flag}；填 secret 则带 X-Signature: sha256=HMAC(body)。"},
]


def _post_json(url: str, body: dict, headers: dict | None = None, timeout: int = 10) -> tuple[int, str]:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json; charset=utf-8")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def _api_ok(text: str, key: str, ok_value) -> bool:
    try:
        return json.loads(text).get(key) == ok_value
    except (ValueError, AttributeError):
        return False


def _clip(text: str, limit: int, by_bytes: bool = False) -> str:
    """把消息裁到渠道的长度上限：保留开头和结尾（结尾通常是 flag 那一行），省略中间。
    超长的消息平台会整条拒收，人就看不到求助 / 放弃的通知了。"""
    size = (lambda x: len(x.encode("utf-8"))) if by_bytes else len
    if size(text) <= limit:
        return text
    mark = "\n…（内容过长，中间省略，完整内容见控制台）…\n"
    room = limit - size(mark)
    head_n, tail_n = int(room * 0.7), room - int(room * 0.7)
    if by_bytes:      # 按字节裁，再丢掉被切断的半个字符
        raw = text.encode("utf-8")
        head = raw[:head_n].decode("utf-8", "ignore")
        tail = raw[len(raw) - tail_n:].decode("utf-8", "ignore")
    else:
        head, tail = text[:head_n], text[len(text) - tail_n:]
    return head + mark + tail


_MD_SPECIAL = re.compile(r"([\\*_~`|>#\[\]])")


def _escape_markdown(text: str) -> str:
    """Markdown 渠道（Discord / Server酱）：转义格式符号，否则 flag{__proto__} 会被显示成 flag{proto}（加粗 / 下划线），
    人照着抄就交错了。"""
    return _MD_SPECIAL.sub(r"\\\1", text)


def send_one(ch: dict, title: str, text: str, payload: dict | None = None) -> tuple[bool, str]:
    """同步发送到单个渠道，返回 (是否成功, 说明)。"""
    ok, msg, _mid = send_one_ex(ch, title, text, payload)
    return ok, msg


def send_one_ex(ch: dict, title: str, text: str, payload: dict | None = None) -> tuple:
    """同 send_one，另外返回平台的消息 id（Telegram 有；用于"回复这条消息=给这道题发提示"）。"""
    message_id = None
    typ = ch.get("type", "webhook")
    url = (ch.get("url") or "").strip()
    secret = (ch.get("secret") or "").strip()
    full = f"{title}\n{text}" if text else title
    try:
        if typ == "feishu":
            body: dict = {"msg_type": "text", "content": {"text": _clip(full, 18000, by_bytes=True)}}
            if secret:
                ts = str(int(time.time()))
                sign = base64.b64encode(hmac.new(f"{ts}\n{secret}".encode(), digestmod=hashlib.sha256).digest()).decode()
                body.update(timestamp=ts, sign=sign)
            code, resp = _post_json(url, body)
            ok = code < 400 and (_api_ok(resp, "code", 0) or _api_ok(resp, "StatusCode", 0))
        elif typ == "dingtalk":
            if secret:
                ts = str(int(time.time() * 1000))
                sign = base64.b64encode(hmac.new(secret.encode(), f"{ts}\n{secret}".encode(), hashlib.sha256).digest())
                url += ("&" if "?" in url else "?") + urllib.parse.urlencode({"timestamp": ts, "sign": sign.decode()})
            code, resp = _post_json(url, {"msgtype": "text", "text": {"content": _clip(full, 18000, by_bytes=True)}})
            ok = code < 400 and _api_ok(resp, "errcode", 0)
        elif typ == "wecom":
            # 企业微信文本消息上限 2048 字节（中文约 680 字）
            code, resp = _post_json(url, {"msgtype": "text", "text": {"content": _clip(full, 2000, by_bytes=True)}})
            ok = code < 400 and _api_ok(resp, "errcode", 0)
        elif typ == "telegram":
            token = (ch.get("bot_token") or "").strip()
            base = url.rstrip("/") if url else "https://api.telegram.org"
            code, resp = _post_json(f"{base}/bot{token}/sendMessage",
                                    {"chat_id": ch.get("chat_id", ""), "text": _clip(full, 4000)})
            ok = code < 400 and _api_ok(resp, "ok", True)
            if ok:
                try:
                    message_id = json.loads(resp).get("result", {}).get("message_id")
                except (ValueError, AttributeError):
                    message_id = None
        elif typ == "slack":
            # 关掉 mrkdwn 格式并转义 & < >：否则 *x* _x_ 会变成粗体 / 斜体，<!channel> 会 @ 全频道
            safe = _clip(full, 30000).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            code, resp = _post_json(url, {"text": safe, "mrkdwn": False})
            ok = code < 400
        elif typ == "discord":
            # 转义 Markdown；allowed_mentions 置空：题目名 / 求助内容里的 @everyone 不会真的 @ 所有人
            code, resp = _post_json(url, {"content": _clip(_escape_markdown(full), 1900),
                                          "allowed_mentions": {"parse": []}})
            ok = code < 400
        elif typ == "bark":
            code, resp = _post_json(url.rstrip("/"), {"title": title, "body": _clip(text or title, 1500),
                                                      "group": "HawFlag"})
            ok = code < 400 and (_api_ok(resp, "code", 200) or code == 200)
        elif typ == "serverchan":
            desp = _escape_markdown(_clip(text or title, 8000)).replace("\n", "\n\n")     # Markdown：换行要空一行
            code, resp = _post_json(url, {"title": title[:32], "desp": desp})
            ok = code < 400 and (_api_ok(resp, "code", 0) or _api_ok(resp, "errno", 0))
        else:  # webhook
            body = {"title": title, "text": text, **(payload or {})}
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers = {}
            if secret:
                headers["X-Signature"] = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
            code, resp = _post_json(url, body, headers)
            ok = code < 400
    except Exception as e:  # noqa: BLE001
        return False, str(e), None
    return ok, ("" if ok else f"HTTP {code}: {resp[:200]}"), message_id


class Notifier:
    """按事件把消息分发到订阅了该事件的渠道；全部异步并发、失败不抛。"""

    def __init__(self, channels: list | None = None):
        self.channels = [c for c in (channels or []) if c.get("enabled", True) and
                         (c.get("url") or c.get("bot_token"))]

    def wants(self, event: str) -> list:
        out = []
        for c in self.channels:
            evs = c.get("events")
            if evs is None:            # 没配过才用默认；配成空列表 = 用户把事件全取消了，什么都不推
                evs = DEFAULT_EVENTS
            if event in evs:
                out.append(c)
        return out

    async def notify(self, event: str, title: str, text: str = "", challenge=None, flag: str = "") -> list:
        """返回 [(渠道 id, 消息 id)]（只含能拿到消息 id 的渠道，如 Telegram）。"""
        targets = self.wants(event)
        if not targets:
            return []
        sent: list = []

        async def one(ch):
            body = text
            if flag and ch.get("include_flag", True):
                body = (body + "\n" if body else "") + f"flag: {flag}"
            payload = {"event": event, "flag": flag if ch.get("include_flag", True) else "",
                       "challenge": ({"id": challenge.id, "name": challenge.name,
                                      "category": challenge.category} if challenge else None)}
            if challenge is not None and ch.get("type") == "telegram" and ch.get("inbound"):
                body += f"\n（直接回复这条消息 = 给《{challenge.name}》的 agent 发提示）"
            ok, msg, mid = await asyncio.to_thread(send_one_ex, ch, f"[HawFlag] {title}", body, payload)
            if not ok:
                log.warning("推送到 %s(%s) 失败: %s", ch.get("id"), ch.get("type"), msg)
            elif mid is not None:
                sent.append((ch.get("id"), mid))

        await asyncio.gather(*(one(c) for c in targets), return_exceptions=True)
        return sent


def test_channel(ch: dict) -> tuple[bool, str]:
    return send_one(ch, "[HawFlag] 测试推送", "如果你看到这条消息，说明推送渠道配置正确。",
                    {"event": "test"})
