"""从 IM 回到 agent：回复推送消息 = 给那道题发提示；另外支持几个简单命令。

- Telegram：后台长轮询 getUpdates（在内网/NAT 后也能用），只接受配置的那个 chat 的消息；
- 其它 IM / 自建机器人：POST /api/inbound/<渠道id>，正文用渠道的 secret 做 HMAC-SHA256 签名
  （请求头 X-CTFSwarm-Signature: sha256=<hex>），正文 {"text": "...", "challenge": 题号或题名(可选)}。
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import urllib.parse
import urllib.request

log = logging.getLogger("ctfswarm.inbound")

HELP = ("可用命令：\n"
        "/hint <题号或题名> <内容>  给 agent 发提示（也可以直接回复某道题的推送消息）\n"
        "/status  看解题进度\n"
        "/approve <审批号>  /deny <审批号>  处理等待批准的命令")


def verify_signature(secret: str, body: bytes, header: str) -> bool:
    if not secret or not header or not header.startswith("sha256="):
        return False
    want = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(header[7:], want)


class InboundHandler:
    """把一条 IM 消息变成动作（发提示 / 查进度 / 审批），返回要回给 IM 的文字。"""

    def __init__(self, get_bb):
        self.get_bb = get_bb          # 当前比赛工作区的黑板（工作区会切换，所以每次现取）

    async def _find(self, bb, key: str):
        key = (key or "").strip().lstrip("#")
        if not key:
            return None
        if key.isdigit():
            c = await bb.get_challenge(int(key))
            if c:
                return c
        cs = await bb.list_challenges()
        exact = [c for c in cs if c.name == key]
        if exact:
            return exact[0]
        fuzzy = [c for c in cs if key.lower() in c.name.lower()]
        return fuzzy[0] if len(fuzzy) == 1 else None

    async def _hint(self, bb, c, content: str, who: str) -> str:
        content = content.strip()
        if not content:
            return "提示内容为空"
        await bb.add_hint(c.id, content[:4000], source="human")
        await bb.add_event(who or "im", "help", f"人工提示（来自 IM）：{content[:300]}", c.id)
        live = "，在打的 agent 下一步就会收到" if c.status == "running" else "，下次开打时会带上"
        return f"已发给《{c.name}》{live}"

    async def _status(self, bb) -> str:
        cs = await bb.list_challenges()
        counts: dict = {}
        for c in cs:
            counts[c.status] = counts.get(c.status, 0) + 1
        label = {"solved": "已解", "running": "进行中", "stuck": "卡住", "giveup": "放弃", "paused": "暂停",
                 "pending": "待处理", "triaged": "待处理"}
        parts = [f"{label.get(k, k)} {v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])]
        running = [f"#{c.id} {c.name}" for c in cs if c.status == "running"][:10]
        text = f"共 {len(cs)} 题：" + "，".join(parts)
        if running:
            text += "\n进行中：" + "；".join(running)
        pending = await bb.list_approvals("pending", 5)
        if pending:
            text += "\n等待批准：" + "；".join(f"#{a['id']} {a['reason']}" for a in pending)
        return text

    async def handle(self, text: str, reply_challenge=None, who: str = "") -> str:
        bb = self.get_bb()
        text = (text or "").strip()
        if text.startswith("/"):
            head, _, rest = text.partition(" ")
            cmd = head.split("@")[0].lower()          # Telegram 群里是 /cmd@机器人名
            if cmd == "/hint":
                target, _, content = rest.strip().partition(" ")
                c = await self._find(bb, target)
                if c is None:
                    return f"找不到题目「{target}」（用题号，或题名里独一无二的一段）"
                return await self._hint(bb, c, content, who)
            if cmd == "/status":
                return await self._status(bb)
            if cmd in ("/approve", "/deny"):
                aid = rest.strip().lstrip("#")
                if not aid.isdigit():
                    return f"用法：{cmd} <审批号>"
                ok = await bb.decide_approval(int(aid), "approved" if cmd == "/approve" else "denied", who or "im")
                return (f"已{'批准' if cmd == '/approve' else '拒绝'} #{aid}" if ok
                        else f"#{aid} 已经处理过或不存在")
            return HELP
        if reply_challenge:
            c = await bb.get_challenge(int(reply_challenge))
            if c is None:
                return "这条推送对应的题目已经不在了"
            return await self._hint(bb, c, text, who)
        return HELP


class TelegramPoller:
    """后台长轮询一个 Telegram 机器人。offset 存在全局 kv 里，重启后不会重复处理旧消息。"""

    def __init__(self, channel: dict, handler: InboundHandler, control, get_bb):
        self.ch = channel
        self.handler = handler
        self.control = control
        self.get_bb = get_bb
        self.token = channel.get("bot_token", "")
        self.chat = str(channel.get("chat_id", "")).strip()
        self.base = (channel.get("url") or "https://api.telegram.org").rstrip("/")
        self.key = "tg_offset:" + hashlib.sha1(self.token.encode()).hexdigest()[:12]

    def _call(self, method: str, params: dict, timeout: float = 30):
        data = urllib.parse.urlencode(params).encode()
        req = urllib.request.Request(f"{self.base}/bot{self.token}/{method}", data=data, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))

    async def run(self) -> None:
        offset = int(await self.control.get_kv(self.key) or 0)
        while True:
            try:
                res = await asyncio.to_thread(self._call, "getUpdates",
                                              {"offset": offset, "timeout": 20,
                                               "allowed_updates": json.dumps(["message"])}, 30)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                log.warning("Telegram 收消息失败（%s）：%s；10 秒后重试", self.ch.get("id"), e)
                await asyncio.sleep(10)
                continue
            for upd in res.get("result", []) if isinstance(res, dict) else []:
                offset = max(offset, int(upd.get("update_id", 0)) + 1)
                await self._on_update(upd)
            await self.control.set_kv(self.key, str(offset))

    async def _on_update(self, upd: dict) -> None:
        msg = upd.get("message") or {}
        if str((msg.get("chat") or {}).get("id", "")) != self.chat:
            return                                     # 只认配置的那个聊天，防止陌生人给 agent 塞指令
        text = msg.get("text") or ""
        if not text:
            return
        reply_cid = None
        rt = msg.get("reply_to_message")
        if rt:
            reply_cid = await self.get_bb().challenge_for_notify(self.ch.get("id", ""), rt.get("message_id"))
        sender = msg.get("from") or {}
        who = "tg:" + str(sender.get("username") or sender.get("first_name") or sender.get("id") or "?")
        try:
            answer = await self.handler.handle(text, reply_cid, who)
        except Exception as e:  # noqa: BLE001
            answer = f"处理失败：{e}"
        try:
            await asyncio.to_thread(self._call, "sendMessage",
                                    {"chat_id": self.chat, "text": answer,
                                     "reply_to_message_id": msg.get("message_id")}, 15)
        except Exception as e:  # noqa: BLE001
            log.warning("Telegram 回复失败：%s", e)
