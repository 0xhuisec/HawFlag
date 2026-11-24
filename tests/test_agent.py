import os
import tempfile

from ctfswarm.agents.base import run_agent_loop, _trim_history
from ctfswarm.config import Config, LLMEndpoint, RuntimeConfig, SwarmConfig
from ctfswarm.llm import LLMResult
from ctfswarm.tools.core import build_core_tools
from ctfswarm.tools.registry import ToolContext, ToolRegistry
from ctfswarm.paths import BUILTIN_SKILLS_DIR


class FakeClient:
    def __init__(self, script):
        self.script = list(script)
        self.i = 0

    async def chat(self, messages, tools=None, tool_choice="auto", temperature=None):
        if self.i < len(self.script):
            r = self.script[self.i]
            self.i += 1
            return r
        return LLMResult(content="done", tool_calls=[])


def _cfg(tmp):
    return Config(solver=LLMEndpoint("x", "k", "m"), triage=LLMEndpoint("x", "k", "m"),
                  swarm=SwarmConfig(max_steps=10),
                  runtime=RuntimeConfig(workdir=tmp, db_path=os.path.join(tmp, "db"),
                                        skill_dir=BUILTIN_SKILLS_DIR))


async def test_react_loop_solves(bb):
    tmp = tempfile.mkdtemp()
    cid = await bb.add_challenge("c1", category="web")
    ch = await bb.get_challenge(cid)
    reg = ToolRegistry()
    for t in build_core_tools():
        reg.register(t)
    ctx = ToolContext(config=_cfg(tmp), bb=bb, challenge=ch, workdir=tmp, agent_name="s1")
    script = [
        LLMResult(content="", tool_calls=[{"id": "1", "name": "run_shell", "arguments": '{"command":"echo flag{t_1}"}'}]),
        LLMResult(content="", tool_calls=[{"id": "2", "name": "submit_flag", "arguments": '{"flag":"flag{t_1}"}'}]),
    ]
    res = await run_agent_loop(FakeClient(script), "sys", "user", reg, ctx, max_steps=10, tool_category="web")
    assert res.done_reason == "solved" and ctx.solved_flag == "flag{t_1}"


def test_trim_history_keeps_protocol_and_shrinks():
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    for i in range(20):
        msgs.append({"role": "assistant", "content": "",
                     "tool_calls": [{"id": str(i), "type": "function",
                                     "function": {"name": "run_shell", "arguments": "{}"}}]})
        msgs.append({"role": "tool", "tool_call_id": str(i), "name": "run_shell", "content": "X" * 5000})
    before = sum(len(m.get("content") or "") for m in msgs)
    _trim_history(msgs, budget=20000, keep_recent=6)
    after = sum(len(m.get("content") or "") for m in msgs)
    assert len(msgs) == 42           # 一条不删 → tool_call↔tool 配对完整
    assert after < before and after < 40000
    assert msgs[0]["content"] == "s" and msgs[1]["content"] == "u"   # system/user 不动
    assert msgs[-1]["content"] == "X" * 5000                          # 最近的保留完整
