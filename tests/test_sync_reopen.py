"""平台同步打磨：平台中途放出新 hint 时，自动重开已放弃 / 卡住的题再试一轮。"""
import tempfile

import hawflag.platforms.sync as sync_mod
from hawflag.models import Status
from hawflag.platforms.base import PlatformChallenge


async def test_new_platform_hint_reopens_giveup(bb, monkeypatch):
    state = {"hints": []}

    class FakePlat:
        def list_challenges(self):
            return [PlatformChallenge("1", "alpha", "Crypto")]

        def get_challenge(self, ext_id):
            return PlatformChallenge(ext_id, "alpha", "Crypto", description="d", hints=list(state["hints"]))

        def download_files(self, ch, d):
            return []

    monkeypatch.setattr(sync_mod, "build_platform", lambda conn: FakePlat())
    conns = {"p": {"id": "p", "type": "ctfd", "base_url": "http://x"}}
    att = tempfile.mkdtemp()

    await sync_mod.sync_once(bb, conns, att)                 # 导入 alpha
    c = (await bb.list_challenges())[0]
    # 模拟这道题已经被放弃
    await bb.update_challenge(c.id, status=Status.GIVEUP)
    assert (await bb.get_challenge(c.id)).status == Status.GIVEUP

    # 平台放出新 hint → 本轮应把它重开成 triaged，并带上 hint
    state["hints"] = ["注意 nonce 复用"]
    rep = await sync_mod.sync_once(bb, conns, att)
    assert [n for _, n in rep.reopened] == ["alpha"]
    reopened = await bb.get_challenge(c.id)
    assert reopened.status == Status.TRIAGED
    assert [h.content for h in await bb.hints_after(c.id)] == ["注意 nonce 复用"]

    # 再同步同一个 hint：不重复、不再反复重开
    rep2 = await sync_mod.sync_once(bb, conns, att)
    assert rep2.reopened == [] and rep2.hints == []


async def test_running_challenge_not_reopened(bb, monkeypatch):
    """正在打的题（assigned>0）即使来新 hint 也不动它的状态（reset 只在未在打时生效）。"""
    state = {"hints": []}

    class FakePlat:
        def list_challenges(self):
            return [PlatformChallenge("1", "beta", "Pwn")]

        def get_challenge(self, ext_id):
            return PlatformChallenge(ext_id, "beta", "Pwn", description="d", hints=list(state["hints"]))

        def download_files(self, ch, d):
            return []

    monkeypatch.setattr(sync_mod, "build_platform", lambda conn: FakePlat())
    conns = {"p": {"id": "p", "type": "ctfd", "base_url": "http://x"}}
    att = tempfile.mkdtemp()
    await sync_mod.sync_once(bb, conns, att)
    c = (await bb.list_challenges())[0]
    await bb.claim_challenge(c.id)                            # 进入 running, assigned=1
    state["hints"] = ["h"]
    rep = await sync_mod.sync_once(bb, conns, att)
    assert rep.reopened == []                                # 在打的不重开
    assert (await bb.get_challenge(c.id)).status == Status.RUNNING
