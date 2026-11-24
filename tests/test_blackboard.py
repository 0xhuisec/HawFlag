from ctfswarm.models import Status


async def test_atomic_claim(bb):
    cid = await bb.add_challenge("c1", category="web")
    assert await bb.claim_challenge(cid) is True
    assert await bb.claim_challenge(cid) is False  # 已 running，重复领取失败


async def test_global_fact_cross_challenge(bb):
    c1 = await bb.add_challenge("c1")
    await bb.add_fact("复用凭据 admin:pw", challenge_id=None, kind="cred", source="t")
    facts = await bb.search_facts(query="admin", challenge_id=c1)
    assert any("pw" in f.content for f in facts)


async def test_release_counter_and_stuck(bb):
    cid = await bb.add_challenge("c1")
    await bb.claim_challenge(cid)                 # assigned=1, running
    await bb.release_challenge(cid, solved=False)  # assigned=0 -> stuck
    ch = await bb.get_challenge(cid)
    assert ch.status == Status.STUCK and ch.assigned == 0


async def test_release_solved_keeps_flag(bb):
    cid = await bb.add_challenge("c1")
    await bb.claim_challenge(cid)
    await bb.join_challenge(cid)                  # assigned=2 (两个 worker)
    await bb.release_challenge(cid, solved=True, flag="flag{x}")
    ch = await bb.get_challenge(cid)
    assert ch.status == Status.SOLVED and ch.flag == "flag{x}"
    # 另一个 worker 释放不应清掉已存 flag/状态
    await bb.release_challenge(cid, solved=False)
    ch = await bb.get_challenge(cid)
    assert ch.status == Status.SOLVED and ch.flag == "flag{x}"


async def test_events_after(bb):
    cid = await bb.add_challenge("c1")
    await bb.add_event("a", "note", "n1", cid)
    await bb.add_event("a", "note", "n2", cid)
    evs = await bb.events_after(0)
    assert [e.content for e in evs] == ["n1", "n2"]
    assert await bb.events_after(evs[-1].id) == []


async def test_find_by_conn_scoped(bb):
    await bb.add_challenge("c1", platform="ctfd", ext_id="1", platform_conn="connA")
    assert await bb.find_by_conn("connA", "1") is not None
    assert await bb.find_by_conn("connB", "1") is None  # 不同连接不串
