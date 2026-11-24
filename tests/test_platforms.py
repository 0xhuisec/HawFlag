import tempfile

from ctfswarm.platforms import build_platform, PLATFORM_TYPES
from ctfswarm.platforms.ctfd import CTFdPlatform
from ctfswarm.platforms.generic import GenericPlatform
from ctfswarm.platforms.gzctf import GZCTFPlatform


def test_ctfd_cookie_flow(mock_ctf):
    c = CTFdPlatform(base_url=mock_ctf, cookie="session=abc; x=1")
    assert len(c.list_challenges()) == 1
    d = c.get_challenge("1")
    assert d.connection_info == "nc h 1" and d.files
    saved = c.download_files(d, tempfile.mkdtemp())
    assert saved and open(saved[0]).read() == "BINDATA"
    assert c.submit("1", "flag{bad}").status == "incorrect"
    assert c.submit("1", "flag{ok}").correct


def test_generic_custom_mapping(mock_ctf):
    g = GenericPlatform(base_url=mock_ctf, cookie="x=1", config={
        "list_path": "/g/list", "items_key": "items", "id_field": "cid",
        "name_field": "title", "cat_field": "cat", "detail_path": "",
        "submit_path": "/g/submit", "submit_body": '{"id":{id},"flag":{flag}}',
        "status_path": "result", "correct_values": ["ok"], "wrong_values": ["nope"]})
    ls = g.list_challenges()
    assert ls[0].ext_id == "10" and ls[0].name == "gg" and ls[0].category == "pwn"
    assert g.submit("10", "flag{bad}").status == "incorrect"
    assert g.submit("10", "flag{gen}").correct


def test_gzctf_grouped_and_async_submit(mock_ctf):
    z = GZCTFPlatform(base_url=mock_ctf, cookie="GZCTF_Token=t", game_id="1")
    zl = z.list_challenges()
    assert zl[0].ext_id == "5" and zl[0].category == "Web"
    zd = z.get_challenge("5")
    assert zd.connection_info == "h:1" and zd.files
    assert z.submit("5", "flag{gz}").correct


def test_factory_and_types():
    assert {t["id"] for t in PLATFORM_TYPES} == {"ctfd", "gzctf", "generic"}
    assert isinstance(build_platform({"type": "gzctf", "base_url": "http://x", "game_id": "1"}), GZCTFPlatform)
    assert isinstance(build_platform({"type": "unknown-xyz"}), GenericPlatform)  # 兜底
