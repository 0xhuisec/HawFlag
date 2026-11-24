"""第 11 轮：前端问题的回归测试。
Markdown 渲染（恶意输入下的线性时间、列表里的代码块、有序列表续号）、审批规则文本的往返、
登录页在地址带 #/页面 时的跳转，以及若干界面逻辑的静态检查（需要 node 的测试没有 node 就跳过）。"""
import json
import os
import re
import shutil
import subprocess

import pytest

from ctfswarm.paths import WEB_DIR

NODE = shutil.which("node")
need_node = pytest.mark.skipif(not NODE, reason="需要 node")


def _read(name):
    with open(os.path.join(WEB_DIR, name), encoding="utf-8") as f:
        return f.read()


def _node(script, *args, stdin="", timeout=60):
    r = subprocess.run([NODE, "-e", script, *args], input=stdin, capture_output=True, text=True, timeout=timeout)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


_MD = r"""
const fs = require("fs");
global.window = {};
new Function(fs.readFileSync(process.argv[1], "utf8"))();
const cases = JSON.parse(fs.readFileSync(0, "utf8"));
console.log(JSON.stringify(cases.map(c => {
  const t = Date.now();
  let html = null, err = null;
  try { html = window.mdToHtml(c); } catch (e) { err = String(e); }
  return {ms: Date.now() - t, html, err};
})));
"""


def _md(cases, timeout=60):
    return _node(_MD, os.path.join(WEB_DIR, "markdown.js"), stdin=json.dumps(cases), timeout=timeout)


@need_node
def test_markdown_is_fast_on_adversarial_input():
    n = 40000                                        # 题解长度上限
    cases = [
        "# a" + " " * n + "b",                        # 标题：原来 .*?\s*#*\s*$ 立方回溯，几分钟
        "# a" + "\t " * (n // 2) + "b",
        "> " * (n // 2) + "x",                       # 引用：原来每层递归一次，几万层直接爆栈
        "```" + " " * n + "`",                       # 围栏信息串
        "| a |\n" + " " * n + "x",                   # 表格分隔行
        "| a |\n|---" + " " * n + "x",
        "**x " * (n // 4),                           # 一长串没配对的 **
        "![" * (n // 2),
        "[" * (n // 2) + "](http://a",
        "- a\n" + "\n" * n,
        "- a\n  ```\n" + "  x\n" * (n // 4),
        "1. a\n\n" * (n // 6),
    ]
    out = _md(cases, timeout=30)
    for c, r in zip(cases, out):
        assert r["err"] is None, (c[:20], r["err"])
        assert r["ms"] < 1500, (c[:20], r["ms"])


@need_node
def test_markdown_headings_and_deep_quotes():
    out = _md(["# Title ##\n## C#\n### a # b #\n#nope", "> " * 50 + "deep"])
    doc = out[0]["html"]
    assert "<h1>Title</h1>" in doc and "<h2>C#</h2>" in doc and "<h3>a # b</h3>" in doc and "<p>#nope</p>" in doc
    deep = out[1]["html"]
    assert out[1]["err"] is None and "deep" in deep and deep.count("<blockquote>") <= 10


@need_node
def test_markdown_code_blocks_inside_list_items_and_continued_numbering():
    src = ("1. 第一步\n   ```python\n   def f():\n       return '<x>'\n   ```\n   然后这样\n"
           "2. 第二步\n   - 子项\n     ```\n     nc host 1\n     ```\n"
           "3. 第三步\n```\nraw\n```\n4. 第四步\n\n5. 第五步")
    html = _md([src])[0]["html"]
    # 代码块原样保留换行和缩进（相对列表项去掉 3 格），内容照样转义
    assert '<pre><code class="lang-python">def f():\n    return &#39;&lt;x&gt;&#39;</code></pre>' in html
    assert "<div>然后这样</div>" in html
    assert "<li>子项<pre><code>nc host 1</code></pre></li>" in html
    assert "```" not in html.split("<pre><code>raw")[0]           # 没有被并成一行的反引号
    # 列表外的代码块打断了列表：后面的 "4." 接着编号；空行隔开的同类项还在同一个列表里
    assert '<ol start="4"><li>第四步</li><li>第五步</li></ol>' in html
    assert html.count("<ol") == 2


_RULES = r"""
const fs = require("fs");
const src = fs.readFileSync(process.argv[1], "utf8");
const a = src.indexOf("const rulesToText"), b = src.indexOf("async function loadConfig");
const f = new Function(src.slice(a, b) + "; return {rulesToText, textToRules};")();
const rules = JSON.parse(fs.readFileSync(0, "utf8"));
const once = f.textToRules(f.rulesToText(rules));
const twice = f.textToRules(f.rulesToText(once));
const legacy = f.textToRules("curl .*\\|\\s*sh  #\nrm -rf  # 删除");
console.log(JSON.stringify({once, twice, legacy}));
"""


@need_node
def test_approval_rules_survive_repeated_load_save():
    rules = [{"pattern": r"\bnmap\b", "reason": ""}, {"pattern": "rm -rf /", "reason": "删根目录"},
             {"pattern": "a # b", "reason": "正则里带井号也行"}]
    r = _node(_RULES, os.path.join(WEB_DIR, "app.js"), stdin=json.dumps(rules))
    assert r["once"] == rules and r["twice"] == rules
    # 以前存坏的 "正则  #"（说明为空）读回来修好
    assert r["legacy"] == [{"pattern": r"curl .*\|\s*sh", "reason": ""}, {"pattern": "rm -rf", "reason": "删除"}]


_ENTER = r"""
const fs = require("fs");
const src = fs.readFileSync(process.argv[1], "utf8");
const body = src.slice(src.indexOf("function enter()"));
const fn = body.slice(0, body.indexOf("\n}\n") + 2);
const res = [];
for (const [pathname, hash] of [["/", "#/dash"], ["/", ""], ["/login", "#/chal"]]) {
  const ev = [];
  const location = {pathname, hash, reload: () => ev.push("reload")};
  Object.defineProperty(location, "href", {set: (v) => ev.push("href:" + v)});
  new Function("location", fn + "; enter();")(location);
  res.push(ev);
}
console.log(JSON.stringify(res));
"""


@need_node
def test_login_success_reloads_even_with_a_view_hash():
    # 地址是 /#/dash 时设置 location.href = "/#/dash" 只是页内跳转，不会重新加载：必须 reload
    res = _node(_ENTER, os.path.join(WEB_DIR, "login.html"))
    assert res == [["reload"], ["reload"], ["href:/#/chal"]]


def test_login_page_static_checks():
    html = _read("login.html")
    assert 'location.href = "/" + location.hash; return;' not in html
    assert html.count("enter(); return;") == 2                       # 登录 + 初始化（含 409）
    assert "setup-code=" in html and "history.replaceState" in html   # 终端链接里的初始化码照样自动填
    assert '$("su").value.trim()' in html and "请输入管理员用户名" in html


def test_console_logic_static_checks():
    js = _read("app.js")
    # 对话框：焦点在按钮上时 Enter 交给按钮自己（「取消」上按 Enter 不能变成确定）
    assert 'a.tagName === "BUTTON" && d.contains(a)) return;' in js
    # 已在配置页再点「配置」不会冲掉未保存的修改；切换密钥存储只刷新那一块
    assert 'if (v === "config" && (changed || !CFG_DIRTY)) loadConfig();' in js
    sw = js[js.index("async function switchSecrets"):js.index("function showSecrets")]
    assert not re.search(r"(?m)^\s*loadConfig\(\);", sw)
    # 测试平台 / 推送前的隐式保存：检查结果并同步原名字
    for fn in ("async function testPlatform", "async function testNotify"):
        body = js[js.index(fn):js.index("\n}\n", js.index(fn))]
        assert "syncOrigIds(" in body and "if (!s.ok)" in body
    assert "badPlatformConfig()" in js[js.index("async function saveConfig"):]
    # 题解编辑：离开前确认、编辑框不在时自愈、覆盖人工编辑前确认、渲染失败有退路
    assert "if (WU.editing && !$(\"wuEdit\")) WU.editing = false;" in js
    assert "leaveWriteupEdit()" in js[js.index("async function closeDrawer"):js.index("async function renderDrawer")]
    gen = js[js.index("async function genWriteup"):js.index("function editWriteup")]
    assert 'w.source === "edited"' in gen and "uiConfirm(" in gen
    assert "mdToHtml(content)" not in js.replace("try { return mdToHtml(content); }", "")
    # 定时刷新不重画没变化的抽屉；展开过的输出记在 EXPANDED 里
    assert "renderDrawer({soft: true})" in js and "EXPANDED.has(e.id)" in js
    # 改密码后用新会话重连事件流，而不是被旧会话的 auth 事件踢回登录页
    assert "connectSSE(); toast(\"密码已修改" in js
    # 比赛名：两处一致（nt），只有管理员能切换
    assert '<option class="nt"' in js and '$("wsSel").disabled = !can("admin")' in js


def test_platform_import_is_admin_only_in_ui():
    html = _read("index.html")
    assert '<div class="panel collapsible need-admin" id="importPanel">' in html
    assert re.search(r'class="btn sm need-admin" onclick="togglePanel\(\'importPanel\'\)"', html)
    js = _read("app.js")
    assert re.search(r'if \(can\("admin"\)\) items\.push\(\{group: "操作", label: "从平台拉题"', js)
