"""前端静态检查：脚本语法、脚本引用的元素 id、界面文字的翻译（英 / 日 / 韩）、Markdown 渲染的安全性
（语法、翻译和渲染检查需要 node，没有就跳过）。"""
import json
import os
import re
import shutil
import subprocess
from html.parser import HTMLParser

import pytest

from ctfswarm.paths import WEB_DIR

NODE = shutil.which("node")
need_node = pytest.mark.skipif(not NODE, reason="需要 node")
CJK = re.compile(r"[一-鿿]")

# 不需要翻译的：语言切换按钮本身（各语言用自己的名字）、英文界面里故意保留中文的"切换到中文"、
# 以及整句由正则翻译、但抽取时被 HTML 标签 / 模板变量切开的片段
ALLOW_UNTRANSLATED = {"中", "中文", "日", "日本語", "切换到中文", ")}。agent 会被提醒不要照做。", "/hint 题号 内容",
                      "请求头 X-CTFSwarm-Signature: sha256="}


def _read(name):
    with open(os.path.join(WEB_DIR, name), encoding="utf-8") as f:
        return f.read()


def _ui_strings():
    """页面和脚本里的中文界面文字（模板里带变量的片段跳过：它们靠正则翻译）。"""
    found = set()

    class P(HTMLParser):
        skip = 0

        def handle_starttag(self, tag, attrs):
            if tag in ("script", "style", "textarea", "code"):
                self.skip += 1
            for k, v in attrs:
                if k in ("placeholder", "title") and v and CJK.search(v):
                    found.add(v.strip())

        def handle_endtag(self, tag):
            if tag in ("script", "style", "textarea", "code"):
                self.skip = max(0, self.skip - 1)

        def handle_data(self, data):
            if not self.skip and CJK.search(data):
                found.add(" ".join(data.split()))

    for page in ("index.html", "login.html"):
        P().feed(_read(page))
    # 整行注释、以及标了 i18n-skip 的行（各语言自带的标签，本来就不经过词典）不算界面原文
    src = re.sub(r"(?m)^\s*//.*$|^.*// i18n-skip.*$", "", _read("app.js"))
    for a, b, c in re.findall(r'"((?:[^"\\\n]|\\.)*)"|\'((?:[^\'\\\n]|\\.)*)\'|`((?:[^`\\]|\\.)*)`', src, flags=re.S):
        s = a or b or c
        if not CJK.search(s):
            continue
        s = re.sub(r"\$\{(?:[^{}]|\{[^{}]*\})*\}", "\x00", s)
        for frag in re.split(r"<[^>]*>", s):
            for part in re.split(r"[\"']", frag):
                t = " ".join(part.split())
                if CJK.search(t) and "\x00" not in t and "${" not in t:     # 嵌套模板切开的残片也算带变量
                    found.add(t)
    return sorted(found)


@need_node
@pytest.mark.parametrize("name", ["app.js", "i18n.js", "i18n-en.js", "i18n-ja.js", "i18n-ko.js", "markdown.js"])
def test_scripts_parse(name):
    r = subprocess.run([NODE, "--check", os.path.join(WEB_DIR, name)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


def test_element_ids_used_by_the_script_exist():
    html, js = _read("index.html"), _read("app.js")
    used = set(re.findall(r'\$\("([\w-]+)"\)', js))
    defined = set(re.findall(r'\bid="([\w-]+)"', html)) | set(re.findall(r'\bid="([\w-]+)"', js))
    assert not sorted(used - defined)


@pytest.mark.parametrize("lang", ["en", "ja", "ko"])
def test_dictionary_has_no_conflicting_duplicates(lang):
    s = _read(f"i18n-{lang}.js")
    body = s[s.index("const dict = {"):s.index("const patterns = [")] if "const dict = {" in s else ""
    seen, bad = {}, []
    for k, v in re.findall(r'"((?:[^"\\]|\\.)*)":\s*"((?:[^"\\]|\\.)*)"', body):
        if k in seen and seen[k] != v:
            bad.append(k)
        seen.setdefault(k, v)
    assert not bad, bad        # 同一个中文后写的会覆盖先写的：两处要的意思不同就得换个说法


_HARNESS = r"""
const fs = require("fs"), path = require("path");
const [web, lang] = process.argv.slice(1);
global.window = {}; global.navigator = {language: "en-US", languages: ["en-US"]};
global.localStorage = {getItem: () => lang, setItem() {}};
global.MutationObserver = class { observe() {} };
global.document = {readyState: "complete", title: "x", documentElement: {},
  body: {nodeType: 1, childNodes: [], getAttribute: () => null, classList: {contains: () => false}, tagName: "BODY"}};
for (const f of ["i18n-en.js", "i18n-ja.js", "i18n-ko.js", "i18n.js"])
  new Function(fs.readFileSync(path.join(web, f), "utf8"))();
const t = window.I18N.t, known = window.I18N.known, out = {lang: window.I18N.lang, missing: [], unstable: []};
for (const s of JSON.parse(fs.readFileSync(0, "utf8"))) {
  const a = t(s);
  if (!known(s)) out.missing.push(s);          // 日文里"保存""停止"和中文写法一样：按"有没有译文"判断，不按"变没变"
  else if (t(a) !== a) out.unstable.push([s, a, t(a)]);
}
console.log(JSON.stringify(out));
"""


def _translate_all(lang, strings):
    r = subprocess.run([NODE, "-e", _HARNESS, WEB_DIR, lang], input=json.dumps(strings),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    res = json.loads(r.stdout)
    assert res["lang"] == lang
    return res


@need_node
@pytest.mark.parametrize("lang", ["en", "ja", "ko"])
def test_every_ui_string_has_a_stable_translation(lang):
    strings = _ui_strings()
    assert len(strings) > 300                                  # 抽取本身没坏
    res = _translate_all(lang, strings)
    assert sorted(set(res["missing"]) - ALLOW_UNTRANSLATED) == []
    # 翻译结果再翻一次必须不变：否则 MutationObserver 会来回改写（日文译文里也有汉字，最容易撞上别的中文原文）
    assert res["unstable"] == []


_PACKS = r"""
const fs = require("fs"), path = require("path");
global.window = {};
const web = process.argv[1], out = {};
for (const lang of ["en", "ja", "ko"]) {
  new Function(fs.readFileSync(path.join(web, `i18n-${lang}.js`), "utf8"))();
  const p = window.I18N_PACKS[lang]((s) => s);
  out[lang] = {keys: Object.keys(p.dict).sort(), values: p.dict,
               patterns: p.patterns.map(([re, rep]) => [re.source, typeof rep === "string" ? rep : null])};
}
console.log(JSON.stringify(out));
"""


@need_node
def test_language_packs_cover_the_same_strings():
    r = subprocess.run([NODE, "-e", _PACKS, WEB_DIR], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    packs = json.loads(r.stdout)
    en = packs["en"]
    for lang in ("ja", "ko"):
        p = packs[lang]
        assert sorted(set(en["keys"]) - set(p["keys"])) == [], f"{lang} 缺少译文"
        assert sorted(set(p["keys"]) - set(en["keys"])) == [], f"{lang} 有英文包里没有的键"
        assert [x[0] for x in p["patterns"]] == [x[0] for x in en["patterns"]], f"{lang} 的 patterns 和英文包对不上"
        for (src, en_rep), (_, rep) in zip(en["patterns"], p["patterns"]):
            if en_rep is not None and rep is not None:           # 字符串替换：占位符 $1 $2… 一个都不能少
                assert sorted(set(re.findall(r"\$\d", en_rep))) == sorted(set(re.findall(r"\$\d", rep))), (lang, src, rep)
        empty = [k for k, v in p["values"].items() if not str(v).strip()]
        assert not empty, (lang, empty[:5])


_MD = r"""
const fs = require("fs");
global.window = {};
new Function(fs.readFileSync(process.argv[1], "utf8"))();
const cases = JSON.parse(fs.readFileSync(0, "utf8"));
console.log(JSON.stringify(cases.map(c => window.mdToHtml(c))));
"""


@need_node
def test_markdown_renderer_is_safe_and_handles_common_syntax():
    cases = [
        "<img src=x onerror=alert(1)>",
        '[x](javascript:alert(1)) [y](https://a.example/" onmouseover="alert(1))',
        "```\n<script>alert(1)</script>\n```",
        "# T\n\n**b** *i* `c<d>`\n\n1. one\n2. two\n   - sub\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n> q\n\n---\nflag{a_b_c}",
        "![remote](https://tracker.example/p.png)",
    ]
    r = subprocess.run([NODE, "-e", _MD, os.path.join(WEB_DIR, "markdown.js")], input=json.dumps(cases),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    for html in out:
        assert "<script" not in html and "<img" not in html and "javascript:" not in html.replace("[x](javascript:", "")
        assert not re.search(r"<a [^>]*\son\w+=", html)               # 链接上不会多出事件属性
    assert "&lt;img src=x onerror=alert(1)&gt;" in out[0]
    assert '<a href="https://a.example/' not in out[1] or "&quot;" in out[1]
    assert "&lt;script&gt;" in out[2]
    doc = out[3]
    for frag in ("<h1>T</h1>", "<strong>b</strong>", "<em>i</em>", "<code>c&lt;d&gt;</code>", "<ol><li>one</li><li>two<ul><li>sub</li></ul></li></ol>",
                 "<th>a</th>", "<td>2</td>", "<blockquote>", "<hr>", "flag{a_b_c}"):
        assert frag in doc, frag
    assert "<img" not in out[4] and 'href="https://tracker.example/p.png"' in out[4]      # 图片不自动加载
