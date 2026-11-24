// 界面多语言：中文是原文；English / 日本語 / 한국어 按语言包翻译（i18n-en.js / i18n-ja.js / i18n-ko.js）。
// 用 MutationObserver 翻译页面上出现的所有界面文字（含动态渲染的表格、提示条、toast），渲染代码不用改。
// 只翻界面文字：agent 输出、题目名、线索内容、题解正文等数据不翻（见 SKIP_CLASSES）。
// 某种语言还没翻译的文字退回英文，英文也没有就保持中文原文。
(function () {
  const LANGS = {zh: "中文", en: "English", ja: "日本語", ko: "한국어"};
  const HTML_LANG = {zh: "zh-CN", en: "en", ja: "ja", ko: "ko"};
  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "TEXTAREA", "CODE", "PRE", "INPUT"]);
  // 注意：主区容器也叫 .content，所以活动流的事件正文单独判断（.ev 里的 .content），不能直接按类名跳过
  const SKIP_CLASSES = ["digest", "flagtxt", "modeltxt", "mono", "entries", "agent", "cchip", "files-tbl", "hint-body", "nt"];
  const CJK = /[一-鿿]/;

  function detect() {
    let l = "";
    try { l = localStorage.getItem("ctfswarm-lang") || ""; } catch (e) { l = ""; }
    if (LANGS[l]) return l;
    for (const n of (navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || ""])) {
      const x = String(n).toLowerCase();
      for (const code of ["zh", "ja", "ko", "en"]) if (x === code || x.startsWith(code + "-")) return code;
    }
    return "en";
  }
  const packs = window.I18N_PACKS || {};
  let lang = detect();
  if (lang !== "zh" && typeof packs[lang] !== "function") lang = typeof packs.en === "function" ? "en" : "zh";

  // 查词典前把连续空白压成一个空格：HTML 里换行缩进的文字也能命中
  const norm = (x) => x.replace(/\s+/g, " ").trim();
  const dicts = [], patterns = [];
  const lookup = (s) => {
    const k = norm(s);
    for (const d of dicts) if (d[k] !== undefined) return d[k];
    return undefined;
  };
  const T = (s) => t(String(s));   // 给语言包里的替换函数翻译片段用（词典 + 正则；t 在下面定义，调用时已就绪）
  if (lang !== "zh") {
    for (const code of lang === "en" ? ["en"] : [lang, "en"]) {   // 当前语言 → 英文兜底
      if (typeof packs[code] !== "function") continue;
      const p = packs[code](T) || {};
      const d = {};
      for (const k in (p.dict || {})) d[norm(k)] = p.dict[k];
      dicts.push(d);
      patterns.push(...(p.patterns || []));
    }
  }

  function t(s) {
    if (lang === "zh" || !s || !CJK.test(s)) return s;
    const k = norm(s), lead = s.match(/^\s*/)[0], trail = s.match(/\s*$/)[0];
    const v = lookup(k);
    if (v !== undefined) return lead + v + trail;
    for (const [re, rep] of patterns) {
      if (!re.test(k)) continue;
      // 字符串替换里 ([\s\S]*) 抓到的是拼在后面的原因 / 报错（"保存失败：<服务端返回的原因>"）：这一段也查一遍词典，
      // 不然前半句翻译了、后半句还是中文。只做整句精确匹配，题目名之类的数据不会被误翻
      const tail = typeof rep === "string" && re.source.includes("([\\s\\S]*)");
      return lead + (tail ? k.replace(re, (...g) => rep.replace(/\$(\d)/g, (_, n) => T(g[+n] || ""))) : k.replace(re, rep)) + trail;
    }
    return s;
  }
  function skipped(el) {
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) {
      if (SKIP_TAGS.has(e.tagName)) return true;
      if (e.classList && SKIP_CLASSES.some(c => e.classList.contains(c))) return true;
      if (e.classList && e.classList.contains("content") && e.parentElement && e.parentElement.closest(".ev")) return true;
    }
    return false;
  }
  // 记下自己写进去的文字：日文译文里也有汉字，不记的话 MutationObserver 会把译文当原文再查一遍
  const WROTE = new WeakMap();
  function translate(node) {
    if (lang === "zh" || !node) return;
    if (node.nodeType === 3) {
      if (node.parentElement && skipped(node.parentElement)) return;
      const v = node.nodeValue;
      if (!v || !CJK.test(v) || WROTE.get(node) === v) return;
      const nv = t(v);
      if (nv !== v) { WROTE.set(node, nv); node.nodeValue = nv; }
      return;
    }
    if (node.nodeType !== 1) return;
    const attrs = () => {
      for (const a of ["placeholder", "title", "aria-label"]) {
        const v = node.getAttribute && node.getAttribute(a);
        if (!v || !CJK.test(v)) continue;
        const mine = WROTE.get(node);
        if (mine && mine[a] === v) continue;
        // 只在确实翻译了时才写回：写回同样的值也会触发 MutationObserver，词典里没有的文字会无限循环卡死页面
        const nv = t(v);
        if (nv !== v) { WROTE.set(node, Object.assign(mine || {}, {[a]: nv})); node.setAttribute(a, nv); }
      }
    };
    // 输入框只翻提示文字（placeholder），不碰用户输入的内容
    if (node.tagName === "INPUT" || node.tagName === "TEXTAREA") { attrs(); return; }
    if (skipped(node)) return;
    attrs();
    for (const c of node.childNodes) translate(c);
  }
  function setLang(l) {
    if (!LANGS[l]) return;
    try { localStorage.setItem("ctfswarm-lang", l); } catch (e) { /* 隐私模式等：只对当前页面生效 */ }
    location.reload();
  }
  // known(s)：这段文字有没有译文（日文里"保存""停止"这类词和中文写法一样，不能靠"译文和原文不同"来判断）
  const known = (s) => { const k = norm(String(s)); return lookup(k) !== undefined || patterns.some(([re]) => re.test(k)); };
  window.I18N = {t, known, get lang() { return lang; }, langs: LANGS};
  window.setLang = setLang;
  document.documentElement.lang = HTML_LANG[lang];
  if (lang === "zh") return;
  const start = () => {
    document.title = t(document.title);
    translate(document.body);
    new MutationObserver(muts => {
      for (const m of muts) {
        if (m.type === "characterData") translate(m.target);
        else if (m.type === "attributes") translate(m.target);
        else m.addedNodes.forEach(translate);
      }
    }).observe(document.body, {childList: true, subtree: true, characterData: true, attributes: true,
      attributeFilter: ["placeholder", "title", "aria-label"]});
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
