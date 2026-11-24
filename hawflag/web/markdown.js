// 极简 Markdown → HTML（显示题解用，零依赖）。
// 安全：先把全文按 HTML 转义，再只生成白名单里的标签；链接只允许 http(s)，图片不加载（只显示成链接），
// 所以题解里就算有模型抄进来的 <script>、onerror= 之类，也只会原样显示成文字。
// 支持：标题、段落、粗体 / 斜体、行内代码、代码块（``` / ~~~）、有序 / 无序列表（含缩进的子项、项里缩进的代码块）、
// 引用、表格、分隔线、链接。
// 性能：题解可能被题目内容"注入"、也可能是任何人保存的，所以所有正则都不能在恶意输入上回溯成平方 / 立方；
// 有歧义的部分（标题结尾的 #、表格分隔行）用代码逐字符处理，引用最多嵌套 MAX_QUOTE 层。
(function (root) {
  const ESC = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"};
  const escHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ESC[c]);

  // 行内格式（输入已转义）：先把行内代码换成占位符，免得里面的 * [ ] 被当成格式
  function inline(s) {
    const codes = [];
    s = s.replace(/`([^`]+)`/g, (m, c) => { codes.push(c); return "\u0000" + (codes.length - 1) + "\u0000"; });
    // 图片不加载远程资源：显示成链接。[ ] 里不允许再出现 [：否则一长串 "![![![" 每个都要扫到行尾
    s = s.replace(/!\[([^\][]*)\]\((https?:\/\/[^\s)]+)\)/g, (m, t, u) =>
      `<a href="${u}" target="_blank" rel="noopener noreferrer">${t || u}</a>`);
    s = s.replace(/\[([^\][]+)\]\((https?:\/\/[^\s)]+)\)/g, (m, t, u) =>
      `<a href="${u}" target="_blank" rel="noopener noreferrer">${t}</a>`);
    // 粗体里不跨过另一个 **：否则一长串没有配对的 ** 每个都要扫到段尾（平方）
    s = s.replace(/\*\*(?=\S)((?:[^*]|\*(?!\*))*?\S)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/(^|[^*\w])\*(?=\S)([^*]*?\S)\*(?![*\w])/g, "$1<em>$2</em>");
    // _斜体_ 不支持：flag{a_b_c}、snake_case 这类在题解里太常见
    return s.replace(/\u0000(\d+)\u0000/g, (m, i) => `<code>${codes[+i]}</code>`);
  }

  const LIST = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;
  // 围栏后面的信息串用 (.*) 一次吃到行尾，再单独检查有没有反引号（原来的 \s*…[^`]*$ 在长空白上会平方回溯）
  const FENCE = /^\s{0,3}(`{3,}|~{3,})\s*([\w+#.-]*)(.*)$/;
  const LIST_FENCE = /^(\s+)(`{3,}|~{3,})\s*([\w+#.-]*)(.*)$/;     // 列表项里缩进的代码块
  const CLOSE_FENCE = /^\s*(`{3,}|~{3,})\s*$/;
  const MAX_QUOTE = 8;                                              // 引用最多嵌套几层（再深就当普通文字）
  const fenceOk = (m) => m && !m[m.length - 1].includes("`");
  const codeBlock = (lang, body) =>
    `<pre><code${lang ? ` class="lang-${lang.replace(/[^\w+#.-]/g, "")}"` : ""}>${body.join("\n")}</code></pre>`;

  // 表格分隔行 |---|:--:| …：逐格检查（一条大正则在长空白上会平方回溯）
  function isTableSep(l) {
    let s = l.trim();
    if (s.startsWith("|")) s = s.slice(1);
    if (s.endsWith("|")) s = s.slice(0, -1);
    const cells = s.split("|");
    return cells.length > 0 && cells.every(c => /^:?-{3,}:?$/.test(c.trim()));
  }
  // 标题：# 后面的整行拿出来，再去掉结尾的 #（前面得是空白，"C#" 不动）
  function heading(line) {
    const m = line.match(/^\s{0,3}(#{1,6})\s+(.*)$/);
    if (!m) return null;
    let t = m[2].trimEnd(), j = t.length;
    while (j && t[j - 1] === "#") j--;
    if (j < t.length && (j === 0 || /\s/.test(t[j - 1]))) t = t.slice(0, j).trimEnd();
    return [m[1].length, t];
  }
  // 从 lines[i] 开始收集代码块正文，到同类、不短于开头的围栏为止（没有就到结尾）；strip=每行最多去掉几格缩进
  function fenceBody(lines, i, ch, len, strip) {
    const body = [];
    while (i < lines.length) {
      const c = lines[i].match(CLOSE_FENCE);
      if (c && c[1][0] === ch && c[1].length >= len) { i++; break; }
      const l = lines[i++];
      body.push(strip ? l.replace(/^\s+/, (w) => w.slice(Math.min(w.length, strip))) : l);
    }
    return [body, i];
  }

  function renderItem(it) {
    return `<li>${inline(it.text)}${it.out.map(p => typeof p === "string" ? p : `<div>${inline(p.t)}</div>`).join("")}</li>`;
  }
  function addText(o, t) {             // 代码块后面的续行：接在代码块下面，不并回第一行
    const p = o.out[o.out.length - 1];
    if (typeof p === "string") o.out.push({t}); else p.t += " " + t;
  }
  function closeSubs(it) {             // 子列表收尾：变成这一项里的一段 HTML（后面还可能接代码块 / 续行）
    if (!it.subs) return;
    const st = it.subs.ordered ? "ol" : "ul";
    it.out.push(`<${st}>${it.subs.items.map(renderItem).join("")}</${st}>`);
    it.subs = null;
  }

  function blocks(lines, depth) {     // lines：已转义的行；depth：引用嵌套层数
    const out = [], para = [];
    const flush = () => { if (para.length) { out.push(`<p>${inline(para.join(" "))}</p>`); para.length = 0; } };
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      let m = line.match(FENCE);
      if (fenceOk(m)) {                                // 代码块
        flush();
        const [body, next] = fenceBody(lines, i + 1, m[1][0], m[1].length, 0);
        out.push(codeBlock(m[2], body));
        i = next; continue;
      }
      const h = heading(line);
      if (h) {
        flush();
        out.push(`<h${h[0]}>${inline(h[1])}</h${h[0]}>`);
        i++; continue;
      }
      if (/^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(line)) { flush(); out.push("<hr>"); i++; continue; }
      if (/^\s{0,3}&gt;/.test(line)) {                  // 引用（> 已被转义成 &gt;）
        flush();
        const q = [];
        while (i < lines.length && /^\s{0,3}&gt;/.test(lines[i])) q.push(lines[i++].replace(/^\s{0,3}&gt;\s?/, ""));
        // 嵌套太深（恶意输入几万层 >）不再递归：剩下的当成一段文字
        out.push(`<blockquote>${depth < MAX_QUOTE ? blocks(q, depth + 1) : `<p>${inline(q.map(l => l.trim()).join(" "))}</p>`}</blockquote>`);
        continue;
      }
      if (LIST.test(line)) {
        flush();
        const first = line.match(LIST);
        const ordered = /^\d/.test(first[2]), base = first[1].length, items = [];
        while (i < lines.length) {
          const cur = lines[i], last = items[items.length - 1];
          if (!cur.trim()) {
            // 空行：后面紧跟的还是这个列表的内容（同类的下一项、子项、缩进的续行 / 代码块）就不结束列表，
            // 否则 "1. a\n\n2. b" 会变成两个都从 1 开始的列表
            let j = i; while (j < lines.length && !lines[j].trim()) j++;
            if (j >= lines.length || !last) break;
            const nm = lines[j].match(LIST), ind = lines[j].length - lines[j].trimStart().length;
            const keep = nm ? (nm[1].length > base + 1 || /^\d/.test(nm[2]) === ordered) : ind > base;
            if (!keep) break;
            i = j; continue;
          }
          const fm = last && /^\s/.test(cur) ? cur.match(LIST_FENCE) : null;
          if (fenceOk(fm)) {                             // 项里缩进的代码块：原样保留换行和缩进
            const ind = fm[1].length;
            const [body, next] = fenceBody(lines, i + 1, fm[2][0], fm[2].length, ind);
            const html = codeBlock(fm[3], body);
            if (last.subs && ind > last.subs.indent + 1) last.subs.items[last.subs.items.length - 1].out.push(html);
            else { closeSubs(last); last.out.push(html); }
            i = next; continue;
          }
          const lm = cur.match(LIST);
          if (lm && lm[1].length > base + 1 && last) {      // 缩进的子项：挂到上一项下面（只支持两层）
            if (!last.subs) last.subs = {ordered: /^\d/.test(lm[2]), indent: lm[1].length, items: []};
            last.subs.items.push({text: lm[3], out: []});
            i++;
          } else if (lm) {
            if (last) closeSubs(last);
            items.push({text: lm[3], subs: null, out: []});
            i++;
          } else if (last && /^\s+\S/.test(cur)) {     // 列表项的续行
            const t = cur.trim();
            const o = last.subs ? last.subs.items[last.subs.items.length - 1] : last;
            if (o.out.length) addText(o, t); else o.text += " " + t;
            i++;
          } else break;
        }
        items.forEach(closeSubs);
        const tag = ordered ? "ol" : "ul", start = ordered ? parseInt(first[2], 10) : 1;
        // 被代码块等打断后接着编号的有序列表（"2. …"）：从原来的号接着数
        out.push(`<${tag}${start !== 1 ? ` start="${start}"` : ""}>${items.map(renderItem).join("")}</${tag}>`);
        continue;
      }
      if (/^\s*\|.*\|\s*$/.test(line) && i + 1 < lines.length && isTableSep(lines[i + 1])) {
        flush();
        const cells = (l) => l.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map(c => inline(c.trim()));
        const head = cells(line), rows = [];
        i += 2;
        while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) rows.push(cells(lines[i++]));
        out.push(`<div class="table-wrap"><table class="tbl"><thead><tr>${head.map(c => `<th>${c}</th>`).join("")}</tr></thead>` +
          `<tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`);
        continue;
      }
      if (!line.trim()) { flush(); i++; continue; }
      para.push(line.trim());
      i++;
    }
    flush();
    return out.join("\n");
  }

  root.mdToHtml = function (src) {
    const text = String(src == null ? "" : src).replace(/\u0000/g, "").replace(/\r\n?/g, "\n");
    return blocks(escHtml(text).split("\n"), 0);
  };
})(typeof window !== "undefined" ? window : globalThis);
