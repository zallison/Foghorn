// markdown.js — minimal dependency-free Markdown → HTML renderer for the
// bundled plugin docs (docs/plugins/*.md). Covers the syntax those docs use:
// ATX headings, fenced code blocks, pipe tables, nested ordered/unordered
// lists, paragraphs, and inline code / bold / italic / links.
// All text is HTML-escaped first; only the markup below is introduced.
(function () {
  "use strict";
  const FH = (window.FH = window.FH || {});

  function inline(text) {
    let s = FH.esc(text);
    const code = [];
    s = s.replace(/`([^`]+)`/g, function (_m, inner) {
      code.push(inner);
      return "\u0001" + (code.length - 1) + "\u0001";
    });
    s = s.replace(
      /\[([^\]]*)\]\((https?:\/\/[^\s)]+)\)/g,
      '<a href="$2" rel="noopener">$1</a>'
    );
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/(^|[\s(])\*([^*\s][^*]*?)\*(?=[\s).,:;!?]|$)/g, "$1<em>$2</em>");
    // \u0001 is the intentional sentinel wrapping protected code spans.
    // eslint-disable-next-line no-control-regex
    return s.replace(/\u0001(\d+)\u0001/g, function (_m, i) {
      return "<code>" + code[Number(i)] + "</code>";
    });
  }

  const LIST_RE = /^(\s*)(?:([-*])|(\d+)\.)\s+(.*)$/;
  const FENCE_RE = /^```(.*)$/;
  const HEAD_RE = /^(#{1,6})\s+(.*)$/;
  const TABLE_SEP_RE = /^\s*\|?[\s:|-]+\|?\s*$/;

  // ---------- fenced-code colouring ----------
  // Same visual language as the Config page (.c comment, .k key, .n
  // number/string, .b boolean — styled under .md-code in styles.css) plus
  // the app's JSON tokens (.json-key/.json-str/.json-num/.json-lit).
  // Everything is escaped; only span markup is introduced.

  // Index of a YAML comment start: '#' at line start or after whitespace,
  // outside quotes. -1 when the value carries no comment.
  function yamlCommentIndex(s) {
    let inS = false;
    let inD = false;
    for (let i = 0; i < s.length; i += 1) {
      const c = s[i];
      if (c === "'" && !inD) inS = !inS;
      else if (c === '"' && !inS) inD = !inD;
      else if (c === "#" && !inS && !inD && (i === 0 || /\s/.test(s[i - 1]))) return i;
    }
    return -1;
  }

  function yamlValueHtml(val) {
    const cut = yamlCommentIndex(val);
    const before = cut >= 0 ? val.slice(0, cut) : val;
    const code = before.replace(/\s+$/, "");
    const gap = before.slice(code.length); // spacing kept: <pre> preserves it
    const com = cut >= 0 ? val.slice(cut) : "";
    let out;
    if (/^(true|false|null|~)$/i.test(code)) out = '<span class="b">' + FH.esc(code) + "</span>";
    else if (/^-?\d+(\.\d+)?$/.test(code)) out = '<span class="n">' + FH.esc(code) + "</span>";
    else if (/^["']/.test(code)) out = '<span class="n">' + FH.esc(code) + "</span>";
    else out = FH.esc(code);
    return out + FH.esc(gap) + (com ? '<span class="c">' + FH.esc(com) + "</span>" : "");
  }

  function colorizeYaml(text) {
    return String(text)
      .split("\n")
      .map(function (line) {
        if (/^\s*#/.test(line)) return '<span class="c">' + FH.esc(line) + "</span>";
        const m = /^(\s*)(-\s+)?([A-Za-z0-9_."'/-]+)(:\s*)(.*)$/.exec(line);
        if (!m) {
          // List scalar or continuation: tint a trailing comment only.
          const cut = yamlCommentIndex(line);
          return cut >= 0
            ? FH.esc(line.slice(0, cut)) + '<span class="c">' + FH.esc(line.slice(cut)) + "</span>"
            : FH.esc(line);
        }
        return (
          m[1] + (m[2] || "") + '<span class="k">' + FH.esc(m[3]) + "</span>" + m[4] + yamlValueHtml(m[5])
        );
      })
      .join("\n");
  }

  const JSON_TOKEN_RE =
    /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;

  function colorizeJson(text) {
    let out = "";
    let last = 0;
    let m;
    JSON_TOKEN_RE.lastIndex = 0;
    while ((m = JSON_TOKEN_RE.exec(text)) !== null) {
      out += FH.esc(text.slice(last, m.index));
      if (m[1] !== undefined) {
        out +=
          '<span class="json-' + (m[2] !== undefined ? "key" : "str") + '">' +
          FH.esc(m[1]) + "</span>";
        if (m[2] !== undefined) out += FH.esc(m[2]);
      } else if (m[3] !== undefined) {
        out += '<span class="json-lit">' + m[3] + "</span>";
      } else {
        out += '<span class="json-num">' + m[4] + "</span>";
      }
      last = JSON_TOKEN_RE.lastIndex;
    }
    out += FH.esc(text.slice(last));
    return out;
  }

  const BASH_TOKEN_RE = /('(?:[^']|\\')*'|"(?:[^"\\]|\\.)*")|(#[^\n]*)/g;

  function colorizeBash(text) {
    let out = "";
    let last = 0;
    let m;
    BASH_TOKEN_RE.lastIndex = 0;
    while ((m = BASH_TOKEN_RE.exec(text)) !== null) {
      out += FH.esc(text.slice(last, m.index));
      if (m[1] !== undefined) out += '<span class="n">' + FH.esc(m[1]) + "</span>";
      else out += '<span class="c">' + FH.esc(m[2]) + "</span>";
      last = BASH_TOKEN_RE.lastIndex;
    }
    out += FH.esc(text.slice(last));
    return out;
  }

  function colorizeFence(text, lang) {
    if (lang === "yaml" || lang === "yml") return colorizeYaml(text);
    if (lang === "json") return colorizeJson(text);
    if (lang === "bash" || lang === "sh" || lang === "shell" || lang === "console" || lang === "zsh") {
      return colorizeBash(text);
    }
    if (!lang) {
      // Unlabelled fence: colour only when it is unmistakably JSON.
      const t = text.trim();
      if (t && (t[0] === "{" || t[0] === "[")) {
        try {
          const parsed = JSON.parse(t);
          if (parsed && typeof parsed === "object") return colorizeJson(text);
        } catch {
          /* not JSON — leave plain */
        }
      }
    }
    return FH.esc(text);
  }

  FH.markdown = function (src) {
    const lines = String(src || "").split(/\r\n|\n/);
    let out = "";
    let para = [];
    let i = 0;
    // Stack of open lists: {ordered, indent, liOpen}. indent = leading-space
    // level (2 spaces per nesting level), so deeper items nest inside the
    // parent list item.
    const stack = [];

    function closeLists() {
      while (stack.length) {
        const top = stack.pop();
        if (top.liOpen) out += "</li>";
        out += top.ordered ? "</ol>" : "</ul>";
      }
    }

    function flushPara() {
      if (!para.length) return;
      // Join soft-wrapped lines first so inline markup may span them.
      out += "<p>" + inline(para.join(" ")) + "</p>";
      para = [];
    }

    while (i < lines.length) {
      const line = lines[i];

      // Fenced code block.
      const fence = FENCE_RE.exec(line);
      if (fence) {
        closeLists();
        flushPara();
        const info = fence[1].trim();
        const langMatch = /^([a-z][a-z0-9]*)/.exec(info.toLowerCase());
        const lang = langMatch ? langMatch[1] : "";
        const body = [];
        i += 1;
        while (i < lines.length && !FENCE_RE.test(lines[i])) {
          body.push(lines[i]);
          i += 1;
        }
        i += 1; // closing fence
        out +=
          "<pre class=\"md-code\">" +
          (lang ? '<span class="md-code__lang">' + lang + "</span>" : "") +
          "<code>" + colorizeFence(body.join("\n"), lang) + "</code></pre>";
        continue;
      }

      // Heading.
      const head = HEAD_RE.exec(line);
      if (head) {
        closeLists();
        flushPara();
        const level = head[1].length;
        out += "<h" + level + ">" + inline(head[2]) + "</h" + level + ">";
        i += 1;
        continue;
      }

      // Pipe table (header row + separator row, then body rows).
      if (/^\s*\|/.test(line) && i + 1 < lines.length && TABLE_SEP_RE.test(lines[i + 1]) && /---/.test(lines[i + 1])) {
        closeLists();
        flushPara();
        const rows = [];
        while (i < lines.length && /^\s*\|/.test(lines[i])) {
          rows.push(lines[i]);
          i += 1;
        }
        const cells = function (row) {
          const parts = row.trim().replace(/^\|/, "").replace(/\|$/, "").split("|");
          return parts.map(function (c) {
            return c.trim();
          });
        };
        let html = '<div class="md-tablewrap"><table><thead><tr>';
        cells(rows[0]).forEach(function (c) {
          html += "<th>" + inline(c) + "</th>";
        });
        html += "</tr></thead><tbody>";
        for (let r = 2; r < rows.length; r += 1) {
          html += "<tr>";
          cells(rows[r]).forEach(function (c) {
            html += "<td>" + inline(c) + "</td>";
          });
          html += "</tr>";
        }
        html += "</tbody></table></div>";
        out += html;
        continue;
      }

      // List item (ordered or unordered, nestable by indentation).
      const item = LIST_RE.exec(line);
      if (item) {
        flushPara();
        const indent = Math.floor(item[1].length / 2);
        const ordered = item[3] !== undefined;
        // Close deeper lists (and their open items).
        while (stack.length && stack[stack.length - 1].indent > indent) {
          const top = stack.pop();
          if (top.liOpen) out += "</li>";
          out += top.ordered ? "</ol>" : "</ul>";
        }
        const top = stack.length ? stack[stack.length - 1] : null;
        if (top && top.indent === indent && top.ordered !== ordered) {
          // Type changed at this level: close the old list, reopen below.
          if (top.liOpen) out += "</li>";
          out += top.ordered ? "</ol>" : "</ul>";
          stack.pop();
        }
        const cur = stack.length ? stack[stack.length - 1] : null;
        if (!cur || cur.indent < indent) {
          // Open a new list; if a parent item is open, this list nests inside it.
          out += ordered ? "<ol>" : "<ul>";
          stack.push({ ordered: ordered, indent: indent, liOpen: false });
        }
        const now = stack[stack.length - 1];
        if (now.liOpen) out += "</li>";
        out += "<li>" + inline(item[4] || item[2] || "");
        now.liOpen = true;
        i += 1;
        continue;
      }

      // Blank line or plain text.
      if (!line.trim()) {
        closeLists();
        flushPara();
        i += 1;
        continue;
      }
      // Indented soft-wrap continuation of the open list item.
      if (/^\s/.test(line) && stack.length && stack[stack.length - 1].liOpen) {
        out += " " + inline(line.trim());
        i += 1;
        continue;
      }

      para.push(line.trim());
      i += 1;
    }

    closeLists();
    flushPara();
    return out;
  };
})();
