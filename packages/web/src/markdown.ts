/** Zero-dependency, HTML-safe lightweight Markdown renderer for SKILL.md previews. */

function escHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function isSafeUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\u0000-\u001f\u007f]/.test(trimmed)) return false;
  if (/^https?:\/\//i.test(trimmed)) return true;
  return trimmed.startsWith("/") && !trimmed.startsWith("//") && !trimmed.startsWith("/\\");
}

function renderInline(raw: string): string {
  const codeSpans: string[] = [];
  // 1. Protect inline code spans first so markdown syntax inside backticks is untouched
  const withPlaceholders = raw.replace(/`([^`\n]+)`/g, (_match, code: string) => {
    const idx = codeSpans.length;
    codeSpans.push(`<code>${escHtml(code)}</code>`);
    return `\u0000CODE${idx}\u0000`;
  });

  // 2. Escape all remaining raw HTML
  let safe = escHtml(withPlaceholders);

  // 3. Safe links: [label](url)
  safe = safe.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_m, label: string, url: string) => {
    const unescapedUrl = url.replace(/&amp;/g, "&");
    if (!isSafeUrl(unescapedUrl)) return label;
    const isExternal = /^https?:\/\//i.test(unescapedUrl);
    const attrs = isExternal ? ` target="_blank" rel="noopener noreferrer"` : "";
    return `<a href="${escHtml(unescapedUrl)}"${attrs}>${label}</a>`;
  });

  // 4. Bold (**text**) and italic (*text*)
  safe = safe.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  safe = safe.replace(/(^|[^\w*])\*([^*\n]+)\*(?!\*)/g, "$1<em>$2</em>");

  // 5. Restore inline code spans
  return safe.replace(/\u0000CODE(\d+)\u0000/g, (_m, idxStr: string) => {
    return codeSpans[Number(idxStr)] || "";
  });
}

function splitTableRow(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|") && !trimmed.endsWith("\\|")) {
    trimmed = trimmed.slice(0, -1);
  }
  const cells: string[] = [];
  let cur = "";
  let inCode = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === "\\" && i + 1 < trimmed.length && trimmed[i + 1] === "|") {
      cur += "|";
      i += 1;
      continue;
    }
    if (ch === "`") {
      inCode = !inCode;
      cur += ch;
      continue;
    }
    if (ch === "|" && !inCode) {
      cells.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function isTableSeparator(line: string): boolean {
  const t = line.trim();
  if (!t.includes("-")) return false;
  return /^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?$/.test(t);
}

function stripFrontmatter(md: string): string {
  const withoutBom = md.charCodeAt(0) === 0xfeff ? md.slice(1) : md;
  const normalized = withoutBom.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  if (!normalized.startsWith("---\n")) return normalized;
  const endIdx = normalized.indexOf("\n---\n", 4);
  if (endIdx === -1) return normalized;
  return normalized.slice(endIdx + 5);
}

export function renderSafeMarkdown(markdown: string): string {
  const lines = stripFrontmatter(markdown).split("\n");
  const out: string[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    // Blank line
    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    const fenceMatch = trimmed.match(/^```([a-zA-Z0-9_-]*)/);
    if (fenceMatch) {
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1; // skip closing ```
      out.push(`<pre class="md-pre"><code>${escHtml(codeLines.join("\n"))}</code></pre>`);
      continue;
    }

    // Horizontal rule
    if (/^([-*_])\1{2,}\s*$/.test(trimmed)) {
      out.push(`<hr class="md-hr" />`);
      i += 1;
      continue;
    }

    // Heading (# .. ####) -> h3..h6 to preserve hierarchy inside detail panel h2
    const headingMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const tag = `h${Math.min(level + 2, 6)}`;
      out.push(`<${tag} class="md-h${level}">${renderInline(headingMatch[2])}</${tag}>`);
      i += 1;
      continue;
    }

    // Blockquote
    if (trimmed.startsWith(">")) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i += 1;
      }
      const htmlLines = quoteLines.map((ql) => renderInline(ql)).join("<br />");
      out.push(`<blockquote class="md-quote">${htmlLines}</blockquote>`);
      continue;
    }

    // GFM Pipe Table
    if (trimmed.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = splitTableRow(lines[i]);
      i += 2; // skip header + separator
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim().includes("|") && lines[i].trim() !== "") {
        rows.push(splitTableRow(lines[i]));
        i += 1;
      }
      const thead = `<thead><tr>${headers.map((h) => `<th>${renderInline(h)}</th>`).join("")}</tr></thead>`;
      const tbody = rows.length
        ? `<tbody>${rows
            .map(
              (r) =>
                `<tr>${headers.map((_h, idx) => `<td>${renderInline(r[idx] || "")}</td>`).join("")}</tr>`
            )
            .join("")}</tbody>`
        : "";
      out.push(`<div class="md-table-wrap"><table class="md-table">${thead}${tbody}</table></div>`);
      continue;
    }

    // Ordered list (supporting nested indented unordered items & code blocks)
    if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length) {
        const olMatch = lines[i].match(/^\s*\d+\.\s+(.+)$/);
        if (!olMatch) break;
        const itemParts: string[] = [renderInline(olMatch[1])];
        i += 1;
        const subBullets: string[] = [];
        while (i < lines.length) {
          const next = lines[i];
          const subBullet = next.match(/^\s{2,}[-*]\s+(.+)$/);
          if (subBullet) {
            subBullets.push(`<li>${renderInline(subBullet[1])}</li>`);
            i += 1;
            continue;
          }
          const indentedFence = next.match(/^\s{2,}```([a-zA-Z0-9_-]*)/);
          if (indentedFence) {
            if (subBullets.length) {
              itemParts.push(`<ul class="md-list">${subBullets.splice(0).join("")}</ul>`);
            }
            const codeLines: string[] = [];
            i += 1;
            while (i < lines.length && !lines[i].trim().startsWith("```")) {
              codeLines.push(lines[i].replace(/^\s{2,4}/, ""));
              i += 1;
            }
            if (i < lines.length) i += 1;
            itemParts.push(`<pre class="md-pre"><code>${escHtml(codeLines.join("\n"))}</code></pre>`);
            continue;
          }
          break;
        }
        if (subBullets.length) {
          itemParts.push(`<ul class="md-list">${subBullets.join("")}</ul>`);
        }
        items.push(`<li>${itemParts.join("")}</li>`);
      }
      out.push(`<ol class="md-list md-ol">${items.join("")}</ol>`);
      continue;
    }

    // Unordered list
    if (/^[-*]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length) {
        const ulMatch = lines[i].match(/^\s*[-*]\s+(.+)$/);
        if (!ulMatch) break;
        items.push(`<li>${renderInline(ulMatch[1])}</li>`);
        i += 1;
      }
      out.push(`<ul class="md-list">${items.join("")}</ul>`);
      continue;
    }

    // Paragraph
    const paraLines: string[] = [];
    while (i < lines.length) {
      const cur = lines[i];
      const curTrim = cur.trim();
      if (
        !curTrim ||
        /^```/.test(curTrim) ||
        /^#{1,4}\s+/.test(curTrim) ||
        curTrim.startsWith(">") ||
        /^([-*_])\1{2,}\s*$/.test(curTrim) ||
        /^[-*]\s+/.test(curTrim) ||
        /^\d+\.\s+/.test(curTrim) ||
        (curTrim.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
      ) {
        break;
      }
      paraLines.push(curTrim);
      i += 1;
    }
    if (paraLines.length) {
      out.push(`<p class="md-p">${renderInline(paraLines.join(" "))}</p>`);
    }
  }

  return out.join("\n");
}
