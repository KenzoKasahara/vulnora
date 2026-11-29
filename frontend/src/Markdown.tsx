import type { ReactNode } from "react";

// Markdown は、Markdown のテキストを React の要素にして表示する（プロンプトのプレビュー。Issue #108）。
// HTML として描かない（dangerouslySetInnerHTML を使わない）。テキスト中の <script> などのタグは、文字としてそのまま出る。
// 依存を増やさないよう、プロンプトでよく使う書き方だけを扱う:
//   見出し（#）、段落、箇条書き（-、*、+、1.）と入れ子、引用（>）、コードブロック（```）、区切り線（---）、
//   表（| a | b | の行と、2行目の | --- | の区切り。使い方のページ。Issue #206）、
//   インラインの `コード`、**太字**、*斜体*、[リンク](https://…)
// リンクは http と https だけをリンクにし、それ以外（javascript: など）は文字として出す。

type Block =
  | { kind: "heading"; level: number; text: string }
  | { kind: "paragraph"; lines: string[] }
  | { kind: "code"; lang: string; text: string }
  | { kind: "quote"; lines: string[] }
  | { kind: "hr" }
  | { kind: "list"; items: ListItem[] }
  | { kind: "table"; head: string[]; rows: string[][] };

type ListItem = { indent: number; ordered: boolean; text: string };

const RE_FENCE = /^\s*(```|~~~)\s*([\w+-]*)\s*$/;
const RE_HEADING = /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/;
const RE_HR = /^\s{0,3}([-*_])(\s*\1){2,}\s*$/;
const RE_QUOTE = /^\s{0,3}>\s?(.*)$/;
const RE_ITEM = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;
const RE_ROW = /^\s{0,3}\|.*\|\s*$/;
const RE_TABLE_SEP = /^\s{0,3}\|(\s*:?-{3,}:?\s*\|)+\s*$/;

// cells は、表の1行を列に分ける。前後の | を外し、\| は列の区切りにしない。
function cells(line: string): string[] {
  const body = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return body.split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, "|"));
}

function isTableStart(lines: string[], i: number): boolean {
  return RE_ROW.test(lines[i] ?? "") && RE_TABLE_SEP.test(lines[i + 1] ?? "");
}

function startsBlock(l: string): boolean {
  return RE_FENCE.test(l) || RE_HEADING.test(l) || RE_HR.test(l) || RE_QUOTE.test(l) || RE_ITEM.test(l);
}

export function parseMarkdown(src: string): Block[] {
  const lines = src.replace(/\r\n?/g, "\n").split("\n");
  const at = (k: number): string => lines[k] ?? "";
  const blocks: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = at(i);
    if (line.trim() === "") {
      i++;
      continue;
    }
    const fence = RE_FENCE.exec(line);
    if (fence) {
      const mark = fence[1] ?? "```";
      const body: string[] = [];
      i++;
      while (i < lines.length && !at(i).trim().startsWith(mark)) {
        body.push(at(i));
        i++;
      }
      i++; // 閉じる行（無ければ末尾まで）
      blocks.push({ kind: "code", lang: fence[2] ?? "", text: body.join("\n") });
      continue;
    }
    if (isTableStart(lines, i)) {
      const head = cells(line);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && RE_ROW.test(at(i))) {
        rows.push(cells(at(i)));
        i++;
      }
      blocks.push({ kind: "table", head, rows });
      continue;
    }
    const heading = RE_HEADING.exec(line);
    if (heading) {
      blocks.push({ kind: "heading", level: (heading[1] ?? "#").length, text: heading[2] ?? "" });
      i++;
      continue;
    }
    if (RE_HR.test(line)) {
      blocks.push({ kind: "hr" });
      i++;
      continue;
    }
    if (RE_QUOTE.test(line)) {
      const body: string[] = [];
      while (i < lines.length && RE_QUOTE.test(at(i))) {
        body.push(RE_QUOTE.exec(at(i))?.[1] ?? "");
        i++;
      }
      blocks.push({ kind: "quote", lines: body });
      continue;
    }
    if (RE_ITEM.test(line)) {
      const items: ListItem[] = [];
      while (i < lines.length) {
        const m = RE_ITEM.exec(at(i));
        const first = items[0];
        const prev = items[items.length - 1];
        if (m) {
          const item: ListItem = {
            indent: (m[1] ?? "").replace(/\t/g, "  ").length,
            ordered: /\d/.test(m[2] ?? ""),
            text: m[3] ?? "",
          };
          // 一番外側で、番号付きとそうでないものが切り替わったら、別のリストにする。
          if (first && item.indent <= first.indent && item.ordered !== first.ordered) break;
          items.push(item);
          i++;
        } else if (prev && at(i).trim() !== "" && /^\s+/.test(at(i))) {
          // 字下げした続きの行は、直前の項目の続きにする。
          prev.text += `\n${at(i).trim()}`;
          i++;
        } else {
          break;
        }
      }
      blocks.push({ kind: "list", items });
      continue;
    }
    const para: string[] = [];
    while (i < lines.length && at(i).trim() !== "" && !startsBlock(at(i)) && !isTableStart(lines, i)) {
      para.push(at(i).trim());
      i++;
    }
    blocks.push({ kind: "paragraph", lines: para });
  }
  return blocks;
}

// インラインの書き方。先に書いたものほど優先する（コードの中は解釈しない）。
const RE_INLINE = /(`+)([\s\S]+?)\1|\*\*([\s\S]+?)\*\*|__([\s\S]+?)__|\*(?!\s)([^*]+?)\*|\[([^\]]+)\]\(([^)\s]+)\)/g;

export function safeHref(url: string): string | null {
  return /^https?:\/\/\S+$/i.test(url) ? url : null;
}

function inline(text: string, key: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  let n = 0;
  for (const m of text.matchAll(RE_INLINE)) {
    const at = m.index ?? 0;
    if (at > last) out.push(text.slice(last, at));
    const k = `${key}-${n++}`;
    if (m[1]) out.push(<code key={k}>{m[2]}</code>);
    else if (m[3] !== undefined || m[4] !== undefined) out.push(<strong key={k}>{inline(m[3] ?? m[4] ?? "", k)}</strong>);
    else if (m[5] !== undefined) out.push(<em key={k}>{inline(m[5], k)}</em>);
    else {
      const href = safeHref(m[7] ?? "");
      out.push(
        href ? (
          <a key={k} href={href} target="_blank" rel="noopener noreferrer">
            {inline(m[6] ?? "", k)}
          </a>
        ) : (
          m[0]
        ),
      );
    }
    last = at + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

// 改行は <br> にして並べる（日本語の文章で、改行を詰めて読みにくくしないため）。
function withBreaks(lines: string[], key: string): ReactNode[] {
  const out: ReactNode[] = [];
  let n = 0;
  for (const l of lines) {
    if (n > 0) out.push(<br key={`${key}-br${n}`} />);
    out.push(...inline(l, `${key}-${n}`));
    n++;
  }
  return out;
}

type MdNode = { item: ListItem; children: MdNode[] };

// 字下げで入れ子にする。
function nest(items: ListItem[]): MdNode[] {
  const root: MdNode[] = [];
  const stack: MdNode[] = [];
  for (const item of items) {
    const node: MdNode = { item, children: [] };
    while ((stack[stack.length - 1]?.item.indent ?? -1) >= item.indent) stack.pop();
    const parent = stack[stack.length - 1];
    if (parent) parent.children.push(node);
    else root.push(node);
    stack.push(node);
  }
  return root;
}

function List({ nodes, k }: { nodes: MdNode[]; k: string }) {
  const children = nodes.map((n, i) => (
    // biome-ignore lint/suspicious/noArrayIndexKey: 表示のための一覧で、並べ替えない
    <li key={i}>
      {withBreaks(n.item.text.split("\n"), `${k}-${i}`)}
      {n.children.length > 0 && <List nodes={n.children} k={`${k}-${i}`} />}
    </li>
  ));
  return nodes[0]?.item.ordered ? <ol>{children}</ol> : <ul>{children}</ul>;
}

export function Markdown({ text, className }: { text: string; className?: string }) {
  const blocks = parseMarkdown(text);
  return (
    <div className={className ? `markdown ${className}` : "markdown"}>
      {blocks.map((b, i) => {
        const k = `b${i}`;
        switch (b.kind) {
          case "heading": {
            // 画面の見出しの階層を崩さないよう、h4 より大きい見出しにはしない。
            const Tag = (["h4", "h5", "h6"] as const)[Math.min(2, b.level - 1)] ?? "h6";
            return (
              <Tag key={k} className={`md-h${b.level}`}>
                {inline(b.text, k)}
              </Tag>
            );
          }
          case "paragraph":
            return <p key={k}>{withBreaks(b.lines, k)}</p>;
          case "code":
            return (
              <pre key={k}>
                <code>{b.text}</code>
              </pre>
            );
          case "quote":
            return <blockquote key={k}>{withBreaks(b.lines, k)}</blockquote>;
          case "hr":
            return <hr key={k} />;
          case "list":
            return <List key={k} nodes={nest(b.items)} k={k} />;
          case "table":
            return (
              <div key={k} className="table-wrap md-table">
                <table className="table">
                  <thead>
                    <tr>
                      {b.head.map((c, j) => (
                        // biome-ignore lint/suspicious/noArrayIndexKey: 表示のための表で、並べ替えない
                        <th key={j}>{inline(c, `${k}-h${j}`)}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {b.rows.map((r, ri) => (
                      // biome-ignore lint/suspicious/noArrayIndexKey: 表示のための表で、並べ替えない
                      <tr key={ri}>
                        {b.head.map((_, j) => (
                          // biome-ignore lint/suspicious/noArrayIndexKey: 表示のための表で、並べ替えない
                          <td key={j}>{inline(r[j] ?? "", `${k}-${ri}-${j}`)}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
        }
        return null;
      })}
      {blocks.length === 0 && <p className="muted">（空です）</p>}
    </div>
  );
}
