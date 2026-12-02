import { Fragment, useMemo, type ReactNode } from "react";
import { parseMarkdown, type Block, type Inline } from "./mdparse";

// Renders a document's Markdown as React elements (mdparse.ts): no HTML is
// ever inserted, so it needs no Trusted Types policy (lib/tt.ts).

function text(v: string, key: number): ReactNode {
  const parts = v.split("\n");
  if (parts.length === 1) return v;
  return <Fragment key={key}>{parts.map((p, i) => <Fragment key={i}>{i > 0 && <br />}{p}</Fragment>)}</Fragment>;
}

function inlines(xs: Inline[]): ReactNode[] {
  return xs.map((x, i) => {
    switch (x.t) {
      case "text": return text(x.v, i);
      case "code": return <code key={i}>{x.v}</code>;
      case "strong": return <strong key={i}>{inlines(x.c)}</strong>;
      case "em": return <em key={i}>{inlines(x.c)}</em>;
      case "link": return <a key={i} href={x.href} target="_blank" rel="noopener noreferrer">{inlines(x.c)}</a>;
    }
  });
}

function block(b: Block, i: number): ReactNode {
  switch (b.t) {
    case "h": {
      // The page has its own h1: the document's headings start one lower.
      const H = `h${Math.min(6, b.level + 1)}` as "h2";
      return <H key={i}>{inlines(b.c)}</H>;
    }
    case "p": return <p key={i}>{inlines(b.c)}</p>;
    case "hr": return <hr key={i} />;
    case "code": return <pre key={i}><code>{b.v}</code></pre>;
    case "quote": return <blockquote key={i}>{b.c.map(block)}</blockquote>;
    case "list": {
      const items = b.items.map((it, k) => <li key={k}>{inlines(it)}</li>);
      return b.ordered ? <ol key={i} start={b.start}>{items}</ol> : <ul key={i}>{items}</ul>;
    }
    case "table": return (
      <div key={i} className="md-table">
        <table>
          <thead><tr>{b.head.map((c, k) => <th key={k} style={b.align[k] ? { textAlign: b.align[k] } : undefined}>{inlines(c)}</th>)}</tr></thead>
          <tbody>
            {b.rows.map((r, k) => (
              <tr key={k}>{r.map((c, j) => <td key={j} style={b.align[j] ? { textAlign: b.align[j] } : undefined}>{inlines(c)}</td>)}</tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
}

export function Markdown({ source, className }: { source: string; className?: string }) {
  const blocks = useMemo(() => parseMarkdown(source), [source]);
  return <div className={className ? `md ${className}` : "md"}>{blocks.map(block)}</div>;
}
