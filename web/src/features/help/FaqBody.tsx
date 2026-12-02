import type { ReactNode } from "react";
import { useLocale } from "@/i18n";
import { faqBlocks } from "./faqtext";
import type { FAQ } from "./types";

/**
 * A help article's body as text: paragraphs split by blank lines; a run of
 * lines starting with "- " becomes a list, also inside a paragraph (a lead-in
 * line directly above the list, or text directly below it). No HTML, no
 * links: React escapes it all.
 */
export function FaqBody({ text }: { text: string }) {
  return (
    <div className="help-body">
      {faqBlocks(text).map((b, i) =>
        b.kind === "list"
          ? <ul key={i}>{b.lines.map((l, j) => <li key={j}>{l}</li>)}</ul>
          : <p key={i}>{b.lines.join("\n")}</p>)}
    </div>
  );
}

/** The article in the reader's language (German when there is no English text). */
export function useFaqText(): (f: FAQ) => { title: string; body: string } {
  const locale = useLocale();
  return f => (locale === "en" && f.titleEn ? { title: f.titleEn, body: f.bodyEn } : { title: f.titleDe, body: f.bodyDe });
}

/** The FAQ as disclosure items. */
export function FaqList({ items, empty }: { items: FAQ[]; empty: ReactNode }) {
  const text = useFaqText();
  if (items.length === 0) return <p className="faint">{empty}</p>;
  return (
    <div className="help-faq">
      {items.map(f => {
        const x = text(f);
        return (
          <details key={f.id}>
            <summary>{x.title}</summary>
            <FaqBody text={x.body} />
          </details>
        );
      })}
    </div>
  );
}
