import { Fragment, Suspense, use, type ReactNode } from "react";
import { Link } from "react-router";
import { Icon, type IconName } from "@/components/ui";
import { pricingPath } from "@/features/pricing/paths";
import { useLocale, type Locale } from "@/i18n";
import type { ArticleModule, ArticleText, Block } from "./articles/types";
import { FALLBACK, price, size, useFacts } from "./facts";
import { Guide, GuideEnd, GuideHead, GuideSection } from "./Guide";
import { useT, type GuideT } from "./i18n";
import { ARTICLES, GUIDE_PATHS, guidePath, type ArticleId, type GuideId } from "./paths";

/**
 * The guides index (/ratgeber, /guides) and its long-form articles. An
 * article's words are a module of their own (articles/*.ts), loaded when it
 * is opened; the index needs only the titles and teasers in i18n.ts
 * (art.*). The server sends each path's title, description, hreflang and
 * structured data (internal/httpapi/seo.go langPages).
 */

const LOAD: Record<ArticleId, () => Promise<ArticleModule>> = {
  encDomain: () => import("./articles/encDomain").then(m => m.article),
  leavingGmail: () => import("./articles/leavingGmail").then(m => m.article),
  teamNoFees: () => import("./articles/teamNoFees").then(m => m.article),
  quantum: () => import("./articles/quantum").then(m => m.article),
};

const ICONS: Record<ArticleId, IconName> = { encDomain: "lock", leavingGmail: "inbox", teamNoFees: "users", quantum: "cpu" };

const loaded = new Map<ArticleId, Promise<ArticleModule>>();
function load(id: ArticleId): Promise<ArticleModule> {
  let p = loaded.get(id);
  if (!p) {
    p = LOAD[id]().catch(e => { loaded.delete(id); throw e; }); // a later visit tries again
    loaded.set(id, p);
  }
  return p;
}

// ---------------------------------------------------------------- the index

/** /ratgeber, /guides: one card per article. */
export function ArticlesHub() {
  return <Guide id="articles"><Hub /></Guide>;
}

function Hub() {
  const t = useT();
  return (
    <>
      <GuideHead kicker={t("art.kicker")} title={t("art.hubTitle")} lead={t("art.hubLead")} />
      <GuideSection id="gd-articles" title={t("art.hubList")}>
        <ArticleCards ids={ARTICLES} />
      </GuideSection>
      <GuideEnd />
    </>
  );
}

function ArticleCards({ ids }: { ids: readonly ArticleId[] }) {
  const t = useT();
  const locale = useLocale();
  return (
    <div className="home-grid home-grid-2 gd-grid">
      {ids.map(id => (
        <Link key={id} className="home-card gd-provider" to={guidePath(id, locale)} onMouseEnter={() => void load(id)} onFocus={() => void load(id)}>
          <Icon name={ICONS[id]} className="gd-provider-icon" />
          <strong>{t(`art.${id}`)}</strong>
          <small>{t(`art.${id}Text`)}</small>
          <span className="gd-go">{t("art.read")}<Icon name="chevron-right" /></span>
        </Link>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- an article

function Article({ id }: { id: ArticleId }) {
  return (
    <Suspense fallback={<div className="gd-loading" aria-busy="true" />}>
      <ArticleBody id={id} />
    </Suspense>
  );
}

function ArticleBody({ id }: { id: ArticleId }) {
  const t = useT();
  const locale = useLocale();
  const text = use(load(id))[locale];
  const fill = useFill();
  const r = (s: string) => inline(fill(s), locale);
  const minutes = Math.max(1, Math.round(words(text) / 200));
  return (
    <>
      <GuideHead
        kicker={<Link to={guidePath("articles", locale)} className="gd-kicker-link">{t("art.kicker")}</Link>}
        title={text.title}
        lead={r(text.lead)}
      />
      <p className="gd-meta">{t("art.meta", { count: minutes })}</p>

      <nav className="home-card gd-toc" aria-labelledby="gd-toc-title">
        <h2 id="gd-toc-title">{t("art.toc")}</h2>
        <ol>
          {text.sections.map(s => <li key={s.id}><a href={`#${s.id}`}>{s.title}</a></li>)}
          <li><a href="#gd-faq">{t("art.faq")}</a></li>
        </ol>
      </nav>

      {text.sections.map(s => (
        <GuideSection key={s.id} id={s.id} title={s.title} className="gd-article">
          <div className="gd-text">{s.blocks.map((b, i) => <BlockView key={i} block={b} r={r} />)}</div>
        </GuideSection>
      ))}

      <GuideSection id="gd-faq" title={t("art.faq")}>
        <div className="gd-faq">
          {text.faq.map(f => (
            <details key={f.q} className="home-card">
              <summary>{f.q}<Icon name="chevron-down" /></summary>
              <p>{r(f.a)}</p>
            </details>
          ))}
        </div>
      </GuideSection>

      {text.sources && <Sources urls={text.sources} />}

      <GuideSection id="gd-more-articles" title={t("art.more")}>
        <ArticleCards ids={ARTICLES.filter(a => a !== id)} />
      </GuideSection>

      <GuideEnd domain={id === "encDomain"} />
    </>
  );
}

function BlockView({ block: b, r }: { block: Block; r: (s: string) => ReactNode }) {
  if ("p" in b) return <p>{r(b.p)}</p>;
  if ("h3" in b) return <h3 className="gd-h3">{r(b.h3)}</h3>;
  if ("ul" in b) return <ul>{b.ul.map((s, i) => <li key={i}>{r(s)}</li>)}</ul>;
  if ("ol" in b) return <ol>{b.ol.map((s, i) => <li key={i}>{r(s)}</li>)}</ol>;
  if ("note" in b) return <p className="gd-note" role="note">{r(b.note)}</p>;
  if ("steps" in b) {
    return (
      <ol className="gd-steps gd-steps-in">
        {b.steps.map((s, i) => (
          <li key={i} className="home-card gd-step">
            <span className="gd-step-n" aria-hidden>{i + 1}</span>
            <div className="gd-step-body">
              <h3>{r(s.title)}</h3>
              {s.body.map((p, j) => <p key={j}>{r(p)}</p>)}
            </div>
          </li>
        ))}
      </ol>
    );
  }
  const { head, rows } = b.table;
  return (
    <div className="gd-table-wrap gd-table-in">
      <table className={head.length > 2 ? "gd-table gd-table-wide" : "gd-table"}>
        <thead><tr>{head.map((h, i) => <th key={i} scope="col">{r(h)}</th>)}</tr></thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              <th scope="row">{r(row[0])}</th>
              {row.slice(1).map((c, j) => <td key={j} data-label={head[j + 1]}>{r(c)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Sources({ urls }: { urls: string[] }) {
  const t = useT();
  return (
    <details className="gd-sources gd-sources-article">
      <summary>{t("cmp.sources")} ({urls.length})<Icon name="chevron-down" /></summary>
      <ul>
        {urls.map(u => <li key={u}><a href={u} target="_blank" rel="noopener noreferrer">{u.replace(/^https:\/\//, "")}</a></li>)}
      </ul>
    </details>
  );
}

/** The article's word count, for the reading time. */
function words(a: ArticleText): number {
  const all: string[] = [a.title, a.lead, ...a.faq.flatMap(f => [f.q, f.a])];
  for (const s of a.sections) {
    all.push(s.title);
    for (const b of s.blocks) {
      if ("p" in b) all.push(b.p);
      else if ("h3" in b) all.push(b.h3);
      else if ("note" in b) all.push(b.note);
      else if ("ul" in b) all.push(...b.ul);
      else if ("ol" in b) all.push(...b.ol);
      else if ("steps" in b) all.push(...b.steps.flatMap(x => [x.title, ...x.body]));
      else all.push(...b.table.head, ...b.table.rows.flat());
    }
  }
  return all.join(" ").split(/\s+/).filter(Boolean).length;
}

/** Fills the {tokens} of the plans' numbers, live from the server (facts.ts). */
function useFill(): (s: string) => string {
  const t = useT();
  const f = useFacts();
  const biz = f.business ?? FALLBACK.business!;
  const pro = f.businessPro ?? FALLBACK.businessPro!;
  const vars: Record<string, string> = {
    freeSize: sz(t, f.free.quotaBytes),
    freeDomains: count(t, f.free.maxDomains, "n.domains", "n.domainsUnlimited"),
    freeMailboxes: count(t, f.free.maxMailboxes, "n.mailboxes", "n.mailboxesUnlimited"),
    freeAliases: count(t, f.free.maxAliases, "n.aliases", "n.aliasesUnlimited"),
    bizMonth: price(t, biz.month, biz.currency),
    bizYear: price(t, biz.year, biz.currency),
    bizSize: sz(t, biz.quotaBytes),
    bizDomains: count(t, biz.maxDomains, "n.domains", "n.domainsUnlimited"),
    bizMailboxes: count(t, biz.maxMailboxes, "n.mailboxes", "n.mailboxesUnlimited"),
    bizAliases: count(t, biz.maxAliases, "n.aliases", "n.aliasesUnlimited"),
    proMonth: price(t, pro.month, pro.currency),
    proYear: price(t, pro.year, pro.currency),
    proSize: sz(t, pro.quotaBytes),
    proMailboxes: count(t, pro.maxMailboxes, "n.mailboxes", "n.mailboxesUnlimited"),
  };
  return s => s.replace(/\{(\w+)\}/g, (m, k: string) => vars[k] ?? m);
}

const sz = (t: GuideT, n: number) => size(t, n, t("n.unlimited"));
function count(t: GuideT, n: number, key: "n.domains" | "n.aliases" | "n.mailboxes",
  unlimited: "n.domainsUnlimited" | "n.aliasesUnlimited" | "n.mailboxesUnlimited"): string {
  return n < 0 ? t(unlimited) : t(key, { count: n });
}

// [words](target), `code` and **bold** (articles/types.ts).
const INLINE = /\[([^\]]+)\]\(([^)\s]+)\)|`([^`]+)`|\*\*([^*]+)\*\*/g;

function inline(s: string, locale: Locale): ReactNode {
  const out: ReactNode[] = [];
  let last = 0;
  for (const m of s.matchAll(INLINE)) {
    const at = m.index ?? 0;
    if (at > last) out.push(s.slice(last, at));
    const key = out.length;
    if (m[1] !== undefined) out.push(<Fragment key={key}>{link(m[1], m[2], locale)}</Fragment>);
    else if (m[3] !== undefined) out.push(<code key={key}>{m[3]}</code>);
    else out.push(<strong key={key}>{m[4]}</strong>);
    last = at + m[0].length;
  }
  if (last < s.length) out.push(s.slice(last));
  return out.length === 1 ? out[0] : out;
}

function link(words: string, target: string, locale: Locale): ReactNode {
  if (target.startsWith("https://")) return <a href={target} target="_blank" rel="noopener noreferrer">{words}</a>;
  if (target.startsWith("#")) return <a href={target}>{words}</a>;
  if (target.startsWith("/")) return <Link to={target}>{words}</Link>;
  if (target === "pricing") return <Link to={pricingPath(locale)}>{words}</Link>;
  if (target in GUIDE_PATHS) return <Link to={guidePath(target as GuideId, locale)}>{words}</Link>;
  if (import.meta.env.DEV) console.warn(`article link to an unknown target: ${target}`);
  return words;
}

// One export per page (routes.tsx names them; lazyGroup takes components without props).
export const EncDomainArticle = () => <Guide id="encDomain"><Article id="encDomain" /></Guide>;
export const LeavingGmailArticle = () => <Guide id="leavingGmail"><Article id="leavingGmail" /></Guide>;
export const TeamNoFeesArticle = () => <Guide id="teamNoFees"><Article id="teamNoFees" /></Guide>;
export const QuantumArticle = () => <Guide id="quantum"><Article id="quantum" /></Guide>;
