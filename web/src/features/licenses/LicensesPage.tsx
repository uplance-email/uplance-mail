import { useEffect, useState } from "react";
import { Link } from "react-router";
import { api } from "@/api";
import { AuthLayout } from "@/components/shell";
import { Alert, Spinner } from "@/components/ui";
import { useLocale } from "@/i18n";
import { BRAND, SOURCE_URL } from "@/lib/brand";
import { LEGAL_NAV } from "@/features/legal/LegalLayout";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { useT } from "./i18n";
import "./licenses.css";

/** One shipped component (licenses/web.json and GET /api/legal/licenses share the shape). */
type Component = {
  name: string;
  version: string;
  license: string;
  url: string;
  usedBy: string[];
  /** Only in web.json: "asset" for fonts and icons. Go entries have none. */
  kind?: "npm" | "asset";
  text: string;
};
type Doc = { components: Component[] };

/** null while loading, "error" when the list is not there (web.json in the dev server). */
type Load = Component[] | null | "error";

function useList(path: string): Load {
  const [list, setList] = useState<Load>(null);
  useEffect(() => {
    const ctl = new AbortController();
    // licenses/web.json is a static file of the build; the api client reads it like any JSON.
    api.get<Doc>(path, { signal: ctl.signal })
      .then(d => setList(Array.isArray(d?.components) ? d.components : "error"))
      .catch(() => { if (!ctl.signal.aborted) setList("error"); });
    return () => ctl.abort();
  }, [path]);
  return list;
}

/** /licenses and /lizenzen — third-party components and their licence texts. */
export function LicensesPage() {
  const t = useT();
  const en = useLocale() === "en";
  const web = useList("/licenses/web.json");
  const go = useList("/api/legal/licenses");

  const ready = (l: Load) => (Array.isArray(l) ? l : null);
  const webList = ready(web), goList = ready(go);
  // Go code compiled to WebAssembly (davcore) runs in the browser too.
  const browserGo = goList?.filter(c => c.usedBy.includes("browser")) ?? [];
  const webApp = webList || goList
    ? [...(webList ?? []).filter(c => c.kind !== "asset"), ...browserGo]
    : null;

  return (
    <AuthLayout>
      <title>{`${t("licenses.title")} · ${BRAND}`}</title>
      <article className="panel auth-card legal-card" lang={en ? "en" : "de"}>
        <nav className="legal-nav" aria-label={en ? "Legal" : "Rechtliches"}>
          {LEGAL_NAV.map(p => <Link key={p.path} to={en ? p.en : p.path}>{en ? p.label : p.de}</Link>)}
        </nav>
        <header className="legal-head"><div><h1>{t("licenses.title")}</h1></div></header>
        <div className="legal-text">
          <p>{t("licenses.intro")}</p>
          <p>{t("licenses.introDetail")}</p>

          <section className="lic-group">
            <h2>{t("licenses.source")}</h2>
            <p>{t("licenses.sourceNote", { brand: BRAND })}</p>
            <p><a href={SOURCE_URL} target="_blank" rel="noopener noreferrer">{t("licenses.sourceLink")}</a></p>
          </section>

          <Group title={t("licenses.web")} note={t("licenses.webNote")} list={web === "error" && go === "error" ? "error" : webApp} wasm />
          {web === "error" && go !== "error" && (
            <Alert tone="warn">{import.meta.env.DEV ? t("licenses.devNote") : t("licenses.unavailable")}</Alert>
          )}
          <Group title={t("licenses.server")} note={t("licenses.serverNote")} list={goList ? goList.filter(c => c.usedBy.includes("server")) : go} />
          <Group title={t("licenses.assets")} list={webList ? webList.filter(c => c.kind === "asset") : web} />
        </div>
      </article>
      <LegalLinks />
    </AuthLayout>
  );
}

function Group({ title, note, list, wasm }: { title: string; note?: string; list: Load; wasm?: boolean }) {
  const t = useT();
  return (
    <section className="lic-group">
      <h2>{title}{Array.isArray(list) && <small>{t("licenses.count", { count: list.length })}</small>}</h2>
      {note && <p>{note}</p>}
      {list === null && <div className="stack" style={{ alignItems: "center", padding: "1.5rem 0" }}><Spinner /></div>}
      {list === "error" && <Alert tone="warn">{t("licenses.unavailable")}</Alert>}
      {Array.isArray(list) && (
        <div className="lic-list">
          {list.map(c => <Entry key={`${c.name}@${c.version}`} c={c} wasm={wasm && !c.kind} />)}
        </div>
      )}
    </section>
  );
}

function Entry({ c, wasm }: { c: Component; wasm?: boolean }) {
  const t = useT();
  return (
    <details className="lic-item">
      <summary>
        <span className="lic-name">{c.name}</span>
        {c.version && <span className="lic-meta">{c.version}</span>}
        {wasm && <span className="lic-tag">{t("licenses.wasm")}</span>}
        <span className="lic-id"><span className="sr-only">{t("licenses.licence")}: </span>{c.license}</span>
      </summary>
      <div className="lic-body">
        {/^https:\/\//.test(c.url) && (
          <p><a href={c.url} target="_blank" rel="noopener noreferrer">{t("licenses.homepage")}</a></p>
        )}
        <pre className="lic-text">{c.text}</pre>
      </div>
    </details>
  );
}
