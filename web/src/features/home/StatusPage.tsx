import { Link } from "react-router";
import { Brand } from "@/components/shell";
import { Icon } from "@/components/ui";
import { ContractLinks } from "@/features/contract/ContractLinks";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { pricingPath } from "@/features/pricing/paths";
import { useLocale } from "@/i18n";
import { useT } from "./i18n";
import { usePublicJSON } from "./news";
import { safeHttps, usePercent, validUptime, type Uptime } from "./uptime";
import "./home.css";

/**
 * /status — the public status page (internal/news, GET /api/public/status):
 * the state per service, current incidents, planned maintenance and the last
 * 30 days, and what the external monitor measures (UPLANCEMAIL_STATUS_UPTIME_URL;
 * fetched by the server, never by this page). Refreshes every minute. Text
 * only. The page chrome follows the app language; the content (service names,
 * monitor names, incident titles and updates) is public and always English,
 * the same as the server's posts.
 */
type ServiceId = "inbound" | "outbound" | "web" | "imap" | "dav";
type State = "ok" | "degraded" | "outage" | "maintenance";
type Update = { state: "investigating" | "update" | "resolved" | "scheduled"; text: string; at: string };
type Incident = {
  id: number; kind: "incident" | "maintenance"; title: string; services: ServiceId[]; severity: string;
  startsAt: string; endsAt: string | null; resolvedAt: string | null; updates: Update[];
};
/** Public service names, English like every public text (internal/news serviceNames["en"]). */
const SERVICE: Record<ServiceId, string> = {
  inbound: "Receiving mail", outbound: "Sending mail", web: "Web app", imap: "Mail apps (IMAP)", dav: "Calendar & contacts",
};
type PublicStatus = {
  services: { id: ServiceId; state: State }[]; active: Incident[]; upcoming: Incident[]; history: Incident[];
  uptime?: Uptime | null; updatedAt: string;
};

const validStatus = (x: unknown): x is PublicStatus => {
  const s = x as PublicStatus;
  return !!s && Array.isArray(s.services) && Array.isArray(s.active) && Array.isArray(s.upcoming) && Array.isArray(s.history)
    && validUptime(s.uptime);
};

export function StatusPage() {
  const t = useT();
  const locale = useLocale();
  const st = usePublicJSON("/api/public/status", validStatus, 60_000);
  const data = st && st !== "error" ? st : null;
  const worst = data?.services.reduce<State>((w, s) => (rank[s.state] > rank[w] ? s.state : w), "ok") ?? "ok";
  const head = !data ? (st === "error" ? t("status.error") : t("status.loading"))
    : worst === "ok" ? t("status.allOk") : worst === "maintenance" ? t("status.maintenanceNow") : t("status.someDown");
  return (
    <main className="home home-ready st-page">
      <title>{t("status.metaTitle")}</title>
      <div className="home-rest st-rest">
        <header className="st-head">
          <Brand />
          <h1 className="st-title">{t("status.title")}</h1>
          <p className="home-lead">{t("status.lead")}</p>
        </header>

        <div className="home-card home-status st-card" aria-live="polite">
          <p className="home-status-head"><i className={`home-dot home-dot-${!data ? (st === "error" ? "down" : "loading") : dot[worst]}`} aria-hidden />{head}</p>
          {data && (
            <dl>
              {data.services.map(s => (
                <div key={s.id}>
                  <dt lang="en">{SERVICE[s.id] ?? s.id}</dt>
                  <dd><i className={`home-dot home-dot-${dot[s.state]}`} aria-hidden />{t(`status.state.${s.state}`)}</dd>
                </div>
              ))}
            </dl>
          )}
        </div>

        {data?.uptime && data.uptime.monitors.length > 0 && <External u={data.uptime} />}

        {data && data.active.length > 0 && <List title={t("status.active")} items={data.active} />}
        {data && data.upcoming.length > 0 && <List title={t("status.upcoming")} items={data.upcoming} />}
        {data && (
          <section className="st-section">
            <h2 className="st-h2">{t("status.history")}</h2>
            {data.history.length === 0 ? <p className="st-empty">{t("status.historyEmpty")}</p> : <Items items={data.history} />}
          </section>
        )}

        <footer className="home-end st-end">
          {data && <p className="st-updated">{t("status.updated", { time: t.date(data.updatedAt, "time") })}</p>}
          <p className="st-note">{t("status.note")}</p>
          <div className="home-more">
            <Link className="home-transparency" to="/">{t("status.home")}</Link>
            <Link className="home-transparency" to={pricingPath(locale)}>{t("end.pricing")}</Link>
          </div>
          <LegalLinks />
          <ContractLinks />
        </footer>
      </div>
    </main>
  );
}

const rank: Record<State, number> = { ok: 0, maintenance: 1, degraded: 2, outage: 3 };
const dot: Record<State, string> = { ok: "ok", maintenance: "loading", degraded: "degraded", outage: "down" };
const monDot = { up: "ok", down: "down", pending: "degraded", unknown: "unknown" } as const;

/** What the external monitor sees from the internet: per monitor its state and 90-day uptime. */
function External({ u }: { u: Uptime }) {
  const t = useT();
  const pct = usePercent();
  const href = safeHttps(u.pageUrl);
  const head = u.stale || u.state === "unknown" ? t("uptime.stale")
    : u.state === "ok" ? t("uptime.allUp") : u.state === "maintenance" ? t("status.maintenanceNow") : t("uptime.someDown");
  const headDot = u.stale || u.state === "unknown" ? "unknown" : dot[u.state];
  return (
    <section className="st-section" aria-labelledby="st-ext-title">
      <h2 className="st-h2" id="st-ext-title">{t("uptime.title")}</h2>
      <div className="home-card home-status st-card" aria-live="polite">
        <p className="home-status-head"><i className={`home-dot home-dot-${headDot}`} aria-hidden />{head}</p>
        <dl>
          {u.monitors.map((m, i) => (
            <div key={i}>
              <dt lang="en">{m.name}</dt>
              <dd>
                <i className={`home-dot home-dot-${monDot[m.state] ?? "unknown"}`} aria-hidden />
                <span className="sr-only">{t(`uptime.m.${m.state}`)}</span>
                <span className="st-pct">{m.uptime90d != null ? pct(m.uptime90d) : "–"}</span>
              </dd>
            </div>
          ))}
        </dl>
        <div className="st-ext-foot">
          <p className="st-ext-note">{t("uptime.note", { source: u.source })}</p>
          {href && <a href={href} target="_blank" rel="noopener noreferrer" className="st-ext-link">{t("uptime.full")}<Icon name="external" /></a>}
        </div>
      </div>
    </section>
  );
}

function List({ title, items }: { title: string; items: Incident[] }) {
  return (
    <section className="st-section">
      <h2 className="st-h2">{title}</h2>
      <Items items={items} />
    </section>
  );
}

function Items({ items }: { items: Incident[] }) {
  const t = useT();
  return (
    <ol className="st-list">
      {items.map(i => (
        <li key={i.id} className="home-card st-item">
          <p className="st-meta">
            <span className="st-kind">{t(i.kind === "maintenance" ? "status.maintenance" : "status.incident")}</span>
            <time dateTime={i.startsAt}>{t.date(i.startsAt, "dateTime")}{i.endsAt ? ` – ${t.date(i.endsAt, "time")}` : ""}</time>
          </p>
          <h3 lang="en">{i.title}</h3>
          <p className="st-services" lang="en">{i.services.map(s => SERVICE[s] ?? s).join(" · ")}</p>
          <ol className="st-updates">
            {[...i.updates].reverse().map((u, k) => (
              <li key={k}>
                <b>{t(`status.u.${u.state}`)}</b> <time dateTime={u.at}>{t.date(u.at, "dateTime")}</time>
                {u.text && <p lang="en">{u.text}</p>}
              </li>
            ))}
          </ol>
        </li>
      ))}
    </ol>
  );
}
