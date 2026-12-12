import { useEffect, useMemo, useRef, type ReactNode } from "react";
import { Link, useLocation } from "react-router";
import { HOME_PATH, useSession } from "@/api";
import { Brand } from "@/components/shell";
import { ButtonLink, Icon } from "@/components/ui";
import type { IconName } from "@/components/ui";
import { ContractLinks } from "@/features/contract/ContractLinks";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { guidePath } from "@/features/guides/paths";
import { pricingPath } from "@/features/pricing/paths";
import { useLocale } from "@/i18n";
import { BRAND, sourceURL } from "@/lib/brand";
import { contentFor, previewDraft, useHomeContent, type HomeContent } from "./content";
import { useT } from "./i18n";
import { Stage } from "./Stage";
import { usePublicStats, type StatsState } from "./stats";
import { NewsSection, usePublicJSON } from "./news";
import { lowestUptime, usePercent, validUptime, type Uptime } from "./uptime";
import "./home.css";

/** The whitepaper's section on what encryption does not cover (section 9). */
const WHITEPAPER_LIMITS = "/whitepaper#wp-9";

/**
 * The public homepage ("/" signed out, "/home" for everyone): the hero, the
 * four steps a message takes (the 3D stage follows the scroll), features,
 * the server status, community. The words come from /api/public/home
 * (edited on /admin/home), with the built-in defaults as fallback.
 * /home?preview=1 shows the admin's unsaved draft instead (content.ts).
 */
export function HomePage() {
  const { search } = useLocation();
  const draft = useMemo(() => previewDraft(search), [search]);
  const saved = useHomeContent();
  const content = draft ?? saved;
  // A blink while the content loads; the black page, no spinner.
  if (!content) return <main className="home" />;
  return <Home content={content} preview={!!draft} />;
}

function Home({ content, preview }: { content: HomeContent; preview: boolean }) {
  const t = useT();
  const locale = useLocale();
  const c = contentFor(content, locale);
  const show = content.sections;
  const session = useSession();
  const signedIn = session.status === "authenticated";
  const stats = usePublicStats();
  const progress = useRef(0);
  const story = useRef<HTMLDivElement>(null);
  useMeta(t("meta.description"));

  // Scroll → progress: section i's centre at the viewport's centre is step i.
  useEffect(() => {
    let raf = 0;
    const measure = () => {
      raf = 0;
      const secs = story.current ? Array.from(story.current.querySelectorAll<HTMLElement>("[data-step]")) : [];
      if (secs.length < 2) return;
      const mid = window.innerHeight / 2;
      const centres = secs.map(s => { const r = s.getBoundingClientRect(); return r.top + r.height / 2; });
      let p = 0;
      if (mid >= centres[centres.length - 1]) p = centres.length - 1;
      else for (let i = 0; i < centres.length - 1; i++) {
        if (mid < centres[i + 1]) { p = i + Math.max(0, (mid - centres[i]) / (centres[i + 1] - centres[i])); break; }
      }
      progress.current = p;
    };
    const onScroll = () => { if (!raf) raf = requestAnimationFrame(measure); };
    measure();
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll);
    return () => { cancelAnimationFrame(raf); window.removeEventListener("scroll", onScroll); window.removeEventListener("resize", onScroll); };
  }, []);

  const fill = stats.state === "ok" && stats.stats.storage.totalBytes > 0
    ? stats.stats.storage.usedBytes / stats.stats.storage.totalBytes : null;

  const actions = (
    <div className="home-actions">
      {signedIn
        ? <ButtonLink to={HOME_PATH} variant="primary" size="lg">{BRAND}</ButtonLink>
        : <>
            <ButtonLink to="/signup" variant="primary" size="lg">{c.hero.primary}</ButtonLink>
            <ButtonLink to="/login" size="lg">{c.hero.secondary}</ButtonLink>
          </>}
    </div>
  );

  return (
    <main className="home home-ready">
      <title>{t("meta.title")}</title>
      <link rel="alternate" type="application/atom+xml" href="/news.atom" title={t("news.feed")} />
      {preview && <p className="home-preview" role="status">{t("preview.badge")}</p>}
      <div className="home-story" ref={story}>
        <Stage progress={progress} fill={fill} />

        <section className="home-hero" data-step={0}>
          <div className="home-copy">
            <Brand />
            <h1 className="home-title">{c.hero.title}</h1>
            {c.hero.text && <p className="home-lead">{c.hero.text}</p>}
            {actions}
          </div>
        </section>

        {show.steps && (
          <div className="home-steps">
            {c.steps.map((s, i) => (
              <section key={i} className="home-step" data-step={i + 1}>
                <div className="home-card home-step-card">
                  <h2>{s.title}</h2>
                  <p>{s.text}</p>
                  {i === c.steps.length - 1 && (
                    <p className="home-step-more"><Link to={WHITEPAPER_LIMITS}>{t("steps.limits")}</Link></p>
                  )}
                </div>
              </section>
            ))}
          </div>
        )}
      </div>

      <div className="home-rest">
        {show.features && c.features.length > 0 && (
          <Section title={t("features.title")}>
            <div className={`home-grid ${c.features.length % 3 === 0 || c.features.length > 4 ? "home-grid-3" : "home-grid-2"}`}>
              {c.features.map((f, i) => <Feature key={i} icon={f.icon} title={f.title} text={f.text} />)}
            </div>
          </Section>
        )}

        <NewsSection />

        {show.status && (
          <Section title={t("stats.title")}>
            <StatsPanel s={stats} admin={session.status === "authenticated" && session.user.isAdmin} />
          </Section>
        )}

        {show.community && c.links.length > 0 && (
          <Section title={t("community.title")}>
            <div className={`home-grid home-links${c.links.length > 1 ? " home-grid-2" : ""}`}>
              {c.links.map((l, i) => (
                <a key={i} className="home-card home-link" href={safeHref(l.url)} target="_blank" rel="noopener noreferrer">
                  <Icon name={linkIcon(l.url)} />
                  <span>{l.label}</span>
                  <Icon name="external" className="home-link-out" />
                </a>
              ))}
            </div>
          </Section>
        )}

        <section className="home-end">
          <Brand />
          <h2>{t("end.title")}</h2>
          {actions}
          <div className="home-more">
            <Link className="home-transparency" to={pricingPath(locale)}>{t("end.pricing")}</Link>
            <Link className="home-transparency" to={guidePath("ownDomain", locale)}>{t("end.ownDomain")}</Link>
            <Link className="home-transparency" to={guidePath("compare", locale)}>{t("end.compare")}</Link>
            <Link className="home-transparency" to={guidePath("move", locale)}>{t("end.move")}</Link>
            <Link className="home-transparency" to={guidePath("articles", locale)}>{t("end.articles")}</Link>
            <Link className="home-transparency" to={locale === "en" ? "/transparency" : "/transparenz"}>{t("end.transparency")}</Link>
            {!IS_DESKTOP && <a className="home-transparency" href={DESKTOP_DOWNLOAD} target="_blank" rel="noopener noreferrer">{t("end.desktop")}</a>}
          </div>
          <LegalLinks />
          <ContractLinks />
        </section>
      </div>
    </main>
  );
}

/** The desktop app's latest release (Windows, macOS, Linux); the app itself does not link to it. */
const DESKTOP_DOWNLOAD = "https://github.com/uplance-email/uplance-mail-desktop/releases/latest";
const IS_DESKTOP = import.meta.env.VITE_DESKTOP === "1";

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="home-section">
      <h2 className="home-h2">{title}</h2>
      {children}
    </section>
  );
}

function Feature({ icon, title, text }: { icon: IconName; title: string; text: string }) {
  return (
    <div className="home-card home-feature">
      <span className="home-feature-icon"><Icon name={icon} /></span>
      <h3>{title}</h3>
      {text && <p>{text}</p>}
    </div>
  );
}

/** The server allows https only on save; this keeps anything else off the page regardless. */
function safeHref(url: string): string | undefined {
  try { return new URL(url).protocol === "https:" ? url : undefined; } catch { return undefined; }
}

const DISCORD_HOST = /(^|\.)(discord\.gg|discord\.com)$/;
const TELEGRAM_HOST = /(^|\.)(t\.me|telegram\.me|telegram\.org)$/;

function linkIcon(url: string): IconName {
  let host = "";
  try { host = new URL(url).hostname.toLowerCase(); } catch { return "link"; }
  return DISCORD_HOST.test(host) ? "message" : TELEGRAM_HOST.test(host) ? "send" : "link";
}

/**
 * The calm status card: a dot and a sentence, then uptime, storage, location, the
 * 90-day availability the external monitor measured (lowest of its monitors; only
 * while its answer is current) and the version for admins.
 */
function StatsPanel({ s, admin }: { s: StatsState; admin: boolean }) {
  const t = useT();
  const pct = usePercent();
  const ext = usePublicJSON("/api/public/status", validExt, 60_000);
  const low = ext && ext !== "error" && ext.uptime && !ext.uptime.stale ? lowestUptime(ext.uptime) : null;
  const gb = (n: number) => Math.round(n / 1e9);
  const uptime = (sec: number) => {
    const d = Math.floor(sec / 86400), h = Math.floor(sec / 3600), m = Math.floor(sec / 60);
    return d === 1 ? t("stats.day") : d > 1 ? t("stats.days", { d }) : h > 0 ? t("stats.hours", { h }) : t("stats.minutes", { m });
  };
  const st = s.state === "ok" ? s.stats : null;
  const status = s.state === "loading" ? "loading" : s.state === "error" ? "down" : st!.status;
  const used = st && st.storage.totalBytes > 0 ? st.storage.usedBytes / st.storage.totalBytes : null;
  const label = s.state === "loading" ? t("stats.loading") : s.state === "error" ? t("stats.unreachable")
    : t(st!.status === "ok" ? "stats.ok" : "stats.degraded");
  return (
    <div className="home-card home-status" aria-live="polite">
      <p className="home-status-head"><i className={`home-dot home-dot-${status}`} aria-hidden />{label}</p>
      {st && (
        <dl>
          <div><dt>{t("stats.uptime")}</dt><dd>{uptime(st.uptimeSeconds)}</dd></div>
          {used != null && (
            <div>
              <dt>{t("stats.storage")}</dt>
              <dd className="home-storage">
                <span className="home-meter"><span style={{ width: `${Math.max(1, Math.min(100, used * 100)).toFixed(1)}%` }} /></span>
                {t("stats.storageValue", { used: gb(st.storage.usedBytes), total: gb(st.storage.totalBytes) })}
              </dd>
            </div>
          )}
          <div><dt>{t("stats.location")}</dt><dd>{st.ramOnly ? t("stats.locationRam") : t("stats.locationValue")}</dd></div>
          {low != null && <div><dt>{t("stats.availability")}</dt><dd><Link to="/status" className="home-avail">{pct(low)}</Link></dd></div>}
          {admin && st.version && (
            <div>
              <dt>{t("stats.version")}</dt>
              <dd>{st.version} · <a href={sourceURL(st.version)} target="_blank" rel="noopener noreferrer">{t("stats.source")}</a></dd>
            </div>
          )}
        </dl>
      )}
    </div>
  );
}

const validExt = (x: unknown): x is { uptime?: Uptime | null } => !!x && typeof x === "object" && validUptime((x as { uptime?: unknown }).uptime);

/** The description meta follows the language while this page is open, then goes back. */
function useMeta(description: string) {
  useEffect(() => {
    const el = document.querySelector<HTMLMetaElement>('meta[name="description"]');
    if (!el) return;
    const before = el.content;
    el.content = description;
    return () => { el.content = before; };
  }, [description]);
}
