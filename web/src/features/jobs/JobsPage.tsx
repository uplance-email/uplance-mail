import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { api, errorMessage } from "@/api";
import { AuthLayout } from "@/components/shell";
import { Alert, EmptyState, Icon, Spinner } from "@/components/ui";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { BRAND } from "@/lib/brand";
import { useT } from "./i18n";
import type { PublicPosting } from "./types";
import "./jobs.css";

/** Team · location · workplace · type, the empty ones left out. */
export function useMeta() {
  const t = useT();
  return (p: Pick<PublicPosting, "team" | "location" | "workplace" | "employmentType">): string[] =>
    [p.team, p.location, p.workplace && t(`place.${p.workplace}`), p.employmentType && t(`type.${p.employmentType}`)]
      .filter((x): x is string => !!x && !!x.trim());
}

/** The public jobs card: brand, one card, the quiet links under it (as /help and /melden). */
export function JobsLayout({ title, children }: { title: string; children: ReactNode }) {
  return (
    <AuthLayout>
      <title>{`${title} · ${BRAND}`}</title>
      <article className="panel auth-card jobs-card">{children}</article>
      <LegalLinks />
    </AuthLayout>
  );
}

/** /jobs — the open positions (GET /api/public/jobs). */
export function JobsPage() {
  const t = useT();
  const meta = useMeta();
  const [jobs, setJobs] = useState<PublicPosting[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const c = new AbortController();
    api.get<{ jobs: PublicPosting[] }>("/api/public/jobs", { signal: c.signal })
      .then(r => setJobs(Array.isArray(r?.jobs) ? r.jobs : []), e => { if (!c.signal.aborted) setError(errorMessage(e)); });
    return () => c.abort();
  }, []);

  return (
    <JobsLayout title={t("title")}>
      <header className="auth-head jobs-head">
        <h1>{t("title")}</h1>
        <p>{t("lead")}</p>
      </header>
      {error && <Alert tone="error">{error}</Alert>}
      {!jobs ? !error && <div className="jobs-loading"><Spinner /><span className="sr-only">{t("loading")}</span></div>
        : jobs.length === 0 ? <EmptyState icon="inbox" title={t("empty")}>{t("empty.text")}</EmptyState> : (
          <ul className="jobs-list">
            {jobs.map(j => {
              const m = meta(j);
              return (
                <li key={j.slug}>
                  <Link to={`/jobs/${encodeURIComponent(j.slug)}`}>
                    <span className="jobs-item">
                      <b>{j.title}</b>
                      {m.length > 0 && <small>{m.join(" · ")}</small>}
                      {j.summary && <span className="jobs-summary">{j.summary}</span>}
                    </span>
                    <Icon name="chevron-right" />
                  </Link>
                </li>
              );
            })}
          </ul>
        )}
    </JobsLayout>
  );
}
