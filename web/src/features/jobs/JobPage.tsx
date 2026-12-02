import { useEffect, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { api, errorMessage, isApiError } from "@/api";
import { Alert, Button, ButtonLink, Checkbox, EmptyState, Field, Input, Spinner, Textarea } from "@/components/ui";
import { faqBlocks } from "@/features/help/faqtext";
import { useLocale } from "@/i18n";
import { useT } from "./i18n";
import { JobsLayout, useMeta } from "./JobsPage";
import { APPLY_LIMITS, httpUrl, MAX_LINKS, type ApplyInput, type PublicPostingDetail } from "./types";
import "./jobs.css";

/** /jobs/:slug — one open position, its text and the application form. */
export function JobPage() {
  const t = useT();
  const meta = useMeta();
  const { slug = "" } = useParams();
  const [job, setJob] = useState<PublicPostingDetail | null>(null);
  const [missing, setMissing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const c = new AbortController();
    setJob(null); setMissing(false); setError(null);
    api.get<PublicPostingDetail>(`/api/public/jobs/${encodeURIComponent(slug)}`, { signal: c.signal })
      .then(setJob, e => {
        if (c.signal.aborted) return;
        if (isApiError(e, "not_found") || (isApiError(e) && e.status === 404)) setMissing(true);
        else setError(errorMessage(e));
      });
    return () => c.abort();
  }, [slug]);

  const back = <Link className="jobs-back" to="/jobs">← {t("back")}</Link>;

  if (missing) {
    return (
      <JobsLayout title={t("title")}>
        {back}
        <EmptyState icon="search" title={t("notFound")} actions={<ButtonLink to="/jobs">{t("back")}</ButtonLink>} />
      </JobsLayout>
    );
  }
  if (!job) {
    return (
      <JobsLayout title={t("title")}>
        {back}
        {error ? <Alert tone="error">{error}</Alert> : <div className="jobs-loading"><Spinner /></div>}
      </JobsLayout>
    );
  }

  const m = meta(job);
  return (
    <JobsLayout title={job.title}>
      {back}
      <header className="jobs-detail-head">
        <h1>{job.title}</h1>
        {m.length > 0 && <p className="jobs-meta">{m.join(" · ")}</p>}
        {job.publishedAt > 0 && <p className="jobs-date">{t("published", { date: t.date(job.publishedAt, "date") })}</p>}
      </header>
      {job.summary && <p className="jobs-lead">{job.summary}</p>}
      {job.body && <JobBody text={job.body} />}
      <ApplyForm slug={job.slug} />
    </JobsLayout>
  );
}

/**
 * The posting's text as plain text: paragraphs split by blank lines, lines
 * starting with "- " as a list (the help articles' reader). No HTML: React
 * escapes it all.
 */
function JobBody({ text }: { text: string }) {
  return (
    <div className="jobs-body">
      {faqBlocks(text).map((b, i) =>
        b.kind === "list"
          ? <ul key={i}>{b.lines.map((l, j) => <li key={j}>{l}</li>)}</ul>
          : <p key={i}>{b.lines.join("\n")}</p>)}
    </div>
  );
}

type FieldKey = "name" | "email" | "links" | "message" | "consent";

/** The field an error key belongs to ("links.2", "links[2]" → links). */
function fieldOf(key: string): FieldKey | null {
  const k = key.split(/[.[]/)[0];
  return k === "name" || k === "email" || k === "links" || k === "message" || k === "consent" ? k : null;
}

/** A link as typed, with https:// in front when the scheme is missing ("github.com/x"). */
function normalizeLink(raw: string): string {
  const s = raw.trim();
  if (!s) return "";
  return /^[a-z][a-z0-9+.-]*:/i.test(s) ? s : `https://${s}`;
}

function ApplyForm({ slug }: { slug: string }) {
  const t = useT();
  const locale = useLocale();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [links, setLinks] = useState<string[]>([""]);
  const [message, setMessage] = useState("");
  const [consent, setConsent] = useState(false);
  const [website, setWebsite] = useState("");
  const [busy, setBusy] = useState(false);
  const [bad, setBad] = useState<Partial<Record<FieldKey, true>>>({});
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const setLink = (i: number, v: string) => setLinks(l => l.map((x, j) => (j === i ? v : x)));
  const removeLink = (i: number) => setLinks(l => (l.length === 1 ? [""] : l.filter((_, j) => j !== i)));

  const check = (): Partial<Record<FieldKey, true>> => {
    const b: Partial<Record<FieldKey, true>> = {};
    if (!name.trim()) b.name = true;
    // As the server (validEmail): no ? & % / in the local part, which would change a mailto: link.
    if (!/^[^\s@?&%/]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) b.email = true;
    if (links.some(l => l.trim() && !httpUrl(normalizeLink(l)))) b.links = true;
    if (!message.trim()) b.message = true;
    if (!consent) b.consent = true;
    return b;
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const b = check();
    setBad(b);
    if (Object.keys(b).length > 0) { setError(t("err.fields")); return; }
    const body: ApplyInput = {
      name: name.trim(),
      email: email.trim(),
      links: links.map(normalizeLink).filter(Boolean),
      message: message.trim(),
      consent,
      website,
    };
    setBusy(true);
    try {
      await api.post(`/api/public/jobs/${encodeURIComponent(slug)}/apply`, body);
      setDone(true);
    } catch (err) {
      if (isApiError(err, "consent_required")) { setBad({ consent: true }); setError(t("err.consent")); }
      else if (isApiError(err, "invalid") || isApiError(err, "validation_failed")) {
        const next: Partial<Record<FieldKey, true>> = {};
        for (const k of Object.keys(err.fields)) { const f = fieldOf(k); if (f) next[f] = true; }
        setBad(next);
        setError(t("err.fields"));
      }
      else if (isApiError(err, "not_found")) setError(t("err.notFound"));
      else if (isApiError(err, "rate_limited") || (isApiError(err) && err.status === 429)) setError(t("err.rateLimited"));
      else setError(errorMessage(err));
    } finally { setBusy(false); }
  };

  if (done) {
    return (
      <section className="jobs-apply" aria-labelledby="jobs-done">
        <div className="jobs-done" role="status">
          <h2 id="jobs-done">{t("done.title")}</h2>
          <p>{t("done.text")}</p>
          <div className="btn-row"><ButtonLink to="/jobs" icon="arrow-left">{t("done.back")}</ButtonLink></div>
        </div>
      </section>
    );
  }

  const hint = (f: FieldKey, fallback?: string) => (bad[f] ? <span className="jobs-err">{t(`err.${f}`)}</span> : fallback);
  const privacyPath = locale === "en" ? "/privacy" : "/datenschutz";

  return (
    <section className="jobs-apply" aria-labelledby="jobs-apply">
      <h2 id="jobs-apply">{t("apply")}</h2>
      <p className="jobs-apply-text">{t("apply.text")}</p>
      <form className="stack" onSubmit={e => void submit(e)} noValidate>
        <div className="jobs-grid">
          <Field label={t("f.name")} hint={hint("name")}>
            <Input value={name} maxLength={APPLY_LIMITS.name} autoComplete="name" required aria-invalid={bad.name || undefined}
              onChange={e => setName(e.target.value)} />
          </Field>
          <Field label={t("f.email")} hint={hint("email", t("f.emailHint"))}>
            <Input type="email" inputMode="email" value={email} maxLength={APPLY_LIMITS.email} autoComplete="email" required
              aria-invalid={bad.email || undefined} onChange={e => setEmail(e.target.value)} />
          </Field>
        </div>

        <fieldset className="jobs-links">
          <legend>{t("f.links")}</legend>
          {links.map((l, i) => (
            <div key={i} className="jobs-link-row">
              <Input type="url" inputMode="url" value={l} maxLength={APPLY_LIMITS.link} autoComplete="url" placeholder="https://"
                aria-label={t("f.link", { n: i + 1 })} aria-invalid={(bad.links && !!l.trim() && !httpUrl(normalizeLink(l))) || undefined}
                onChange={e => setLink(i, e.target.value)} />
              {(links.length > 1 || l) && (
                <Button square icon="x" aria-label={t("f.removeLink", { n: i + 1 })} onClick={() => removeLink(i)} />
              )}
            </div>
          ))}
          <small className="hint">{bad.links ? <span className="jobs-err">{t("err.links")}</span> : t("f.linksHint", { max: MAX_LINKS })}</small>
          {links.length < MAX_LINKS && (
            <div><Button size="sm" icon="plus" onClick={() => setLinks(l => [...l, ""])}>{t("f.addLink")}</Button></div>
          )}
        </fieldset>

        <Field label={t("f.message")} hint={hint("message", t("f.messageHint"))}>
          <Textarea autoGrow rows={6} value={message} maxLength={APPLY_LIMITS.message} required aria-invalid={bad.message || undefined}
            onChange={e => setMessage(e.target.value)} />
        </Field>

        {/* Honeypot: people never see or reach it; bots that fill every field give themselves away. */}
        <div className="hp" aria-hidden="true">
          <label>{t("f.website")}
            <input type="text" name="website" tabIndex={-1} autoComplete="off" value={website} onChange={e => setWebsite(e.target.value)} />
          </label>
        </div>

        <div>
          <Checkbox label={t("f.consent")} checked={consent} aria-invalid={bad.consent || undefined}
            onChange={e => setConsent(e.target.checked)} />
          {bad.consent && <p className="jobs-err jobs-err-line">{t("err.consent")}</p>}
        </div>

        {error && <Alert tone="error">{error}</Alert>}
        <div className="btn-row">
          <Button type="submit" variant="primary" icon="send" loading={busy}>{t("send")}</Button>
        </div>
        <p className="jobs-privacy">{t.rich("privacy", { a: s => <Link to={privacyPath}>{s}</Link> })}</p>
      </form>
    </section>
  );
}
