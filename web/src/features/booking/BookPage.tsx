// /book/:slug: the public booking page. No login. The visitor sees the free
// times in their own time zone, a week at a time within the page's horizon
// (slots are fetched in ranges of at most 42 days), picks one and books it
// with name, address and an optional note. The human check (Turnstile)
// loads only once the visitor starts the form. Visitors are addressed
// formally in German.

import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link, useParams } from "react-router";
import { api, errorMessage, isApiError } from "@/api";
import { AuthLayout } from "@/components/shell";
import { Alert, Button, EmptyState, Field, Input, Spinner, Textarea } from "@/components/ui";
import { Turnstile } from "@/features/auth/Turnstile";
import { addDays, startOfWeek } from "@/features/calendar/dates";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { useLocale } from "@/i18n";
import { BRAND } from "@/lib/brand";
import { useT } from "./i18n";
import { dayKey, localZone } from "./time";
import { BOOK_LIMITS, type BookInput, type HeldDTO, type PublicPage, type SlotsResponse } from "./types";
import "./booking.css";

const DAY = 86_400_000;
const CHUNK = 42 * DAY;

/** The public card: brand, one card, the quiet links under it (as /jobs). */
export function BookLayout({ title, after, children }: { title: string; after?: ReactNode; children: ReactNode }) {
  return (
    <AuthLayout>
      <title>{`${title} · ${BRAND}`}</title>
      <article className="panel auth-card bk-card">{children}</article>
      {after}
      <LegalLinks />
    </AuthLayout>
  );
}

export function BookPage() {
  const t = useT();
  const { slug = "" } = useParams();
  const [page, setPage] = useState<PublicPage | null>(null);
  const [missing, setMissing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [chosen, setChosen] = useState<string | null>(null);
  const [held, setHeld] = useState<{ held: HeldDTO; email: string } | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    const c = new AbortController();
    setPage(null); setMissing(false); setError(null);
    api.get<PublicPage>(`/api/public/booking/${encodeURIComponent(slug)}`, { signal: c.signal })
      .then(setPage, e => {
        if (c.signal.aborted) return;
        if (isApiError(e) && e.status === 404) setMissing(true);
        else setError(errorMessage(e));
      });
    return () => c.abort();
  }, [slug]);

  if (missing) {
    return (
      <BookLayout title={t("pub.notFound")}>
        <EmptyState icon="search" title={t("pub.notFound")}>{t("pub.notFoundText")}</EmptyState>
      </BookLayout>
    );
  }
  if (!page) {
    return (
      <BookLayout title={BRAND}>
        {error ? <Alert tone="error">{error}</Alert> : <div className="bk-loading"><Spinner /></div>}
      </BookLayout>
    );
  }

  return (
    <BookLayout title={page.title} after={<ReportLink address={page.reportAddress} slug={slug} />}>
      <header className="bk-head">
        <h1>{page.title}</h1>
        <p className="bk-sub">{t("pub.duration", { count: page.durationMin })}</p>
      </header>
      {page.description && <p className="bk-desc">{page.description}</p>}
      {held ? <Held held={held.held} email={held.email} minutes={page.holdMinutes} />
        : !page.open ? <EmptyState icon="clock" title={t("pub.closed")}>{t("pub.closedText")}</EmptyState>
          : chosen ? (
            <BookForm page={page} slug={slug} start={chosen} onBack={() => setChosen(null)} onHeld={(h, email) => setHeld({ held: h, email })}
              onSlotGone={m => { setNotice(m); setChosen(null); setReloadKey(k => k + 1); }} />
          ) : (
            <>
              {notice && <Alert tone="warn">{notice}</Alert>}
              <SlotPicker key={reloadKey} page={page} slug={slug} onPick={s => { setNotice(null); setChosen(s); }} />
            </>
          )}
    </BookLayout>
  );
}

/** The free times, a week at a time, grouped by day in the visitor's zone. */
function SlotPicker({ page, slug, onPick }: { page: PublicPage; slug: string; onPick: (start: string) => void }) {
  const t = useT();
  const zone = localZone();
  const [start] = useState(() => Date.now());
  const horizonEnd = start + page.horizonDays * DAY;
  const firstWeek = startOfWeek(new Date(start));
  const [week, setWeek] = useState(firstWeek);
  const [slots, setSlots] = useState<string[]>([]);
  const [until, setUntil] = useState(start);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const loaded = useRef(start);
  const running = useRef<Promise<string[]> | null>(null);
  const all = useRef<string[]>([]);
  const jumped = useRef(false);

  /** Loads chunks until target (capped at the horizon); answers every slot loaded so far. */
  const ensure = useCallback(async (target: number): Promise<string[]> => {
    const goal = Math.min(target, horizonEnd);
    while (loaded.current < goal) {
      if (!running.current) {
        const from = loaded.current;
        const to = Math.min(from + CHUNK, horizonEnd);
        running.current = api.get<SlotsResponse>(`/api/public/booking/${encodeURIComponent(slug)}/slots?from=${encodeURIComponent(new Date(from).toISOString())}&to=${encodeURIComponent(new Date(to).toISOString())}`)
          .then(r => {
            const seen = new Set(all.current);
            for (const s of r?.slots ?? []) if (!seen.has(s)) all.current.push(s);
            all.current.sort();
            loaded.current = to;
            setSlots([...all.current]);
            setUntil(to);
            return all.current;
          })
          .finally(() => { running.current = null; });
      }
      await running.current;
    }
    return all.current;
  }, [slug, horizonEnd]);

  // The week on screen is loaded; at first, jump to the week of the first free time.
  useEffect(() => {
    let gone = false;
    setLoading(true);
    ensure(addDays(week, 7).getTime())
      .then(list => {
        if (gone) return;
        setError(null);
        if (!jumped.current) {
          jumped.current = true;
          const first = list.find(s => Date.parse(s) >= start);
          if (first) {
            const w = startOfWeek(new Date(first));
            if (w.getTime() !== week.getTime()) { setWeek(w); return; }
          }
        }
        setLoading(false);
      }, e => { if (!gone) { setError(errorMessage(e)); setLoading(false); } });
    return () => { gone = true; };
  }, [week, ensure, start]);

  async function jump() {
    const after = addDays(week, 7).getTime();
    setLoading(true);
    try {
      let list = await ensure(after + CHUNK);
      let next = list.find(s => Date.parse(s) >= after);
      while (!next && loaded.current < horizonEnd) {
        list = await ensure(loaded.current + CHUNK);
        next = list.find(s => Date.parse(s) >= after);
      }
      if (next) setWeek(startOfWeek(new Date(next)));
      else setLoading(false);
    } catch (e) {
      setError(errorMessage(e));
      setLoading(false);
    }
  }

  const weekEnd = addDays(week, 7).getTime();
  const inWeek = slots.filter(s => { const v = Date.parse(s); return v >= week.getTime() && v < weekEnd; });
  const days = new Map<string, string[]>();
  for (const s of inWeek) {
    const k = dayKey(s, zone);
    days.set(k, [...(days.get(k) ?? []), s]);
  }
  const canPrev = week.getTime() > firstWeek.getTime();
  const canNext = weekEnd < horizonEnd;
  const laterKnown = slots.some(s => Date.parse(s) >= weekEnd);
  const noneAtAll = !loading && until >= horizonEnd && slots.length === 0;
  const range = `${t.date(week, { day: "numeric", month: "short" })} – ${t.date(addDays(week, 6), { day: "numeric", month: "short", year: "numeric" })}`;

  return (
    <section className="bk-slots" aria-labelledby="bk-choose">
      <div className="bk-slots-head">
        <h2 id="bk-choose">{t("pub.choose")}</h2>
        <p className="bk-zone">{t("pub.zone", { zone: zone.replace(/_/g, " ") })}</p>
      </div>
      {noneAtAll ? <EmptyState icon="clock" title={t("pub.noneAtAll")} /> : (
        <>
          <div className="bk-weeknav">
            <Button square icon="chevron-left" aria-label={t("pub.prev")} tooltip={t("pub.prev")} disabled={!canPrev || loading}
              onClick={() => setWeek(w => addDays(w, -7))} />
            <span className="bk-range" aria-live="polite">{range}</span>
            <Button square icon="chevron-right" aria-label={t("pub.next")} tooltip={t("pub.next")} disabled={!canNext || loading}
              onClick={() => setWeek(w => addDays(w, 7))} />
          </div>
          {error && <Alert tone="error">{error}</Alert>}
          {loading ? <div className="bk-loading" role="status"><Spinner /><span className="sr-only">{t("pub.loading")}</span></div>
            : days.size === 0 ? (
              <div className="bk-none">
                <p>{t("pub.none")}</p>
                {(laterKnown || until < horizonEnd) && canNext && <Button icon="chevron-right" onClick={() => void jump()}>{t("pub.jump")}</Button>}
              </div>
            ) : (
              <div className="bk-days">
                {[...days.entries()].map(([k, list]) => (
                  <div key={k} className="bk-dayslots">
                    <h3>{t.date(list[0], { weekday: "long", day: "numeric", month: "long" })}</h3>
                    <div className="bk-times">
                      {list.map(s => (
                        <button key={s} type="button" className="bk-time" onClick={() => onPick(s)}>{t.date(s, "time")}</button>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
        </>
      )}
    </section>
  );
}

type FieldKey = "name" | "email" | "note";

function BookForm({ page, slug, start, onBack, onHeld, onSlotGone }: {
  page: PublicPage; slug: string; start: string; onBack: () => void; onHeld: (h: HeldDTO, email: string) => void; onSlotGone: (msg: string) => void;
}) {
  const t = useT();
  const locale = useLocale();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [note, setNote] = useState("");
  const [website, setWebsite] = useState("");
  const [bad, setBad] = useState<Partial<Record<FieldKey, true>>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [captcha, setCaptcha] = useState("");
  const [captchaStarted, setCaptchaStarted] = useState(false);
  const [captchaReset, setCaptchaReset] = useState(0);
  const [captchaBroken, setCaptchaBroken] = useState(false);
  const siteKey = page.captchaSiteKey;
  const end = new Date(Date.parse(start) + page.durationMin * 60_000);
  const startCaptcha = () => { if (siteKey && !captchaStarted) setCaptchaStarted(true); };

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setError(null);
    const b: Partial<Record<FieldKey, true>> = {};
    if (!name.trim()) b.name = true;
    if (!/^[^\s@<>"(),;:[\]\\]+@[^\s@<>"(),;:[\]\\]+\.[^\s@<>"(),;:[\]\\]+$/.test(email.trim())) b.email = true;
    setBad(b);
    if (Object.keys(b).length) { setError(t("pub.err.fields")); return; }
    if (siteKey && !captchaStarted) { setCaptchaStarted(true); return; }
    if (siteKey && !captcha && !captchaBroken) { setError(t("pub.err.captcha")); return; }
    const body: BookInput = {
      start, name: name.trim(), email: email.trim(), note: note.trim(), timeZone: localZone(),
      lang: locale === "en" ? "en" : "de", captchaToken: captcha, website,
    };
    setBusy(true);
    try {
      onHeld(await api.post<HeldDTO>(`/api/public/booking/${encodeURIComponent(slug)}/book`, body), body.email);
      return;
    } catch (err) {
      if (isApiError(err, "slot_taken")) { onSlotGone(t("pub.err.slotTaken")); return; }
      if (isApiError(err, "validation_failed")) {
        const next: Partial<Record<FieldKey, true>> = {};
        for (const k of Object.keys(err.fields ?? {})) if (k === "name" || k === "email" || k === "note") next[k] = true;
        setBad(next);
        setError(err.fields?.start ? t("pub.err.slotTaken") : t("pub.err.fields"));
      } else if (isApiError(err, "closed")) setError(t("pub.err.closed"));
      else if (isApiError(err, "captcha_required")) setError(t("pub.err.captcha"));
      else if (isApiError(err, "captcha_failed")) setError(t("pub.err.captchaFailed"));
      else if (isApiError(err, "opted_out")) setError(t("pub.err.optedOut"));
      else if (isApiError(err, "page_busy")) setError(t("pub.err.pageBusy"));
      else if (isApiError(err) && err.status === 429) setError(t("pub.err.rateLimited"));
      else if (isApiError(err, "booking_unavailable") || isApiError(err, "captcha_unavailable") || isApiError(err, "captcha_missing")) setError(t("pub.err.unavailable"));
      else setError(errorMessage(err));
      if (siteKey) setCaptchaReset(n => n + 1);
    } finally {
      setBusy(false);
    }
  }

  const hint = (f: FieldKey, fallback?: string) => (bad[f] ? <span className="bk-err">{t(`pub.err.${f}`)}</span> : fallback);
  const privacyPath = locale === "en" ? "/privacy" : "/datenschutz";

  return (
    <section className="bk-book" aria-labelledby="bk-form">
      <div className="bk-chosen">
        <div>
          <small>{t("pub.chosen")}</small>
          <b>{t.date(start, { weekday: "long", day: "numeric", month: "long", year: "numeric" })}</b>
          <span>{`${t.date(start, "time")} – ${t.date(end, "time")}`}</span>
        </div>
        <Button size="sm" icon="arrow-left" onClick={onBack}>{t("pub.change")}</Button>
      </div>
      <h2 id="bk-form">{t("pub.form")}</h2>
      <form className="stack" onSubmit={e => void submit(e)} noValidate onInput={startCaptcha} onChange={startCaptcha}>
        <div className="two">
          <Field label={t("pub.name")} hint={hint("name")}>
            <Input value={name} maxLength={BOOK_LIMITS.name} autoComplete="name" required aria-invalid={bad.name || undefined}
              onChange={e => setName(e.target.value)} />
          </Field>
          <Field label={t("pub.email")} hint={hint("email", t("pub.emailHint"))}>
            <Input type="email" inputMode="email" value={email} maxLength={BOOK_LIMITS.email} autoComplete="email" required
              aria-invalid={bad.email || undefined} onChange={e => setEmail(e.target.value)} />
          </Field>
        </div>
        <Field label={t("pub.note")} hint={hint("note", t("pub.noteHint"))}>
          <Textarea autoGrow rows={3} value={note} maxLength={BOOK_LIMITS.note} aria-invalid={bad.note || undefined}
            onChange={e => setNote(e.target.value)} />
        </Field>

        {/* Honeypot: people never see or reach it; bots that fill every field give themselves away. */}
        <div className="hp" aria-hidden="true">
          <label>{t("pub.website")}
            <input type="text" name="website" tabIndex={-1} autoComplete="off" value={website} onChange={e => setWebsite(e.target.value)} />
          </label>
        </div>

        {siteKey && (
          <div className="stack bk-captcha">
            {captchaStarted && <Turnstile siteKey={siteKey} action="booking" frameUrl={page.captchaUrl} lang={locale === "en" ? "en" : "de"} onToken={setCaptcha} resetKey={captchaReset} onError={() => setCaptchaBroken(true)} />}
            <small className="hint">{t("pub.captchaNotice")}</small>
          </div>
        )}
        {captchaBroken && <Alert tone="warn">{t("pub.captchaBroken")}</Alert>}
        {error && <Alert tone="error">{error}</Alert>}
        <div className="btn-row">
          <Button type="submit" variant="primary" icon="check" loading={busy}
            disabled={!!siteKey && captchaStarted && !captcha && !captchaBroken}>{t("pub.submit")}</Button>
        </div>
        <p className="bk-privacy">{t.rich("pub.privacy", { a: s => <Link to={privacyPath}>{s}</Link> })}</p>
      </form>
    </section>
  );
}

/** After submitting: nothing is booked yet; the visitor confirms with the mailed link. */
function Held({ held, email, minutes }: { held: HeldDTO; email: string; minutes: number }) {
  const t = useT();
  const zone = localZone();
  return (
    <section className="bk-done" role="status" aria-labelledby="bk-done">
      <h2 id="bk-done">{t("pub.held.title")}</h2>
      <dl className="bk-facts">
        <div>
          <dt>{t("cancel.when")}</dt>
          <dd>
            {t.date(held.start, { weekday: "long", day: "numeric", month: "long", year: "numeric" })}
            <br />
            {`${t.date(held.start, "time")} – ${t.date(held.end, "time")} (${zone.replace(/_/g, " ")})`}
          </dd>
        </div>
      </dl>
      <p>{t("pub.held.text", { email, minutes: minutes > 0 ? minutes : 30 })}</p>
    </section>
  );
}

/** "Report this page": a mail to the instance's report address, the page's address as the subject. */
function ReportLink({ address, slug }: { address: string; slug: string }) {
  const t = useT();
  // A plain address only: anything that could add mailto: fields is left out.
  if (!address || !/^[^\s@?&#%]+@[^\s@?&#%]+$/.test(address)) return null;
  const url = `${window.location.origin}/book/${encodeURIComponent(slug)}`;
  const href = `mailto:${address}?subject=${encodeURIComponent(t("pub.reportSubject", { url }))}`;
  return <p className="bk-report"><a href={href}>{t("pub.report")}</a></p>;
}
