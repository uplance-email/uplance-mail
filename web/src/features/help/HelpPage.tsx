import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { api, errorMessage, isApiError, useServerEvents, useSession } from "@/api";
import { AppPage } from "@/app/AppPage";
import { AuthLayout } from "@/components/shell";
import { useToast } from "@/components/providers";
import {
  Alert, Button, ButtonLink, Field, Input, PageTitle, Panel, PanelHead, Select, Spinner, Status, Textarea,
} from "@/components/ui";
import { guidePath } from "@/features/guides/paths";
import { useLocale } from "@/i18n";
import { BRAND } from "@/lib/brand";
import { FaqList } from "./FaqBody";
import { useT } from "./i18n";
import { CATEGORIES, type MyTicket, type PublicSupport, type SupportMe, type TicketStatus } from "./types";
import "./help.css";

export function statusTone(s: TicketStatus) {
  return s === "waiting" ? "ok" : s === "solved" ? "neutral" : "warn";
}

/** /help — FAQ for everybody; the contact form and "my requests" when signed in. */
export function HelpPage() {
  const t = useT();
  const locale = useLocale();
  const session = useSession();
  const [pub, setPub] = useState<PublicSupport | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const c = new AbortController();
    api.get<PublicSupport>("/api/support/public", { signal: c.signal })
      .then(setPub, e => { if (!c.signal.aborted) setError(errorMessage(e)); });
    return () => c.abort();
  }, []);

  if (session.status === "loading") return <main className="auth"><Spinner large /></main>;

  const faq = (
    <>
      {error && <Alert tone="error">{error}</Alert>}
      {!pub ? !error && <Spinner /> : <FaqList items={pub.faq} empty={t("faq.empty")} />}
      {/* The public guides (features/guides), in the app's language. */}
      <p className="help-guides">
        <span className="faint">{t("guides")}</span>
        <Link to={guidePath("move", locale)}>{t("guides.move")}</Link>
        <Link to={guidePath("ownDomain", locale)}>{t("guides.ownDomain")}</Link>
        <Link to={guidePath("articles", locale)}>{t("guides.articles")}</Link>
      </p>
    </>
  );

  if (session.status === "anonymous") {
    return (
      <AuthLayout>
        <title>{`${t("title")} · ${BRAND}`}</title>
        <article className="panel auth-card help-card">
          <div className="auth-head">
            <h1>{t("title")}</h1>
            <p>{t("text")}</p>
          </div>
          <section>
            <h2>{t("faq")}</h2>
            {faq}
          </section>
          <section className="stack">
            <h2>{t("mail.title")}</h2>
            <p className="faint">{t("mail.text")}</p>
            {pub?.address && <p><a className="mono help-mailto" href={`mailto:${pub.address}`}>{pub.address}</a></p>}
            <Alert tone="info" icon="lock">{t("notE2ee")}</Alert>
            <div className="btn-row">
              <ButtonLink to="/login?next=%2Fhelp" variant="primary" icon="key">{t("mail.signIn")}</ButtonLink>
            </div>
          </section>
        </article>
      </AuthLayout>
    );
  }
  return <SignedIn faq={faq} />;
}

function SignedIn({ faq }: { faq: ReactNode }) {
  const t = useT();
  const [me, setMe] = useState<SupportMe | null>(null);
  const [mine, setMine] = useState<MyTicket[] | null>(null);
  const load = () => api.get<{ items: MyTicket[] }>("/api/support/tickets").then(r => setMine(r.items), () => setMine([]));
  useEffect(() => {
    void api.get<SupportMe>("/api/support/me").then(setMe, () => {});
    void load();
  }, []);
  useServerEvents(() => { void load(); }, ["support.ticket"]);

  return (
    <AppPage title={t("title")}>
      <div className="help-page">
      <PageTitle title={t("title")} text={t("text")}
        actions={me?.staff && <ButtonLink to="/admin/support" icon="inbox">{t("desk")}</ButtonLink>} />
      <div className="stack">
        <Panel>
          <PanelHead title={t("mine")} icon="message" />
          {!mine ? <Spinner /> : mine.length === 0 ? <p className="faint">{t("mine.empty")}</p> : (
            <ul className="help-list">
              {mine.map(x => (
                <li key={x.id}>
                  <Link to={`/help/requests/${x.id}`}>
                    <span className={x.unread ? "help-dot on" : "help-dot"} aria-label={x.unread ? t("mine.new") : undefined} />
                    <span>
                      <b title={x.subject}>{x.subject}</b>
                      <small>#{x.id} · {t.date(x.updatedAt, "dateTime")}</small>
                    </span>
                    <Status tone={statusTone(x.status)}>{t(`status.${x.status}`)}</Status>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <ContactForm me={me} onSent={() => void load()} />
        <Panel>
          <PanelHead title={t("faq")} icon="file" />
          {faq}
        </Panel>
      </div>
      </div>
    </AppPage>
  );
}

function ContactForm({ me, onSent }: { me: SupportMe | null; onSent: () => void }) {
  const t = useT();
  const toast = useToast();
  const [subject, setSubject] = useState("");
  const [category, setCategory] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFields({});
    try {
      const r = await api.post<{ ticket: MyTicket }>("/api/support/tickets", { subject, message, category });
      toast(t("contact.sent", { id: r.ticket.id }));
      setSubject(""); setMessage(""); setCategory("");
      onSent();
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields);
      else setError(errorMessage(err));
    } finally { setBusy(false); }
  };
  const fieldError = (name: "subject" | "message") => {
    const code = fields[name];
    return code === "required" || code === "too_long" ? t(`err.${name}.${code}`) : code;
  };

  return (
    <Panel>
      <PanelHead title={t("contact")} icon="send" />
      {me && !me.address ? <Alert tone="warn">{t("contact.noAddress")}</Alert> : (
        <form className="stack" onSubmit={submit}>
          <p className="faint">{t("contact.text", { email: me?.address ?? "…" })}</p>
          <Alert tone="info" icon="lock">{t("notE2ee")}</Alert>
          <Field label={t("contact.subject")} hint={fieldError("subject")}>
            <Input value={subject} maxLength={200} required onChange={e => setSubject(e.target.value)} aria-invalid={!!fields.subject} />
          </Field>
          <Field label={t("contact.category")}>
            <Select value={category} onChange={e => setCategory(e.target.value)}
              options={[{ value: "", label: t("cat.") }, ...CATEGORIES.map(c => ({ value: c, label: t(`cat.${c}`) }))]} />
          </Field>
          <Field label={t("contact.message")} hint={fieldError("message")}>
            <Textarea value={message} rows={7} maxLength={20000} required onChange={e => setMessage(e.target.value)} aria-invalid={!!fields.message} />
          </Field>
          {error && <Alert tone="error">{error}</Alert>}
          <div className="btn-row">
            <Button type="submit" variant="primary" icon="send" loading={busy}>{t("contact.send")}</Button>
          </div>
        </form>
      )}
    </Panel>
  );
}
