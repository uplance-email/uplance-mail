import { useEffect, useRef, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import { api, errorMessage, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonLink, ButtonRow, Checkbox, EmptyState, Facts, Field, Input, Section, Segmented, Spinner, Status, Textarea } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import { useT } from "./i18n";
import { SERVICES, type ChannelId, type Incident, type NewsInfo, type ServiceId, type StatusAdmin } from "./types";
import "./news.css";

const toneOf = (s: string) => (s === "ok" ? "ok" : s === "maintenance" ? "neutral" : s === "degraded" ? "warn" : "danger");

/** /admin/news/status — notices for /status, the automatic checks, the bot. */
export function StatusAdminPage() {
  const t = useT();
  const s = useLoad(signal => api.get<StatusAdmin>("/api/admin/status", { signal }), []);
  const info = useLoad(signal => api.get<NewsInfo>("/api/admin/news", { signal }), []);
  const ready = (info.data?.channels ?? []).filter(c => c.state === "ready").map(c => c.id);
  const reload = async () => s.setData(await api.get<StatusAdmin>("/api/admin/status"));
  const d = s.data;
  // ?publish=<id>: the owner's DM links straight to the incident to publish.
  const [params] = useSearchParams();
  const focus = Number(params.get("publish")) || 0;
  return (
    <AdminFrame title={t("s.title")} text={t("s.text")}
      actions={<ButtonLink to="/status" icon="external" target="_blank" rel="noopener">{t("s.open")}</ButtonLink>}>
      {s.error && <Alert tone="error">{s.error}</Alert>}
      {!d ? !s.error && <Spinner /> : (
        <>
          <Section title={t("s.services")} icon="activity">
            <ul className="nw-services">
              {d.services.map(x => (
                <li key={x.id}><span>{t(`s.svc.${x.id}`)}</span><Status tone={toneOf(x.state)}>{t(`s.state.${x.state}`)}</Status></li>
              ))}
            </ul>
          </Section>
          <NewNotice ready={ready} onDone={reload} />
          <Section title={t("s.list")} icon="list">
            {d.incidents.length === 0 ? <EmptyState icon="activity" title={t("s.listEmpty")} /> : (
              <ul className="nw-history">
                {d.incidents.map(i => <IncidentItem key={i.id} i={i} ready={ready} focus={i.id === focus} onDone={reload} />)}
              </ul>
            )}
          </Section>
          <Checks d={d} onSaved={x => s.setData(x)} />
          <UptimePanel d={d} />
          <BotPanel d={d} onDone={reload} />
        </>
      )}
    </AdminFrame>
  );
}

function ChannelPicks({ ready, value, onChange }: { ready: ChannelId[]; value: Record<string, boolean>; onChange: (v: Record<string, boolean>) => void }) {
  const t = useT();
  if (ready.length === 0) return null;
  return (
    <fieldset className="nw-channels">
      <legend>{t("s.f.channels")}</legend>
      {ready.map(c => <Checkbox key={c} label={t(`n.ch.${c}`)} checked={!!value[c]} onChange={e => onChange({ ...value, [c]: e.target.checked })} />)}
      <small className="hint">{t("s.f.channelsHint")}</small>
    </fieldset>
  );
}

/** datetime-local in the browser's zone → ISO. */
const iso = (local: string) => (local ? new Date(local).toISOString() : null);

function NewNotice({ ready, onDone }: { ready: ChannelId[]; onDone: () => Promise<void> }) {
  const t = useT();
  const toast = useToast();
  const [kind, setKind] = useState<"incident" | "maintenance">("incident");
  const [title, setTitle] = useState("");
  const [text, setText] = useState("");
  const [services, setServices] = useState<ServiceId[]>([]);
  const [severity, setSeverity] = useState<"degraded" | "outage">("degraded");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [channels, setChannels] = useState<Record<string, boolean>>({});
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFields({});
    try {
      await api.post<Incident>("/api/admin/status/incidents", { kind, title, text, services, severity, startsAt: iso(start), endsAt: iso(end), channels });
      setTitle(""); setText(""); setServices([]); setChannels({});
      toast(t("s.created"));
      await onDone();
    } catch (err) {
      if (isApiError(err, "validation_failed")) { setFields(err.fields); setError(t("n.invalid")); } else setError(errorMessage(err));
    } finally { setBusy(false); }
  };
  const hint = (k: string) => fields[k] && <span className="nw-error">{fields[k]}</span>;
  return (
    <Section title={t("s.new")} icon="plus">
      <form className="stack" onSubmit={e => void submit(e)} noValidate>
        <div className="nw-seg"><Segmented name="nw-kind" label={t("s.kind")} value={kind} onChange={setKind}
          options={[{ value: "incident", label: t("s.kind.incident") }, { value: "maintenance", label: t("s.kind.maintenance") }]} /></div>
        <Field label={t("s.f.title")} hint={hint("title")}>
          <Input value={title} maxLength={120} onChange={e => setTitle(e.target.value)} aria-invalid={!!fields.title || undefined} />
        </Field>
        <Field label={t("s.f.text")} hint={hint("text") || t("englishHint")}>
          <Textarea autoGrow rows={3} value={text} maxLength={2000} onChange={e => setText(e.target.value)} aria-invalid={!!fields.text || undefined} />
        </Field>
        <fieldset className="nw-channels">
          <legend>{t("s.f.services")}</legend>
          {SERVICES.map(sv => (
            <Checkbox key={sv} label={t(`s.svc.${sv}`)} checked={services.includes(sv)}
              onChange={e => setServices(x => (e.target.checked ? [...x, sv] : x.filter(y => y !== sv)))} />
          ))}
          {hint("services")}
        </fieldset>
        {kind === "incident" ? (
          <div className="nw-seg"><Segmented name="nw-sev" label={t("s.f.severity")} value={severity} onChange={setSeverity}
            options={[{ value: "degraded", label: t("s.sev.degraded") }, { value: "outage", label: t("s.sev.outage") }]} /></div>
        ) : (
          <div className="nw-pair">
            <Field label={t("s.f.start")}><Input type="datetime-local" value={start} onChange={e => setStart(e.target.value)} /></Field>
            <Field label={t("s.f.end")} hint={hint("endsAt")}><Input type="datetime-local" value={end} onChange={e => setEnd(e.target.value)} /></Field>
          </div>
        )}
        <ChannelPicks ready={ready} value={channels} onChange={setChannels} />
        {error && <Alert tone="error">{error}</Alert>}
        <ButtonRow><Button type="submit" variant="primary" loading={busy}>{t("s.create")}</Button></ButtonRow>
      </form>
    </Section>
  );
}

function IncidentItem({ i, ready, focus, onDone }: { i: Incident; ready: ChannelId[]; focus: boolean; onDone: () => Promise<void> }) {
  const t = useT();
  const toast = useToast();
  const [text, setText] = useState("");
  const [channels, setChannels] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState<"" | "update" | "resolve" | "publish">("");
  const open = !i.resolvedAt;
  const ref = useRef<HTMLLIElement>(null);
  useEffect(() => { if (focus) ref.current?.scrollIntoView({ block: "start" }); }, [focus]);
  // Publishing posts to every ready channel unless unticked.
  const readyKey = ready.join(",");
  useEffect(() => { if (!i.public) setChannels(Object.fromEntries(readyKey.split(",").filter(Boolean).map(c => [c, true]))); }, [i.public, readyKey]);
  const publish = async () => {
    setBusy("publish");
    try {
      await api.post(`/api/admin/status/incidents/${i.id}/publish`, { channels: open ? channels : {} });
      toast(t("s.published"));
      await onDone();
    } catch (e) { toast(errorMessage(e)); } finally { setBusy(""); }
  };
  const send = async (resolve: boolean) => {
    setBusy(resolve ? "resolve" : "update");
    try {
      await api.post(`/api/admin/status/incidents/${i.id}/updates`, { text, resolve, channels });
      setText("");
      await onDone();
    } catch (e) { toast(errorMessage(e)); } finally { setBusy(""); }
  };
  const upcoming = i.kind === "maintenance" && new Date(i.startsAt) > new Date();
  return (
    <li className="nw-item" ref={ref} id={`incident-${i.id}`}>
      <div className="nw-item-head">
        <time dateTime={i.startsAt}>{t.date(i.startsAt, "dateTime")}{i.endsAt ? ` – ${t.date(i.endsAt, "time")}` : ""}</time>
        <Status tone={i.kind === "maintenance" ? "neutral" : open ? toneOf(i.severity) : "ok"}>{t(i.kind === "maintenance" ? "s.kind.maintenance" : "s.kind.incident")}</Status>
        {i.auto && <Status>{t("s.auto")}</Status>}
        {!i.public && <Status tone="warn">{t("s.private")}</Status>}
        <span className="faint">{i.resolvedAt ? t("s.resolved", { date: t.date(i.resolvedAt, "dateTime") }) : upcoming ? t("s.upcoming") : t("s.ongoing")}</span>
      </div>
      <h3 className="nw-item-title">{i.title}</h3>
      <p className="nw-item-meta">{i.services.map(sv => t(`s.svc.${sv}`)).join(", ")}</p>
      <ol className="nw-timeline">
        {i.updates.map((u, k) => (
          <li key={k}><b>{t(`s.st.${u.state}`)}</b> · <time>{t.date(u.at, "dateTime")}</time>{u.text && <p>{u.text}</p>}</li>
        ))}
      </ol>
      {!i.public && (
        <div className="stack nw-update">
          <Alert tone="warn">{t("s.waits")}</Alert>
          {open && <ChannelPicks ready={ready} value={channels} onChange={setChannels} />}
          <ButtonRow><Button size="sm" variant="primary" icon="send" loading={busy === "publish"} onClick={() => void publish()}>{t("s.publish")}</Button></ButtonRow>
        </div>
      )}
      {open && (
        <div className="stack nw-update">
          <Field label={t("s.updateText")} hint={t("englishHint")}>
            <Textarea autoGrow rows={2} value={text} maxLength={2000} onChange={e => setText(e.target.value)} />
          </Field>
          {i.public && <ChannelPicks ready={ready} value={channels} onChange={setChannels} />}
          <ButtonRow>
            <Button size="sm" icon="send" disabled={!text.trim()} loading={busy === "update"} onClick={() => void send(false)}>{t("s.addUpdate")}</Button>
            <Button size="sm" variant="primary" icon="check" loading={busy === "resolve"} onClick={() => void send(true)}>{t("s.resolve")}</Button>
          </ButtonRow>
        </div>
      )}
    </li>
  );
}

function Checks({ d, onSaved }: { d: StatusAdmin; onSaved: (d: StatusAdmin) => void }) {
  const t = useT();
  const toast = useToast();
  const [ap, setAp] = useState(d.autoPublish);
  const [fail, setFail] = useState(String(d.failMinutes));
  const [rec, setRec] = useState(String(d.recoverMinutes));
  const [busy, setBusy] = useState(false);
  useEffect(() => { setAp(d.autoPublish); setFail(String(d.failMinutes)); setRec(String(d.recoverMinutes)); }, [d]);
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      onSaved(await api.put<StatusAdmin>("/api/admin/status/settings", { autoPublish: ap, failMinutes: Number(fail), recoverMinutes: Number(rec) }));
      toast(t("s.saved"));
    } catch (err) { toast(errorMessage(err)); } finally { setBusy(false); }
  };
  return (
    <Section title={t("s.checks")} icon="activity" text={t("s.checksText", { fail: d.failMinutes, recover: d.recoverMinutes })}>
      <Alert tone="info">{t("s.outageNote")}</Alert>
      <p className="hint">{t("s.ownerChecks")}</p>
      <ul className="nw-services">
        {d.checks.map(c => (
          <li key={c.name}>
            <span>{t(`s.check.${c.name}` as "s.check.smtp")}{c.detail && <small className="nw-reason">{c.detail}</small>}</span>
            <Status tone={!c.checked ? "neutral" : c.ok ? "ok" : "danger"}>
              {!c.checked ? t("s.check.pending") : c.ok ? t("s.check.ok") : t("s.check.fail")}
              {c.since ? ` · ${t("s.since", { date: t.date(c.since, "time") })}` : ""}
            </Status>
          </li>
        ))}
      </ul>
      <form className="stack" onSubmit={e => void save(e)}>
        <h3 className="nw-sub">{t("s.settings")}</h3>
        <div className="nw-seg"><Segmented name="nw-ap" label={t("s.autoPublish")} value={ap} onChange={setAp}
          options={[{ value: "auto", label: t("s.ap.auto") }, { value: "owner", label: t("s.ap.owner") }, { value: "off", label: t("s.ap.off") }]} /></div>
        <div className="nw-pair">
          <Field label={t("s.failMinutes")}><Input type="number" inputMode="numeric" min={1} max={1440} value={fail} onChange={e => setFail(e.target.value)} /></Field>
          <Field label={t("s.recoverMinutes")}><Input type="number" inputMode="numeric" min={1} max={1440} value={rec} onChange={e => setRec(e.target.value)} /></Field>
        </div>
        <ButtonRow><Button type="submit" loading={busy}>{t("s.saveSettings")}</Button></ButtonRow>
      </form>
    </Section>
  );
}

function BotPanel({ d, onDone }: { d: StatusAdmin; onDone: () => Promise<void> }) {
  const t = useT();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const b = d.bot;
  const setup = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.post("/api/admin/news/telegram/webhook", {});
      toast(t("b.done"));
      await onDone();
    } catch (e) { setError(errorMessage(e)); } finally { setBusy(false); }
  };
  return (
    <Section title={t("b.title")} icon="message" text={t("b.text")}>
      {!b.configured && <Alert tone="warn">{t("b.notConfigured", { env: "UPLANCEMAIL_TELEGRAM_BOT_TOKEN" })}</Alert>}
      {b.configured && !b.publicHttps && <Alert tone="warn">{t("b.needHttps")}</Alert>}
      <Facts items={[
        { label: t("b.username"), value: b.username ? `@${b.username}` : "–", mono: true },
        { label: t("b.webhook"), value: b.webhookAt ? t.date(b.webhookAt, "dateTime") : t("b.webhookNone") },
        { label: t("b.subscribers"), value: t.number(b.subscribers) },
        { label: t("b.adminChat"), value: b.adminChat ? t("b.adminChatSet") : t("b.adminChatNone", { env: "UPLANCEMAIL_TELEGRAM_ADMIN_CHAT" }) },
      ]} />
      <p className="hint">{t("b.dmNote")}</p>
      {error && <Alert tone="error">{error}</Alert>}
      <ButtonRow><Button icon="refresh" loading={busy} disabled={!b.configured || !b.publicHttps} onClick={() => void setup()}>{t("b.setup")}</Button></ButtonRow>
    </Section>
  );
}

function UptimePanel({ d }: { d: StatusAdmin }) {
  const t = useT();
  const u = d.uptime;
  if (!u) return null;
  return (
    <Section title={t("u.title")} icon="globe" text={t("u.text")}>
      {!u.configured && <Alert tone="info">{t("u.off", { env: u.env })}</Alert>}
      {u.configured && !u.valid && <Alert tone="warn">{t("u.invalid", { env: u.env })}</Alert>}
      {u.valid && (
        <>
          <Facts items={[
            { label: t("u.source"), value: u.source ?? "–", mono: true },
            { label: t("u.checked"), value: u.checkedAt ? t.date(u.checkedAt, "dateTime") : t("u.never") },
          ]} />
          <ul className="nw-services">
            <li>
              <span>{t("u.state")}{u.error && <small className="nw-reason">{u.error}</small>}</span>
              <Status tone={u.ok ? "ok" : u.checkedAt || u.error ? "danger" : "neutral"}>{u.ok ? t("u.ok") : u.checkedAt || u.error ? t("u.failing") : t("u.never")}</Status>
            </li>
          </ul>
        </>
      )}
    </Section>
  );
}
