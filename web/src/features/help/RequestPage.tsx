import { useState, type FormEvent } from "react";
import { useParams } from "react-router";
import { api, errorMessage, useServerEvents } from "@/api";
import { AppPage } from "@/app/AppPage";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonLink, Field, PageTitle, Panel, PanelHead, Spinner, Status, Textarea } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { statusTone } from "./HelpPage";
import { useT } from "./i18n";
import type { MyTicketDetail } from "./types";
import "./help.css";

/** /help/requests/:id — one of the user's requests: the conversation and a reply box. */
export function RequestPage() {
  const t = useT();
  const toast = useToast();
  const id = Number(useParams().id);
  const d = useLoad(signal => api.get<MyTicketDetail>(`/api/support/tickets/${id}`, { signal }), [id]);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useServerEvents(ev => {
    if ((ev.data as { ticketId?: number } | undefined)?.ticketId === id) void d.reload();
  }, ["support.ticket"]);

  const send = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      d.setData(await api.post<MyTicketDetail>(`/api/support/tickets/${id}/messages`, { message: text }));
      setText("");
      toast(t("req.sent"));
    } catch (err) { setError(errorMessage(err)); } finally { setBusy(false); }
  };

  const tk = d.data?.ticket;
  return (
    <AppPage title={tk ? `#${tk.id} ${tk.subject}` : t("title")}>
      <div className="help-page">
      <PageTitle title={tk ? tk.subject : t("title")}
        text={tk && <>#{tk.id} · <Status tone={statusTone(tk.status)}>{t(`status.${tk.status}`)}</Status></>}
        actions={<ButtonLink to="/help" icon="arrow-left">{t("req.back")}</ButtonLink>} />
      {d.error && <Alert tone="error">{d.error}</Alert>}
      {!d.data ? !d.error && <Spinner /> : (
        <div className="stack">
          <div className="help-msgs">
            {d.data.messages.map(m => (
              <article key={m.id} className={`help-msg ${m.kind}`}>
                <header>
                  <b>{m.kind === "staff" ? t("req.team") : t("req.you")}</b>
                  <time dateTime={m.createdAt}>{t.date(m.createdAt, "dateTime")}</time>
                </header>
                <p>{m.text}</p>
              </article>
            ))}
          </div>
          <Panel>
            <PanelHead title={t("req.reply")} icon="reply" />
            <form className="stack" onSubmit={send}>
              <Alert tone="info" icon="lock">{t("notE2ee")}</Alert>
              <Field label={t("contact.message")} hint={tk?.status !== "open" ? t("req.replyHint") : undefined}>
                <Textarea value={text} rows={5} maxLength={20000} required onChange={e => setText(e.target.value)} />
              </Field>
              {error && <Alert tone="error">{error}</Alert>}
              <div className="btn-row">
                <Button type="submit" variant="primary" icon="send" loading={busy}>{t("req.send")}</Button>
              </div>
            </form>
          </Panel>
        </div>
      )}
      </div>
    </AppPage>
  );
}
