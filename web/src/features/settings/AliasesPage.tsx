// Hide-my-email aliases: random addresses that deliver into the user's
// mailbox and are send-as identities of their own (internal/aliases).
// Backend: GET/POST /api/aliases, PATCH/DELETE /api/aliases/{id}.

import { useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, Dialog, EmptyState, Field, Input, Meter, Row, Rows, Secret, Section, Select, Status, Switch,
} from "@/components/ui";
import { NeedMore } from "@/features/pricing/CustomPlan";
import { Loading, SettingsPage, copyText, fieldError, useLoad } from "./common";
import { useT } from "./i18nAliases";
import type { Alias, AliasList } from "./types";
import "./aliases.css";

export function AliasesPage() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, setData, error, reload } = useLoad<AliasList>("/api/aliases");
  const [label, setLabel] = useState("");
  const [domain, setDomain] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [fresh, setFresh] = useState<Alias | null>(null);
  const [edit, setEdit] = useState<{ alias: Alias; label: string } | null>(null);
  const [editErr, setEditErr] = useState<unknown>(null);
  const [pending, setPending] = useState<number | null>(null);

  const atLimit = !!data && data.limit >= 0 && data.active >= data.limit;
  const noDomain = !!data && data.domains.length === 0;

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const a = await api.post<Alias>("/api/aliases", { label, domain: domain || data?.defaultDomain || "" });
      setFresh(a);
      setLabel("");
      await reload();
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  }

  /** Replaces one alias in the list (and the active count) after a change. */
  function put(a: Alias) {
    setData(cur => {
      if (!cur) return cur;
      const items = cur.items.map(x => (x.id === a.id ? a : x));
      return { ...cur, items, active: items.filter(x => x.enabled).length };
    });
  }

  async function toggle(a: Alias, on: boolean) {
    setPending(a.id);
    try {
      put(await api.patch<Alias>(`/api/aliases/${a.id}`, { enabled: on }));
      toast(on ? t("aliases.turnedOn") : t("aliases.turnedOff"));
    } catch (e) {
      toast.error(isApiError(e, "alias_limit") ? t("aliases.limitReached") : e);
    } finally {
      setPending(null);
    }
  }

  async function saveLabel(e: FormEvent) {
    e.preventDefault();
    if (!edit) return;
    setEditErr(null);
    try {
      put(await api.patch<Alias>(`/api/aliases/${edit.alias.id}`, { label: edit.label }));
      setEdit(null);
      toast(t("toast.saved"));
    } catch (e2) {
      setEditErr(e2);
    }
  }

  async function remove(a: Alias) {
    if (!(await confirm({ title: t("aliases.deleteTitle", { email: a.email }), body: t("aliases.deleteBody"), ok: t("aliases.delete"), danger: true }))) return;
    try {
      await api.delete(`/api/aliases/${a.id}`);
      if (fresh?.id === a.id) setFresh(null);
      toast(t("aliases.deleted"));
      await reload();
    } catch (e) {
      toast.error(e);
    }
  }

  const createError = err && !fieldError(err, "label") && !fieldError(err, "domain")
    ? (isApiError(err, "alias_limit") ? t("aliases.limitReached") : errorMessage(err)) : null;

  return (
    <SettingsPage title={t("aliases.title")} text={t("aliases.text")}>
      <Section title={t("aliases.new")} icon="plus" text={t("aliases.newText")}>
        {!data ? <Loading error={error} /> : (
          <div className="stack">
            <Meter label={t("aliases.usage")} value={data.active} max={data.limit > 0 ? data.limit : Math.max(data.active, 1)} warnAt={data.limit > 0 ? 80 : 101} fullAt={data.limit > 0 ? 100 : 101}
              detail={data.limit < 0 ? t("aliases.usageUnlimited", { used: t.number(data.active) }) : t("aliases.usageOf", { used: t.number(data.active), max: t.number(data.limit) })} />
            {noDomain ? <Alert>{t("aliases.noDomain")}</Alert> : atLimit ? <Alert>{t("aliases.limitReached")}</Alert> : null}
            {!noDomain && atLimit && <NeedMore />}
            <form className="al-form" onSubmit={create}>
              <Field label={t("aliases.label")} hint={fieldError(err, "label")}>
                <Input value={label} maxLength={100} placeholder={t("aliases.labelPlaceholder")} onChange={e => setLabel(e.target.value)} disabled={noDomain} />
              </Field>
              {data.domains.length > 1 && (
                <Field label={t("aliases.domain")} hint={fieldError(err, "domain")}>
                  <Select value={domain || data.defaultDomain} onChange={e => setDomain(e.target.value)}
                    options={data.domains.map(d => ({ value: d, label: `@${d}` }))} />
                </Field>
              )}
              <Button type="submit" variant="primary" icon="plus" loading={busy} disabled={noDomain || atLimit}>{t("aliases.create")}</Button>
            </form>
            {createError && <Alert tone="error">{createError}</Alert>}
            {fresh && (
              <div className="al-fresh">
                <b>{t("aliases.created")}</b>
                <Secret value={fresh.email}>
                  <Button icon="copy" onClick={() => void copyText(fresh.email, toast)}>{t("aliases.copy")}</Button>
                </Secret>
                <small>{t("aliases.createdText")}</small>
              </div>
            )}
          </div>
        )}
      </Section>

      <Section title={t("aliases.list")} icon="eye-off" text={t("aliases.listText")}>
        {!data ? <Loading error={error} /> : data.items.length === 0 ? (
          <EmptyState icon="eye-off" title={t("aliases.empty")}>{t("aliases.emptyText")}</EmptyState>
        ) : (
          <Rows className="al-list">
            {data.items.map(a => (
              <Row key={a.id} icon="at-sign" className={a.enabled ? undefined : "is-off"}
                title={<span className="al-email">{a.email}</span>}
                sub={<>
                  <span className="al-label">{a.label || t("aliases.noLabel")}</span>
                  <span>{t("aliases.createdOn", { date: t.date(a.createdAt, "date") })}</span>
                  <span>{a.received > 0 && a.lastReceivedAt
                    ? `${t("aliases.received", { count: a.received })}, ${t("aliases.lastReceived", { date: t.date(a.lastReceivedAt, "date") })}`
                    : t("aliases.neverReceived")}</span>
                </>}
                actions={<>
                  {a.sendBlocked && <span title={t("aliases.sendBlockedHint")}><Status tone="warn">{t("aliases.sendBlocked")}</Status></span>}
                  {!a.enabled && <Status>{t("aliases.off")}</Status>}
                  <label className="al-toggle" title={t("aliases.toggle", { email: a.email })}>
                    <Switch checked={a.enabled} disabled={pending === a.id} aria-label={t("aliases.toggle", { email: a.email })}
                      onChange={e => void toggle(a, e.target.checked)} />
                  </label>
                  <Button square size="sm" icon="copy" aria-label={t("aliases.copy")} tooltip={t("aliases.copy")} onClick={() => void copyText(a.email, toast)} />
                  <Button square size="sm" icon="edit" aria-label={t("aliases.editLabel")} tooltip={t("aliases.editLabel")} onClick={() => { setEditErr(null); setEdit({ alias: a, label: a.label }); }} />
                  <Button square size="sm" icon="trash" aria-label={t("aliases.delete")} tooltip={t("aliases.delete")} onClick={() => void remove(a)} />
                </>} />
            ))}
          </Rows>
        )}
      </Section>

      <Dialog open={!!edit} onClose={() => setEdit(null)} title={edit ? t("aliases.editTitle", { email: edit.alias.email }) : undefined} className="al-dialog">
        {edit && (
          <form className="stack" onSubmit={saveLabel}>
            {editErr && !fieldError(editErr, "label") ? <Alert tone="error">{errorMessage(editErr)}</Alert> : null}
            <Field label={t("aliases.label")} hint={fieldError(editErr, "label")}>
              <Input value={edit.label} maxLength={100} autoFocus placeholder={t("aliases.labelPlaceholder")} onChange={e => setEdit({ ...edit, label: e.target.value })} />
            </Field>
            <div className="btn-row">
              <Button onClick={() => setEdit(null)}>{t("action.cancel")}</Button>
              <Button type="submit" variant="primary">{t("action.save")}</Button>
            </div>
          </form>
        )}
      </Dialog>
    </SettingsPage>
  );
}
