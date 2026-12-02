import { useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, errorMessage, isApiError, type Page } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, Dialog, EmptyState, Field, Input, Panel, PanelHead, Row, Rows, Spinner, Status, Switch, Textarea,
} from "@/components/ui";
import { NeedMore } from "@/features/pricing/CustomPlan";
import type { Alias, Domain, Limits } from "./types";
import { useT } from "./i18n";
import { ofLimit, planOf, useLoad } from "./util";

type Edit = { kind: "new"; catchAll: boolean } | { kind: "edit"; a: Alias };

function parseTargets(s: string): string[] {
  return s.split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
}

export function AliasesTab({ domain, limits, onChange }: { domain: Domain; limits: Limits; onChange: () => void }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, error, reload } = useLoad(signal => api.get<Page<Alias>>(`/api/domains/${domain.id}/aliases`, { signal }), [domain.id]);
  const [edit, setEdit] = useState<Edit | null>(null);
  const full = limits.maxAliases >= 0 && limits.aliases >= limits.maxAliases;
  const catchAll = data?.items.find(a => a.kind === "catchall");
  const aliases = data?.items.filter(a => a.kind !== "catchall") ?? [];

  const changed = () => { void reload(); onChange(); };
  const toggle = async (a: Alias) => {
    try {
      await api.put(`/api/domains/${domain.id}/aliases/${a.id}`, { enabled: !a.enabled });
      changed();
    } catch (e) { toast.error(e); }
  };
  const remove = async (a: Alias) => {
    if (!(await confirm({
      title: a.kind === "catchall" ? t("al.deleteCatchAll") : t("mb.deleteConfirm", { email: a.email }), body: t("al.deleteBody"), ok: t("action.delete"),
    }))) return;
    try {
      await api.delete(`/api/domains/${domain.id}/aliases/${a.id}`);
      toast(t("al.deleted"));
      changed();
    } catch (e) { toast.error(e); }
  };
  const row = (a: Alias) => (
    <Row key={a.id} icon={a.kind === "catchall" ? "at-sign" : "forward"} title={a.kind === "catchall" ? t("al.anything", { domain: domain.displayName }) : a.email}
      sub={`→ ${a.targets.join(", ")}`}
      aside={!a.enabled ? <Status>{t("word.off")}</Status> : undefined}
      actions={<>
        <Button square size="sm" icon={a.enabled ? "stop" : "play"} aria-label={a.enabled ? t("al.turnOff") : t("al.turnOn")} tooltip={a.enabled ? t("al.turnOff") : t("al.turnOn")} onClick={() => void toggle(a)} />
        <Button square size="sm" icon="edit" aria-label={t("action.edit")} tooltip={t("action.edit")} onClick={() => setEdit({ kind: "edit", a })} />
        <Button square size="sm" icon="trash" aria-label={t("action.delete")} tooltip={t("action.delete")} onClick={() => void remove(a)} />
      </>}
    />
  );

  return (
    <>
      <Panel>
        <PanelHead title={t("al.title")} icon="forward"
          aside={<Button size="sm" variant="primary" icon="plus" disabled={!domain.verified || full} onClick={() => setEdit({ kind: "new", catchAll: false })}>{t("al.new")}</Button>} />
        <div className="stack">
          <p className="muted">{t("al.text", { limit: ofLimit(limits.aliases, limits.maxAliases), plan: planOf(domain) })}</p>
          {full && domain.role === "owner" && <NeedMore />}
          {error && <Alert tone="error">{error}</Alert>}
          {!data ? !error && <Spinner /> : aliases.length === 0 ? (
            <EmptyState icon="forward" title={t("al.empty")}>{t("al.emptyText")}</EmptyState>
          ) : <Rows>{aliases.map(row)}</Rows>}
        </div>
      </Panel>
      <Panel>
        <PanelHead title={t("al.catchAll")} icon="at-sign"
          aside={!catchAll && <Button size="sm" icon="plus" disabled={!domain.verified || !data} onClick={() => setEdit({ kind: "new", catchAll: true })}>{t("al.setUp")}</Button>} />
        <p className="muted">{t("al.catchAllText", { domain: domain.displayName })}</p>
        {catchAll && <Rows className="mt-sm">{row(catchAll)}</Rows>}
      </Panel>
      {edit && <AliasDialog domain={domain} edit={edit} onClose={() => setEdit(null)} onDone={changed} />}
    </>
  );
}

function AliasDialog({ domain, edit, onClose, onDone }: { domain: Domain; edit: Edit; onClose: () => void; onDone: () => void }) {
  const t = useT();
  const toast = useToast();
  const existing = edit.kind === "edit" ? edit.a : null;
  const catchAll = edit.kind === "new" ? edit.catchAll : edit.a.kind === "catchall";
  const [local, setLocal] = useState("");
  const [targets, setTargets] = useState(existing ? existing.targets.join("\n") : "");
  const [enabled, setEnabled] = useState(existing?.enabled ?? true);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [unconfirmed, setUnconfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFields({});
    setError(null);
    setUnconfirmed(false);
    try {
      if (existing) {
        await api.put(`/api/domains/${domain.id}/aliases/${existing.id}`, { targets: parseTargets(targets), enabled });
      } else {
        await api.post(`/api/domains/${domain.id}/aliases`, { localPart: catchAll ? "*" : local, targets: parseTargets(targets) });
      }
      toast(t("toast.saved"));
      onDone();
      onClose();
    } catch (err) {
      if (isApiError(err, "validation_failed")) setFields(err.fields);
      else if (isApiError(err, "forward_target_unconfirmed")) { setError(err.message); setUnconfirmed(true); }
      else setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  const title = existing
    ? (catchAll ? t("al.editCatchAll") : t("al.edit", { email: existing.email }))
    : catchAll ? t("al.catchAll") : t("al.new");
  return (
    <Dialog open onClose={onClose} title={title}>
      <form className="stack" onSubmit={submit}>
        {!existing && !catchAll && (
          <Field label={t("mb.address")} hint={fields.localPart ?? `@${domain.displayName}`}>
            <Input value={local} onChange={e => setLocal(e.target.value)} placeholder={t("al.placeholder")} autoFocus required autoCapitalize="off" spellCheck={false} />
          </Field>
        )}
        <Field label={t("al.deliverTo")} hint={fields.targets ?? t("al.deliverHint")}>
          <Textarea value={targets} onChange={e => setTargets(e.target.value)} rows={3} placeholder="you@example.org" required autoFocus={!!existing || catchAll} spellCheck={false} />
        </Field>
        {existing && <Switch label={t("state.active")} description={t("al.activeHint")} checked={enabled} onChange={e => setEnabled(e.target.checked)} />}
        {error && <Alert tone="error">{error}{unconfirmed && <> <Link to="/settings/forwarding">{t("al.openForwarding")}</Link></>}</Alert>}
        <div className="btn-row"><Button onClick={onClose}>{t("action.cancel")}</Button><Button type="submit" variant="primary" loading={busy}>{t("action.save")}</Button></div>
      </form>
    </Dialog>
  );
}
