import { useState, type DragEvent, type FormEvent } from "react";
import { Link } from "react-router";
import { api, errorMessage } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Dialog, EmptyState, Field, Icon, Input, Row, Rows, Section, Segmented, Select, Switch } from "@/components/ui";
import { Loading, SettingsPage, fieldError, useLoad } from "./common";
import { t as tLive, useT } from "./i18n";
import type { Filter, FilterAction, FilterActionType, FilterCondition, FilterField, FilterOp, Forwarding } from "./types";

// Labels: filter.field.<value>, filter.op.<value>, filter.action.<value> in i18n.ts.
const FIELDS: FilterField[] = ["from", "to", "subject", "body", "header", "size", "has_attachment"];
const TEXT_OPS: FilterOp[] = ["contains", "not_contains", "is", "is_not", "starts_with", "ends_with", "matches"];
const SIZE_OPS: FilterOp[] = ["gt", "lt"];
const ACTIONS: FilterActionType[] = ["move", "mark_read", "flag", "keyword", "forward", "junk", "discard"];
const fieldLabel = (f: FilterField) => tLive(`filter.field.${f}`);
const opLabel = (o: FilterOp) => tLive(`filter.op.${o}`);
const actionLabel = (a: FilterActionType) => tLive(`filter.action.${a}`);
const needsValue = (t: FilterActionType) => t === "move" || t === "keyword" || t === "forward";

type Draft = Omit<Filter, "position">;
const blank = (): Draft => ({
  id: 0, name: "", enabled: true, matchAll: true, stop: false,
  conditions: [{ field: "from", op: "contains", value: "" }],
  actions: [{ type: "move", value: "" }],
});

/** Size conditions are stored in bytes and edited in KB. */
function toDraft(f: Filter): Draft {
  return { ...f, conditions: f.conditions.map(c => (c.field === "size" ? { ...c, value: String(Math.round(Number(c.value) / 1024)) } : c)) };
}
function fromDraft(d: Draft): Draft {
  return { ...d, conditions: d.conditions.map(c => (c.field === "size" ? { ...c, value: String(Number(c.value) * 1024) } : c)) };
}

/** "If From contains "x": move to folder News" in the user's language (live t; FiltersPage re-renders on a switch). */
function describe(f: Filter): string {
  const t = tLive;
  const cond = f.conditions.map(c => {
    if (c.field === "has_attachment") return c.value === "false" ? t("filter.desc.noAttachment") : t("filter.desc.attachment");
    if (c.field === "size") return t("filter.desc.size", { op: c.op === "gt" ? ">" : "<", kb: Math.round(Number(c.value) / 1024) });
    const field = FIELDS.includes(c.field) ? fieldLabel(c.field) : c.field;
    const op = TEXT_OPS.includes(c.op) ? opLabel(c.op) : c.op;
    return t("filter.desc.cond", { field: c.field === "header" ? c.header ?? "" : field, op, value: c.value });
  }).join(f.matchAll ? t("filter.desc.and") : t("filter.desc.or"));
  const act = f.actions.map(a => (ACTIONS.includes(a.type) ? t(`filter.do.${a.type}`, { value: a.value ?? "" }) : a.type)).join(", ");
  return t(f.stop ? "filter.descStop" : "filter.desc", { conditions: cond, actions: act });
}

export function FiltersPage() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, setData, error, reload } = useLoad<Filter[]>("/api/settings/filters");
  const fwd = useLoad<Forwarding>("/api/settings/forwarding");
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [dragId, setDragId] = useState<number | null>(null);

  const confirmed = (fwd.data?.targets ?? []).filter(x => x.verified).map(x => x.address);

  async function order(ids: number[]) {
    if (!data) return;
    const byId = new Map(data.map(f => [f.id, f]));
    setData(ids.map(id => byId.get(id)!)); // optimistic
    try { setData(await api.put<Filter[]>("/api/settings/filters/order", { ids })); } catch (e) { toast.error(e); void reload(); }
  }
  function move(i: number, by: number) {
    if (!data) return;
    const ids = data.map(f => f.id);
    const j = i + by;
    if (j < 0 || j >= ids.length) return;
    [ids[i], ids[j]] = [ids[j], ids[i]];
    void order(ids);
  }
  function onDrop(e: DragEvent, target: number) {
    e.preventDefault();
    if (!data || dragId === null || dragId === target) return;
    const ids = data.map(f => f.id).filter(id => id !== dragId);
    ids.splice(ids.indexOf(target), 0, dragId);
    setDragId(null);
    void order(ids);
  }

  async function toggle(f: Filter, enabled: boolean) {
    try {
      const saved = await api.put<Filter>(`/api/settings/filters/${f.id}`, { ...f, enabled });
      setData(list => list && list.map(x => (x.id === f.id ? saved : x)));
    } catch (e) { toast.error(e); }
  }
  async function remove(f: Filter) {
    if (!(await confirm({ title: f.name ? t("filter.deleteTitle", { name: f.name }) : t("filter.deleteThis"), body: t("filter.deleteBody"), ok: t("action.delete") }))) return;
    try { await api.delete(`/api/settings/filters/${f.id}`); await reload(); } catch (e) { toast.error(e); }
  }
  async function save(e: FormEvent) {
    e.preventDefault();
    if (!draft) return;
    setBusy(true);
    setErr(null);
    try {
      const body = fromDraft(draft);
      if (draft.id) await api.put(`/api/settings/filters/${draft.id}`, body);
      else await api.post("/api/settings/filters", body);
      setDraft(null);
      await reload();
      toast(t("filter.saved"));
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  }

  return (
    <SettingsPage title={t("home.filters")} text={t("filter.text")}
      actions={<Button variant="primary" icon="plus" onClick={() => { setErr(null); setDraft(blank()); }}>{t("filter.new")}</Button>}>
      {!data ? <Loading error={error} /> : data.length === 0 ? (
        <EmptyState icon="filter" title={t("filter.empty")}>
          {t("filter.emptyText")}
        </EmptyState>
      ) : (
        <Section title={t("filter.yours")} text={t("filter.yoursText")}>
          <Rows>
            {data.map((f, i) => (
              <Row key={f.id} draggable onDragStart={() => setDragId(f.id)} onDragOver={e => e.preventDefault()} onDrop={e => onDrop(e, f.id)}
                style={{ opacity: dragId === f.id ? 0.5 : f.enabled ? 1 : 0.65, cursor: "grab" }}
                icon="filter" title={f.name || t("filter.numbered", { n: i + 1 })} sub={describe(f)}
                actions={<>
                  <Button square size="sm" aria-label={t("filter.moveUp")} tooltip={t("filter.moveUp")} disabled={i === 0} onClick={() => move(i, -1)}>
                    <span style={{ display: "inline-flex", transform: "rotate(180deg)" }}><Icon name="chevron-down" /></span>
                  </Button>
                  <Button square size="sm" icon="chevron-down" aria-label={t("filter.moveDown")} tooltip={t("filter.moveDown")} disabled={i === data.length - 1} onClick={() => move(i, 1)} />
                  <Switch checked={f.enabled} onChange={e => toggle(f, e.target.checked)} aria-label={t("word.enabled")} />
                  <Button square size="sm" icon="edit" aria-label={t("action.edit")} tooltip={t("action.edit")} onClick={() => { setErr(null); setDraft(toDraft(f)); }} />
                  <Button square size="sm" icon="trash" aria-label={t("action.delete")} tooltip={t("action.delete")} onClick={() => remove(f)} />
                </>} />
            ))}
          </Rows>
        </Section>
      )}

      <Dialog open={!!draft} onClose={() => setDraft(null)} title={draft?.id ? t("filter.edit") : t("filter.new")}>
        {draft && <FilterForm draft={draft} setDraft={setDraft} confirmed={confirmed} err={err} busy={busy} onSubmit={save} onCancel={() => setDraft(null)} />}
      </Dialog>
    </SettingsPage>
  );
}

function FilterForm({ draft, setDraft, confirmed, err, busy, onSubmit, onCancel }: {
  draft: Draft; setDraft: (d: Draft) => void; confirmed: string[]; err: unknown; busy: boolean;
  onSubmit: (e: FormEvent) => void; onCancel: () => void;
}) {
  const t = useT();
  const setCond = (i: number, c: Partial<FilterCondition>) =>
    setDraft({ ...draft, conditions: draft.conditions.map((x, j) => (j === i ? { ...x, ...c } : x)) });
  const setAct = (i: number, a: Partial<FilterAction>) =>
    setDraft({ ...draft, actions: draft.actions.map((x, j) => (j === i ? { ...x, ...a } : x)) });
  const general = err && !fieldError(err, "actions") && !fieldError(err, "conditions") ? errorMessage(err) : null;

  return (
    <form className="stack" onSubmit={onSubmit}>
      {general && <Alert tone="error">{general}</Alert>}
      <Field label={t("settings.name")}><Input value={draft.name} maxLength={200} onChange={e => setDraft({ ...draft, name: e.target.value })} placeholder={t("filter.namePlaceholder")} /></Field>

      <Field label={t("filter.when")} hint={fieldError(err, "conditions")}>
        <Segmented<"all" | "any"> name="match" label={t("filter.match")} value={draft.matchAll ? "all" : "any"} onChange={v => setDraft({ ...draft, matchAll: v === "all" })}
          options={[{ value: "all", label: t("filter.all") }, { value: "any", label: t("filter.any") }]} />
      </Field>
      {draft.conditions.map((c, i) => (
        <div key={i} className="stack" style={{ gap: "0.4rem", paddingLeft: "0.6rem", borderLeft: "2px solid var(--line-hi)" }}>
          <div className="two">
            <Select aria-label={t("filter.fieldLabel")} value={c.field} options={FIELDS.map(f => ({ value: f, label: fieldLabel(f) }))}
              onChange={e => {
                const field = e.target.value as FilterField;
                setCond(i, field === "size" ? { field, op: "gt", value: "1024" } : field === "has_attachment" ? { field, op: "is", value: "true" }
                  : { field, op: c.field === "size" || c.field === "has_attachment" ? "contains" : c.op, value: c.field === "size" || c.field === "has_attachment" ? "" : c.value });
              }} />
            {c.field === "has_attachment" ? (
              <Select aria-label={t("filter.value")} value={c.value} onChange={e => setCond(i, { value: e.target.value })} options={[{ value: "true", label: t("filter.yes") }, { value: "false", label: t("filter.no") }]} />
            ) : (
              <Select aria-label={t("filter.operator")} value={c.op} onChange={e => setCond(i, { op: e.target.value as FilterOp })} options={(c.field === "size" ? SIZE_OPS : TEXT_OPS).map(o => ({ value: o, label: opLabel(o) }))} />
            )}
          </div>
          {c.field !== "has_attachment" && (
            <div style={{ display: "flex", gap: "0.4rem" }}>
              {c.field === "header" && <Input aria-label={t("filter.headerName")} value={c.header ?? ""} placeholder="List-Id" onChange={e => setCond(i, { header: e.target.value })} style={{ flex: 1, minWidth: 0 }} />}
              <Input aria-label={t("filter.value")} value={c.value} type={c.field === "size" ? "number" : "text"} min={0}
                placeholder={c.field === "from" ? "news@shop.com" : c.field === "size" ? "1024" : ""}
                onChange={e => setCond(i, { value: e.target.value })} style={{ flex: 2, minWidth: 0 }} />
              {draft.conditions.length > 1 && <Button square size="sm" icon="x" aria-label={t("filter.removeCondition")} onClick={() => setDraft({ ...draft, conditions: draft.conditions.filter((_, j) => j !== i) })} />}
            </div>
          )}
        </div>
      ))}
      <ButtonRow><Button size="sm" icon="plus" onClick={() => setDraft({ ...draft, conditions: [...draft.conditions, { field: "subject", op: "contains", value: "" }] })}>{t("filter.condition")}</Button></ButtonRow>

      <Field label={t("filter.then")} hint={fieldError(err, "actions")}><span /></Field>
      {draft.actions.map((a, i) => (
        <div key={i} style={{ display: "flex", gap: "0.4rem", alignItems: "center", flexWrap: "wrap" }}>
          <Select aria-label={t("filter.actionLabel")} value={a.type} options={ACTIONS.map(x => ({ value: x, label: actionLabel(x) }))} style={{ flex: "1 1 10rem", minWidth: 0 }}
            onChange={e => {
              const type = e.target.value as FilterActionType;
              setAct(i, { type, value: type === "forward" ? confirmed[0] ?? "" : needsValue(type) ? a.value ?? "" : "" });
            }} />
          {a.type === "forward" ? (
            confirmed.length ? (
              <Select aria-label={t("filter.action.forward")} value={a.value ?? ""} onChange={e => setAct(i, { value: e.target.value })} style={{ flex: "1 1 10rem", minWidth: 0 }}
                options={confirmed.map(x => ({ value: x, label: x }))} />
            ) : <small className="hint" style={{ flex: "1 1 10rem" }}>{t.rich("filter.confirmFirst", { link: s => <Link to="/settings/forwarding">{s}</Link> })}</small>
          ) : needsValue(a.type) && (
            <Input aria-label={a.type === "move" ? t("filter.folder") : t("filter.label")} value={a.value ?? ""} onChange={e => setAct(i, { value: e.target.value })}
              placeholder={a.type === "move" ? t("filter.namePlaceholder") : t("filter.labelPlaceholder")} style={{ flex: "1 1 10rem", minWidth: 0 }} />
          )}
          {draft.actions.length > 1 && <Button square size="sm" icon="x" aria-label={t("filter.removeAction")} onClick={() => setDraft({ ...draft, actions: draft.actions.filter((_, j) => j !== i) })} />}
        </div>
      ))}
      <ButtonRow><Button size="sm" icon="plus" onClick={() => setDraft({ ...draft, actions: [...draft.actions, { type: "mark_read" }] })}>{t("filter.actionLabel")}</Button></ButtonRow>

      <Switch label={t("filter.stop")} description={t("filter.stopText")} checked={draft.stop} onChange={e => setDraft({ ...draft, stop: e.target.checked })} />
      <Switch label={t("word.enabled")} checked={draft.enabled} onChange={e => setDraft({ ...draft, enabled: e.target.checked })} />
      <div className="btn-row">
        <Button onClick={onCancel}>{t("action.cancel")}</Button>
        <Button type="submit" variant="primary" loading={busy}>{t("filter.save")}</Button>
      </div>
    </form>
  );
}
