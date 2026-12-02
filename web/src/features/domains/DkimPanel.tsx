import { useState, type ReactNode } from "react";
import { api } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import {
  Alert, Button, ButtonRow, Checkbox, Facts, Panel, PanelHead, Spinner, Status, Steps,
} from "@/components/ui";
import { CopyValue } from "./DnsRecords";
import type { DkimKey, DkimStatus, Domain } from "./types";
import { t, useT } from "./i18n";
import { formatDate, useLoad } from "./util";

const day = (iso: string | null) => (iso ? t.date(iso, "date") : "—");
const algName = (k: DkimKey) => (k.algorithm === "ed25519" ? "Ed25519" : "RSA");

/**
 * The domain's DKIM signing key and its rotation: new key under a new
 * selector → publish its TXT record → the server verifies it in DNS → only
 * then signing switches → the old record stays published for the grace
 * period → it may be removed. Owners and server admins act; domain
 * administrators only see it.
 */
export function DkimPanel({ domain, onChanged }: { domain: Domain; onChanged?: () => void }) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data: st, setData, error, reload } = useLoad(signal => api.get<DkimStatus>(`/api/domains/${domain.id}/dkim`, { signal }), [domain.id]);
  const [busy, setBusy] = useState<"" | "rotate" | "verify" | "activate" | "cancel">("");
  const [withEd, setWithEd] = useState(false);

  const run = async (what: typeof busy, f: () => Promise<DkimStatus | undefined>, ok?: string) => {
    setBusy(what);
    try {
      const r = await f();
      if (r) setData(r);
      else await reload();
      if (ok) toast(ok, "ok");
      onChanged?.();
    } catch (e) {
      toast.error(e);
      await reload();
    } finally {
      setBusy("");
    }
  };

  const base = `/api/domains/${domain.id}/dkim`;
  const rotate = () => run("rotate", () => api.post<DkimStatus>(`${base}/rotate`, { ed25519: withEd }), t("dkim.created"));
  const verify = () => run("verify", () => api.post<DkimStatus>(`${base}/verify`));
  const activate = async () => {
    if (!(await confirm({
      title: t("dkim.switchTitle"),
      body: t("dkim.switchBody"),
      ok: t("dkim.switch"),
    }))) return;
    await run("activate", () => api.post<DkimStatus>(`${base}/activate`), t("dkim.switched"));
  };
  const cancel = async () => {
    if (!(await confirm({ title: t("dkim.cancelTitle"), body: t("dkim.cancelBody"), ok: t("dkim.cancel") }))) return;
    await run("cancel", async () => { await api.delete(`${base}/pending`); return undefined; }, t("dkim.cancelled"));
  };

  if (error) return <Panel><PanelHead title={t("dkim.title")} icon="key" /><Alert tone="error">{error}</Alert></Panel>;
  if (!st) return <Panel><PanelHead title={t("dkim.title")} icon="key" /><Spinner /></Panel>;

  const active = st.keys.filter(k => k.state === "active");
  const pending = st.keys.filter(k => k.state === "pending");
  const retiring = st.keys.filter(k => k.state === "retiring");
  const retired = st.keys.filter(k => k.state === "retired");
  const rsa = active.find(k => k.algorithm === "rsa");
  const inRotation = st.stage === "pending" || st.stage === "ready";

  return (
    <Panel>
      <PanelHead title={t("dkim.title")} icon="key"
        aside={st.stage === "none" ? <Status tone="neutral">{t("word.notYet")}</Status>
          : inRotation ? <Status tone="warn">{st.stage === "ready" ? t("dkim.readyToSwitch") : t("dkim.inProgress")}</Status>
            : st.rotationDue ? <Status tone="warn">{t("dkim.due")}</Status> : <Status tone="ok">{t("dkim.signing")}</Status>} />
      <div className="stack">
        {st.stage === "none" && <p className="muted">{t("dkim.noneText")}</p>}
        {rsa && (
          <Facts items={[
            { label: t("dkim.selector"), value: rsa.selector, mono: true },
            { label: t("dkim.algorithm"), value: st.ed25519 ? "RSA + Ed25519" : "RSA" },
            { label: t("dkim.signingSince"), value: <>{day(st.activeSince)}{st.activeSinceEstimated && <span className="faint"> {t("dkim.estimated")}</span>}</> },
            { label: t("dkim.age"), value: t("dkim.ageValue", { count: st.ageDays, max: t.number(st.maxAgeDays) }) },
          ]} />
        )}
        {st.rotationDue && !inRotation && (
          <Alert tone="warn">{t("dkim.dueText", { count: st.maxAgeDays })}</Alert>
        )}

        {inRotation && (
          <>
            <Steps items={[
              { title: t("dkim.stepPublish"), text: t("dkim.stepPublishText"), done: st.stage === "ready" },
              { title: t("dkim.stepVerify"), text: t("dkim.stepVerifyText"), done: st.stage === "ready" },
              { title: t("dkim.stepSwitch"), text: t("dkim.stepSwitchText") },
              { title: t("dkim.stepKeep", { count: st.graceDays }), text: t("dkim.stepKeepText") },
            ]} />
            {pending.map(k => <KeyRecord key={k.id} k={k} />)}
          </>
        )}

        {active.filter(k => k.algorithm === "ed25519").map(k => (
          <KeyRecord key={k.id} k={k} note={t("dkim.edNote")} />
        ))}

        {retiring.map(k => (
          <KeyRecord key={k.id} k={k}
            note={t.rich("dkim.retiringNote", { date: <b>{day(k.retireAfter)}</b> })} />
        ))}
        {retired.length > 0 && (
          <div className="dm-records">
            {retired.map(k => (
              <div key={k.id} className="dm-record">
                <div className="dm-record-head">
                  <span className="dm-type">TXT</span><b>{k.selector}</b><span className="faint">{algName(k)}</span>
                  <Status tone="neutral">{t("dkim.retired")}</Status>
                </div>
                <p className="dm-record-purpose">{t.rich("dkim.retiredText", { date: day(k.retiredAt), host: <span className="mono">{k.host}</span> })}</p>
              </div>
            ))}
          </div>
        )}

        {st.canManage ? (
          <ButtonRow>
            {st.stage === "idle" && (
              <>
                <Button icon="refresh" loading={busy === "rotate"} disabled={!!busy} onClick={() => void rotate()}>{t("dkim.start")}</Button>
                <Checkbox label={t("dkim.withEd")} checked={withEd} onChange={e => setWithEd(e.target.checked)} />
              </>
            )}
            {inRotation && (
              <>
                <Button icon="search" loading={busy === "verify"} disabled={!!busy} onClick={() => void verify()}>{t("dkim.checkDns")}</Button>
                <Button variant="primary" icon="check" loading={busy === "activate"} disabled={!!busy || st.stage !== "ready"}
                  tooltip={st.stage !== "ready" ? t("dkim.verifyFirst") : undefined}
                  onClick={() => void activate()}>{t("dkim.switchToNew")}</Button>
                <Button variant="danger-ghost" loading={busy === "cancel"} disabled={!!busy} onClick={() => void cancel()}>{t("dkim.cancel")}</Button>
              </>
            )}
          </ButtonRow>
        ) : st.stage !== "none" && (
          <p className="muted">{t("dkim.onlyOwner")}</p>
        )}
      </div>
    </Panel>
  );
}

function KeyRecord({ k, note }: { k: DkimKey; note?: ReactNode }) {
  const t = useT();
  const verified = k.state !== "pending" || !!k.verifiedAt;
  return (
    <div className="dm-record">
      <div className="dm-record-head">
        <span className="dm-type">TXT</span>
        <b>{k.state === "pending" ? t("dkim.newKey") : k.state === "retiring" ? t("dkim.previousKey") : t("dkim.edKey")}</b>
        <span className="faint">{algName(k)} · {k.selector}</span>
        {k.state === "pending"
          ? <Status tone={verified ? "ok" : k.checkedAt ? "danger" : "neutral"}>{verified ? t("dkim.published") : k.checkedAt ? t("dkim.notFound") : t("status.notChecked")}</Status>
          : <Status tone={k.state === "retiring" ? "warn" : "ok"}>{k.state === "retiring" ? t("dkim.grace") : t("dkim.signing")}</Status>}
      </div>
      {note && <p className="dm-record-purpose">{note}</p>}
      <div className="dm-kv">
        <span>{t("rec.name")}</span>
        <CopyValue value={k.host} label={t("rec.copyName")} />
        <span>{t("rec.value")}</span>
        <CopyValue value={k.value} label={t("rec.copyValue")} />
      </div>
      {k.state === "pending" && k.problem && !verified && <p className="dm-problem">{k.problem}</p>}
      {k.state === "pending" && k.checkedAt && <p className="dm-found">{t("dkim.lastChecked", { date: formatDate(k.checkedAt) })}</p>}
    </div>
  );
}
