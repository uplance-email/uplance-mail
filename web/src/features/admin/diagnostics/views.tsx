import { useState, type FormEvent } from "react";
import { api } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, EmptyState, Input, InlineForm, Panel, PanelHead, Spinner, Status, type StatusTone } from "@/components/ui";
import { copyText, formatDate, useLoad } from "@/features/domains/util";
import type { Check, CheckStatus, DomainState, Report } from "./types";
import "./diagnostics.css";
import { t as liveT, useT, type Key } from "./i18n";

export const TONE: Record<string, StatusTone> = { ok: "ok", warn: "warn", fail: "danger", unknown: "neutral", listed: "danger", clean: "ok" };
/** Status words (keys of ./i18n); statusWord() translates. */
export const WORD: Record<string, Key> = { ok: "status.ok", warn: "state.warn", fail: "state.fail", unknown: "word.unknown", listed: "state.listed", clean: "state.clean" };
const statusWord = (s: string) => liveT(WORD[s] ?? "status.notChecked");
const TALLY = { fail: "tally.fail", warn: "tally.warn", unknown: "tally.unknown", ok: "tally.ok" } as const;

export function StatusDot({ status }: { status: string }) {
  useT();
  return <Status tone={TONE[status] ?? "neutral"}>{statusWord(status)}</Status>;
}

/** A record or command with a copy button. */
export function Copyable({ text }: { text: string }) {
  const t = useT();
  const toast = useToast();
  return (
    <div className="dg-code">
      <code>{text}</code>
      <Button size="sm" square variant="plain" icon="copy" aria-label={t("action.copy")} tooltip={t("action.copy")}
        onClick={() => void copyText(text).then(ok => toast(ok ? t("toast.copied") : t("copyFailed")))} />
    </div>
  );
}

function CheckRow({ c }: { c: Check }) {
  const t = useT();
  const [open, setOpen] = useState(c.status === "fail" || c.status === "warn");
  return (
    <div className={`dg-check dg-${c.status}`}>
      <button type="button" className="dg-check-head" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className={`dg-dot dg-dot-${c.status}`} aria-label={statusWord(c.status)} />
        <span className="dg-check-title">{c.title}</span>
        <span className="dg-check-sum">{c.summary}</span>
      </button>
      {open && (
        <div className="dg-check-body">
          {c.found.length > 0 && (
            <div><span className="dg-label">{t("check.found")}</span>
              <ul className="dg-found">{c.found.map((f, i) => <li key={i}>{f}</li>)}</ul>
            </div>
          )}
          {c.expected && <div><span className="dg-label">{t("check.expected")}</span><p className="dg-text">{c.expected}</p></div>}
          {c.fix && <div><span className="dg-label">{t("check.fix")}</span><Copyable text={c.fix} /></div>}
        </div>
      )}
    </div>
  );
}

/** Counts of each status, as dots. */
export function Tally({ checks }: { checks: Check[] }) {
  const t = useT();
  const n = (s: CheckStatus) => checks.filter(c => c.status === s).length;
  return (
    <div className="dg-tally">
      {(["fail", "warn", "unknown", "ok"] as const).map(s => n(s) > 0 && (
        <span key={s}><span className={`dg-dot dg-dot-${s}`} />{t(TALLY[s], { count: n(s) })}</span>
      ))}
    </div>
  );
}

/** A report: header line, then every check. */
export function ReportView({ report }: { report: Report }) {
  const t = useT();
  const order: Record<string, number> = { fail: 0, warn: 1, unknown: 2, ok: 3 };
  const [sorted, setSorted] = useState(false);
  const checks = sorted ? [...report.checks].sort((a, b) => order[a.status] - order[b.status]) : report.checks;
  return (
    <div className="dg-report">
      <div className="dg-meta">
        <StatusDot status={report.status} />
        <Tally checks={report.checks} />
        <span className="dg-muted">{t("run.checked", { date: formatDate(report.checkedAt), seconds: t.number(report.durationMs / 1000, { minimumFractionDigits: 1, maximumFractionDigits: 1 }) })}</span>
        <Button size="sm" variant="plain" icon={sorted ? "list" : "alert"} onClick={() => setSorted(!sorted)}>{sorted ? t("report.inOrder") : t("report.problemsFirst")}</Button>
      </div>
      <div className="dg-checks">{checks.map(c => <CheckRow key={c.id} c={c} />)}</div>
    </div>
  );
}

/**
 * DNS diagnostics of one domain: the last report and a re-run button.
 * Works for domain owners (their own domains) and admins (any name).
 */
export function DomainDiagnostics({ name, title }: { name: string; title?: string }) {
  const t = useT();
  const toast = useToast();
  const path = `/api/diagnostics/domains/${encodeURIComponent(name)}`;
  const st = useLoad(signal => api.get<DomainState>(path, { signal }), [path]);
  const [running, setRunning] = useState(false);
  const run = async () => {
    setRunning(true);
    try {
      const report = await api.post<Report>(`${path}/run`);
      st.setData({ report });
    } catch (e) {
      toast.error(e);
    } finally {
      setRunning(false);
    }
  };
  const report = st.data?.report ?? null;
  return (
    <Panel>
      <PanelHead title={title ?? t("domain.title", { name })} icon="globe"
        aside={<Button size="sm" variant={report ? "ghost" : "primary"} icon="refresh" loading={running} onClick={() => void run()}>{report ? t("run.again") : t("run.checks")}</Button>} />
      {st.error && <Alert tone="error">{st.error}</Alert>}
      {st.loading && !st.data ? <Spinner /> : report ? <ReportView report={report} /> : (
        <EmptyState icon="globe" title={t("run.notYet")}>{t("domain.emptyText")}</EmptyState>
      )}
    </Panel>
  );
}

/** Admin: check any domain name, also ones not hosted here. */
export function AnyDomainCheck({ onPick }: { onPick: (name: string) => void }) {
  const t = useT();
  const [v, setV] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const n = v.trim().toLowerCase().replace(/\.$/, "");
    if (!/^[^\s/]+\.[^\s/]+$/.test(n)) { setErr(t("any.invalid")); return; }
    setErr(null);
    onPick(n);
  };
  return (
    <InlineForm onSubmit={submit}>
      <Input placeholder="any-domain.example" value={v} onChange={e => setV(e.target.value)} aria-label={t("any.label")} aria-invalid={!!err} />
      <Button type="submit" icon="search">{t("any.check")}</Button>
      {err && <span className="dg-err">{err}</span>}
    </InlineForm>
  );
}
