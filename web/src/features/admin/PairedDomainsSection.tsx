// Paired address domains (internal/paired, UPLANCEMAIL_DOMAINS_PAIRED): an
// account with name@a also has name@b. Shows the configured pairs and runs
// the one-time backfill that gives existing accounts their partner address:
// a dry run first (counts and the names that would be skipped), then the
// real run. Both are audited; running it again only adds what is missing.
// Only the owner may run it (the server says so too). Role and reserved
// names (support@, postmaster@, ...) are copied as aliases with the same
// destination. Sign-up on the newer domain opens only after a real run.

import { useState } from "react";
import { api, can, useSession } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Chip, Row, Rows, Section, Spinner } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { useT } from "./i18n";

type Pairs = { env: string; pairs: [string, string][]; done: string[] };

/** POST /api/admin/domains/paired/backfill (internal/paired.Report) */
type Report = {
  dryRun: boolean;
  pairs: [string, string][];
  missing: string[];
  checked: number;
  already: number;
  added: string[];
  roles: string[];
  skipped: { address: string; for: string; reason: "taken" | "invalid" }[];
};

const SKIP_LABEL = { taken: "paired.reason.taken", invalid: "paired.reason.invalid" } as const;

export function PairedDomainsSection() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { user } = useSession();
  const owner = can(user, "owner");
  const cfg = useLoad(signal => api.get<Pairs>("/api/admin/domains/paired", { signal }), []);
  const [report, setReport] = useState<Report | null>(null);
  const [busy, setBusy] = useState<"dry" | "run" | null>(null);

  if (cfg.error) return <Section title={t("paired.title")} icon="link"><Alert tone="error">{cfg.error}</Alert></Section>;
  if (!cfg.data) return <Section title={t("paired.title")} icon="link"><Spinner /></Section>;
  if (cfg.data.pairs.length === 0) return null; // nothing configured: nothing to show

  const run = async (dryRun: boolean) => {
    if (!dryRun && !(await confirm({ title: t("paired.runTitle"), body: t("paired.runBody", { count: (report?.added.length ?? 0) + (report?.roles.length ?? 0) }), ok: t("paired.run") }))) return;
    setBusy(dryRun ? "dry" : "run");
    try {
      const r = await api.post<Report>("/api/admin/domains/paired/backfill", { dryRun });
      setReport(r);
      if (!dryRun) {
        toast(t("paired.done", { count: r.added.length + r.roles.length }));
        cfg.reload();
      }
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };

  return (
    <Section title={t("paired.title")} icon="link" text={t("paired.text")}>
      <Rows>
        {cfg.data.pairs.map(([a, b]) => {
          const done = cfg.data!.done.includes(`${a}:${b}`);
          return (
            <Row key={a} icon="globe" title={<span style={{ overflowWrap: "anywhere" }}>{`${a} + ${b}`}</span>}
              sub={done ? t("paired.pairSub", { a, b }) : t("paired.pending", { b })}
              aside={done ? <Chip tone="ok">{t("paired.chipDone")}</Chip> : <Chip tone="expiring">{t("paired.chipPending")}</Chip>} />
          );
        })}
      </Rows>
      {report && (
        <div className="stack mt">
          {report.missing.length > 0 && <Alert tone="warn">{t("paired.missing", { domains: report.missing.join(", ") })}</Alert>}
          <Alert tone="info" icon={report.dryRun ? "eye" : "circle-check"}>
            {t(report.dryRun ? "paired.summaryDry" : "paired.summary", { checked: report.checked, already: report.already, added: report.added.length, roles: report.roles.length, skipped: report.skipped.length })}
          </Alert>
          {report.skipped.length > 0 && (
            <Rows>
              {report.skipped.map(s => (
                <Row key={s.address} className="row-wrap" icon="alert" title={<span style={{ overflowWrap: "anywhere" }}>{s.address}</span>}
                  sub={t("paired.skipSub", { reason: t(SKIP_LABEL[s.reason]), for: s.for })} />
              ))}
            </Rows>
          )}
        </div>
      )}
      {owner ? <ButtonRow>
        <Button icon="eye" loading={busy === "dry"} disabled={busy !== null} onClick={() => void run(true)}>{t("paired.dryRun")}</Button>
        <Button variant="primary" icon="play" loading={busy === "run"} disabled={busy !== null || !report?.dryRun} onClick={() => void run(false)}>{t("paired.run")}</Button>
      </ButtonRow> : <p className="muted">{t("paired.ownerOnly")}</p>}
      <p className="faint">{t("paired.note", { env: cfg.data.env })}</p>
    </Section>
  );
}
