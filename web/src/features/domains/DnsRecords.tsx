import { useToast } from "@/components/providers";
import { Button, Secret, Status } from "@/components/ui";
import type { DnsRecord } from "./types";
import { useT, type Key } from "./i18n";
import { copyText, statusTone, statusWord } from "./util";

/** A value with a copy button. */
export function CopyValue({ value, label }: { value: string; label?: string }) {
  const t = useT();
  const toast = useToast();
  const text = label ?? t("action.copy");
  return (
    <Secret value={value}>
      <Button square size="sm" icon="copy" aria-label={text} tooltip={text}
        onClick={async () => toast((await copyText(value)) ? t("toast.copied") : t("rec.copyFailed"), "ok")} />
    </Secret>
  );
}

/** Record names that stay as they are, and keys for the ones that are translated. */
const NAMES: Record<string, string> = {
  mx: "MX", spf: "SPF", dkim: "DKIM", dmarc: "DMARC", "mta-sts": "MTA-STS", autoconfig: "Autoconfig", autodiscover: "Autodiscover",
};
const LABELS: Record<string, Key> = {
  verify: "rec.label.verify", "mta-sts-host": "rec.label.mtaStsHost", "tls-rpt": "rec.label.tlsRpt",
};

/** What a record is for, by its key; the server's (English) text for anything unknown. */
const PURPOSES: Record<string, Key> = {
  verify: "rec.purpose.verify", mx: "rec.purpose.mx", spf: "rec.purpose.spf", dkim: "rec.purpose.dkim", dmarc: "rec.purpose.dmarc",
  "tls-rpt": "rec.purpose.tlsRpt", autoconfig: "rec.purpose.autoconfig", autodiscover: "rec.purpose.autodiscover",
};

function usePurpose(r: DnsRecord): string {
  const t = useT();
  if (PURPOSES[r.key]) return t(PURPOSES[r.key]);
  if (r.key === "mta-sts-host" && r.value) return t("rec.purpose.mtaStsHost", { host: r.value });
  if (r.key === "mta-sts") {
    const mode = /policy mode ([^)\s]+)\)/.exec(r.purpose)?.[1];
    const target = /CNAME to (\S+) if/.exec(r.purpose)?.[1];
    if (mode && target) return t("rec.purpose.mtaSts", { mode, target });
  }
  return r.purpose;
}

/** The server's fixed problem texts (exact English), translated; anything else is shown as sent. */
const PROBLEMS: Record<string, Key> = {
  "The DKIM key is created once the domain is verified.": "rec.problem.dkimLater",
  "Not checked: DNS lookups are disabled on this server.": "rec.problem.offline",
  "A verification record exists but holds a different code. Replace it with the value shown here.": "rec.problem.verifyWrong",
  "There is no SPF record. Add a TXT record with the value shown here.": "rec.problem.noSpf",
  "There are several SPF records; receivers then ignore all of them. Merge them into one.": "rec.problem.manySpf",
  "The record has the key but not k=ed25519; receivers then read it as an RSA key. Use the value shown here.": "rec.problem.edKind",
};

/** One DNS record to publish: type, name, value (copyable), what we found and what is wrong. */
export function DnsRecordCard({ r }: { r: DnsRecord }) {
  const t = useT();
  const label = r.label || (LABELS[r.key] ? t(LABELS[r.key]) : NAMES[r.key] ?? r.key);
  const purpose = usePurpose(r);
  return (
    <div className="dm-record">
      <div className="dm-record-head">
        <span className="dm-type">{r.type}</span>
        <b>{label}</b>
        {!r.required && <span className="faint">{t("word.optional")}</span>}
        <Status tone={statusTone(r.status)}>{statusWord(r.status)}</Status>
      </div>
      <p className="dm-record-purpose">{purpose}</p>
      <div className="dm-kv">
        <span>{t("rec.name")}</span>
        <CopyValue value={r.host} label={t("rec.copyName")} />
        {r.priority !== undefined && r.priority > 0 && (<><span>{t("rec.priority")}</span><b className="mono">{r.priority}</b></>)}
        {r.value && (<><span>{t("rec.value")}</span><CopyValue value={r.value} label={t("rec.copyValue")} /></>)}
      </div>
      {r.problem && <p className="dm-problem">{PROBLEMS[r.problem] ? t(PROBLEMS[r.problem]) : r.problem}</p>}
      {r.found.length > 0 && r.status !== "ok" && (
        <p className="dm-found">{t("rec.found", { values: r.found.join(" · ") })}</p>
      )}
    </div>
  );
}

export function DnsRecordList({ records, only }: { records: DnsRecord[]; only?: "required" | "optional" }) {
  const list = records.filter(r => r.key !== "verify" || r.required).filter(r => !only || (only === "required" ? r.required : !r.required));
  return <div className="dm-records">{list.map(r => <DnsRecordCard key={r.key} r={r} />)}</div>;
}
