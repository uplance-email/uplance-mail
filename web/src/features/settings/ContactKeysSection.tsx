// Settings → Encryption: the public keys of contacts (docs/E2EE.md, stage C).
// List the imported and pinned keys with their fingerprints, import an
// armored key, remove one, and look an address up to pin the key found.
// Backend: internal/keylookup (/api/keys/contacts, /api/keys/lookup).
//
// One key per address: importing or pinning a different key for an address
// that already has one is refused by the server (409 key_exists); the user
// sees both fingerprints and confirms the replacement (a pin stays a pin).

import { useState, type FormEvent } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { useConfirm, useToast, type ConfirmFn } from "@/components/providers";
import { Alert, Button, Chip, Field, Icon, InlineForm, Section, Textarea } from "@/components/ui";
import { forgetLookups, formatFingerprint, lookupKey, keysApi, type ContactKey, type KeyLookup } from "@/features/mail/keylookup";
import { Loading, fieldError, formatDate, useLoad } from "./common";
import { useT } from "./i18nContactKeys";
import "./contactkeys.css";

type Translate = ReturnType<typeof useT>;

/**
 * Stores a contact key. When another key is stored for one of its
 * addresses, asks whether to replace it; null when the user said no.
 */
async function addKey(t: Translate, confirm: ConfirmFn, publicKey: string, email?: string, source: "imported" | "pinned" = "imported", newFP?: string): Promise<{ items: ContactKey[]; replaced: boolean } | null> {
  try {
    return { items: await keysApi.add(publicKey, email, source), replaced: false };
  } catch (e) {
    if (!isApiError(e, "key_exists")) throw e;
    const old = Object.entries(e.fields);
    const ok = await confirm({
      title: t("ck.replaceTitle"),
      body: (
        <div className="stack">
          <p>{t("ck.replaceBody")}</p>
          {old.map(([addr, fp]) => (
            <p key={addr} className="ck-replace">
              <b className="ck-email">{addr}</b>
              <span className="muted">{t("ck.replaceOld")}</span><code className="ck-fp">{formatFingerprint(fp)}</code>
              {newFP && <><span className="muted">{t("ck.replaceNew")}</span><code className="ck-fp">{formatFingerprint(newFP)}</code></>}
            </p>
          ))}
          <p className="muted">{t("ck.replaceCheck")}</p>
        </div>
      ),
      ok: t("ck.replace"),
    });
    if (!ok) return null;
    const r = await api.post<{ items: ContactKey[] }>("/api/keys/contacts", { publicKey, email, source, replace: true });
    forgetLookups();
    return { items: r.items, replaced: true };
  }
}

export function ContactKeysSection() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, setData, error, reload } = useLoad<{ items: ContactKey[] }>("/api/keys/contacts");
  const [armored, setArmored] = useState("");
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);

  const title = t("ck.title");
  const intro = t("ck.intro");
  if (!data) return <Section title={title} icon="key" text={intro}><Loading error={error} /></Section>;

  const importKey = async (e: FormEvent) => {
    e.preventDefault();
    setImporting(true);
    setImportError(null);
    try {
      const r = await addKey(t, confirm, armored.trim());
      if (!r) return;
      toast(r.replaced ? t("ck.replaced") : t("ck.imported.toast", { count: r.items.length }));
      setArmored("");
      await reload();
    } catch (err) {
      setImportError(fieldError(err, "publicKey") ?? errorMessage(err));
    } finally {
      setImporting(false);
    }
  };

  const remove = async (k: ContactKey) => {
    if (!(await confirm({ title: t("ck.remove"), body: t("ck.removeConfirm", { email: k.email }), ok: t("ck.remove") }))) return;
    try {
      await keysApi.remove(k.id);
      setData(d => (d ? { items: d.items.filter(x => x.id !== k.id) } : d));
      toast(t("ck.removed"));
    } catch (err) {
      toast.error(err);
    }
  };

  return (
    <Section title={title} icon="key" text={intro}>
      {data.items.length === 0 ? (
        <p className="muted">{t("ck.empty")}</p>
      ) : (
        <ul className="ck-list">
          {data.items.map(k => (
            <li key={k.id} className="ck-item">
              <div className="ck-main">
                <b className="ck-email">{k.email}</b>
                <span className="ck-chips">
                  <Chip>{k.source === "pinned" ? t("ck.pinned") : t("ck.imported")}</Chip>
                  <Chip tone={k.usable ? "ok" : k.revoked ? "revoked" : "expiring"}>
                    {k.usable ? t("ck.usable") : k.revoked ? t("ck.revoked") : k.expired ? t("ck.expired") : t("ck.noEncrypt")}
                  </Chip>
                </span>
                <code className="ck-fp" aria-label={t("ck.fingerprint")}>{formatFingerprint(k.fingerprint)}</code>
                <small className="muted">{formatDate(k.createdAt)}</small>
              </div>
              <Button variant="danger-ghost" icon="trash" className="ck-remove" aria-label={t("ck.removeLabel", { email: k.email })} onClick={() => void remove(k)}>
                {t("ck.remove")}
              </Button>
            </li>
          ))}
        </ul>
      )}
      <LookupPin confirm={confirm} onPinned={() => void reload()} />
      <form className="stack ck-import" onSubmit={e => void importKey(e)}>
        <Field label={t("ck.importLabel")} hint={t("ck.importHint")}>
          <Textarea rows={5} spellCheck={false} className="ck-armor" value={armored} onChange={e => setArmored(e.target.value)} />
        </Field>
        {importError && <Alert tone="error">{importError}</Alert>}
        <div><Button type="submit" icon="plus" loading={importing} disabled={!armored.trim()}>{t("ck.importButton")}</Button></div>
      </form>
    </Section>
  );
}

function LookupPin({ confirm, onPinned }: { confirm: ConfirmFn; onPinned: () => void }) {
  const t = useT();
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [result, setResult] = useState<(KeyLookup & { email: string }) | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const look = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const r = await lookupKey(email.trim());
      setResult({ ...r, email: email.trim().toLowerCase() });
    } catch (err) {
      setError(fieldError(err, "email") ?? errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const pin = async () => {
    if (!result?.publicKey) return;
    try {
      if (!(await addKey(t, confirm, result.publicKey, result.email, "pinned", result.fingerprint))) return;
      setResult({ ...result, pinned: true });
      toast(t("ck.pinnedToast"));
      onPinned();
    } catch (err) {
      toast.error(err);
    }
  };

  return (
    <div className="stack ck-lookup">
      <InlineForm onSubmit={e => void look(e)} aria-label={t("ck.lookup")}>
        <input type="email" inputMode="email" autoComplete="off" placeholder={t("ck.lookupLabel")} aria-label={t("ck.lookupLabel")} value={email} onChange={e => setEmail(e.target.value)} />
        <Button type="submit" icon="search" loading={busy} disabled={!email.includes("@")}>{t("ck.lookupButton")}</Button>
      </InlineForm>
      {error && <Alert tone="error">{error}</Alert>}
      {result && !result.found && <p className="muted">{t("ck.notFound")}</p>}
      {result?.found && (
        <div className="ck-found">
          <div className="ck-main">
            <b className="ck-email">{result.email}</b>
            <span className="ck-chips">
              <Chip>{t(`ck.source.${result.source ?? "contact"}` as "ck.source.user")}</Chip>
              <Chip tone={result.usable ? "ok" : "expiring"}>{result.usable ? t("ck.usable") : result.revoked ? t("ck.revoked") : t("ck.expired")}</Chip>
            </span>
            <code className="ck-fp" aria-label={t("ck.fingerprint")}>{formatFingerprint(result.fingerprint ?? "")}</code>
          </div>
          {result.pinned
            ? <span className="muted ck-pinned"><Icon name="check" />{t("ck.alreadyPinned")}</span>
            : <Button icon="key" onClick={() => void pin()}>{t("ck.pin")}</Button>}
        </div>
      )}
    </div>
  );
}
