// /s/<id>: a password-protected message (docs/E2EE.md, stage C). The page
// asks for the password, derives the access key (so the server can count
// wrong attempts without seeing the password), fetches the ciphertext and
// decrypts it here. The message is shown like the reader shows mail: the
// HTML sanitized strictly (no remote content), in a sandboxed frame, files
// as downloads with inert types. One reply is allowed: it is encrypted
// here to the sender's public key and filed in their inbox.

import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useParams } from "react-router";
import PostalMime, { type Email } from "postal-mime";
import { api, errorMessage, isApiError } from "@/api";
import { AuthLayout } from "@/components/shell";
import { Alert, Button, EmptyState, Field, Icon, PasswordInput, Spinner, Textarea } from "@/components/ui";
import { b64, WeakKDFError } from "@/crypto/kdf";
import { buildMimeBytes, newMessageId } from "@/crypto/mime";
import { decryptWithPassword, deriveAccess, encryptTo, readPublicKeys } from "@/crypto/pgpmime";
import { fromBase64 } from "@/crypto/pgp";
import { roughText, SANITIZE_BUDGET_MS, sanitizeMailHtml, SanitizeTimeout } from "@/crypto/sanitize";
import { blobType } from "@/features/mail/attachtype";
import { formatSize, frameDocument, longDate } from "@/features/mail/util";
import { SandboxedFrame } from "@/features/mail/SandboxedFrame";
import { LinkedText } from "@/features/mail/LinkedText";
import type { KDF } from "@/crypto/kdf";
import { wasmAvailable } from "@/lib/env";
import { useT } from "./i18n";
import "./secure.css";

/** GET /api/secure/s/{id} (internal/securemsg PublicInfo). */
type Info = {
  sender: string;
  senderName: string;
  recipient: string;
  hint: string;
  expiresAt: string;
  salt: string;
  kdf: KDF;
  attemptsLeft: number;
  canReply: boolean;
  replyKey?: string;
};

type Shown = {
  subject: string;
  messageId: string;
  date: string;
  text: string;
  html: string;
  /** The HTML took too long to sanitize: shown as text (like the reader's simplified view). */
  simplified?: boolean;
  files: { name: string; size: number; url: string }[];
};

/** The simplified view shows at most this much text (as the reader's). */
const MAX_SIMPLE_TEXT = 1 << 20;

const SAFE_IMAGE = /^image\/(png|gif|jpe?g|webp)$/i;

function bytesOf(content: ArrayBuffer | Uint8Array | string): Uint8Array {
  if (typeof content === "string") return new TextEncoder().encode(content);
  return content instanceof Uint8Array ? content : new Uint8Array(content);
}

function toB64(u8: Uint8Array): string {
  return b64(u8);
}

/**
 * The decrypted message as the page shows it (sanitized; files as blob:
 * URLs). HTML whose sanitizing runs past SANITIZE_BUDGET_MS (crafted to be
 * slow) is shown as text, its inline images as files.
 */
function show(email: Email): Shown {
  const cid = new Map<string, string>();
  const files: Shown["files"] = [];
  const inline: (() => Shown["files"][number])[] = [];
  const html = email.html ?? "";
  for (const a of email.attachments) {
    const data = bytesOf(a.content);
    const type = (a.mimeType || "application/octet-stream").toLowerCase();
    const id = a.contentId?.replace(/^<|>$/g, "").trim().toLowerCase();
    const file = () => ({ name: a.filename || "attachment", size: data.length, url: URL.createObjectURL(new Blob([data as BlobPart], { type: blobType(type) })) });
    if (id && SAFE_IMAGE.test(type) && html.toLowerCase().includes(`cid:${id}`)) {
      cid.set(id, `data:${type};base64,${toB64(data)}`);
      inline.push(file); // a file only if the HTML is not shown
      continue;
    }
    files.push(file());
  }
  const base = { subject: email.subject ?? "", messageId: (email.messageId ?? "").replace(/^<|>$/g, ""), date: email.date ?? "", files };
  let safe = "";
  try {
    safe = html ? sanitizeMailHtml(html, { cid: id => cid.get(id), budgetMs: SANITIZE_BUDGET_MS }).html : "";
  } catch (e) {
    if (!(e instanceof SanitizeTimeout)) throw e;
    const text = email.text || roughText(html);
    return {
      ...base, html: "", simplified: true, files: [...files, ...inline.map(f => f())],
      text: text.length > MAX_SIMPLE_TEXT ? text.slice(0, MAX_SIMPLE_TEXT) + "\n…" : text,
    };
  }
  return { ...base, text: email.text ?? "", html: safe };
}

export function SecurePage() {
  const t = useT();
  const noWasm = !wasmAvailable(); // Argon2id needs WebAssembly (lib/env.ts)
  const { id = "" } = useParams();
  const [info, setInfo] = useState<Info | "gone" | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reload, setReload] = useState(0);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [access, setAccess] = useState<Uint8Array | null>(null);
  const [shown, setShown] = useState<Shown | null>(null);

  useEffect(() => {
    const ctl = new AbortController();
    setLoadError(null);
    api.get<Info>(`/api/secure/s/${encodeURIComponent(id)}`, { signal: ctl.signal })
      .then(setInfo, err => {
        if (ctl.signal.aborted) return;
        // Only "not found" / "expired" mean the message is gone; anything else
        // (offline, 5xx, 429) is worth another try.
        if (isApiError(err) && (err.status === 404 || err.status === 410)) setInfo("gone");
        else setLoadError(errorMessage(err));
      });
    return () => ctl.abort();
  }, [id, reload]);

  useEffect(() => () => { for (const f of shown?.files ?? []) URL.revokeObjectURL(f.url); }, [shown]);

  const open = async (e: FormEvent) => {
    e.preventDefault();
    if (busy || !info || info === "gone" || !password) return; // each try costs an attempt
    setBusy(true);
    setError(null);
    try {
      const key = await deriveAccess(password, fromBase64(info.salt), info.kdf);
      const res = await api.post<{ blob: string }>(`/api/secure/s/${encodeURIComponent(id)}/open`, { access: toB64(key) });
      const plain = await decryptWithPassword(fromBase64(res.blob), password);
      const email = await PostalMime.parse(plain, { attachmentEncoding: "arraybuffer" });
      setAccess(key);
      setShown(show(email));
      setPassword("");
    } catch (err) {
      if (isApiError(err)) {
        if (err.status === 403 && err.code === "wrong_password") setError(t("s.wrong", { count: Number(err.fields?.attemptsLeft ?? 0) }));
        else if (err.status === 410) { setError(null); setInfo("gone"); }
        else if (err.status === 404) setInfo("gone");
        else if (err.status === 429) setError(t("s.slow"));
        else setError(errorMessage(err));
      } else if (err instanceof WeakKDFError) {
        setError(t("s.weakKdf"));
      } else {
        setError(t("s.failed"));
      }
    } finally {
      setBusy(false);
    }
  };

  if (info === null && loadError) {
    return (
      <AuthLayout>
        <div className="panel secure-card is-narrow">
          <div className="secure-form">
            <Alert tone="error">{t("s.loadFailed")} {loadError}</Alert>
            <Button variant="primary" icon="refresh" onClick={() => { setLoadError(null); setReload(n => n + 1); }}>{t("action.retry")}</Button>
          </div>
        </div>
      </AuthLayout>
    );
  }
  if (info === null) return <AuthLayout><Spinner large /></AuthLayout>;
  if (info === "gone") {
    return (
      <AuthLayout>
        <div className="panel secure-card">
          <EmptyState icon="lock" title={t("s.gone")}>{t("s.goneText")}</EmptyState>
        </div>
      </AuthLayout>
    );
  }
  const sender = info.senderName ? `${info.senderName} <${info.sender}>` : info.sender;

  if (!shown) {
    return (
      <AuthLayout>
        <div className="panel secure-card is-narrow">
          <div className="secure-head">
            <span className="secure-icon"><Icon name="lock" /></span>
            <h1>{t("s.title")}</h1>
            <p>{t("s.from", { sender })}</p>
            <p className="secure-muted">{t("s.expires", { date: longDate(info.expiresAt) })}</p>
          </div>
          <form onSubmit={e => void open(e)} className="secure-form">
            {info.hint && <p className="secure-hint">{t("s.hint", { hint: info.hint })}</p>}
            <Field label={t("s.password")} hint={t("s.passwordText")}>
              <PasswordInput autoFocus autoComplete="off" value={password} onChange={e => setPassword(e.target.value)} />
            </Field>
            {noWasm && <Alert tone="warn" icon="lock">{t("wasm.needed")}</Alert>}
            {error && <Alert tone="error">{error}</Alert>}
            <Button type="submit" variant="primary" icon="lock" loading={busy} disabled={!password || noWasm}>{busy ? t("s.opening") : t("s.open")}</Button>
            <p className="secure-muted secure-small"><Icon name="shield" />{t("s.local")}</p>
          </form>
        </div>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout>
      <div className="panel secure-card">
        <article className="secure-msg">
          <h1>{shown.subject || t("s.noSubject")}</h1>
          <p className="secure-meta">
            <span>{sender}</span>
            {shown.date && <time dateTime={shown.date}>{longDate(shown.date)}</time>}
          </p>
          <p className="secure-muted secure-small"><Icon name="lock" />{t("s.local")}</p>
          {shown.simplified && (
            <Alert icon="text"><b>{t("s.simplified")}</b><br />{t("s.simplifiedText")}</Alert>
          )}
          {shown.html
            ? <SandboxedFrame className="secure-frame" title={shown.subject || t("s.noSubject")} doc={frameDocument(shown.html)} />
            : <pre className="secure-text" dir="auto">{shown.text ? <LinkedText text={shown.text} /> : t("s.noText")}</pre>}
          {shown.files.length > 0 && (
            <div className="secure-files" aria-label={t("s.attachments")}>
              {shown.files.map(f => (
                <a key={f.url} className="secure-file" href={f.url} download={f.name} aria-label={t("s.download", { name: f.name })}>
                  <Icon name="paperclip" /><span>{f.name}</span><small>{formatSize(f.size)}</small>
                </a>
              ))}
            </div>
          )}
        </article>
        {access && <Reply info={info} linkId={id} access={access} subject={shown.subject} messageId={shown.messageId} />}
      </div>
    </AuthLayout>
  );
}

function Reply({ info, linkId, access, subject, messageId }: { info: Info; linkId: string; access: Uint8Array; subject: string; messageId: string }) {
  const t = useT();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [state, setState] = useState<"open" | "sent" | "done">(info.canReply && info.replyKey ? "open" : "done");
  const [error, setError] = useState<string | null>(null);
  const reSubject = useMemo(() => (/^re:/i.test(subject) ? subject : `Re: ${subject}`), [subject]);

  if (state === "sent") return <Alert tone="info" icon="circle-check" className="secure-reply-done">{t("s.replySent")}</Alert>;
  if (state === "done") return <p className="secure-muted secure-small">{t("s.replyDone")}</p>;

  const send = async (e: FormEvent) => {
    e.preventDefault();
    if (!text.trim()) { setError(t("s.replyEmpty")); return; }
    setBusy(true);
    setError(null);
    try {
      const keys = await readPublicKeys([info.replyKey ?? ""]);
      if (!keys.length) throw new Error(t("s.failed"));
      const mime = buildMimeBytes({
        from: { email: info.recipient }, to: [{ name: info.senderName, email: info.sender }], subject: reSubject,
        date: new Date(), messageId: newMessageId(info.recipient), inReplyTo: messageId || undefined, text,
      });
      const preview = text.replace(/\s+/g, " ").trim().slice(0, 200);
      const [blob, meta] = await Promise.all([
        encryptTo(mime, keys),
        encryptTo(new TextEncoder().encode(JSON.stringify({ subject: reSubject, preview })), keys),
      ]);
      await api.post(`/api/secure/s/${encodeURIComponent(linkId)}/reply`, {
        access: b64(access), blob: b64(blob), encMeta: b64(meta), size: mime.length, inReplyTo: messageId,
      });
      setState("sent");
    } catch (err) {
      if (isApiError(err) && err.code === "already_replied") setState("done");
      // The server's upload limit is full for a moment (503, Retry-After 10 s).
      else if (isApiError(err) && (err.code === "busy" || err.status === 503)) setError(t("s.replyBusy"));
      else setError(isApiError(err) ? errorMessage(err) : t("s.failed"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="secure-reply" onSubmit={e => void send(e)}>
      <h2><Icon name="reply" />{t("s.reply")}</h2>
      <p className="secure-muted secure-small">{t("s.replyText")}</p>
      <Field label={t("s.replyLabel")}>
        <Textarea rows={6} value={text} maxLength={20000} onChange={e => setText(e.target.value)} />
      </Field>
      {error && <Alert tone="error">{error}</Alert>}
      <Button type="submit" variant="primary" icon="send" loading={busy}>{t("s.replySend")}</Button>
    </form>
  );
}
