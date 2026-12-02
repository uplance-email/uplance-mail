import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { errorMessage, onMailboxUnlocked } from "@/api";
import { Alert, Avatar, Button, Dialog, EmptyState, Field, Icon, Select, Spinner } from "@/components/ui";
import { getKeyring, onKeyringChange, requestUnlock } from "@/crypto/keys";
import { LockedSubject } from "@/features/keys/Locked";
import { useKeyStatus } from "@/features/keys/status";
import { unlockMailbox } from "@/features/keys/UnlockDialog";
import { mailApi, partUrl, rawUrl } from "./api";
import { withRemoteImages } from "@/crypto/sanitize";
import { loadPlain, loadRemoteImages, readFailure, readPlain, renderPlain, sourceText, storedSource, type ReadFailure } from "./clientmsg";
import { useT } from "./i18n";
import { useWhen } from "./LaterDialog";
import { canSnooze, MoveSelect } from "./MessageList";
import { sealedState, useSealed } from "./sealed";
import { SecureReplyNotice, SecureStatusPanel, SecurityBadges } from "./SecurityBadges";
import type { Mailbox, Message, MessageDetail } from "./types";
import { addressList, addressName, formatSize, frameDocument, longDate, mailboxKey, mailboxLabel, shortDate } from "./util";
import { LinkedText } from "./LinkedText";
import { stripBidi, stripBidiOverrides } from "./linklabel";
import { SandboxedFrame } from "./SandboxedFrame";

export type ReaderAction = "archive" | "delete" | "spam" | "notspam" | "unread" | "star" | "unstar" | "snooze" | "unsnooze";
export type ReplyMode = "reply" | "replyAll" | "forward";

/** The reading pane: the open message, the rest of its conversation collapsed around it. */
export function Reader({
  id, role, mailboxes, snoozedUntil, onBack, onAction, onMove, onReply, onSeen, onLoaded,
}: {
  id: number;
  role: string;
  /** The list's wake time of this message when it is snoozed. */
  snoozedUntil?: string;
  mailboxes: Mailbox[];
  onBack: () => void;
  onAction: (action: ReaderAction, m: Message) => void;
  onMove: (m: Message, mailbox: string) => void;
  onReply: (mode: ReplyMode, d: MessageDetail) => void;
  onSeen: (id: number) => void;
  /** The open message once loaded (for keyboard shortcuts). */
  onLoaded: (d: MessageDetail | null) => void;
}) {
  const t = useT();
  const when = useWhen();
  const [detail, setDetail] = useState<MessageDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [thread, setThread] = useState<Message[]>([]);
  // A sealed message the browser could not open: no keyring, not with these
  // keys, refused as insecure or too large (clientmsg.ts readFailure).
  const [sealedError, setSealedError] = useState<ReadFailure | null>(null);
  // After the mailbox is unlocked, a message shown locked (or refused) loads again.
  const [unlocks, setUnlocks] = useState(0);
  const stale = useRef(false);
  stale.current = !!error || !!detail?.locked || sealedError !== null;
  useEffect(() => {
    const again = () => { if (stale.current) setUnlocks(n => n + 1); };
    const offA = onMailboxUnlocked(again);
    const offB = onKeyringChange(again);
    return () => { offA(); offB(); };
  }, []);

  useEffect(() => {
    const ctl = new AbortController();
    setDetail(null);
    setError(null);
    setThread([]);
    setSealedError(null);
    onLoaded(null);
    mailApi.message(id, false, ctl.signal)
      .then(async first => {
        let d = first;
        if (first.sealed) {
          // Stage B: the browser fetches the sealed blob and decrypts it itself.
          try {
            d = await loadPlain(first, ctl.signal);
          } catch (e) {
            if (ctl.signal.aborted) return;
            const why = readFailure(e);
            if (!why) throw e;
            setSealedError(why);
          }
        }
        if (ctl.signal.aborted) return;
        setDetail(d);
        onLoaded(d);
        if (!d.seen) {
          onSeen(d.id);
          void mailApi.setFlags([d.id], { seen: true }).catch(() => {});
        }
        return mailApi.thread(d.threadId, ctl.signal).then(items => {
          const hidden = new Set(mailboxes.filter(m => m.specialUse === "trash" || m.specialUse === "junk").map(m => m.id));
          setThread(items.filter(m => m.id === d.id || m.mailboxId === d.mailboxId || !hidden.has(m.mailboxId)));
        }).catch(() => {});
      })
      .catch(e => {
        if (e instanceof DOMException && e.name === "AbortError") return;
        setError(errorMessage(e));
      });
    return () => ctl.abort();
    // mailboxes only filters the thread; reloading on count changes is not wanted
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, unlocks]);

  const sealedThread = useSealed(thread);
  const rows = (sealedThread?.length ?? 0) > 1 ? sealedThread! : detail ? [detail] : [];
  const inJunk = role === "junk";
  const plain = detail?.client?.raw;
  // application/octet-stream, as for attachments (attachtype.ts): a blob: URL
  // has the page's origin, so the browser must only ever download it.
  const emlHref = useBlobUrl(useMemo(() => (plain ? new Blob([plain as BlobPart], { type: "application/octet-stream" }) : null), [plain]));
  // Phones: the bar keeps back, archive, delete, star and "More"; the rest
  // (move, spam, unread, snooze, download) is in the "More" sheet.
  const [more, setMore] = useState(false);

  if (error) {
    return (
      <>
        <div className="mc-bar"><Button size="sm" square variant="plain" icon="chevron-left" aria-label={t("action.back")} className="mc-only-phone" onClick={onBack} /></div>
        <div className="mc-empty"><EmptyState icon="alert" title={t("reader.openFailed")}>{error}</EmptyState></div>
      </>
    );
  }
  if (!detail) return <div className="mc-loading"><Spinner large /></div>;

  return (
    <>
      <div className="mc-bar" role="toolbar" aria-label={t("reader.actions")}>
        <Button size="sm" square variant="plain" icon="chevron-left" aria-label={t("reader.backToList")} className="mc-only-phone" onClick={onBack} />
        {role !== "archive" && <Button size="sm" square variant="plain" icon="archive" aria-label={t("msg.archive")} tooltip={t("msg.archiveKey")} tooltipSide="bottom" onClick={() => onAction("archive", detail)} />}
        <Button size="sm" square variant="plain" icon="trash" aria-label={t("action.delete")} tooltip={t("msg.deleteKey")} tooltipSide="bottom" onClick={() => onAction("delete", detail)} />
        <Button size="sm" square variant="plain" icon={inJunk ? "inbox" : "spam"} aria-label={inJunk ? t("msg.notSpam") : t("msg.reportSpam")} tooltip={inJunk ? t("msg.notSpam") : t("msg.spam")} tooltipSide="bottom"
          className="mc-hide-phone" onClick={() => onAction(inJunk ? "notspam" : "spam", detail)} />
        <Button size="sm" square variant="plain" icon="mail" aria-label={t("msg.markUnread")} tooltip={t("msg.markUnread")} tooltipSide="bottom" className="mc-hide-phone" onClick={() => onAction("unread", detail)} />
        <Button size="sm" square variant="plain" icon="star" aria-label={detail.flagged ? t("msg.unstar") : t("msg.star")} aria-pressed={detail.flagged}
          tooltip={detail.flagged ? t("msg.unstar") : t("msg.star")} tooltipSide="bottom" className={detail.flagged ? "mc-star is-on" : undefined}
          onClick={() => { onAction(detail.flagged ? "unstar" : "star", detail); setDetail({ ...detail, flagged: !detail.flagged }); }} />
        {(canSnooze(role) || role === "snoozed") && (
          <Button size="sm" square variant="plain" icon="clock" aria-label={t("snooze.button")} tooltip={t("snooze.button")} tooltipSide="bottom" className="mc-hide-phone" onClick={() => onAction("snooze", detail)} />
        )}
        {role === "snoozed" && (
          <Button size="sm" square variant="plain" icon="inbox" aria-label={t("snooze.cancel")} tooltip={t("snooze.cancel")} tooltipSide="bottom" className="mc-hide-phone" onClick={() => onAction("unsnooze", detail)} />
        )}
        <span className="mc-grow" />
        <span className="mc-hide-phone"><MoveSelect mailboxes={mailboxes} exclude={detail.mailboxId} onMove={mb => onMove(detail, mb)} /></span>
        {(!detail.sealed || emlHref) && (
          <a className="btn btn-sm btn-square mc-hide-phone" href={emlHref ?? rawUrl(detail.id)} download={emlHref ? emlName(detail.subject) : true} aria-label={t("reader.download")} data-tooltip={t("reader.download")} data-tooltip-side="bottom">
            <Icon name="download" />
          </a>
        )}
        <Button size="sm" square variant="plain" icon="more-horizontal" aria-label={t("reader.more")} aria-haspopup="dialog" className="mc-only-phone" onClick={() => setMore(true)} />
      </div>
      <Dialog open={more} onClose={() => setMore(false)} title={t("reader.more")}
        actions={<Button onClick={() => setMore(false)}>{t("action.close")}</Button>}>
        <Field label={t("list.moveLabel")}>
          <Select value="" onChange={e => { if (e.target.value) { setMore(false); onMove(detail, e.target.value); } }}>
            <option value="">{t("list.moveTo")}</option>
            {mailboxes.filter(m => m.id !== detail.mailboxId && m.specialUse !== "drafts").map(m => (
              <option key={m.id} value={mailboxKey(m)}>{mailboxLabel(m)}</option>
            ))}
          </Select>
        </Field>
        <div className="btn-row">
          <Button icon={inJunk ? "inbox" : "spam"} onClick={() => { setMore(false); onAction(inJunk ? "notspam" : "spam", detail); }}>{inJunk ? t("msg.notSpam") : t("msg.reportSpam")}</Button>
          <Button icon="mail" onClick={() => { setMore(false); onAction("unread", detail); }}>{t("msg.markUnread")}</Button>
          {(canSnooze(role) || role === "snoozed") && <Button icon="clock" onClick={() => { setMore(false); onAction("snooze", detail); }}>{t("snooze.button")}</Button>}
          {role === "snoozed" && <Button icon="inbox" onClick={() => { setMore(false); onAction("unsnooze", detail); }}>{t("snooze.cancel")}</Button>}
          {(!detail.sealed || emlHref) && (
            <a className="btn" href={emlHref ?? rawUrl(detail.id)} download={emlHref ? emlName(detail.subject) : true} onClick={() => setMore(false)}>
              <Icon name="download" />{t("reader.download")}
            </a>
          )}
        </div>
      </Dialog>
      <div className="mc-read-body">
        <h1 className="mc-read-subject" dir="auto">{sealedError && sealedError !== "locked" ? t("reader.encrypted") : detail.locked ? <LockedSubject /> : stripBidiOverrides(detail.subject) || t("msg.noSubject")}</h1>
        {snoozedUntil && <p className="mc-snooze-chip is-reader"><Icon name="clock" /><span>{t("snooze.until", { when: when(snoozedUntil) })}</span></p>}
        {rows.map(m =>
          m.id !== detail.id
            ? <CollapsedMessage key={m.id} m={m} onReply={onReply} />
            : sealedError
              ? <SealedNotice key={m.id} id={m.id} state={sealedError} onUnlock={() => void requestUnlock().then(ok => { if (ok) setUnlocks(n => n + 1); })} />
              : <MessageView key={m.id} initial={detail} onReply={onReply} />,
        )}
      </div>
    </>
  );
}

function CollapsedMessage({ m, onReply }: { m: Message; onReply: (mode: ReplyMode, d: MessageDetail) => void }) {
  const t = useT();
  const [detail, setDetail] = useState<MessageDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (detail) return <MessageView initial={detail} onReply={onReply} />;
  const open = () => {
    if (loading) return; // one request per click, not one per repeated Enter
    setLoading(true);
    setError(null);
    mailApi.message(m.id, false)
      .then(d => (d.sealed ? loadPlain(d) : d))
      .then(setDetail, e => {
        const why = readFailure(e);
        setError(why === "locked" ? t("reader.locked") : why ? t(failureKey(why)) : errorMessage(e));
      })
      .finally(() => setLoading(false));
  };
  return (
    <article className="mc-msg is-collapsed">
      <div className="mc-msg-head" role="button" tabIndex={0} aria-expanded="false" onClick={open} onKeyDown={e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } }}>
        <Avatar name={addressName(m.from[0])} />
        <div className="mc-msg-who">
          <b>{addressName(m.from[0]) || t("mail.unknownSender")}</b>
          <small>{error ?? (sealedState(m) === "plain" ? stripBidiOverrides(m.preview) : "")}</small>
        </div>
        {loading ? <Spinner /> : <>
          <span className="mc-time mc-hide-phone">{longDate(m.sentAt ?? m.date)}</span>
          <span className="mc-time mc-only-phone">{shortDate(m.sentAt ?? m.date)}</span>
        </>}
      </div>
    </article>
  );
}

function MessageView({ initial, onReply }: { initial: MessageDetail; onReply: (mode: ReplyMode, d: MessageDetail) => void }) {
  const t = useT();
  const [d, setD] = useState(initial);
  const [loadingImages, setLoadingImages] = useState(false);
  // Remote images the reader allowed: URL → data: URL, loaded on this page
  // (never by the message frame) and dropped with the view or the message.
  const [images, setImages] = useState<Map<string, string> | null>(null);
  const imagesCtl = useRef<AbortController | null>(null);
  const [showDetails, setShowDetails] = useState(false);
  const [source, setSource] = useState<{ text: string; cut: boolean } | "loading" | null>(null);
  useEffect(() => setD(initial), [initial]);
  useEffect(() => {
    setImages(null);
    setLoadingImages(false);
    return () => { imagesCtl.current?.abort(); imagesCtl.current = null; };
  }, [d.id]);

  const loadImages = () => {
    imagesCtl.current?.abort();
    const ctl = new AbortController();
    imagesCtl.current = ctl;
    setLoadingImages(true);
    loadRemoteImages(d.remoteUrls ?? [], ctl.signal)
      .then(m => { if (!ctl.signal.aborted) setImages(m); })
      .catch(() => {})
      .finally(() => { if (!ctl.signal.aborted) setLoadingImages(false); });
  };
  const html = useMemo(() => (images?.size ? withRemoteImages(d.html, d.remoteUrls ?? [], u => images.get(u)) : d.html), [d.html, d.remoteUrls, images]);

  // A very large message is shown simplified first; this renders all of it.
  const [rendering, setRendering] = useState(false);
  const showFull = () => {
    setRendering(true);
    // Let the button show its spinner before the main thread is busy.
    setTimeout(() => { setD(cur => renderPlain(cur, true)); setRendering(false); }, 30);
  };

  const toggleSource = () => {
    if (source) return setSource(null);
    setSource("loading");
    (d.client ? Promise.resolve(d.client.raw) : readPlain(d.id))
      .then(raw => setSource(sourceText(raw)), () => setSource(null));
  };

  // Files decrypted here download from blob: URLs, revoked when the view goes.
  const fileUrls = useMemo(() => new Map(d.attachments.filter(a => a.blob).map(a => [a.id, URL.createObjectURL(a.blob!)] as const)), [d.attachments]);
  useEffect(() => () => { for (const u of fileUrls.values()) URL.revokeObjectURL(u); }, [fileUrls]);
  const files = d.attachments.filter(a => !(d.client && a.inline));

  // The frame cannot be measured (no same-origin), so size it from the content.
  const tall = useMemo(() => d.html.length > 3000 || /<(img|table)\b/i.test(d.html), [d.html]);
  const from = d.from[0];
  const recipients = [...d.to, ...d.cc];

  return (
    <article className="mc-msg">
      <div className="mc-msg-head">
        <Avatar name={addressName(from)} />
        <div className="mc-msg-who">
          <b>{addressName(from) || t("mail.unknownSender")}</b>{from?.name && <span className="muted"> &lt;{stripBidiOverrides(from.email)}&gt;</span>}
          <small>
            <button type="button" className="mc-cc-toggle mc-to-toggle" aria-expanded={showDetails} onClick={() => setShowDetails(s => !s)}>
              {recipients.length ? t("reader.toNames", { names: recipients.map(addressName).join(", ") }) : t("reader.toUndisclosed")} <Icon name="chevron-down" />
            </button>
          </small>
          {showDetails && (
            <small style={{ whiteSpace: "normal" }}>
              {d.to.length > 0 && <>{t("header.to", { value: addressList(d.to) })}<br /></>}
              {d.cc.length > 0 && <>{t("header.cc", { value: addressList(d.cc) })}<br /></>}
              {d.bcc.length > 0 && <>{t("header.bcc", { value: addressList(d.bcc) })}<br /></>}
              {d.replyTo.length > 0 && <>{t("header.replyTo", { value: addressList(d.replyTo) })}<br /></>}
              {t("header.date", { value: longDate(d.sentAt ?? d.date) })}
            </small>
          )}
        </div>
        <time className="mc-time mc-hide-phone" dateTime={d.sentAt ?? d.date}>{longDate(d.sentAt ?? d.date)}</time>
        <time className="mc-time mc-only-phone" dateTime={d.sentAt ?? d.date}>{shortDate(d.sentAt ?? d.date)}</time>
      </div>
      <div className="mc-msg-content">
        {d.client?.secureReply && <SecureReplyNotice reply={d.client.secureReply} />}
        <SecurityBadges security={d.client?.security} headersSigned={d.client?.headersSigned} />
        {d.client?.secureId && <SecureStatusPanel id={d.client.secureId} />}
        {d.remoteImages > 0 && !images && (
          <div className="mc-notice">
            <Icon name="image" />
            <span className="mc-grow" style={{ flex: 1 }}>{t("reader.remoteImages")}</span>
            <Button size="sm" loading={loadingImages} onClick={loadImages}>{t("reader.loadImages")}</Button>
          </div>
        )}
        {d.truncated && <Alert tone="warn">{t("reader.truncated")}</Alert>}
        {d.client?.parseFailed && <Alert tone="warn">{t("reader.parseFailed")}</Alert>}
        {d.client?.simplified && (
          <div className="mc-notice">
            <Icon name="text" />
            <span className="mc-grow" style={{ flex: 1 }}><b>{t(d.client.simplified === "slow" ? "reader.simplifiedSlow" : "reader.simplified")}</b><br />{t("reader.simplifiedText")}</span>
            <Button size="sm" loading={rendering} onClick={showFull}>{t("reader.showFull")}</Button>
          </div>
        )}
        {d.html ? (
          <SandboxedFrame
            className="mc-frame"
            title={t("reader.frame", { subject: stripBidiOverrides(d.subject) || t("reader.frameNoSubject") })}
            doc={frameDocument(html)}
            style={tall ? undefined : { height: "20rem" }}
          />
        ) : (
          <pre className="mc-text" dir="auto">{d.text ? <LinkedText text={d.text} /> : t("reader.noText")}</pre>
        )}
        {source && (
          <div style={{ marginTop: "0.75rem" }}>
            {source === "loading" ? <Spinner /> : <>
              {source.cut && <Alert tone="warn">{t("reader.originalCut")}</Alert>}
              <pre className="mc-source">{source.text}</pre>
            </>}
          </div>
        )}
        {files.length > 0 && (
          <div className="mc-atts" aria-label={t("reader.attachments")}>
            {files.map(a => (
              <a key={a.id} className="mc-att" href={fileUrls.get(a.id) ?? partUrl(d.id, a.id)} download={stripBidi(a.filename ?? "") || true}>
                <Icon name="paperclip" />
                <span>{stripBidi(a.filename || a.contentType)}</span>
                <small>{formatSize(a.size)}</small>
              </a>
            ))}
          </div>
        )}
        <div className="btn-row" style={{ marginTop: "1rem" }}>
          <Button size="sm" icon="reply" onClick={() => onReply("reply", d)}>{t("msg.reply")}</Button>
          <Button size="sm" icon="reply-all" onClick={() => onReply("replyAll", d)}>{t("msg.replyAll")}</Button>
          <Button size="sm" icon="forward" onClick={() => onReply("forward", d)}>{t("msg.forward")}</Button>
          <Button size="sm" variant="plain" icon="text" aria-pressed={!!source} onClick={toggleSource}>{source ? t("reader.hideOriginal") : t("reader.showOriginal")}</Button>
        </div>
      </div>
    </article>
  );
}

/** What the reader says about a message it could not open. */
const failureKey = (why: Exclude<ReadFailure, "locked">) =>
  why === "insecure" ? "reader.insecure" as const : why === "tooLarge" ? "reader.tooLarge" as const : "reader.decryptFailed" as const;

/**
 * A sealed message the browser could not open: locked (offer to unlock), not
 * with these keys (offer the older generations when the account has some the
 * tab has not opened, e.g. after a reset without the recovery key), refused
 * as insecure (no integrity protection) or as too large. "Show original"
 * stays reachable in every state.
 */
function SealedNotice({ id, state, onUnlock }: { id: number; state: ReadFailure; onUnlock: () => void }) {
  const t = useT();
  const { status } = useKeyStatus();
  const inTab = useSyncExternalStore(onKeyringChange, () => getKeyring()?.keys.length ?? 0);
  const older = state === "keys" && !!status && inTab > 0 && inTab < status.generations;
  const [source, setSource] = useState<{ text: string; cut: boolean } | "loading" | null>(null);
  const toggleSource = () => {
    if (source) return setSource(null);
    setSource("loading");
    storedSource(id).then(setSource, () => setSource(null));
  };
  const original = <Button size="sm" variant="plain" icon="text" aria-pressed={!!source} onClick={toggleSource}>{source ? t("reader.hideOriginal") : t("reader.showOriginal")}</Button>;
  return (
    <article className="mc-msg">
      <div className="mc-msg-content">
        {state === "locked"
          ? <EmptyState icon="lock" title={t("reader.locked")} actions={<Button variant="primary" icon="lock" onClick={onUnlock}>{t("reader.unlock")}</Button>}>{t("reader.lockedText")}</EmptyState>
          : <Alert tone="error">{t(failureKey(state))}{older && <> {t("reader.olderHint")}</>}</Alert>}
        <div className="btn-row" style={{ marginTop: "1rem" }}>
          {older && <Button size="sm" variant="primary" icon="lock" onClick={() => void unlockMailbox()}>{t("reader.unlockOlder")}</Button>}
          {original}
        </div>
        {source && (
          <div style={{ marginTop: "0.75rem" }}>
            {source === "loading" ? <Spinner /> : <>
              {source.cut && <Alert tone="warn">{t("reader.originalCut")}</Alert>}
              <pre className="mc-source">{source.text}</pre>
            </>}
          </div>
        )}
      </div>
    </article>
  );
}

/** A blob: URL for blob while it is shown (revoked after). */
function useBlobUrl(blob: Blob | null): string | null {
  const url = useMemo(() => (blob ? URL.createObjectURL(blob) : null), [blob]);
  useEffect(() => () => { if (url) URL.revokeObjectURL(url); }, [url]);
  return url;
}

/** A file name for the .eml download of a message decrypted here. */
function emlName(subject: string): string {
  const base = stripBidi(subject).replace(/[\\/:*?"<>|\x00-\x1f]+/g, " ").replace(/\s+/g, " ").trim().slice(0, 80);
  return (base || "message") + ".eml";
}
