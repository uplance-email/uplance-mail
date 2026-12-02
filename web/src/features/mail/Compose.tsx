import { useCallback, useEffect, useImperativeHandle, useRef, useState, type DragEvent, type KeyboardEvent, type Ref } from "react";
import { api, errorMessage, fetchAs, isApiError, useSession } from "@/api";
import { onSignOut } from "@/api/client";
import { SendFromAccount } from "@/app/AccountMenu";
import { reopenEvents } from "@/api/events";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, Icon } from "@/components/ui";
import { getKeyring, requestUnlock } from "@/crypto/keys";
import { NeedMore } from "@/features/pricing/CustomPlan";
import { trustedQuoteHtml } from "@/crypto/sanitize";
import { dom } from "@/lib/tt";
import { mailApi, partUrl, UPLOAD_FAILED, uploadFile } from "./api";
import { partFromStored, saveSealedDraft, type DraftFile } from "./clientmsg";
import { ComposeSecurity, hasKey, secureFormError, securityOf, type KeyState, type MissingChoice, type SecureForm } from "./ComposeSecurity";
import { sendEncrypted, sendSecure } from "./e2ee";
import { useT, type Key } from "./i18n";
import { useT as useE2eT } from "./i18nE2ee";
import { lookupKey } from "./keylookup";
import { LaterDialog } from "./LaterDialog";
import { RecipientInput } from "./RecipientInput";
import { FormatButtons, safeEditorProps } from "./RichText";
import { defaultFrom, lostAlias, pickIdentity, reachedAlias, revealsAlias, withoutAddress, type FromHints } from "./fromIdentity";
import { sentToast } from "./sentToast";
import { UndoSendToast, type PendingSend } from "./UndoSend";
import { composeText, signatureSlotHtml, swapTextSignature } from "./signature";
import type { Address, AttachmentRef, ComposeBody, Identity, SendResult } from "./types";
import { formatAddress, formatSize, htmlToText, isEmail, textToHtml } from "./util";
import { firstInternational } from "./eai";

/**
 * A file in the message: uploading, uploaded, or a part of an existing
 * message. file: its bytes, kept for drafts the browser seals itself (and
 * uploaded at start when there is no ref yet: files of a decrypted message).
 */
export type AttItem = { key: string; name: string; size: number; ref?: AttachmentRef; progress?: number; error?: string; file?: Blob };

/** What a compose window starts with (new, reply, forward, or an existing draft). */
export type ComposeInit = {
  key: number;
  title: string;
  body: Partial<ComposeBody>;
  attachments: AttItem[];
  focus: "to" | "body";
  /**
   * Reply / forward without a set From: where the message reached the
   * user (composeInit.ts): the delivered-to address, else its headers.
   * pickIdentity (fromIdentity.ts) turns it into the From, so mail on an
   * alias is answered from it.
   */
  fromHints?: FromHints;
  /**
   * The link this message was opened from (mailto:, ?compose=1&to=…): with
   * several accounts signed in, the account to send from can be chosen,
   * which opens the same link in that account (app/AccountMenu.tsx).
   */
  link?: string;
};

export type ComposeOutcome = "sent" | "saved" | "discarded" | "closed";

/**
 * What the mail page may ask an open compose window before another message
 * takes its place (undo send, a draft from the list, a reply): flush saves
 * unsaved text (false: it could not, the window stays); draftId is the
 * draft it is editing (0: none yet).
 */
export type ComposeHandle = {
  flush: () => Promise<boolean>;
  draftId: () => number;
  /** A send is under way (its undo window included): flush answers false. */
  sending: () => boolean;
};

/** Thrown by a save before the From is known (identities still loading): retried quietly. */
const NO_FROM = "No sender address yet";

/**
 * Why the draft is not saved: offline (no connection), error (the server
 * refused or failed), session (signed out; the banner says what to do).
 */
type SaveFail = { kind: "offline" | "error" | "session" | "wait"; attempt: number };

/** The next autosave retry after a failure: 2 s, 4 s, 8 s … up to a minute. */
const retryDelay = (attempt: number) => Math.min(60_000, 2000 * 2 ** Math.max(0, attempt - 1));

let identityCache: Promise<Identity[]> | null = null;
function loadIdentities(): Promise<Identity[]> {
  identityCache ??= mailApi.identities().catch(e => { identityCache = null; throw e; });
  return identityCache;
}

const FIELD_LABEL: Record<string, Key> = {
  to: "compose.to", cc: "compose.cc", bcc: "compose.bcc", subject: "compose.subject", attachments: "compose.attachments", from: "compose.from",
};

/**
 * The compose window: recipients with autocomplete, a small rich-text editor
 * (or plain text), attachments by drag and drop, autosaved drafts, send.
 */
/** onClose gets the send result with outcome "sent" (it may be waiting for undo: outboxId). */
export function Compose({ init, onClose, handle }: { init: ComposeInit; onClose: (outcome: ComposeOutcome, sent?: SendResult) => void; handle?: Ref<ComposeHandle> }) {
  const toast = useToast();
  const confirm = useConfirm();
  const session = useSession();
  const t = useT();
  const te = useE2eT();
  const b = init.body;
  const [identities, setIdentities] = useState<Identity[]>([]);
  const [from, setFrom] = useState(b.from ?? "");
  const [to, setTo] = useState<Address[]>(b.to ?? []);
  const [cc, setCc] = useState<Address[]>(b.cc ?? []);
  const [bcc, setBcc] = useState<Address[]>(b.bcc ?? []);
  const [showCc, setShowCc] = useState((b.cc?.length ?? 0) + (b.bcc?.length ?? 0) > 0);
  const [subject, setSubject] = useState(b.subject ?? "");
  const [plain, setPlain] = useState(false);
  const [text, setText] = useState("");
  const [atts, setAtts] = useState<AttItem[]>(init.attachments);
  const [draftId, setDraftId] = useState(b.draftId ?? 0);
  const [version, setVersion] = useState(0);
  const [savedVersion, setSavedVersion] = useState(0);
  const [savedAt, setSavedAt] = useState<Date | null>(null);
  const [autosaving, setAutosaving] = useState(false);
  const [saveFail, setSaveFail] = useState<SaveFail | null>(null);
  const [retryTick, setRetryTick] = useState(0);
  // The session ended while this window had unsaved text (docs/E2EE.md,
  // "Compose when the session ends"): the switch to the sign-in page is held
  // until the user signed in again, copied the text or chose to leave.
  // other: the account signed in now is not this one (nothing is saved there).
  const [sessionGone, setSessionGone] = useState<null | "gone" | "other">(null);
  const releaseSignOut = useRef<((signedInAgain?: boolean) => void) | null>(null);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The sending limit stopped this message: a line about larger or custom plans under the error.
  const [sendLimit, setSendLimit] = useState(false);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [minimized, setMinimized] = useState(false);
  const [dropping, setDropping] = useState(false);
  // End to end (docs/E2EE.md, stage C): each recipient's key, and how
  // recipients without one get the message.
  const [keyStates, setKeyStates] = useState<Map<string, KeyState>>(new Map());
  const [choice, setChoice] = useState<MissingChoice>(null);
  const [secure, setSecure] = useState<SecureForm>({ password: "", again: "", hint: "", days: 7 });
  const editor = useRef<HTMLDivElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const html = useRef(b.html ?? "");
  const draftRef = useRef(draftId);
  draftRef.current = draftId;
  const saving = useRef<Promise<void>>(Promise.resolve());
  const closed = useRef(false);
  const touch = useCallback(() => setVersion(v => v + 1), []);
  /** The upload's own fallback ("Upload failed", no text from the server) in the user's language. */
  const uploadError = (e: unknown) => (isApiError(e) && e.message === UPLOAD_FAILED ? t("compose.uploadFailed") : errorMessage(e));

  // The editor's initial content (uncontrolled: contenteditable keeps its own
  // DOM), through the strict profile: the editor is part of the app's own
  // document (composeInit quotes that way already; this holds for every start).
  useEffect(() => {
    if (editor.current && !plain) editor.current.innerHTML = dom(trustedQuoteHtml(html.current, { sigSlot: true }));
    if (init.focus === "body" && editor.current) {
      editor.current.focus();
      const r = document.createRange();
      r.setStart(editor.current, 0);
      r.collapse(true);
      getSelection()?.removeAllRanges();
      getSelection()?.addRange(r);
    }
    // only on mount and when switching back from plain text
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [plain]);

  // Identities, and the signature of the chosen one in the .mc-sig slot.
  // Mail on (or sent from) an alias that is no longer active never gets a
  // From on its own (fromIdentity.ts defaultFrom): not the account address,
  // not another alias (that would link the two); the user picks one.
  const autoFrom = useRef("");
  useEffect(() => {
    loadIdentities().then(list => {
      setIdentities(list);
      if (from || !list.length) return;
      const hit = pickIdentity(list, init.fromHints);
      const start = defaultFrom(list, init.fromHints);
      autoFrom.current = start;
      setFrom(start);
      // Reply all to mail on an alias names the alias (even one that is no
      // longer active): not as a recipient.
      const drop = [hit?.email, lostAlias(list, init.fromHints) && init.fromHints?.deliveredTo].filter((e): e is string => !!e);
      for (const e of drop) {
        setTo(l => withoutAddress(l, e).length ? withoutAddress(l, e) : l);
        setCc(l => withoutAddress(l, e));
      }
    }).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const lost = identities.length ? lostAlias(identities, init.fromHints) : undefined;
  // A disabled alias turned on again (the warning links to the alias
  // settings in a new tab): back here, it is an identity once more and the
  // From the reply starts with, unless the user chose another one.
  useEffect(() => {
    if (lost !== "disabled") return;
    const onVisible = () => {
      if (document.visibilityState !== "visible") return;
      identityCache = null;
      loadIdentities().then(list => {
        const hit = reachedAlias(list, init.fromHints);
        if (!hit) return;
        setIdentities(list);
        setFrom(f => (f === autoFrom.current ? hit.email : f));
      }).catch(() => {});
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => document.removeEventListener("visibilitychange", onVisible);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lost]);
  const identity = identities.find(i => i.email === from);
  const sigIdentity = useRef<Identity | undefined>(undefined);
  useEffect(() => {
    if (!identity) return;
    const prev = sigIdentity.current;
    sigIdentity.current = identity;
    if (plain) {
      // Plain text: swap the old identity's text signature for the new one.
      if (prev && prev !== identity) setText(s => swapTextSignature(s, prev, identity));
      return;
    }
    const slot = editor.current?.querySelector(".mc-sig");
    if (slot) slot.innerHTML = dom(signatureSlotHtml(identity));
    // plain is read, not followed: switching modes converts the text itself
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [identity]);

  // Look up every new recipient's key (on the server: the recipient's
  // domain never sees this browser).
  const recipients = [...to, ...cc, ...bcc].filter(a => isEmail(a.email));
  const recipientKey = recipients.map(a => a.email.toLowerCase()).sort().join(",");
  useEffect(() => {
    for (const a of recipients) {
      const k = a.email.toLowerCase();
      if (keyStates.has(k)) continue;
      setKeyStates(m => new Map(m).set(k, "loading"));
      lookupKey(k).then(r => setKeyStates(m => new Map(m).set(k, r)), () => setKeyStates(m => new Map(m).set(k, "error")));
    }
    // recipientKey stands for the recipients
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [recipientKey]);

  // After the user confirmed a key (ComposeSecurity): its state again.
  const relookup = (k: string) => {
    lookupKey(k).then(r => setKeyStates(m => new Map(m).set(k, r)), () => setKeyStates(m => new Map(m).set(k, "error")));
  };

  const removeMissing = () => {
    const keep = (list: Address[]) => list.filter(a => hasKey(keyStates.get(a.email.toLowerCase())));
    setTo(keep);
    setCc(keep);
    setBcc(keep);
    setChoice(null);
    touch();
  };

  /**
   * The files of the message as bytes (drafts sealed here, end-to-end
   * sends). A file that cannot be had stops it: never a message or a
   * draft without a file the window shows.
   */
  const collectFiles = async (): Promise<DraftFile[]> => {
    const files: DraftFile[] = [];
    for (const a of atts) {
      if (a.error) continue;
      const data = a.file ?? (a.ref?.messageId && a.ref.partId ? await fetchPart(a.ref.messageId, a.ref.partId, a.name, a.size) : null);
      if (!data) throw new Error(t("compose.attachmentUnavailable", { name: a.name }));
      files.push({ name: a.name, type: data.type, data });
    }
    return files;
  };

  /**
   * With a keyring in the tab, files stay in the browser until a send needs
   * them on the server (a normal send): an end-to-end message never puts
   * them there. Uploads what is still local and answers every reference.
   */
  const ensureUploaded = async (): Promise<AttachmentRef[]> => {
    const refs: AttachmentRef[] = [];
    for (const a of atts) {
      if (a.error) continue;
      if (a.ref) { refs.push(a.ref); continue; }
      if (!a.file) continue;
      const file = a.file instanceof File ? a.file : new File([a.file], a.name, { type: a.file.type });
      // Tracked like any other upload: closing the window (unmount, a
      // sign-out that drops it) cancels it, and the send stops here.
      const ctl = new AbortController();
      uploads.current.get(a.key)?.abort();
      uploads.current.set(a.key, ctl);
      let up;
      try {
        up = await uploadFile(file, () => {}, ctl.signal);
      } finally {
        if (uploads.current.get(a.key) === ctl) uploads.current.delete(a.key);
      }
      // Finished although it was cancelled: not kept on the server, not sent.
      if (ctl.signal.aborted) {
        void mailApi.deleteUpload(up.id).catch(() => {});
        throw new DOMException("Upload cancelled", "AbortError");
      }
      setAtts(xs => xs.map(x => (x.key === a.key ? { ...x, ref: { uploadId: up.id } } : x)));
      refs.push({ uploadId: up.id });
    }
    return refs;
  };

  const currentHtml = () => (plain ? textToHtml(text) : editor.current?.innerHTML ?? html.current);

  const body = useCallback((): ComposeBody => {
    const h = plain ? "" : editor.current?.innerHTML ?? html.current;
    return {
      from, to, cc, bcc, subject,
      html: h,
      text: plain ? text : composeText(h, identity),
      attachments: atts.filter(a => a.ref && !a.error).map(a => a.ref!),
      inReplyTo: b.inReplyTo ?? "",
      references: b.references ?? [],
      replyToId: b.replyToId ?? 0,
      forwardOfId: b.forwardOfId ?? 0,
      draftId: draftRef.current,
    };
  }, [from, to, cc, bcc, subject, plain, text, atts, b, identity]);

  const hasContent = () => to.length + cc.length + bcc.length > 0 || subject.trim() !== "" || htmlToText(currentHtml()).trim() !== "" || atts.length > 0;

  /**
   * Saves the draft; saves are chained so each one replaces the previous
   * version. With a keyring in the tab (docs/E2EE.md, stage B) the browser
   * builds the message, seals it to the user's own key and stores that.
   */
  const saveDraft = useCallback((v: number) => {
    const run = saving.current.then(async () => {
      const prev = draftRef.current;
      if (getKeyring()) {
        const files = await collectFiles();
        const bd = body();
        bd.from ||= defaultFrom(identities, init.fromHints);
        if (!bd.from) throw new Error(NO_FROM);
        const res = await saveSealedDraft(bd, identity?.name ?? identities.find(i => i.email === bd.from)?.name ?? "", files, prev);
        draftRef.current = res.id;
        setDraftId(res.id);
        setSavedAt(new Date());
        setSavedVersion(sv => Math.max(sv, v));
        return;
      }
      const sent = atts.filter(a => a.ref && !a.error);
      const pb = body();
      // Not yet chosen (identities still loading): never the server's
      // default for a reply that should go out from an alias.
      if (!pb.from && init.fromHints) throw new Error(NO_FROM);
      const res = await mailApi.saveDraft(pb, prev || undefined);
      // Files carried by the previous version now live in the new one, in
      // the same order after the text (MIME parts 2, 3, ...).
      if (prev) {
        setAtts(xs => xs.map(a => {
          const i = sent.findIndex(s => s.key === a.key);
          return i >= 0 && a.ref?.messageId === prev ? { ...a, ref: { messageId: res.id, partId: String(i + 2) } } : a;
        }));
      }
      draftRef.current = res.id;
      setDraftId(res.id);
      setSavedAt(new Date());
      setSavedVersion(sv => Math.max(sv, v));
    });
    saving.current = run.catch(() => {});
    return run;
    // collectFiles reads atts
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [body, atts, identities, identity, init.fromHints]);

  /** Unsaved text worth keeping (read by the sign-out listener at the moment it fires). */
  const unsaved = useRef<() => boolean>(() => false);
  unsaved.current = () => version !== savedVersion && hasContent();
  // Saved by any path (autosave, close, flush): no failure left to show.
  useEffect(() => { if (version === savedVersion) setSaveFail(null); }, [version, savedVersion]);

  // The session ends (expired, signed out in another tab, revoked): with
  // unsaved text the window holds the switch to the sign-in page and keeps
  // the text in memory (never in localStorage or IndexedDB), with a banner.
  // Nothing else stays: the keys, the decrypted mail and the mailbox views
  // go at once (session.holdSignedOut, re-audit L2); only this window's
  // text is left, until the user copied it or signed in again.
  const hadKeys = useRef(false);
  const holdSignedOut = session.holdSignedOut;
  useEffect(() => onSignOut(ev => {
    if (!unsaved.current()) return;
    if (!releaseSignOut.current) hadKeys.current = getKeyring() !== null;
    releaseSignOut.current ??= ev.hold();
    holdSignedOut();
    setSessionGone("gone");
    setMinimized(false);
  }), [holdSignedOut]);
  // Closed or replaced: the app may go on to the sign-in page.
  useEffect(() => () => { releaseSignOut.current?.(); releaseSignOut.current = null; }, []);

  /**
   * After the session ended: is this account signed in again (the user
   * signed in in another tab)? Then the held sign-out is called off and the
   * app carries on with the new session. Another account never gets the draft.
   */
  const resumeSession = async (): Promise<boolean> => {
    let me: { user?: { id: number } };
    try {
      me = await api.get<{ user?: { id: number } }>("/api/me");
    } catch {
      return false; // still signed out (or offline)
    }
    if (!me.user || me.user.id !== session.user?.id) {
      dropForOther();
      return false;
    }
    releaseSignOut.current?.(true);
    releaseSignOut.current = null;
    setSessionGone(null);
    reopenEvents();
    await session.refresh().catch(() => {});
    session.endSignOutHold();
    // The keys went with the held sign-out: the draft is sealed again only
    // once they are back (a cancelled unlock saves it as a locked tab does).
    if (hadKeys.current && !getKeyring()) await requestUnlock().catch(() => false);
    return true;
  };

  /**
   * Another account is signed in now in this browser. The text of this one
   * is dropped, not kept for copying: whoever uses the browser now is not
   * known to be its author (re-audit L2). Asking the old account's password
   * first would mean signing it in again over the other one.
   */
  const dropForOther = () => {
    setSessionGone("other");
    closed.current = true;
    endHold(false);
    toast(t("compose.sessionOtherDropped"));
    releaseSignOut.current?.();
    releaseSignOut.current = null;
    onClose("closed");
  };

  /** One autosave; a failure is kept (one state, shown in the footer) and retried with backoff. */
  const autosave = async (v: number) => {
    if (sessionGone && !(await resumeSession())) {
      setSaveFail(f => ({ kind: "session", attempt: (f?.attempt ?? 0) + 1 }));
      return;
    }
    setAutosaving(true);
    try {
      await saveDraft(v);
      if (sessionGone) toast(t("compose.sessionBack"));
      setSaveFail(null);
    } catch (e) {
      const kind: SaveFail["kind"] = e instanceof Error && e.message === NO_FROM ? "wait"
        : isApiError(e, "unauthorized") ? "session"
        : isApiError(e, "network") || !navigator.onLine ? "offline" : "error";
      setSaveFail(f => ({ kind, attempt: (f?.attempt ?? 0) + 1 }));
    } finally {
      setAutosaving(false);
    }
  };

  // Autosave a few seconds after the last change; a retry (below) at once.
  const lastTick = useRef(retryTick);
  useEffect(() => {
    // No From yet on mail to an alias that is no longer active: saved once the user picks one.
    if (version === 0 || version === savedVersion || sending || closed.current || (!from && lost)) return;
    const retry = lastTick.current !== retryTick;
    lastTick.current = retryTick;
    const timer = setTimeout(() => { void autosave(version); }, retry ? 0 : 2500);
    return () => clearTimeout(timer);
    // autosave reads the current state
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [version, savedVersion, sending, saveDraft, retryTick]);

  // A failed save is tried again: when the browser is back online, when the
  // tab is in front again, and after a growing pause (not while the browser
  // says it is offline: the online event comes first).
  useEffect(() => {
    if (!saveFail) return;
    const kick = () => setRetryTick(n => n + 1);
    const onVisible = () => { if (document.visibilityState === "visible") kick(); };
    window.addEventListener("online", kick);
    document.addEventListener("visibilitychange", onVisible);
    const timer = saveFail.kind === "offline" && !navigator.onLine ? undefined : setTimeout(kick, saveFail.kind === "wait" ? 1000 : retryDelay(saveFail.attempt));
    return () => {
      window.removeEventListener("online", kick);
      document.removeEventListener("visibilitychange", onVisible);
      clearTimeout(timer);
    };
  }, [saveFail]);

  const uploading = atts.some(a => a.progress !== undefined && !a.error);

  // Uploads in flight, by attachment key: removing the file, discarding or
  // closing the window cancels them.
  const uploads = useRef(new Map<string, AbortController>());
  const cancelUpload = (key: string) => {
    uploads.current.get(key)?.abort();
    uploads.current.delete(key);
  };
  useEffect(() => () => {
    for (const ctl of uploads.current.values()) ctl.abort();
    uploads.current.clear();
  }, []);

  const startUpload = (key: string, file: File) => {
    const ctl = new AbortController();
    uploads.current.get(key)?.abort();
    uploads.current.set(key, ctl);
    const done = () => { if (uploads.current.get(key) === ctl) uploads.current.delete(key); };
    uploadFile(file, p => { if (!ctl.signal.aborted) setAtts(xs => xs.map(a => (a.key === key ? { ...a, progress: p } : a))); }, ctl.signal)
      .then(up => {
        done();
        // Finished although it was cancelled (removed, discarded, closed): not kept on the server.
        if (ctl.signal.aborted) { void mailApi.deleteUpload(up.id).catch(() => {}); return; }
        setAtts(xs => xs.map(a => (a.key === key ? { key, name: up.filename, size: up.size, ref: { uploadId: up.id }, file } : a)));
        touch();
      })
      .catch(e => {
        done();
        if (ctl.signal.aborted) return;
        setAtts(xs => xs.map(a => (a.key === key ? { ...a, progress: undefined, error: uploadError(e) } : a)));
      });
  };

  const addFiles = (files: FileList | File[]) => {
    for (const file of Array.from(files)) {
      const key = Math.random().toString(36).slice(2);
      if (getKeyring()) {
        // Kept in the browser; uploaded only if a normal send needs it.
        setAtts(xs => [...xs, { key, name: file.name, size: file.size, file }]);
        touch();
        continue;
      }
      setAtts(xs => [...xs, { key, name: file.name, size: file.size, progress: 0, file }]);
      startUpload(key, file);
    }
  };

  // Files of a message decrypted here (forward, a sealed draft): uploaded
  // now, so sending can refer to them.
  useEffect(() => {
    if (getKeyring()) return; // kept in the browser (see ensureUploaded)
    const local = init.attachments.filter(a => a.file && !a.ref && !a.error);
    if (!local.length) return;
    const keys = new Set(local.map(a => a.key));
    setAtts(xs => xs.map(x => (keys.has(x.key) ? { ...x, progress: 0 } : x)));
    for (const a of local) startUpload(a.key, a.file instanceof File ? a.file : new File([a.file!], a.name, { type: a.file!.type }));
    // once, for the initial files
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const removeAtt = (a: AttItem) => {
    cancelUpload(a.key);
    setAtts(xs => xs.filter(x => x.key !== a.key));
    if (a.ref?.uploadId) void mailApi.deleteUpload(a.ref.uploadId).catch(() => {});
    touch();
  };

  /** The checks before any send; null (with the problem shown) when it cannot go. */
  const precheck = () => {
    setError(null);
    setSendLimit(false);
    setFields({});
    const all = [...to, ...cc, ...bcc];
    if (all.length === 0) { setFields({ to: t("error.no_recipients") }); return null; }
    const bad = all.find(a => !isEmail(a.email));
    if (bad) { setFields({ to: t("compose.badAddress", { email: bad.email }) }); return null; }
    // No SMTPUTF8 on the server's way out yet (eai.ts): say so, not a generic refusal.
    const intl = firstInternational(all);
    if (intl) { setFields({ to: t("compose.intlAddress", { email: intl.email }) }); return null; }
    if (uploading) { setError(t("compose.waitUploads")); return null; }
    if (!from && lost) { setFields({ from: t("compose.noFrom") }); return null; }
    const sec = securityOf(all, keyStates);
    if (sec.loading) { setError(te("e2e.stillLooking")); return null; }
    // Never a silent downgrade: with some keys, the user chose what happens
    // to the others.
    if (sec.missing.length && sec.keyed.length && !choice) { setError(te("e2e.needChoice")); return null; }
    const usePassword = sec.missing.length > 0 && choice === "password";
    if (usePassword) {
      const why = secureFormError(secure);
      if (why) { setError(why === "weak" ? te("e2e.pwWeak") : te("e2e.pwMismatch")); return null; }
    }
    return { sec, usePassword };
  };

  // "Später senden": the plain path waits on the server in plaintext, the
  // end-to-end one is encrypted now; a password message goes right away only.
  const [later, setLater] = useState<null | "plain" | "e2e">(null);
  const openLater = () => {
    const c = precheck();
    if (!c) return;
    if (c.usePassword) { setError(t("schedule.passwordOnly")); return; }
    setLater(c.sec.all ? "e2e" : "plain");
  };

  // Undo send for what the browser sends itself (end to end, password):
  // the server's outbox cannot hold it back (docs/E2EE.md), so the window
  // waits here, before anything is encrypted or posted, with the same
  // "Sending… Undo" as a normal send. Undo keeps the compose window open.
  const [hold, setHold] = useState<PendingSend | null>(null);
  const holdEnd = useRef<((go: boolean) => void) | null>(null);
  const endHold = (go: boolean) => {
    const r = holdEnd.current;
    holdEnd.current = null;
    setHold(null);
    r?.(go);
  };
  const waitUndo = async (): Promise<boolean> => {
    const secs = await api.get<{ undoSendSeconds?: number }>("/api/settings/preferences").then(p => p.undoSendSeconds ?? 0, () => 0);
    if (!secs || closed.current) return true;
    return new Promise<boolean>(res => {
      holdEnd.current = res;
      setHold({ outboxId: 0, seconds: secs, until: Date.now() + secs * 1000 });
    });
  };

  // Unmounted (the mail page was left): never send late, but keep the text
  // in Drafts and say so (sendNow below); the window is gone.
  const left = useRef(false);
  const saveLatest = useRef(saveDraft);
  saveLatest.current = saveDraft;
  useEffect(() => () => {
    if (holdEnd.current) left.current = true;
    endHold(false);
  }, []);

  // While a message waits in this tab (the undo window of a browser-side
  // send, or its encryption and upload), closing or reloading the tab would
  // drop it without a word: the browser asks first.
  useEffect(() => {
    if (!hold && !sending) return;
    const ask = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = ""; // older browsers
    };
    window.addEventListener("beforeunload", ask);
    return () => window.removeEventListener("beforeunload", ask);
  }, [hold, sending]);

  // The recipients the end-to-end part of a mixed send already reached: when
  // the password part fails, sending again sends only what is still missing.
  const sentEncrypted = useRef<{ to: Set<string>; res: SendResult } | null>(null);
  const sendLock = useRef(false);

  /** Sends now, or at (scheduled send). Ignored while a send is running (Ctrl+Enter bypasses the button). */
  const send = async (at?: Date) => {
    if (sending || sendLock.current) return;
    sendLock.current = true;
    try {
      await sendNow(at);
    } finally {
      sendLock.current = false;
    }
  };

  const sendNow = async (at?: Date) => {
    const c = precheck();
    if (!c) return;
    const { sec, usePassword } = c;
    if (at && usePassword) { setError(t("schedule.passwordOnly")); return; }
    setSending(true);
    try {
      if (!at && (sec.all || usePassword) && !(await waitUndo())) {
        setSending(false);
        if (left.current && !closed.current) {
          saveLatest.current(Number.MAX_SAFE_INTEGER).then(() => toast(te("e2e.leftUnsent")), () => toast(te("e2e.leftUnsentLost"), "error"));
        } else if (!closed.current) toast(te("e2e.undone"));
        return;
      }
      await saving.current; // the newest draft id, so the server deletes the right one
      const bd = body();
      // Before the identities arrived: the same choice as the effect above
      // (never the account address for mail that reached an alias).
      if (!bd.from) {
        const list = identities.length ? identities : await loadIdentities();
        bd.from = defaultFrom(list, init.fromHints);
      }
      // Mail on an alias that is no longer active, and no other alias: the
      // user chooses; never the account address on its own.
      if (!bd.from) {
        setFields({ from: t("compose.noFrom") });
        setSending(false);
        return;
      }
      const fromId = identities.find(i => i.email === bd.from);
      const fromName = identity?.name ?? fromId?.name ?? "";
      const secureOpts = { password: secure.password, expiresDays: secure.days, hint: secure.hint };
      if (sec.all || (sec.keyed.length && usePassword)) {
        // End to end for everyone with a key, a password message for the rest.
        const keys = new Map<string, string>();
        for (const a of sec.keyed) {
          const st = keyStates.get(a.email.toLowerCase());
          if (hasKey(st)) keys.set(a.email.toLowerCase(), st.publicKey!);
        }
        const done = sentEncrypted.current;
        // Keyed recipients the encrypted part has not reached yet (all of them, unless this is a retry).
        const isKeyed = (a: Address) => keys.has(a.email.toLowerCase()) && !done?.to.has(a.email.toLowerCase());
        const files = await collectFiles();
        const encTo = { to: bd.to.filter(isKeyed), cc: bd.cc.filter(isKeyed), bcc: bd.bcc.filter(isKeyed) };
        let res: SendResult = done?.res ?? { queueId: 0, sentId: 0 };
        let warning: string | undefined;
        if (encTo.to.length + encTo.cc.length + encTo.bcc.length > 0) {
          res = await sendEncrypted({ ...bd, ...encTo, ...(done ? { draftId: 0 } : {}) }, fromName, files, keys, at, !!fromId?.hidden);
          warning = res.warning;
          const reached = new Set(done?.to);
          for (const a of [...encTo.to, ...encTo.cc, ...encTo.bcc]) reached.add(a.email.toLowerCase());
          sentEncrypted.current = { to: reached, res };
        }
        if (usePassword) {
          const s = await sendSecure({ ...bd, draftId: 0 }, fromName, files, sec.missing, secureOpts, true);
          warning ??= s.warning;
        }
        if (done && draftRef.current) await mailApi.deleteDraft(draftRef.current).catch(() => {});
        sentEncrypted.current = null;
        closed.current = true;
        if (!res.scheduled) toast(warning ?? (usePassword ? te("e2e.sentSecure") : te("e2e.sentEncrypted")));
        for (const a of atts) if (a.ref?.uploadId) void mailApi.deleteUpload(a.ref.uploadId).catch(() => {});
        onClose("sent", res);
        return;
      }
      if (usePassword) {
        // Nobody has a key: everyone gets the password-protected message.
        const s = await sendSecure(bd, fromName, await collectFiles(), sec.missing, secureOpts, true);
        if (draftRef.current) await mailApi.deleteDraft(draftRef.current).catch(() => {});
        for (const a of atts) if (a.ref?.uploadId) void mailApi.deleteUpload(a.ref.uploadId).catch(() => {});
        closed.current = true;
        toast(s.warning ?? te("e2e.sentSecure"));
        onClose("sent", { queueId: 0, sentId: 0 });
        return;
      }
      // A normal send through the server (nobody has a key, or the user chose it).
      // After a half-done mixed send, never again to whom the encrypted part reached.
      const reached = sentEncrypted.current?.to;
      const notYet = (a: Address) => !reached?.has(a.email.toLowerCase());
      const rest = { to: bd.to.filter(notYet), cc: bd.cc.filter(notYet), bcc: bd.bcc.filter(notYet) };
      if (reached && rest.to.length + rest.cc.length + rest.bcc.length === 0) {
        closed.current = true;
        toast(te("e2e.sentEncrypted"));
        onClose("sent", sentEncrypted.current!.res);
        return;
      }
      const res = await mailApi.send({ ...bd, ...rest, ...(reached ? { draftId: 0 } : {}), attachments: await ensureUploaded(), ...(at ? { sendAt: at.toISOString() } : {}) });
      if (reached && draftRef.current) await mailApi.deleteDraft(draftRef.current).catch(() => {});
      sentEncrypted.current = null;
      closed.current = true;
      if (!res.outboxId) toast(sentToast(t, res)); // else the mail page shows "Sending… Undo"
      onClose("sent", res);
    } catch (e) {
      if (isApiError(e) && e.fields && Object.keys(e.fields).length) setFields(e.fields);
      const cancelled = e instanceof DOMException && e.name === "AbortError";
      if (cancelled && closed.current) { setSending(false); return; } // the window went: nothing to show
      // A mixed send that got halfway: the encrypted part is out; sending again sends only the rest.
      if (sentEncrypted.current) setError(te("e2e.partialSent", { error: cancelled ? t("compose.sendAttachmentGone") : errorMessage(e) }));
      else if (cancelled) setError(t("compose.sendAttachmentGone"));
      else setError(errorMessage(e)); // send_limit: the message says when to try again (common.ts)
      setSendLimit(isApiError(e, "send_limit"));
      setSending(false);
    }
  };

  /** Saves unsaved text now; after the session ended, only once this account is signed in again. */
  const saveNow = async () => {
    if (sessionGone && !(await resumeSession())) throw new Error(t("compose.notSavedSession"));
    await saveDraft(version);
    setSaveFail(null);
  };

  /**
   * Leaves without saving while signed out (asked first): the window closes,
   * and with it goes the held sign-out, so the app shows the sign-in page.
   */
  const leave = async () => {
    const ok = await confirm({ title: t("compose.sessionLeaveTitle"), body: t("compose.sessionLeaveBody"), ok: t("compose.sessionLeave"), danger: true });
    if (!ok) return;
    closed.current = true;
    endHold(false);
    onClose("closed");
  };

  /**
   * A send is under way: in its undo window, or being encrypted or posted.
   * The window does not close (Escape, the close button, discard): only
   * "Undo" in the toast calls off a pending send.
   */
  const busySending = sending;

  const close = async () => {
    if (busySending) return;
    closed.current = true;
    endHold(false); // nothing pending here (busySending above); kept for safety
    if (version !== savedVersion && hasContent()) {
      try {
        await saveNow();
        toast(t("compose.draftSaved"));
        onClose("saved");
      } catch (e) {
        closed.current = false;
        if (sessionGone || isApiError(e, "unauthorized")) { void leave(); return; }
        setError(t("compose.saveFailed", { error: errorMessage(e) }));
      }
      return;
    }
    onClose(draftRef.current ? "saved" : "closed");
  };

  // Before the mail page puts another message in this window (undo send, a
  // draft from the list, a reply): unsaved text is saved first, or the
  // window stays as it is.
  useImperativeHandle(handle, () => ({
    draftId: () => draftRef.current,
    sending: () => sending,
    flush: async () => {
      // In the undo window or being encrypted or posted: the send goes on
      // and the window stays (only "Undo" calls it off).
      if (sending) return false;
      if (version !== savedVersion && hasContent()) {
        try {
          await saveNow();
          toast(t("compose.draftSaved"));
        } catch (e) {
          if (!sessionGone) setError(t("compose.saveFailed", { error: errorMessage(e) }));
          return false;
        }
      }
      closed.current = true;
      return true;
    },
  }));

  const discard = async () => {
    if (busySending) return;
    closed.current = true;
    endHold(false);
    for (const key of [...uploads.current.keys()]) cancelUpload(key);
    await saving.current;
    if (draftRef.current) await mailApi.deleteDraft(draftRef.current).catch(() => {});
    for (const a of atts) if (a.ref?.uploadId) void mailApi.deleteUpload(a.ref.uploadId).catch(() => {});
    toast(t("compose.draftDiscarded"));
    onClose("discarded");
  };

  const togglePlain = () => {
    if (!plain) {
      html.current = editor.current?.innerHTML ?? "";
      setText(composeText(html.current, identity));
      setPlain(true);
    } else {
      html.current = textToHtml(text);
      setPlain(false);
    }
    touch();
  };

  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      void send();
    } else if (e.key === "Escape") {
      e.stopPropagation();
      if (!busySending) void close();
    }
  };
  const onDrag = (e: DragEvent, over: boolean) => {
    if (!Array.from(e.dataTransfer.types).includes("Files")) return;
    e.preventDefault();
    setDropping(over);
  };

  /** The message as text, for the clipboard when the session ended (not once another account signed in). */
  const copyText = async () => {
    try {
      const me = await api.get<{ user?: { id: number } }>("/api/me");
      if (me.user && me.user.id !== session.user?.id) {
        dropForOther();
        return;
      }
    } catch {
      // signed out (or offline): the text is this account's to copy
    }
    const list = (l: Address[]) => l.map(formatAddress).join(", ");
    const head = [
      to.length ? `${t("compose.to")}: ${list(to)}` : "",
      cc.length ? `${t("compose.cc")}: ${list(cc)}` : "",
      bcc.length ? `${t("compose.bcc")}: ${list(bcc)}` : "",
      subject ? `${t("compose.subject")}: ${subject}` : "",
    ].filter(Boolean).join("\n");
    const bodyText = plain ? text : htmlToText(editor.current?.innerHTML ?? html.current);
    try {
      await navigator.clipboard.writeText((head ? head + "\n\n" : "") + bodyText);
      toast(t("compose.sessionCopied"));
    } catch {
      toast.error(t("compose.sessionCopyFailed"));
    }
  };

  // From a hide-my-email alias: what the identity adds to every message
  // (a name, a Reply-To, a signature) can link the alias to the account.
  const aliasLinks = identity?.hidden
    ? [
        identity.name.trim() && te("e2e.aliasName"),
        identity.replyTo.trim() && te("e2e.aliasReplyTo"),
        (identity.signatureText.trim() || htmlToText(identity.signatureHtml).trim()) && te("e2e.aliasSignature"),
      ].filter(Boolean) as string[]
    : [];

  // One honest state in the footer.
  const status = sessionGone ? t("compose.notSavedSession")
    : autosaving ? t("compose.saving")
    : saveFail?.kind === "offline" ? t("compose.offline")
    : saveFail?.kind === "error" || saveFail?.kind === "session" ? t("compose.notSaved")
    : savedAt ? t("compose.saved", { time: t.date(savedAt, "time") }) : "";

  const fromOptions = identities.length ? identities : from ? [{ id: 0, email: from, name: "", replyTo: "", isDefault: true, signatureHtml: "", signatureText: "" }] : [];
  const fieldErrors = Object.entries(fields);
  const title = subject.trim() || init.title;

  return (
    <section className={"mc-compose" + (minimized ? " is-min" : "") + (choice === "password" ? " has-e2e-form" : "")} role="dialog" aria-label={title} onKeyDown={onKey}>
      <div className="mc-compose-head">
        <h2>{title}</h2>
        <Button size="sm" square variant="plain" icon={minimized ? "chevron-left" : "chevron-down"} aria-label={minimized ? t("compose.restore") : t("compose.minimize")} className="mc-hide-phone"
          onClick={() => setMinimized(m => !m)} />
        <Button size="sm" square variant="plain" icon="x" aria-label={t("compose.closeLabel")} tooltip={t("compose.closeTip")} tooltipSide="bottom" disabled={busySending} onClick={() => void close()} />
      </div>
      {sessionGone && (
        <div className="mc-e2e is-mixed mc-session" role="alert">
          <div className="mc-e2e-row">
            <Icon name="alert" />
            <span><b>{t("compose.sessionTitle")}</b><small>{sessionGone === "other" ? t("compose.sessionOther") : t("compose.sessionText")}</small></span>
          </div>
          <div className="mc-e2e-choices">
            <button type="button" onClick={() => void copyText()}><Icon name="copy" />{t("compose.sessionCopy")}</button>
            <button type="button" onClick={() => window.open("/login", "_blank", "noopener")}><Icon name="key" />{t("compose.sessionLogin")}</button>
            <button type="button" onClick={() => void leave()}><Icon name="x" />{t("compose.sessionLeave")}</button>
          </div>
        </div>
      )}
      {/* Hidden, not unmounted, while minimized: the editor keeps its content. */}
      <div style={{ display: minimized ? "none" : "contents" }}>
          <div className="mc-compose-fields">
            {init.link && <SendFromAccount href={init.link} />}
            {(fromOptions.length > 1 || (!from && lost)) && (
              <div className={"mc-cline" + (fields.from || (!from && lost) ? " is-invalid" : "")}>
                <label htmlFor="mc-from">{t("compose.from")}</label>
                <select id="mc-from" className="mc-plain mc-grow" value={from}
                  onChange={e => { setFrom(e.target.value); setFields(({ from: _, ...rest }) => rest); touch(); }}
                  aria-invalid={(!from && !!lost) || undefined}>
                  {!from && <option value="" disabled>{t("compose.chooseFrom")}</option>}
                  {fromOptions.map(i => <option key={i.email} value={i.email}>{i.name ? formatAddress({ name: i.name, email: i.email }) : i.email}</option>)}
                </select>
              </div>
            )}
            <div className={"mc-cline" + (fields.to ? " is-invalid" : "")}>
              <label htmlFor="mc-to">{t("compose.to")}</label>
              <div className="mc-grow"><RecipientInput id="mc-to" label={t("compose.to")} value={to} onChange={v => { setTo(v); touch(); }} autoFocus={init.focus === "to"} /></div>
              {!showCc && <span className="mc-cc-toggle"><button type="button" onClick={() => setShowCc(true)}>Cc Bcc</button></span>}
            </div>
            {showCc && (
              <>
                <div className={"mc-cline" + (fields.cc ? " is-invalid" : "")}>
                  <label htmlFor="mc-cc">{t("compose.cc")}</label>
                  <div className="mc-grow"><RecipientInput id="mc-cc" label={t("compose.cc")} value={cc} onChange={v => { setCc(v); touch(); }} /></div>
                </div>
                <div className={"mc-cline" + (fields.bcc ? " is-invalid" : "")}>
                  <label htmlFor="mc-bcc">{t("compose.bcc")}</label>
                  <div className="mc-grow"><RecipientInput id="mc-bcc" label={t("compose.bcc")} value={bcc} onChange={v => { setBcc(v); touch(); }} /></div>
                </div>
              </>
            )}
            <div className={"mc-cline" + (fields.subject ? " is-invalid" : "")}>
              <label htmlFor="mc-subject">{t("compose.subject")}</label>
              <input id="mc-subject" className="mc-plain mc-grow" value={subject} maxLength={500} onChange={e => { setSubject(e.target.value); touch(); }} />
            </div>
          </div>
          {aliasLinks.length > 0 && (
            <div className="mc-e2e is-mixed mc-aliasnote" role="note">
              <div className="mc-e2e-row">
                <Icon name="alert" />
                <span><b>{te("e2e.aliasLinks")}</b><small>{te("e2e.aliasLinksText", { fields: te.list(aliasLinks) })}</small></span>
              </div>
            </div>
          )}
          <ComposeSecurity recipients={recipients} states={keyStates} alias={!!identity?.hidden} revealsAlias={revealsAlias(identities, init.fromHints, from)} lostAlias={lost} noFrom={!from} choice={choice} onChoice={setChoice} onRemoveMissing={removeMissing} form={secure} onForm={setSecure} onKeyConfirmed={relookup} />
          <div className="mc-tools" role="toolbar" aria-label={t("compose.formatting")}>
            {!plain && (
              <>
                <FormatButtons editor={editor} onChange={touch} />
                <span className="mc-sep" />
              </>
            )}
            <Button size="sm" variant="plain" onClick={togglePlain} aria-pressed={plain}>{plain ? t("compose.richText") : t("compose.plainText")}</Button>
          </div>
          <div
            className={"mc-editor-wrap" + (dropping ? " is-drop" : "")}
            onDragOver={e => onDrag(e, true)}
            onDragEnter={e => onDrag(e, true)}
            onDragLeave={e => { if (e.currentTarget === e.target) setDropping(false); }}
            onDrop={e => { if (!e.dataTransfer.files.length) return; e.preventDefault(); setDropping(false); addFiles(e.dataTransfer.files); }}
          >
            {plain ? (
              <textarea className="mc-editor" aria-label={t("compose.message")} value={text} onChange={e => { setText(e.target.value); touch(); }} autoFocus={init.focus === "body"} />
            ) : (
              <div
                ref={editor}
                className="mc-editor"
                contentEditable
                suppressContentEditableWarning
                role="textbox"
                aria-multiline="true"
                aria-label={t("compose.message")}
                data-placeholder={t("compose.placeholder")}
                onInput={touch}
                {...safeEditorProps}
              />
            )}
          </div>
          {atts.length > 0 && (
            <div className="mc-compose-atts" aria-label={t("compose.attachments")}>
              {atts.map(a => (
                <span key={a.key} className={"mc-att mc-upload" + (a.error ? " is-bad" : "")} title={a.error ?? a.name} style={a.error ? { borderColor: "var(--danger-line)" } : undefined}>
                  <Icon name={a.error ? "alert" : "paperclip"} />
                  <span>{a.name}</span>
                  <small>{a.error ? t("compose.failed") : a.progress !== undefined ? `${Math.round(a.progress * 100)}%` : formatSize(a.size)}</small>
                  <button type="button" className="mc-star" aria-label={t("compose.remove", { name: a.name })} disabled={sending} onClick={() => removeAtt(a)}><Icon name="x" /></button>
                  {a.progress !== undefined && !a.error && <i style={{ width: `${Math.round(a.progress * 100)}%` }} />}
                </span>
              ))}
            </div>
          )}
          <div className="mc-compose-foot">
            {(error || fieldErrors.length > 0) && (
              <Alert tone="error">
                {error}
                {sendLimit && <NeedMore />}
                {fieldErrors.map(([k, v]) => <span key={k} style={{ display: "block" }}>{FIELD_LABEL[k] ? t(FIELD_LABEL[k]) : k}: {v}</span>)}
              </Alert>
            )}
            <Button variant="primary" icon="send" loading={sending} disabled={uploading} onClick={() => void send()}>{t("compose.send")}</Button>
            <Button square variant="plain" icon="clock" aria-label={t("schedule.button")} tooltip={t("schedule.button")} disabled={sending || uploading} onClick={openLater} />
            <Button square variant="plain" icon="paperclip" aria-label={t("compose.attach")} tooltip={t("compose.attach")} onClick={() => fileInput.current?.click()} />
            <input ref={fileInput} type="file" multiple hidden onChange={e => { if (e.target.files) addFiles(e.target.files); e.target.value = ""; }} />
            <span className="mc-grow" style={{ flex: 1 }} />
            {status && <span className={"mc-saved" + (sessionGone || (saveFail && saveFail.kind !== "wait" && !autosaving) ? " is-bad" : "")} aria-live="polite">{status}</span>}
            <Button square variant="plain" icon="trash" aria-label={t("compose.discardLabel")} tooltip={t("compose.discard")} disabled={busySending} onClick={() => void discard()} />
          </div>
      </div>
      {hold && <UndoSendToast pending={hold} onUndo={() => endHold(false)} onDone={() => endHold(true)} />}
      <LaterDialog
        open={later !== null}
        kind="send"
        title={t("schedule.title")}
        action={t("schedule.action")}
        note={later === "e2e" ? t("schedule.e2eNote") : t("schedule.plainNote")}
        onClose={() => setLater(null)}
        onPick={async at => { setLater(null); await send(at); }}
      />
    </section>
  );
}

/**
 * A part of a stored (unsealed) message, for a draft sealed here or an
 * end-to-end send. The server answers 423 when the message was sealed
 * since it was shown (or this session holds no key for it): then the tab
 * opens the stored message itself and takes the file from there.
 */
async function fetchPart(messageId: number, partId: string, name: string, size: number): Promise<Blob | null> {
  try {
    const res = await fetchAs(partUrl(messageId, partId));
    if (res.ok) return await res.blob();
    if (res.status !== 423) return null;
    return await partFromStored(messageId, name, size);
  } catch {
    return null;
  }
}
