import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { useLocation, useNavigate, useParams, useSearchParams } from "react-router";
import { ApiError, errorMessage, isApiError, onMailboxUnlocked, useServerEvents, useSession, useUser } from "@/api";
import { AppPage, MenuButton, type MailNav } from "@/app/AppPage";
import { seasonArt, useSeason } from "@/components/effects";
import { useConfirm, useToast } from "@/components/providers";
import { Button, EmptyState } from "@/components/ui";
import { getKeyring } from "@/crypto/keys";
import { isLocked } from "@/crypto/pgp";
import { searchBodies, type BodyProgress } from "@/crypto/search";
import { applyServerEffects } from "@/features/settings/EffectsSection";
import { mailApi } from "./api";
import { sentToast } from "./sentToast";

/** Send failures (webmail.sendFailed codes) the shared error texts word in the user's language. */
const WORDED_SEND_FAILURES = new Set([
  "send_limit", "quota_exceeded", "sender_not_allowed", "no_recipients", "sending_unavailable",
  "recipient_unsubscribed", "recipient_undeliverable", "recipient_suppressed",
]);
import { loadPlain, plainText, trainSealed } from "./clientmsg";
import { Compose, type ComposeHandle, type ComposeInit, type ComposeOutcome } from "./Compose";
import { draftCompose, newCompose, replyCompose } from "./composeInit";
import { useT } from "./i18n";
import { parseSearch, scheduledChanged, useDebounced, useMailboxes, useMessageList, type ListSource } from "./hooks";
import { LaterDialog, useWhen } from "./LaterDialog";
import { MessageList, NoMail, type BulkAction } from "./MessageList";
import { composeHref, parsePrefill } from "./prefill";
import { ScheduledList } from "./ScheduledList";
import { Reader, type ReaderAction, type ReplyMode } from "./Reader";
import { FolderDialog } from "./FolderDialog";
import { InviteBanner } from "./InviteBanner";
import { bodySearchCandidates, markIndexDirty, useHasKeyring, withMeta } from "./sealed";
import type { ListItem, Mailbox, Message, MessageDetail, MoveResult, OutboxEvent, SendResult } from "./types";
import { UndoSendToast, type PendingSend } from "./UndoSend";
import { findMailbox, isRole, mailboxKey, mailboxLabel, roleLabel } from "./util";
import "./mail-client.css";

const SEND_EVENTS = ["webmail.sent", "webmail.sendFailed"];

/** web.conversationView, as last read from the server (default on). */
let conversationViewCache = true;

const MAIL_EVENTS = ["message.added", "message.updated", "message.expunged", "mailbox.created", "mailbox.renamed", "mailbox.deleted"];

/**
 * The mail client at /mail/<mailbox>[/<message id>] and /mail/search[/<id>]?q=…:
 * folders, the message list and the reading pane side by side; one pane at a
 * time on a phone.
 */
export function MailPage() {
  const splat = useParams()["*"] ?? "";
  // The session ended while compose held the sign-out (re-audit L2): only
  // the compose window stays; the mailbox views are unmounted and the
  // address bar no longer names the open message.
  const { signOutHeld } = useSession();
  useEffect(() => {
    if (!signOutHeld) return;
    const prev = window.location.pathname + window.location.search + window.location.hash;
    window.history.replaceState(window.history.state, "", "/mail");
    return () => {
      if (window.location.pathname === "/mail") window.history.replaceState(window.history.state, "", prev);
    };
  }, [signOutHeld]);
  const [seg0, seg1] = splat.split("/");
  const box = seg0 || "inbox";
  const isSearch = box === "search";
  const isScheduled = box === "scheduled";
  const openId = seg1 && /^\d+$/.test(seg1) ? Number(seg1) : null;
  // A folder the server cannot know (not an id, a role or Snoozed): "No such
  // folder" at once, without asking the server for its messages.
  const badBox = !isSearch && !isScheduled && !/^\d+$/.test(box) && !isRole(box) && box !== "snoozed";
  const [sp] = useSearchParams();
  const q = sp.get("q") ?? "";
  const location = useLocation();
  const navigate = useNavigate();
  const season = useSeason();
  const user = useUser();
  const toast = useToast();
  const confirm = useConfirm();
  const t = useT();
  const when = useWhen();

  const mbs = useMailboxes();
  const mailboxes = useMemo(() => mbs.list ?? [], [mbs.list]);
  const current = isSearch ? undefined : findMailbox(mailboxes, box);
  const role: string = isSearch ? "search" : current ? current.role ?? current.specialUse : (isRole(box) ? box : "");

  // Conversation view (Settings → Appearance): one row per thread, except in Drafts.
  const [conversations, setConversations] = useState(conversationViewCache);
  useEffect(() => {
    const ctl = new AbortController();
    mailApi.viewPrefs(ctl.signal).then(p => {
      conversationViewCache = p.conversationView;
      setConversations(p.conversationView);
      applyServerEffects(p.effects); // the account's seasonal look wins over this device's cache
    }).catch(() => {});
    return () => ctl.abort();
  }, []);
  const threaded = conversations && !isSearch && box !== "drafts" && current?.specialUse !== "drafts";

  const src = useMemo<ListSource>(
    () => (isSearch ? { kind: "search", params: parseSearch(q) } : isScheduled || badBox ? { kind: "none" } : { kind: "mailbox", mailbox: box, threads: threaded }),
    [isSearch, isScheduled, badBox, q, box, threaded],
  );
  const listKey = isSearch ? `s:${q}` : `m:${box}:${threaded ? "t" : "m"}`;
  const list = useMessageList(src, listKey);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  useEffect(() => setSelected(new Set()), [listKey]);

  const [compose, setCompose] = useState<ComposeInit | null>(null);
  const composeRef = useRef<ComposeHandle>(null);
  /** Before another message takes the compose window: the open one saves first, or stays (false). */
  const leaveCompose = async () => {
    if (!composeRef.current || (await composeRef.current.flush())) return true;
    toast.error(t(composeRef.current.sending() ? "compose.replaceSending" : "compose.replaceFailed"));
    return false;
  };
  const [folderDialog, setFolderDialog] = useState<{ mailbox?: Mailbox } | null>(null);
  const openDetail = useRef<MessageDetail | null>(null);
  const searchInput = useRef<HTMLInputElement>(null);
  const [searchText, setSearchText] = useState(q);
  useEffect(() => setSearchText(q), [q]);

  const base = isSearch ? "/mail/search" : `/mail/${box}`;
  const go = useCallback((id: number | null) => {
    navigate((id ? `${base}/${id}` : base) + (isSearch ? location.search : ""));
  }, [navigate, base, isSearch, location.search]);

  // Live updates: new mail, flags and moves from anywhere (other tabs, IMAP, delivery).
  const refreshAll = useDebounced(() => { void mbs.reload(); void list.refresh(); }, 350);
  useServerEvents(() => { markIndexDirty(); refreshAll(); }, MAIL_EVENTS);
  // Subjects and previews of sealed mail can be shown once the session is unlocked.
  useEffect(() => onMailboxUnlocked(() => refreshAll()), [refreshAll]);

  // ── actions ───────────────────────────────────────────────────────────────

  /** Rows to message ids: a conversation stands for all its messages here. */
  const expand = useCallback((ids: number[]): number[] => {
    const byId = new Map((list.items ?? []).map(m => [m.id, m] as const));
    return [...new Set(ids.flatMap(id => byId.get(id)?.messageIds ?? [id]))];
  }, [list.items]);

  const nextAfter = useCallback((gone: number[]): number | null => {
    const items = list.items ?? [];
    const idx = items.findIndex(m => m.id === openId);
    if (idx < 0) return null;
    for (let i = idx + 1; i < items.length; i++) if (!gone.includes(items[i].id)) return items[i].id;
    for (let i = idx - 1; i >= 0; i--) if (!gone.includes(items[i].id)) return items[i].id;
    return null;
  }, [list.items, openId]);

  const afterMove = (ids: number[], r: MoveResult, msg: string) => {
    const gone = [...r.moved.map(x => x.id), ...r.deleted];
    if (!gone.length) {
      // Nothing was moved: another client (IMAP, another tab) got there first.
      setSelected(new Set());
      toast(t("toast.alreadyMoved"));
      void mbs.reload();
      void list.refresh();
      return;
    }
    if (openId !== null && gone.includes(openId)) go(nextAfter(gone));
    list.drop(gone.length ? gone : ids);
    setSelected(new Set());
    toast(msg);
    void mbs.reload();
    if (isSearch) void list.refresh(); // ids changed; results may still contain the moved mail
  };

  const flags = async (ids: number[], change: { seen?: boolean; flagged?: boolean }) => {
    list.patch(ids, change.seen ? { ...change, unread: 0 } : change);
    try {
      await mailApi.setFlags(ids, change);
      void mbs.reload();
    } catch (e) {
      toast.error(errorMessage(e));
      void list.refresh();
    }
  };

  /**
   * Spam / not spam on sealed mail (docs/E2EE.md, stage B): the filter gets
   * decrypted copies from here, since the server cannot read them. Rows of
   * unsealed mail are trained by the server itself.
   */
  const trainBrowser = async (ids: number[], spam: boolean) => {
    if (!getKeyring()) return;
    const sealed = new Set<number>();
    for (const m of list.items ?? []) if (m.sealed) for (const id of m.messageIds ?? [m.id]) sealed.add(id);
    const known = new Map<number, Uint8Array>();
    const d = openDetail.current;
    if (d?.client && d.sealed) {
      known.set(d.id, d.client.raw);
      sealed.add(d.id);
    }
    const want = ids.filter(id => sealed.has(id));
    if (want.length) await trainSealed(want, spam, known);
  };

  // ── snooze ("Später erinnern") ─────────────────────────────────────────────

  const [snoozeFor, setSnoozeFor] = useState<number[] | null>(null);
  const snooze = async (at: Date) => {
    const ids = snoozeFor ?? [];
    const r = await mailApi.snooze(ids, at); // a failure stays in the dialog
    setSnoozeFor(null);
    afterMove(ids, r, t("snooze.toast", { count: ids.length, when: when(r.until) }));
    if (role === "snoozed") void list.refresh(); // a new time: the rows stay
  };
  const unsnooze = async (ids: number[]) => {
    afterMove(ids, await mailApi.unsnooze(ids), t("snooze.cancelled"));
  };

  const bulk = async (action: BulkAction, rows: number[]) => {
    const ids = expand(rows);
    if (!ids.length) return;
    if (action === "snooze") { setSnoozeFor(ids); return; }
    if (action === "spam" || action === "notspam") await trainBrowser(ids, action === "spam");
    try {
      switch (action) {
        case "read": return await flags(ids, { seen: true });
        case "unread": return await flags(ids, { seen: false });
        case "star": return await flags(ids, { flagged: true });
        case "unstar": return await flags(ids, { flagged: false });
        case "archive": return afterMove(ids, await mailApi.archive(ids), t("toast.archived", { count: ids.length }));
        case "spam": return afterMove(ids, await mailApi.spam(ids), t("toast.spam"));
        case "notspam": return afterMove(ids, await mailApi.notSpam(ids), t("toast.notSpam"));
        case "unsnooze": return await unsnooze(ids);
        case "delete": {
          if (role === "trash" || role === "junk") {
            const ok = await confirm({ title: t("confirm.deleteForever", { count: ids.length }), body: t("confirm.noUndo"), ok: t("action.delete") });
            if (!ok) return;
          }
          const r = await mailApi.remove(ids);
          return afterMove(ids, r, r.deleted.length ? t("toast.deletedForever") : t("toast.movedToTrash"));
        }
      }
    } catch (e) {
      toast.error(errorMessage(e));
    }
  };

  const move = async (rows: number[], mailbox: string) => {
    const ids = expand(rows);
    try {
      const r = await mailApi.move(ids, mailbox);
      const dst = mailboxes.find(m => m.id === r.mailboxId);
      afterMove(ids, r, dst ? t("toast.movedTo", { folder: mailboxLabel(dst) }) : t("toast.movedToFolder"));
    } catch (e) {
      toast.error(errorMessage(e));
    }
  };

  const readerAction = (a: ReaderAction, m: Message) => {
    if (a === "unread") {
      void flags([m.id], { seen: false });
      go(null);
      return;
    }
    void bulk(a, [m.id]);
  };

  const openDraft = async (id: number) => {
    if (composeRef.current?.draftId() === id) return; // already open
    try {
      const d = await mailApi.message(id, false);
      // A sealed draft opens decrypted here (stage B).
      const next = draftCompose(d.sealed ? await loadPlain(d) : d);
      if (await leaveCompose()) setCompose(next);
    } catch (e) {
      toast.error(isLocked(e) ? t("reader.locked") : errorMessage(e));
    }
  };

  const open = (m: ListItem) => {
    if (m.draft) void openDraft(m.id);
    else go(m.id);
  };

  const myAddresses = useMemo(() => [user.email], [user.email]);
  const reply = useCallback((mode: ReplyMode, d: MessageDetail) => {
    const next = replyCompose(mode, d, myAddresses);
    void leaveCompose().then(ok => { if (ok) setCompose(next); });
    // leaveCompose reads the compose window through its ref
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [myAddresses]);

  const startCompose = useCallback(() => setCompose(c => c ?? newCompose()), []);

  // The sidebar on other pages links here with ?compose=1 or ?folder=new;
  // ?compose=1 may carry to, cc and subject (prefill.ts checks them).
  useEffect(() => {
    const wantsCompose = sp.has("compose");
    const wantsFolder = sp.get("folder") === "new";
    if (!wantsCompose && !wantsFolder) return;
    if (wantsCompose) {
      const p = parsePrefill(sp);
      const link = composeHref({ to: p.to.map(a => a.email).join(","), cc: p.cc.map(a => a.email).join(","), subject: p.subject });
      if (p.to.length || p.cc.length || p.subject) setCompose(c => c ?? newCompose(p.to, { cc: p.cc, subject: p.subject, link }));
      else startCompose();
    }
    if (wantsFolder) setFolderDialog({});
    navigate(location.pathname, { replace: true });
  }, [sp, startCompose, navigate, location.pathname]);

  // ── undo send ─────────────────────────────────────────────────────────────

  const [pending, setPending] = useState<PendingSend | null>(null);
  const undoSend = async (p: PendingSend) => {
    setPending(null);
    try {
      const draft = await mailApi.cancelSend(p.outboxId);
      toast(t("toast.sendUndone"));
      void mbs.reload();
      if (draft) void openDraft(draft.id);
    } catch (e) {
      toast.error(isApiError(e, "already_sent") ? t("error.already_sent") : errorMessage(e));
    }
  };
  useServerEvents(ev => {
    const d = ev.data as OutboxEvent | undefined;
    if (!d) return;
    setPending(p => (p?.outboxId === d.outboxId ? null : p));
    if (ev.type === "webmail.sendFailed") {
      // A known code in the user's language (plus "back in Drafts"); else the server's text.
      const known = d.code && WORDED_SEND_FAILURES.has(d.code) ? errorMessage(new ApiError(0, d.code, "")) : "";
      toast(known ? known + (d.draftId ? " " + t("toast.backInDrafts") : "") : (d.error ?? t("toast.sendFailed")), "error");
    } else toast(sentToast(t, d));
    refreshAll();
  }, SEND_EVENTS);

  const closeCompose = (outcome: ComposeOutcome, sent?: SendResult) => {
    setCompose(null);
    if (sent?.scheduled) {
      toast(t("schedule.toast", { when: when(sent.sendAt ?? new Date()) }));
      scheduledChanged();
    } else if (sent?.outboxId) setPending({ outboxId: sent.outboxId, seconds: sent.undoSeconds ?? 10, until: Date.now() + (sent.undoSeconds ?? 10) * 1000 });
    if (outcome !== "closed") {
      void mbs.reload();
      if (role === "drafts" || role === "sent" || isSearch) void list.refresh();
    }
  };

  const search = (e: FormEvent) => {
    e.preventDefault();
    const text = searchText.trim();
    if (!text) {
      if (isSearch) navigate("/mail/inbox");
      return;
    }
    navigate(`/mail/search?q=${encodeURIComponent(text)}`);
  };

  // ── search in sealed mail ─────────────────────────────────────────────────

  const hasKeyring = useHasKeyring();
  const freeText = isSearch ? parseSearch(q).q?.trim() ?? "" : "";
  const [bodyRun, setBodyRun] = useState<{ p: BodyProgress; running: boolean } | null>(null);
  const bodyCtl = useRef<AbortController | null>(null);
  useEffect(() => {
    bodyCtl.current?.abort();
    setBodyRun(null);
  }, [listKey]);
  useEffect(() => () => bodyCtl.current?.abort(), []);

  /** "Also search message text": decrypts sealed mail newest first and adds what matches. */
  const searchMessageText = async () => {
    const params = parseSearch(q);
    const ctl = new AbortController();
    bodyCtl.current?.abort();
    bodyCtl.current = ctl;
    setBodyRun({ p: { done: 0, total: 0, hits: 0 }, running: true });
    try {
      const found = new Set((list.items ?? []).map(m => m.id));
      const candidates = await bodySearchCandidates(params, found);
      const p = await searchBodies(candidates, params.q ?? "", plainText, m => list.add([withMeta(m)]),
        pr => { if (!ctl.signal.aborted) setBodyRun({ p: pr, running: true }); }, ctl.signal);
      if (!ctl.signal.aborted) setBodyRun({ p, running: false });
    } catch (e) {
      if (!ctl.signal.aborted) {
        setBodyRun(null);
        toast.error(errorMessage(e));
      }
    }
  };

  const searchBanner = isSearch && hasKeyring ? (
    <div className="mc-banner" aria-live="polite">
      {bodyRun?.running ? (
        <>
          <span>{t("search.bodiesRunning", { done: bodyRun.p.done, total: bodyRun.p.total })}</span>
          <Button size="sm" variant="plain" onClick={() => { bodyCtl.current?.abort(); setBodyRun(r => (r ? { ...r, running: false } : r)); }}>{t("search.stop")}</Button>
        </>
      ) : bodyRun ? (
        <span>{t("search.bodiesDone", { done: bodyRun.p.done, hits: bodyRun.p.hits })}</span>
      ) : (
        <>
          <span>{t("search.localNote")}</span>
          {freeText && <Button size="sm" icon="search" onClick={() => void searchMessageText()}>{t("search.bodies")}</Button>}
        </>
      )}
    </div>
  ) : undefined;

  // ── keyboard ──────────────────────────────────────────────────────────────

  const keys = useRef<(e: KeyboardEvent) => void>(() => {});
  keys.current = (e: KeyboardEvent) => {
    const el = e.target as HTMLElement | null;
    if (e.ctrlKey || e.metaKey || e.altKey || compose || folderDialog) return;
    if (el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName))) return;
    if (document.querySelector("dialog[open]")) return;
    const items = list.items ?? [];
    const idx = items.findIndex(m => m.id === openId);
    const d = openDetail.current;
    switch (e.key) {
      case "c": startCompose(); break;
      case "/": searchInput.current?.focus(); break;
      case "j": { const m = items[idx + 1] ?? (idx < 0 ? items[0] : undefined); if (m) open(m); break; }
      case "k": { const m = idx > 0 ? items[idx - 1] : undefined; if (m) open(m); break; }
      case "r": if (d) reply("reply", d); break;
      case "a": if (d) reply("replyAll", d); break;
      case "f": if (d) reply("forward", d); break;
      case "e": if (openId && role !== "archive") void bulk("archive", [openId]); else if (selected.size) void bulk("archive", [...selected]); break;
      case "#": if (openId) void bulk("delete", [openId]); else if (selected.size) void bulk("delete", [...selected]); break;
      case "u": case "Escape": if (openId) go(null); break;
      default: return;
    }
    e.preventDefault();
  };
  useEffect(() => {
    const h = (e: KeyboardEvent) => keys.current(e);
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);

  // ── folder management ─────────────────────────────────────────────────────

  const deleteFolder = async (m: Mailbox) => {
    const ok = await confirm({ title: t("confirm.deleteFolder", { name: m.name }), body: t("confirm.deleteFolderBody", { count: m.total }), ok: t("page.deleteFolder") });
    if (!ok) return;
    try {
      await mailApi.deleteMailbox(m.id);
      toast(t("toast.folderDeleted"));
      navigate("/mail/inbox");
      void mbs.reload();
    } catch (e) {
      toast.error(errorMessage(e));
    }
  };

  const emptyFolder = async (m: Mailbox) => {
    const ok = await confirm({ title: t("confirm.empty", { folder: mailboxLabel(m) }), body: t("confirm.emptyBody", { count: m.total }), ok: t("page.empty") });
    if (!ok) return;
    try {
      await mailApi.emptyMailbox(m.id);
      toast(t("toast.emptied", { folder: mailboxLabel(m) }));
      go(null);
      void list.refresh();
      void mbs.reload();
    } catch (e) {
      toast.error(errorMessage(e));
    }
  };

  // ── render ────────────────────────────────────────────────────────────────

  const label = isSearch ? t("page.search") : isScheduled ? t("schedule.folder") : current ? mailboxLabel(current) : (isRole(box) ? roleLabel(box) : t("page.mail"));
  const unread = current && current.specialUse !== "drafts" ? current.unseen : 0;
  const notFound = badBox || (!isSearch && !isScheduled && mbs.list !== null && !current);

  const toolbar = (
    <>
      <MenuButton />
      <h2 className="mc-bar-title">{label}{unread ? <small>{unread}</small> : null}</h2>
      <form className="mc-search" role="search" onSubmit={search}>
        <input
          ref={searchInput}
          className="input"
          type="search"
          value={searchText}
          onChange={e => setSearchText(e.target.value)}
          placeholder={t("page.searchPlaceholder")}
          aria-label={t("page.searchLabel")}
          title={t("page.searchTip")}
        />
      </form>
      {isSearch && <Button size="sm" square variant="plain" icon="x" aria-label={t("page.closeSearch")} onClick={() => navigate("/mail/inbox")} />}
      {current && !current.specialUse && !current.role && (
        <>
          <Button size="sm" square variant="plain" icon="edit" aria-label={t("page.renameFolder")} tooltip={t("action.rename")} tooltipSide="bottom" onClick={() => setFolderDialog({ mailbox: current })} />
          <Button size="sm" square variant="plain" icon="trash" aria-label={t("page.deleteFolder")} tooltip={t("page.deleteFolder")} tooltipSide="bottom" onClick={() => void deleteFolder(current)} />
        </>
      )}
      {current && (current.specialUse === "trash" || current.specialUse === "junk") && current.total > 0 && (
        <Button size="sm" variant="plain" onClick={() => void emptyFolder(current)}>{t("page.empty")}</Button>
      )}
      <Button size="sm" square variant="primary" icon="compose" aria-label={t("nav.compose")} className="mc-drawer-only" onClick={startCompose} />
    </>
  );

  const mailNav: MailNav = {
    mailboxes: mbs.list,
    currentKey: isSearch ? "search" : isScheduled ? "scheduled" : current ? mailboxKey(current) : box,
    onCompose: startCompose,
    onNewFolder: () => setFolderDialog({}),
  };

  return (
    <AppPage title={signOutHeld ? t("compose.sessionTitle") : unread ? `${label} (${unread})` : label} layout="app" mailNav={signOutHeld ? undefined : mailNav}>
      {signOutHeld ? <div className="mc mc-held" aria-hidden="true" /> : <div className="mc" data-view={openId ? "read" : "list"}>
        <section className="mc-pane mc-listpane" aria-label={label}>
          {isScheduled ? (
            <ScheduledList toolbar={toolbar} onEdit={d => { void mbs.reload(); void openDraft(d.id); }} />
          ) : notFound ? (
            <div className="mc-empty"><EmptyState icon="folder" title={t("page.noSuchFolder")} actions={<Button onClick={() => navigate("/mail/inbox")}>{t("page.goInbox")}</Button>} /></div>
          ) : (
            <MessageList
              list={list}
              title={label}
              role={role}
              openId={openId}
              selected={selected}
              onSelect={setSelected}
              onOpen={open}
              onStar={m => void flags(m.flagged ? expand([m.id]) : [m.id], { flagged: !m.flagged })}
              onBulk={(a, ids) => void bulk(a, ids)}
              onMove={(ids, mb) => void move(ids, mb)}
              mailboxes={mailboxes}
              toolbar={toolbar}
              empty={<NoMail role={role} search={isSearch} />}
              banner={searchBanner ?? (role === "inbox" ? <InviteBanner /> : undefined)}
            />
          )}
        </section>
        <section className="mc-pane mc-reader" aria-label={t("page.message")}>
          {openId ? (
            <Reader
              key={openId}
              id={openId}
              role={role}
              mailboxes={mailboxes}
              snoozedUntil={list.items?.find(m => m.id === openId)?.snoozedUntil}
              onBack={() => go(null)}
              onAction={readerAction}
              onMove={(m, mb) => void move([m.id], mb)}
              onReply={reply}
              onSeen={id => { list.patch([id], { seen: true }); void mbs.reload(); }}
              onLoaded={d => { openDetail.current = d; }}
            />
          ) : (
            <div className="mc-empty">
              <div className="stack" style={{ width: "100%", maxWidth: "22rem" }}>
                <EmptyState icon="mail" art={seasonArt(season)} title={t("page.noneSelected")}>{t("page.pickOne")}</EmptyState>
                <KeyHints />
              </div>
            </div>
          )}
        </section>
      </div>}
      {compose && <Compose key={compose.key} init={compose} onClose={closeCompose} handle={composeRef} />}
      {pending && (
        <UndoSendToast key={pending.outboxId} pending={pending} onUndo={() => void undoSend(pending)}
          onDone={() => setPending(p => (p?.outboxId === pending.outboxId ? null : p))} />
      )}
      <LaterDialog
        open={snoozeFor !== null}
        kind="snooze"
        title={t("snooze.title")}
        text={t("snooze.text")}
        action={t("snooze.action")}
        onClose={() => setSnoozeFor(null)}
        onPick={snooze}
      />
      <FolderDialog
        open={folderDialog !== null}
        mailbox={folderDialog?.mailbox}
        onClose={() => setFolderDialog(null)}
        onDone={m => {
          setFolderDialog(null);
          toast(folderDialog?.mailbox ? t("toast.folderRenamed") : t("toast.folderCreated"));
          void mbs.reload();
          navigate(`/mail/${mailboxKey(m)}`);
        }}
      />
    </AppPage>
  );
}

function KeyHints() {
  const t = useT();
  const keys: Array<[string, string]> = [
    ["c", t("nav.compose")], ["j  k", t("keys.nextPrev")], ["r  a  f", t("keys.reply")], ["e", t("keys.archive")], ["#", t("action.delete")], ["/", t("action.search")],
  ];
  return (
    <dl className="mc-keys mc-hide-phone" aria-label={t("keys.label")}>
      {keys.map(([k, v]) => <div key={k}><dt><kbd>{k}</kbd></dt><dd>{v}</dd></div>)}
    </dl>
  );
}
