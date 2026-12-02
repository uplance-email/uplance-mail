// Calls to internal/webmail. Everything goes through @/api except the
// upload, which needs XMLHttpRequest for progress events.

import { accountHeaders, api, ApiError, fetchAs, query, withAccount, type Page } from "@/api";
import { ACCOUNT_HEADER } from "@/api/account";
import { onSealedSuggestionsReady, sealedSuggestions } from "@/features/contacts/backend";
import type {
  Address, ComposeBody, Identity, Mailbox, Message, MessageDetail, MoveResult, ScheduledItem, SendResult, SnoozeResult, Thread, Upload,
} from "./types";

export const PAGE_SIZE = 50;

/** The upload error when the server sent no text (Compose shows it translated). */
export const UPLOAD_FAILED = "Upload failed";

/** The filters of GET /api/search. */
export type SearchParams = {
  q?: string;
  from?: string;
  to?: string;
  subject?: string;
  mailbox?: string;
  attachment?: boolean;
  unread?: boolean;
  flagged?: boolean;
};

export const mailApi = {
  mailboxes: (signal?: AbortSignal) => api.get<{ items: Mailbox[] }>("/api/mailboxes", { signal }).then(r => r.items),
  createMailbox: (name: string) => api.post<Mailbox>("/api/mailboxes", { name }),
  renameMailbox: (id: number, name: string) => api.patch<Mailbox>(`/api/mailboxes/${id}`, { name }),
  deleteMailbox: (id: number) => api.delete(`/api/mailboxes/${id}`),
  emptyMailbox: (id: number) => api.post(`/api/mailboxes/${id}/empty`),

  list: (mailbox: string, cursor: string | null, limit = PAGE_SIZE, signal?: AbortSignal) =>
    api.get<Page<Message>>("/api/messages" + query({ mailbox, cursor, limit }), { signal }),
  /** Conversation view: one row per thread, newest activity first. */
  threads: (mailbox: string, cursor: string | null, limit = PAGE_SIZE, signal?: AbortSignal) =>
    api.get<Page<Thread>>("/api/threads" + query({ mailbox, cursor, limit }), { signal }),
  search: (p: SearchParams, cursor: string | null, limit = PAGE_SIZE, signal?: AbortSignal) =>
    api.get<Page<Message>>("/api/search" + query({
      q: p.q, from: p.from, to: p.to, subject: p.subject, mailbox: p.mailbox,
      attachment: p.attachment ? 1 : undefined, unread: p.unread ? 1 : undefined, flagged: p.flagged ? 1 : undefined,
      cursor, limit,
    }), { signal }),
  message: (id: number, images: boolean, signal?: AbortSignal) =>
    api.get<MessageDetail>(`/api/messages/${id}` + query({ images: images ? 1 : undefined }), { signal }),
  thread: (id: number, signal?: AbortSignal) => api.get<{ items: Message[] }>(`/api/threads/${id}`, { signal }).then(r => r.items),
  /**
   * Signed image proxy links for the reader (internal/imgproxy), same order;
   * "" for a URL the server refused. They load only with this user's
   * session: the app page fetches them (clientmsg.ts loadRemoteImages), never
   * the message frame. At most 100.
   */
  signImages: (urls: string[], signal?: AbortSignal) =>
    api.post<{ urls: string[] }>("/api/proxy/sign", { urls }, { signal }).then(r => r.urls),

  setFlags: (ids: number[], flags: { seen?: boolean; flagged?: boolean }) => api.post("/api/messages/flags", { ids, ...flags }),
  move: (ids: number[], mailbox: string) => api.post<MoveResult>("/api/messages/move", { ids, mailbox }),
  archive: (ids: number[]) => api.post<MoveResult>("/api/messages/archive", { ids }),
  remove: (ids: number[], permanent = false) => api.post<MoveResult>("/api/messages/delete", { ids, permanent }),
  spam: (ids: number[]) => api.post<MoveResult>("/api/messages/spam", { ids }),
  notSpam: (ids: number[]) => api.post<MoveResult>("/api/messages/notspam", { ids }),
  /** Snooze: to the Snoozed folder until then; the server files them in the inbox again, unread. */
  snooze: (ids: number[], until: Date) => api.post<SnoozeResult>("/api/messages/snooze", { ids, until: until.toISOString() }),
  /** Ends a snooze: back to the inbox now. */
  unsnooze: (ids: number[]) => api.post<MoveResult>("/api/messages/unsnooze", { ids }),

  identities: () => api.get<{ items: Identity[] }>("/api/send/identities").then(r => r.items),
  /**
   * Recipient suggestions: the server's (people the user wrote with, plaintext
   * contacts) and, for sealed contacts, the ones this tab decrypted
   * (features/contacts/backend.ts), first; one per address, at most 8.
   * pending: the sealed contacts are still being decrypted; onContactsReady
   * calls back when they are there (ask again then).
   */
  contacts: async (q: string, signal?: AbortSignal): Promise<{ items: Address[]; pending: boolean }> => {
    const [server, { items: sealed, pending }] = await Promise.all([
      api.get<{ items: Address[] }>("/api/search/contacts" + query({ q, limit: 8 }), { signal }).then(r => r.items),
      sealedSuggestions(q, 8).catch(() => ({ items: [] as Address[], pending: false })),
    ]);
    const seen = new Set<string>();
    const out: Address[] = [];
    for (const a of [...sealed, ...server]) {
      const k = a.email.toLowerCase();
      if (seen.has(k)) continue;
      seen.add(k);
      out.push(a.name ? { name: a.name, email: a.email } : { email: a.email });
      if (out.length >= 8) break;
    }
    return { items: out, pending };
  },
  onContactsReady: onSealedSuggestionsReady,
  saveDraft: (body: ComposeBody, id?: number) => (id ? api.put<Message>(`/api/drafts/${id}`, body) : api.post<Message>("/api/drafts", body)),
  deleteDraft: (id: number) => api.delete(`/api/drafts/${id}`),
  send: (body: ComposeBody) => api.post<SendResult>("/api/send", body),
  /**
   * Takes a waiting message back (undo window or scheduled); it returns to
   * Drafts. Nothing comes back for the Bcc copy of an encrypted message.
   */
  cancelSend: (outboxId: number) => api.post<Message | undefined>(`/api/send/${outboxId}/cancel`),
  /** Scheduled messages, soonest first. */
  scheduled: (signal?: AbortSignal) => api.get<{ items: ScheduledItem[] }>("/api/send/scheduled", { signal }).then(r => r.items),
  /** Moves a scheduled message to another time. */
  reschedule: (outboxId: number, sendAt: Date) => api.patch<ScheduledItem>(`/api/send/${outboxId}`, { sendAt: sendAt.toISOString() }),
  /** The mail list's view preferences (internal/accounts). */
  viewPrefs: (signal?: AbortSignal) => api.get<{ conversationView: boolean; effects?: string }>("/api/settings/preferences", { signal }),
  deleteUpload: (id: string) => api.delete(`/api/attachments/${id}`),

  // The zero-access web client (internal/webmail/browser.go, docs/E2EE.md stage B).
  /** Appends a message the browser sealed (drafts). */
  appendSealed: (mailboxId: number, body: SealedAppend) => api.post<Message>(`/api/mail/mailboxes/${mailboxId}/sealed`, body),
  /** Trains the spam filter with a decrypted copy (base64), held in RAM only. */
  train: (id: number, raw: string, spam: boolean) => api.post(`/api/mail/messages/${id}/train`, { raw, spam }),
};

/** Body of POST /api/mail/mailboxes/{id}/sealed: blob and encMeta are base64 OpenPGP messages to the user's own key. */
export type SealedAppend = {
  blob: string;
  encMeta: string;
  /** Plaintext size in bytes. */
  size: number;
  meta: {
    messageId: string;
    inReplyTo: string;
    references: string[];
    from: Address[];
    to: Address[];
    cc: Address[];
    date: string;
    hasAttachments: boolean;
    flags: string[];
  };
  /** The draft this one replaces. */
  replaceId?: number;
};

/** The stored blob (sealed: an OpenPGP message; else the RFC 5322 bytes) and whether it is sealed. */
export async function fetchStored(id: number, signal?: AbortSignal): Promise<{ data: Uint8Array; sealed: boolean }> {
  let res: Response;
  try {
    res = await fetchAs(`/api/mail/messages/${id}/raw`, { cache: "no-store", signal });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError(0, "network", "Cannot reach the server. Check your connection and try again.");
  }
  if (!res.ok) {
    let code = `http_${res.status}`, message = res.statusText || "Request failed";
    try {
      const b = (await res.json()) as { error?: { code?: string; message?: string } };
      code = b.error?.code ?? code;
      message = b.error?.message ?? message;
    } catch {
      // not JSON
    }
    throw new ApiError(res.status, code, message);
  }
  return { data: new Uint8Array(await res.arrayBuffer()), sealed: res.headers.get("X-Sealed") === "1" };
}

// Links the browser follows itself: they name this page's account (api/account.ts).
export const rawUrl = (id: number) => withAccount(`/api/messages/${id}/raw`);
export const partUrl = (id: number, part: string) => withAccount(`/api/messages/${id}/attachments/${encodeURIComponent(part)}`);

// ── Upload with progress ────────────────────────────────────────────────────

let csrf: string | null = null;

async function csrfToken(fresh = false): Promise<string> {
  if (!csrf || fresh) csrf = (await api.get<{ csrfToken: string }>("/api/me")).csrfToken;
  return csrf;
}

function xhrUpload(file: File, token: string, onProgress: (fraction: number) => void, signal?: AbortSignal): Promise<Upload> {
  return new Promise((resolve, reject) => {
    // Cancelled while the CSRF token was fetched: never started.
    if (signal?.aborted) return reject(new DOMException("Upload cancelled", "AbortError"));
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/attachments");
    xhr.setRequestHeader("X-CSRF-Token", token);
    xhr.setRequestHeader("Accept", "application/json");
    for (const [k, v] of Object.entries(accountHeaders())) xhr.setRequestHeader(k, v);
    xhr.responseType = "json";
    xhr.upload.onprogress = e => { if (e.lengthComputable) onProgress(e.loaded / e.total); };
    xhr.onload = () => {
      // Answered as another account (a header dropped on the way): never this page's upload.
      const echoed = xhr.getResponseHeader(ACCOUNT_HEADER);
      if (echoed !== null && echoed !== accountHeaders()[ACCOUNT_HEADER]) return reject(new ApiError(0, "account_mismatch", UPLOAD_FAILED));
      if (xhr.status >= 200 && xhr.status < 300) return resolve(xhr.response as Upload);
      const body = xhr.response as { error?: { code?: string; message?: string } } | null;
      reject(new ApiError(xhr.status, body?.error?.code ?? `http_${xhr.status}`, body?.error?.message ?? UPLOAD_FAILED));
    };
    xhr.onerror = () => reject(new ApiError(0, "network", "Cannot reach the server. Check your connection and try again."));
    xhr.onabort = () => reject(new DOMException("Upload cancelled", "AbortError"));
    signal?.addEventListener("abort", () => xhr.abort(), { once: true });
    const form = new FormData();
    form.append("file", file, file.name);
    xhr.send(form);
  });
}

/** Uploads one file for a message, reporting progress (0..1). */
export async function uploadFile(file: File, onProgress: (fraction: number) => void, signal?: AbortSignal): Promise<Upload> {
  try {
    return await xhrUpload(file, await csrfToken(), onProgress, signal);
  } catch (e) {
    if (e instanceof ApiError && e.code === "csrf") return xhrUpload(file, await csrfToken(true), onProgress, signal);
    throw e;
  }
}
