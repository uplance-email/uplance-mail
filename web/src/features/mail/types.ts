// JSON shapes of internal/webmail (handlers.go). Keep the two in step.

import type { Security } from "@/crypto/pgpmime";

export type Address = { name?: string; email: string };

export type Mailbox = {
  id: number;
  /** Full path, "/" separated. */
  name: string;
  specialUse: "" | "inbox" | "sent" | "drafts" | "junk" | "trash" | "archive";
  /** "snoozed": the snooze folder (a plain folder named Snoozed, so mail apps see it too). */
  role?: "snoozed";
  total: number;
  unseen: number;
};

/** A message in a list. */
export type Message = {
  id: number;
  mailboxId: number;
  threadId: number;
  subject: string;
  from: Address[];
  to: Address[];
  /** When the server stored it (RFC 3339). */
  date: string;
  /** The Date header, if any. */
  sentAt?: string;
  preview: string;
  size: number;
  hasAttachments: boolean;
  seen: boolean;
  flagged: boolean;
  answered: boolean;
  draft: boolean;
  keywords: string[];
  /** The session cannot decrypt the subject and preview (sealed mail, locked session; docs/E2EE.md). */
  locked?: boolean;
  /**
   * Sealed, and the server holds no key for this session (docs/E2EE.md,
   * stage B): encMeta (base64) is the sealed {subject, preview} the browser
   * decrypts; the body comes from GET /api/mail/messages/{id}/raw.
   */
  sealed?: boolean;
  encMeta?: string;
  /** Snoozed: back in the inbox at this time (RFC 3339). */
  snoozedUntil?: string;
  /**
   * The envelope recipient the server delivered the message to (the user's
   * address or alias, lower case, no +tag). Absent for Sent copies, drafts,
   * IMAP uploads and older mail. The From of a reply (fromIdentity.ts).
   */
  deliveredTo?: string;
  /**
   * deliveredTo is (or was) one of the user's hide-my-email aliases, and
   * whether it still is one: a disabled or deleted alias is no identity, and
   * a reply must not quietly go out from the account address instead.
   */
  deliveredToAlias?: boolean;
  deliveredToAliasState?: "active" | "disabled" | "deleted";
};

export type Attachment = {
  /** MIME section path: "2", "2.1", ... */
  id: string;
  contentType: string;
  filename?: string;
  contentId?: string;
  disposition?: string;
  inline: boolean;
  size: number;
  /** Decrypted in the browser (sealed mail): the part's bytes and a blob: URL for them. */
  blob?: Blob;
  url?: string;
};

/** A full message (GET /api/messages/{id}). */
export type MessageDetail = Message & {
  cc: Address[];
  bcc: Address[];
  replyTo: Address[];
  messageId: string;
  inReplyTo: string;
  references: string[];
  text: string;
  html: string;
  /** true: sanitized by the server. Render it in a sandboxed iframe without scripts all the same. */
  htmlSanitized: boolean;
  /** Remote images held back as placeholders (<img data-remote="i">). */
  remoteImages: number;
  /**
   * Their URLs, each once: data-remote="i" stands for remoteUrls[i]. Only the
   * app page loads them, on the reader's request (clientmsg.ts loadRemoteImages).
   */
  remoteUrls?: string[];
  truncated: boolean;
  attachments: Attachment[];
  /** Set when the browser decrypted and parsed the message itself (clientmsg.ts). */
  client?: ClientMessage;
  /** A plain draft: what it answers or forwards (kept by the server). */
  replyToId?: number;
  forwardOfId?: number;
  /**
   * No deliveredTo and the From is one of the user's hide-my-email aliases
   * ("active", "disabled"), or the message is in their Sent or Drafts and
   * its From is no current identity of theirs ("gone": e.g. an alias since
   * deleted; the server never says "deleted" here, that would be an oracle
   * on other users' aliases). A follow-up must not go out from the account
   * address instead (fromIdentity.ts).
   */
  fromAliasState?: "active" | "disabled" | "gone";
};

/** What the browser keeps of a message it decrypted: the plaintext, for "show original", forwarding and spam training. */
export type ClientMessage = {
  raw: Uint8Array;
  /** The message's HTML before sanitizing, for showing remote images later. */
  sourceHtml: string;
  /** Content-ID (lowercase) → data: URL of an inline image. */
  cid: Map<string, string>;
  /** Headers the server never saw: X-Uplance-Ref of a sealed draft. */
  ref: { replyToId?: number; forwardOfId?: number };
  /** End-to-end state (stage C): encrypted, and the signature check. Absent: a plain message. */
  security?: Security;
  /**
   * Whether the signature (if any) covers the Subject and Date shown: false
   * for a signed message without protected headers, and for inline PGP.
   */
  headersSigned?: boolean;
  /** X-Uplance-Secure of a Sent copy: the password-protected message it went out as. */
  secureId?: string;
  /** The MIME structure could not be parsed (e.g. nested too deep): the headers and the source are shown. */
  parseFailed?: boolean;
  /**
   * A reply through one of the user's password links (/s/, keyword
   * $UplanceSecureReply set by the server): via is the link's recipient the
   * server recorded, shown as the sender; claimed is a different From the
   * replier wrote inside, which nobody verified.
   */
  secureReply?: { via: string; claimed?: string };
  /**
   * A simplified (text) view is shown until the reader asks for all of it:
   * the HTML is too large to render ("large"), or sanitizing it ran past
   * its time budget ("slow").
   */
  simplified?: "large" | "slow";
};

/** One uploaded file (POST /api/attachments). */
export type Upload = { id: string; filename: string; contentType: string; size: number };

/** A file for a draft or a message being sent: an upload, or a part of one of the user's messages. */
export type AttachmentRef = { uploadId?: string; messageId?: number; partId?: string };

/** Body of POST /api/drafts, PUT /api/drafts/{id} and POST /api/send (webmail.ComposeBody). */
export type ComposeBody = {
  from: string;
  to: Address[];
  cc: Address[];
  bcc: Address[];
  subject: string;
  html: string;
  text: string;
  attachments: AttachmentRef[];
  inReplyTo: string;
  references: string[];
  replyToId: number;
  forwardOfId: number;
  draftId: number;
  /** POST /api/send only: schedule the message for this time (RFC 3339) instead of sending it now. */
  sendAt?: string;
};

/** A From address (GET /api/send/identities). */
export type Identity = {
  id: number;
  email: string;
  name: string;
  replyTo: string;
  isDefault: boolean;
  signatureHtml: string;
  signatureText: string;
  /** A hide-my-email alias: end-to-end mail from it is not signed and not encrypted to the user's key. */
  hidden?: boolean;
};

/**
 * Answer of POST /api/send. With undo send on (web.undoSendSeconds) the
 * message waits: outboxId, sendAt and undoSeconds are set, POST
 * /api/send/{outboxId}/cancel takes it back into Drafts.
 */
export type SendResult = {
  queueId: number; sentId: number; warning?: string; outboxId?: number; sendAt?: string; undoSeconds?: number; scheduled?: boolean;
  /** Bulk mail: recipients left out (unsubscribed / permanently undeliverable). */
  skipped?: number; undeliverable?: number;
};

/** A message waiting for its time (GET /api/send/scheduled, webmail.ScheduledDTO). */
export type ScheduledItem = {
  id: number;
  sendAt: string;
  createdAt: string;
  /** On its way now: too late to change. */
  sending: boolean;
  encrypted: boolean;
  /** A Bcc copy of an encrypted message (no copy in Sent). */
  copyOnly: boolean;
  /** The envelope recipients. */
  to: string[];
  /** "" for an encrypted message: the server cannot read it. */
  subject: string;
};

/** Answer of POST /api/messages/snooze. */
export type SnoozeResult = MoveResult & { until: string };

/**
 * A conversation in a list (GET /api/threads, webmail.ThreadDTO): the newest
 * message of the thread in that mailbox, plus the thread's facts. seen is
 * false if any message here is unread, flagged true if any is flagged.
 */
export type Thread = Message & {
  count: number;
  unread: number;
  participants: Address[];
  /** The thread's messages in this mailbox: bulk actions apply to all of them. */
  messageIds: number[];
};

/** A row of the message list: a message, or a conversation in conversation view. */
export type ListItem = Message & Partial<Pick<Thread, "count" | "unread" | "participants" | "messageIds">>;

/** Data of the webmail.sent / webmail.sendFailed server events (webmail.OutboxEventData). */
export type OutboxEvent = {
  outboxId: number; queueId?: number; sentId?: number; warning?: string; draftId?: number; code?: string; error?: string;
  skipped?: number; undeliverable?: number;
};

/** Answer of every move-like bulk action: ids change on move. */
export type MoveResult = { mailboxId?: number; moved: { id: number; newId: number }[]; deleted: number[] };
