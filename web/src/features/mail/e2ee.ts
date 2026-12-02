// Sending end to end (docs/E2EE.md, stage C).
//
// sendEncrypted: the browser builds the whole message, signs it with the
// user's key and encrypts it as PGP/MIME to every To/Cc recipient and the
// sender; POST /api/mail/send-encrypted queues it and files that same
// message (sealed) in Sent. From a hide-my-email alias it is not signed and
// is encrypted to the recipients only; the Sent copy is a second message
// encrypted to the user alone. Bcc: every Bcc recipient gets a copy of its
// own, encrypted to that recipient and the sender only, so neither the
// headers nor the encryption key ids of the main message name them; those
// copies are not filed again (the Sent copy shows To and Cc).
//
// sendSecure: for recipients without a key. The message and its files are
// encrypted with a password (Argon2 S2K); the server stores only that and
// mails each recipient a link to /s/<id>. The Sent copy is sealed to the
// user and carries X-Uplance-Secure, so it can be revoked from Sent.

import { api } from "@/api";
import { b64, randomBytes, sha256 } from "@/crypto/kdf";
import { buildMimeBytes, newMessageId, type MimeAttachment, type MimeMessage } from "@/crypto/mime";
import type { PublicKey } from "openpgp";
import { encryptMeta, encryptToSelf, toBase64, unlockedKeys } from "@/crypto/pgp";
import { buildEncryptedSend, deriveAccess, encryptWithPassword, keyHasAddress, readPublicKeys, SECURE_KDF } from "@/crypto/pgpmime";
import { mailApi } from "./api";
import type { DraftFile } from "./clientmsg";
import type { Address, ComposeBody, Mailbox, Message, SendResult } from "./types";
import { htmlToText } from "./util";

/** The sender's view of a password-protected message (GET /api/secure/messages/{id}). */
export type SecureStatus = {
  id: string;
  createdAt: string;
  expiresAt: string;
  hint: string;
  links: { recipient: string; sent: boolean; openedAt?: string; repliedAt?: string; burned: boolean }[];
  warning?: string;
};

export const secureApi = {
  status: (id: string, signal?: AbortSignal) => api.get<SecureStatus>(`/api/secure/messages/${id}`, { signal }),
  revoke: (id: string) => api.delete(`/api/secure/messages/${id}`),
};

type EncryptedSend = {
  envelope: { from: string; to: string[]; cc: string[]; bcc: string[] };
  message: string;
  saveSent?: boolean;
  /** From a hide-my-email alias: the Sent copy, encrypted to the user only. */
  sentCopy?: string;
  draftId?: number;
  replyToId?: number;
  forwardOfId?: number;
  /** Scheduled send: the server holds it until then (outbox). */
  sendAt?: string;
};

const postEncrypted = (b: EncryptedSend) => api.post<SendResult>("/api/mail/send-encrypted", b);

async function attachmentsOf(files: DraftFile[]): Promise<MimeAttachment[]> {
  const out: MimeAttachment[] = [];
  for (const f of files) out.push({ filename: f.name, contentType: f.type || "application/octet-stream", data: new Uint8Array(await f.data.arrayBuffer()) });
  return out;
}

function innerMessage(body: ComposeBody, fromName: string, attachments: MimeAttachment[], date = new Date()): MimeMessage & { messageId: string } {
  return {
    from: { name: fromName, email: body.from }, to: body.to, cc: body.cc,
    subject: body.subject, date, messageId: newMessageId(body.from),
    inReplyTo: body.inReplyTo || undefined, references: body.references.length ? body.references : undefined,
    text: body.text || htmlToText(body.html), html: body.html || undefined, attachments,
  };
}

/**
 * Sends end to end. keys maps every recipient address (lowercase) to its
 * armored public key; the caller has checked that each one has one. With
 * sendAt the message is built and encrypted now and the server holds the
 * encrypted message until then (scheduled send); its inner Date is sendAt.
 *
 * alias (the From is a hide-my-email alias): the message is not signed and
 * is encrypted to the recipients' keys only, so neither a signature nor a
 * session key packet names the account key, which would tie the alias to
 * the account and to the user's other aliases. The Sent copy is the same
 * message encrypted to the user alone (sentCopy).
 */
export async function sendEncrypted(body: ComposeBody, fromName: string, files: DraftFile[], keys: Map<string, string>, sendAt?: Date, alias = false): Promise<SendResult> {
  const [mine] = await unlockedKeys(true);
  const keyOf = async (a: Address) => {
    const armored = keys.get(a.email.toLowerCase());
    const [k] = armored ? await readPublicKeys([armored]) : [];
    if (!k) throw new Error(`No key for ${a.email}`);
    // Never to a key that is not for this address, whatever the server
    // answered (keylookup.ts checks the same before compose offers it).
    if (!(await keyHasAddress(k, a.email))) throw new Error(`The key offered for ${a.email} has no user ID with that address`);
    return k;
  };
  const inner = innerMessage(body, fromName, await attachmentsOf(files), sendAt);
  const visible = [...body.to, ...body.cc];
  const when = sendAt ? { sendAt: sendAt.toISOString() } : {};
  const ids = { draftId: body.draftId || undefined, replyToId: body.replyToId || undefined, forwardOfId: body.forwardOfId || undefined, ...when };
  const build = async (to: PublicKey[], withCopy: boolean) => {
    const m = await buildEncryptedSend(inner, to, mine, alias, withCopy);
    return { message: toBase64(m.message.bytes), ...(m.sentCopy ? { sentCopy: toBase64(m.sentCopy.bytes) } : {}) };
  };
  let result: SendResult | null = null;
  if (visible.length) {
    result = await postEncrypted({
      envelope: { from: body.from, to: body.to.map(a => a.email), cc: body.cc.map(a => a.email), bcc: [] },
      ...(await build(await Promise.all(visible.map(keyOf)), true)), saveSent: true, ...ids,
    });
  }
  for (const b of body.bcc) {
    const first = result === null;
    const r = await postEncrypted({
      envelope: { from: body.from, to: [], cc: [], bcc: [b.email] },
      ...(await build([await keyOf(b)], first)), saveSent: first, ...(first ? ids : when),
    });
    result ??= r;
  }
  if (!result) throw new Error("No recipients");
  return result;
}

export type SecureOptions = { password: string; expiresDays: number; hint: string };

let sentBox: Promise<Mailbox | undefined> | null = null;
function sentMailbox(): Promise<Mailbox | undefined> {
  sentBox ??= mailApi.mailboxes().then(list => list.find(m => m.specialUse === "sent"), e => {
    sentBox = null;
    throw e;
  });
  return sentBox;
}

/**
 * Sends the message to recipients as a password-protected message. The
 * Sent copy (sealed to the user, with X-Uplance-Secure) is filed when
 * fileCopy is set. Answers the message id and a warning if some
 * recipient could not be sent the link.
 */
export async function sendSecure(body: ComposeBody, fromName: string, files: DraftFile[], recipients: Address[], o: SecureOptions, fileCopy: boolean): Promise<{ id: string; warning?: string }> {
  const attachments = await attachmentsOf(files);
  const inner = innerMessage(body, fromName, attachments);
  const plain = buildMimeBytes({ ...inner, bcc: undefined });
  const salt = randomBytes(16);
  const [blob, access] = await Promise.all([encryptWithPassword(plain, o.password), deriveAccess(o.password, salt, SECURE_KDF)]);
  const res = await api.post<SecureStatus>("/api/secure/messages", {
    blob: toBase64(blob),
    access: { salt: b64(salt), kdf: SECURE_KDF, hash: b64(await sha256(access)) },
    expiresDays: o.expiresDays,
    recipients: recipients.map(r => ({ email: r.email, name: r.name ?? "" })),
    from: body.from, fromName, hint: o.hint,
    replyToId: body.replyToId || undefined, forwardOfId: body.forwardOfId || undefined,
  });
  if (fileCopy) {
    const box = await sentMailbox();
    if (box) {
      const copy = buildMimeBytes({ ...inner, to: recipients.filter(r => body.to.some(t => t.email === r.email)), cc: recipients.filter(r => !body.to.some(t => t.email === r.email)), headers: { "X-Uplance-Secure": res.id } });
      const preview = (inner.text ?? "").replace(/\s+/g, " ").trim().slice(0, 200);
      const [sealed, encMeta] = await Promise.all([encryptToSelf(copy), encryptMeta({ subject: body.subject, preview })]);
      await mailApi.appendSealed(box.id, {
        blob: toBase64(sealed), encMeta: toBase64(encMeta), size: copy.length,
        meta: {
          messageId: inner.messageId, inReplyTo: body.inReplyTo, references: body.references,
          from: [inner.from], to: recipients, cc: [], date: new Date().toISOString(), hasAttachments: attachments.length > 0, flags: ["seen"],
        },
      }).catch(() => undefined as unknown as Message);
    }
  }
  return { id: res.id, warning: res.warning };
}
