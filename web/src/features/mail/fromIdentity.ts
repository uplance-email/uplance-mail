// Which From a reply or forward goes out from (docs/ARCHITECTURE.md 5b):
// the address the message reached the user at, so mail received on a
// hide-my-email alias is answered from that alias, never from the account
// address (which would reveal it to the sender).
//
// The sender writes From, To and Cc, so they are only a fallback: a sender
// who knows an alias can name guessed account addresses there. The server
// records the envelope recipient it delivered to (deliveredTo), and that
// decides whenever it is known. The user's own Sent mail has none: there the
// server says whether its From is one of the user's aliases, or, in Sent and
// Drafts, no current identity of theirs at all ("gone", e.g. an alias since
// deleted) (sentAlias). When that address is no identity any more (disabled
// or gone), a reply or forward never goes out from the account address or
// another alias on its own: no From until the user picks one (lostAlias,
// defaultFrom). Another alias would tie the two together for that
// correspondent.

/** local@domain in lower case, without a +tag. */
export function baseAddress(email: string): string {
  const e = email.trim().toLowerCase();
  const at = e.lastIndexOf("@");
  if (at <= 0) return e;
  const plus = e.indexOf("+");
  return (plus > 0 && plus < at ? e.slice(0, plus) : e.slice(0, at)) + e.slice(at);
}

/**
 * Where a message reached the user. deliveredTo: the envelope recipient the
 * server recorded (authoritative; absent for Sent copies, drafts, IMAP
 * uploads and mail older than the record). deliveredToAlias: the server
 * says deliveredTo is (or was) one of the user's hide-my-email aliases, and
 * aliasState whether it still is one. sentAlias: without deliveredTo, the
 * message's From when the server flags it (their own Sent or Drafts mail:
 * fromAliasState), aliasState its state: "active" or "disabled" for one of
 * their aliases, "gone" when it is no current identity of theirs.
 * headers: its From when the user wrote it, then To, then Cc, in that
 * order: the fallback without either.
 */
export type FromHints = {
  deliveredTo?: string;
  deliveredToAlias?: boolean;
  sentAlias?: string;
  aliasState?: "active" | "disabled" | "deleted" | "gone";
  headers: string[];
};

type Ident = { email: string; hidden?: boolean };

function byBase<T extends Ident>(identities: T[]): Map<string, T> {
  const m = new Map<string, T>();
  for (const i of identities) if (!m.has(baseAddress(i.email))) m.set(baseAddress(i.email), i);
  return m;
}

function norm(hints: FromHints | readonly string[] | undefined): FromHints {
  if (!hints) return { headers: [] };
  return Array.isArray(hints) ? { headers: [...hints] } : (hints as FromHints);
}

/**
 * The identity a reply or forward goes out from (case-insensitive, +tag
 * aware), or undefined for the default.
 *
 * With deliveredTo it is that identity, and nothing the sender wrote
 * matters (undefined when it is none of them, e.g. a catch-all, or an
 * alias that is no identity any more: lostAlias). With sentAlias (own Sent
 * mail from an alias) it is that alias, undefined when it is lost or gone. A lost
 * alias never gets another one as a stand-in: that would link the two.
 * Otherwise (older mail): a hide-my-email alias named anywhere in the
 * headers wins over every other address, then the first hint that is an
 * identity.
 */
export function pickIdentity<T extends Ident>(identities: T[], hints: FromHints | readonly string[] | undefined): T | undefined {
  const h = norm(hints);
  const ids = byBase(identities);
  if (h.deliveredTo) return ids.get(baseAddress(h.deliveredTo));
  if (h.sentAlias !== undefined) return ids.get(baseAddress(h.sentAlias));
  const found = h.headers.map(e => ids.get(baseAddress(e))).filter((i): i is T => !!i);
  return found.find(i => i.hidden) ?? found[0];
}

/**
 * The message reached (or, own Sent mail, went out from) a hide-my-email
 * alias that is no identity any more: "disabled" (it can be turned on
 * again) or "deleted" (also own Sent mail whose From is "gone": nothing to
 * turn on again); undefined otherwise. A reply from the account address
 * would show the correspondent who is behind it.
 */
export function lostAlias<T extends Ident>(identities: T[], hints: FromHints | readonly string[] | undefined): "disabled" | "deleted" | undefined {
  const h = norm(hints);
  const alias = h.deliveredTo ? (h.deliveredToAlias ? h.deliveredTo : undefined) : h.sentAlias;
  if (alias === undefined || byBase(identities).has(baseAddress(alias))) return undefined;
  return h.aliasState === "deleted" || h.aliasState === "gone" ? "deleted" : "disabled";
}

/**
 * The From a reply or forward starts with: pickIdentity, else the first
 * identity (the default); "" (the user must choose) for mail on a lost
 * alias.
 */
export function defaultFrom<T extends Ident>(identities: T[], hints: FromHints | readonly string[] | undefined): string {
  const hit = pickIdentity(identities, hints);
  if (hit) return hit.email;
  return lostAlias(identities, hints) ? "" : identities[0]?.email ?? "";
}

/**
 * The hide-my-email alias the message reached (or went out from), if any:
 * the deliveredTo or sentAlias identity when it is an alias, or for older
 * mail an alias named in the headers. A reply to it from any other
 * identity ties the alias to that address.
 */
export function reachedAlias<T extends Ident>(identities: T[], hints: FromHints | readonly string[] | undefined): T | undefined {
  if (!hints) return undefined;
  const h = norm(hints);
  const hit = h.deliveredTo ? byBase(identities).get(baseAddress(h.deliveredTo)) : pickIdentity(identities, h);
  return hit?.hidden ? hit : undefined;
}

/**
 * Compose warns: a reply to mail that reached an alias, about to go out
 * from an identity that is not an alias (the account address).
 */
export function revealsAlias<T extends Ident>(identities: T[], hints: FromHints | readonly string[] | undefined, from: string): boolean {
  if (!from || !reachedAlias(identities, hints)) return false;
  const id = byBase(identities).get(baseAddress(from));
  return !id?.hidden;
}

/** Drops the chosen From from a recipient list (a reply all to mail on an alias names the alias). */
export function withoutAddress<T extends { email: string }>(list: T[], email: string): T[] {
  const b = baseAddress(email);
  return list.filter(a => baseAddress(a.email) !== b);
}
