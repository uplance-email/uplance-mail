// Several accounts in one browser (api/account.ts, docs/ARCHITECTURE.md):
// the account menu at the person in the sidebar, the note on the sign-in
// page while other accounts are signed in, the line on team pages that
// names the acting account, and the account choice for a message opened
// from a mailto: link. Switching always loads the page again in the other
// account's slot: nothing of one account stays in the page of another.

import { useCallback, useEffect, useRef, useState } from "react";
import {
  accountHref, accountSlot, freeSlot, HOME_PATH, isApiError, listAccounts, MAX_ACCOUNTS, multiAccount, previousSlot, switchAccount,
  useSession, useUser, type SignedInAccount,
} from "@/api";
import { Alert, Avatar, Button, Dialog, Icon } from "@/components/ui";
import { useT } from "@/i18n";

/** How often the other accounts' unread counts are read again (only while the page is visible and others are signed in). */
const POLL_MS = 3 * 60_000;

type Accounts = { accounts: SignedInAccount[]; max: number };

/**
 * The accounts signed in in this browser (this page's included). With poll,
 * read again every few minutes while the page is visible and other accounts
 * are signed in: their unread badges (counts only, GET /api/auth/accounts).
 */
export function useAccounts(poll = true): Accounts & { reload: () => void } {
  const [state, setState] = useState<Accounts>({ accounts: [], max: MAX_ACCOUNTS });
  const others = useRef(false);
  const reload = useCallback(() => {
    if (!multiAccount) return;
    void listAccounts().then(l => {
      others.current = l.accounts.some(a => a.slot !== accountSlot());
      setState(l);
    }, () => undefined);
  }, []);
  useEffect(() => {
    if (!multiAccount) return;
    reload();
    if (!poll) return;
    const tick = () => { if (others.current && document.visibilityState === "visible") reload(); };
    const id = window.setInterval(tick, POLL_MS);
    document.addEventListener("visibilitychange", tick);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [poll, reload]);
  return { ...state, reload };
}

/** Goes to the sign-in page in a free slot; the others stay signed in. */
export async function addAccount(): Promise<void> {
  const l = await listAccounts();
  const free = freeSlot([...l.accounts.map(a => a.slot), accountSlot()]);
  if (free !== null) switchAccount(free, "/login", true);
}

/**
 * A sign-in that found the account signed in in another slot of this
 * browser (409 account_signed_in): the page goes there instead. True when
 * it did.
 */
export function followSignedInAccount(err: unknown): boolean {
  if (!isApiError(err, "account_signed_in")) return false;
  const slot = Number(err.fields.slot);
  if (!Number.isInteger(slot) || slot < 0 || slot >= MAX_ACCOUNTS) return false;
  switchAccount(slot, HOME_PATH);
  return true;
}

/**
 * Signs this page's account out; the page then goes to another account
 * still signed in here, else to the sign-in page (in slot 0 again).
 */
export async function signOutHere(logout: () => Promise<void>, navigate: (path: string) => void): Promise<void> {
  const me = accountSlot();
  const others = multiAccount ? await listAccounts().then(l => l.accounts.filter(a => a.slot !== me), () => []) : [];
  await logout().catch(() => undefined);
  if (others.length > 0) switchAccount(others[0].slot, HOME_PATH);
  else if (me !== 0) switchAccount(0, "/login");
  else navigate("/login");
}

function label(a: { displayName: string; email: string }) {
  return a.displayName.trim() || a.email;
}

/**
 * The person at the bottom of the sidebar. With several accounts possible it
 * opens the account menu and shows the other accounts' unread count; in the
 * desktop app (one account for now) it is just the address.
 */
export function AccountButton({ onSignOut }: { onSignOut: () => void }) {
  const user = useUser();
  const t = useT();
  const [open, setOpen] = useState(false);
  const acc = useAccounts();
  const me = accountSlot();
  const unread = acc.accounts.filter(a => a.slot !== me).reduce((n, a) => n + a.unread, 0);
  if (!multiAccount) {
    return (
      <>
        <Avatar name={label(user)} />
        <span title={user.email}>{user.email}</span>
        <Button size="sm" square variant="plain" icon="logout" aria-label={t("nav.signOut")} tooltip={t("nav.signOut")} onClick={onSignOut} />
      </>
    );
  }
  return (
    <>
      <button type="button" className="sb-acct" aria-haspopup="dialog" aria-label={t("accounts.open")} title={user.email}
        onClick={() => { acc.reload(); setOpen(true); }}>
        <Avatar name={label(user)} />
        <span>{user.email}</span>
        {unread > 0 && <span className="sb-badge" aria-label={t("accounts.otherUnread", { count: unread })}>{unread > 99 ? "99+" : unread}</span>}
        <Icon name="chevron-down" />
      </button>
      <Button size="sm" square variant="plain" icon="logout" aria-label={t("nav.signOut")} tooltip={t("nav.signOut")} onClick={onSignOut} />
      <AccountMenu open={open} onClose={() => setOpen(false)} accounts={acc.accounts} max={acc.max} onSignOut={onSignOut} />
    </>
  );
}

/** The account menu: every account signed in here, add one, sign out of one or all. */
function AccountMenu({ open, onClose, accounts, max, onSignOut }: {
  open: boolean;
  onClose: () => void;
  accounts: SignedInAccount[];
  max: number;
  onSignOut: () => void;
}) {
  const user = useUser();
  const t = useT();
  const { logoutAll } = useSession();
  const me = accountSlot();
  const others = accounts.filter(a => a.slot !== me);
  const full = freeSlot([...accounts.map(a => a.slot), me]) === null;
  return (
    <Dialog open={open} onClose={onClose} title={t("accounts.title")} className="acct-dialog"
      actions={
        <>
          <Button icon="plus" disabled={full} onClick={() => void addAccount()}>{t("accounts.add")}</Button>
          <Button icon="logout" onClick={() => { onClose(); onSignOut(); }}>{t("accounts.signOutThis")}</Button>
          {others.length > 0 && <Button icon="logout" variant="danger-ghost" onClick={() => void logoutAll()}>{t("accounts.signOutAll")}</Button>}
        </>
      }>
      <ul className="acct-list">
        <li>
          <div className="acct-row" aria-current="true">
            <Avatar name={label(user)} />
            <span className="acct-who"><strong>{label(user)}</strong>{user.displayName.trim() && <small>{user.email}</small>}</span>
            <small className="acct-here">{t("accounts.current")}</small>
          </div>
        </li>
        {others.map(a => (
          <li key={a.slot}>
            <button type="button" className="acct-row" aria-label={t("accounts.switchTo", { email: a.email })} onClick={() => switchAccount(a.slot, HOME_PATH)}>
              <Avatar name={label(a)} />
              <span className="acct-who"><strong>{label(a)}</strong>{a.displayName.trim() && <small>{a.email}</small>}</span>
              {a.unread > 0 && <span className="sb-badge" title={t("accounts.unreadIn", { count: a.unread })}>{a.unread > 99 ? "99+" : a.unread}</span>}
            </button>
            <a className="btn btn-sm btn-square btn-plain acct-tab" href={accountHref(a.slot, HOME_PATH)} target="_blank" rel="noopener"
              aria-label={t("accounts.newTab", { email: a.email })} title={t("accounts.newTab", { email: a.email })}>
              <Icon name="external" />
            </a>
          </li>
        ))}
      </ul>
      {full && <p className="muted acct-note">{t("accounts.full", { count: max })}</p>}
      <p className="muted acct-note">{t("accounts.linked")}</p>
    </Dialog>
  );
}

/**
 * On the sign-in page while other accounts are signed in here (adding an
 * account, or this slot's session ended): that they stay, that the server
 * can link them, and the way back to each.
 */
export function SignedInElsewhere() {
  const t = useT();
  const { accounts } = useAccounts(false);
  const me = accountSlot();
  const prev = previousSlot();
  const others = accounts.filter(a => a.slot !== me).sort((a, b) => Number(b.slot === prev) - Number(a.slot === prev));
  if (others.length === 0) return null;
  return (
    <Alert tone="info" icon="users" stack>
      <strong>{t("accounts.addTitle")}</strong>
      <span>{t("accounts.addNote")}</span>
      <span className="acct-back">
        {others.map(a => (
          <button key={a.slot} type="button" className="label-link" onClick={() => switchAccount(a.slot, HOME_PATH)}>
            {t("accounts.back", { email: a.email })}
          </button>
        ))}
      </span>
    </Alert>
  );
}

/**
 * On team pages while other accounts are signed in here: which account the
 * page acts as. Team routes take only the account a request names
 * (internal/httpapi), and this page names its own.
 */
export function ActingAccount() {
  const user = useUser();
  const t = useT();
  const { accounts } = useAccounts(false);
  if (!accounts.some(a => a.slot !== accountSlot())) return null;
  return <Alert tone="info" icon="user-check">{t("accounts.actingAs", { email: user.email })}</Alert>;
}

/**
 * Compose opened from a link (mailto:, ?compose=1&to=…) with several accounts
 * signed in: the account to send from. Choosing another opens the same link
 * in that account (a new page there); the default is this page's account.
 */
export function SendFromAccount({ href }: { href: string }) {
  const user = useUser();
  const t = useT();
  const { accounts } = useAccounts(false);
  const me = accountSlot();
  if (!accounts.some(a => a.slot !== me)) return null;
  return (
    <div className="mc-cline">
      <label htmlFor="mc-account">{t("accounts.sendFrom")}</label>
      <select id="mc-account" className="mc-plain mc-grow" value={me} title={t("accounts.sendFromHint")} aria-describedby="mc-account-hint"
        onChange={e => { const n = Number(e.target.value); if (n !== me) switchAccount(n, href); }}>
        {accounts.map(a => <option key={a.slot} value={a.slot}>{a.slot === me ? user.email : a.email}</option>)}
      </select>
      <span id="mc-account-hint" className="sr-only">{t("accounts.sendFromHint")}</span>
    </div>
  );
}
