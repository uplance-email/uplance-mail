// The web app's contract with the server. Import from "@/api".
export {
  api, ApiError, isApiError, errorMessage, query, fetchAll, fetchAs, onLocked, onMailboxUnlocked, notifyMailboxUnlocked,
  type ApiErrorBody, type Page, type RequestOptions,
} from "./client";
export { subscribeEvents, useServerEvents, type CoreEventType, type ServerEvent } from "./events";
export {
  SessionProvider, useSession, useUser, useCan, RequireAuth, RequireAdmin, RequireStaff, RequireAnonymous, nextPath, HOME_PATH,
  can, mayActOn, rolePerms, staffRank, staffNeeds2FA, STAFF_ROLES,
  listAccounts,
  type Session, type SessionInfo, type SessionState, type User, type RecoveryReason, type PendingRecoveryKey, type Perm, type StaffRole,
  type SignedInAccount, type AccountList,
} from "./session";
export {
  accountSlot, accountHeaders, accountHref, openAccountTab, withAccount, switchAccount, previousSlot, freeSlot, desktopApp, MAX_ACCOUNTS,
} from "./account";
