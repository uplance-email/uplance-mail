// The web app's contract with the server. Import from "@/api".
export {
  api, ApiError, isApiError, errorMessage, query, fetchAll, onLocked, onMailboxUnlocked, notifyMailboxUnlocked,
  type ApiErrorBody, type Page, type RequestOptions,
} from "./client";
export { subscribeEvents, useServerEvents, type CoreEventType, type ServerEvent } from "./events";
export {
  SessionProvider, useSession, useUser, useCan, RequireAuth, RequireAdmin, RequireStaff, RequireAnonymous, nextPath, HOME_PATH,
  can, mayActOn, rolePerms, staffRank, staffNeeds2FA, STAFF_ROLES,
  type Session, type SessionInfo, type SessionState, type User, type RecoveryReason, type PendingRecoveryKey, type Perm, type StaffRole,
} from "./session";
