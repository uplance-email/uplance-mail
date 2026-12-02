// Feature: contract — the consumer-law pages for the paid plans (backend:
// internal/billing). Public, no sign-in; App.tsx only imports
// `contractRoutes`. The pages load on first visit (pages.ts is the chunk).
//
//   /kuendigen   /cancel      "Verträge hier kündigen" (§ 312k BGB): CancelPage
//   /widerrufen  /withdraw    "Vertrag widerrufen", the withdrawal function (§ 356a BGB): WithdrawPage
//   /widerruf    /withdrawal  the withdrawal instructions and model form (features/legal/WithdrawalPage)
//
// The words follow the app's language on every path, like the legal pages.
// The two links to the forms (ContractLinks.tsx) are under every public
// page (AuthLayout, homepage, /status, /preise) and in the app's menu.
// On the Tor onion host every one of them shows only a link to the clearnet
// site (ClearnetGate, features/legal/clearnet.tsx): they name the operator.

import type { RouteObject } from "react-router";
import { lazyGroup } from "@/app/lazy";
import { ClearnetGate } from "@/features/legal/ClearnetGate";

const page = lazyGroup(() => import("./pages"));
const clearnet = (name: Parameters<typeof page>[0]) => <ClearnetGate>{page(name)}</ClearnetGate>;

export const contractRoutes: RouteObject[] = [
  { path: "/kuendigen", element: clearnet("CancelPage") },
  { path: "/cancel", element: clearnet("CancelPage") },
  { path: "/widerrufen", element: clearnet("WithdrawPage") },
  { path: "/withdraw", element: clearnet("WithdrawPage") },
  { path: "/widerruf", element: clearnet("WithdrawalPage") },
  { path: "/withdrawal", element: clearnet("WithdrawalPage") },
];
