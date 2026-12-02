// Feature: auth — signing in, signing up, password recovery, and the
// confirmation links mailed by internal/accounts.
// Owner: the accounts agent (backend: internal/accounts). Everything in this
// folder is yours; App.tsx only imports `authRoutes`. Paths: /login, /signup,
// /forgot, /reset, /setup (token in the fragment), /verify.

import { useEffect } from "react";
import { Navigate, useParams, type RouteObject } from "react-router";
import { RequireAnonymous } from "@/api";
import { ForgotPage } from "./ForgotPage";
import { LoginPage } from "./LoginPage";
import { keepReferralCode } from "./referral";
import { ResetPage } from "./ResetPage";
import { SetupPage } from "./SetupPage";
import { SignupPage } from "./SignupPage";
import { VerifyPage } from "./VerifyPage";

/**
 * The desktop app (VITE_DESKTOP build): sign-up needs Turnstile, which only
 * works on the real domain, so it opens in the system browser and the app
 * stays on the sign-in page.
 */
function SignupInBrowser() {
  useEffect(() => { window.open("https://uplance.email/signup", "_blank", "noopener"); }, []);
  return <Navigate to="/login" replace />;
}

/**
 * An invite link (internal/referral): keeps the code for the sign-up in this
 * tab (referral.ts) and goes on to the sign-up page. Nothing is sent here.
 */
function ReferralLanding() {
  const { code = "" } = useParams();
  keepReferralCode(code);
  return <Navigate to="/signup" replace />;
}

export const authRoutes: RouteObject[] = [
  { path: "/r/:code", element: <ReferralLanding /> },
  { path: "/login", element: <RequireAnonymous><LoginPage /></RequireAnonymous> },
  { path: "/signup", element: import.meta.env.VITE_DESKTOP === "1" ? <SignupInBrowser /> : <RequireAnonymous><SignupPage /></RequireAnonymous> },
  { path: "/forgot", element: <RequireAnonymous><ForgotPage /></RequireAnonymous> },
  { path: "/reset", element: <RequireAnonymous><ResetPage /></RequireAnonymous> },
  // The setup link of an account someone else made (docs/E2EE.md, "Account creation").
  { path: "/setup", element: <RequireAnonymous><SetupPage /></RequireAnonymous> },
  // Opened from mail by anyone (forward targets usually have no account here).
  { path: "/verify", element: <VerifyPage /> },
];
