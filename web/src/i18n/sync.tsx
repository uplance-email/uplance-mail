// The account side of the language choice: the preference web.language
// (GET/PUT /api/settings/preferences, "de" | "en" | "" = automatic) and the
// device cache in localStorage that makes the first paint right.

import { useCallback, useEffect } from "react";
import { api, useSession } from "@/api";
import { readLanguageChoice, saveLanguageChoice, type LanguageChoice } from "./core";

/**
 * The account's language wins over the device's cache. "" (automatic) keeps
 * whatever this device chose (the quiet DE/EN switch), else the browser's.
 */
export function applyServerLanguage(v: string | undefined) {
  if ((v === "de" || v === "en") && v !== readLanguageChoice()) saveLanguageChoice(v);
}

/** Loads the account's language once per sign-in. Render inside SessionProvider. */
export function LanguageSync() {
  const s = useSession();
  // Not while the password someone else set must be changed: the server
  // refuses everything else then (PasswordChangeRequired.tsx); loaded after.
  const uid = s.status === "authenticated" && !s.user.passwordChangeRequired ? s.user.id : 0;
  useEffect(() => {
    if (!uid) return;
    const ctl = new AbortController();
    api.get<{ language?: string }>("/api/settings/preferences", { signal: ctl.signal })
      .then(p => applyServerLanguage(p.language), () => undefined);
    return () => ctl.abort();
  }, [uid]);
  return null;
}

/**
 * Switches the language now (device cache) and, when signed in, saves it with
 * the account. "" = automatic: the device forgets its choice too.
 */
export function useChangeLanguage(): (choice: LanguageChoice) => Promise<void> {
  const signedIn = useSession().status === "authenticated";
  return useCallback(async (choice: LanguageChoice) => {
    saveLanguageChoice(choice);
    if (signedIn) await api.put("/api/settings/preferences", { language: choice });
  }, [signedIn]);
}
