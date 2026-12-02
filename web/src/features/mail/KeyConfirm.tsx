// Confirming a contact's key by its fingerprint (pre-audit M1): the user
// compares the fingerprint out of band, and the browser signs the pin with
// the account key (keylookup.ts confirmKey, crypto/pins.ts), so the server
// can neither forge the confirmation nor swap the key behind it.

import { isApiError } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { confirmKey, formatFingerprint } from "./keylookup";
import { useT } from "./i18nE2ee";

/**
 * Returns confirm(address, armored, fingerprint): shows the fingerprint,
 * and on "matches" pins and signs the key (asking first when another key is
 * stored for the address). Resolves true once confirmed.
 */
export function useConfirmKey(): (address: string, armored: string, fingerprint: string, replace?: boolean) => Promise<boolean> {
  const t = useT();
  const confirm = useConfirm();
  const toast = useToast();
  return async (address, armored, fingerprint, replace = false) => {
    const ok = await confirm({
      title: t("key.confirmTitle", { address }),
      body: (
        <div className="stack">
          <p>{t("key.confirmBody")}</p>
          <p><code className="mc-fp">{formatFingerprint(fingerprint)}</code></p>
          <p className="muted">{t("key.confirmNote")}</p>
        </div>
      ),
      ok: t("key.confirmOk"),
      danger: false,
    });
    if (!ok) return false;
    try {
      try {
        await confirmKey(address, armored, fingerprint, replace);
      } catch (e) {
        if (!isApiError(e, "key_exists")) throw e;
        if (!(await confirm({ title: t("key.replaceTitle"), body: t("key.replaceBody", { address }) }))) return false;
        await confirmKey(address, armored, fingerprint, true);
      }
      toast(t("key.confirmed"));
      return true;
    } catch (e) {
      toast.error(e);
      return false;
    }
  };
}
