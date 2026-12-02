import { api, isApiError } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Facts, Panel, PanelHead, Row, Rows, Spinner, Status } from "@/components/ui";
import { formatDate, useLoad } from "@/features/domains/util";
import { useT } from "./i18n";

/** GET /api/admin/users/{id}/2fa (internal/accounts.twoFADTO). */
type UserTwoFA = {
  enabled: boolean;
  totp: boolean;
  totpSince: string | null;
  passkeys: Array<{ id: number; name: string; host: string; createdAt: string; lastUsedAt: string | null }>;
  recoveryCodesLeft: number;
};

/**
 * GET /api/admin/users/{id}/2fa for the user page, which hands it to
 * UserTwoFactor and to the ownership handover (the new owner needs 2FA).
 * data "hidden": the server does not show it to this viewer (403).
 */
export function useUserTwoFactor(userId: number) {
  return useLoad(signal => api.get<UserTwoFA>(`/api/admin/users/${userId}/2fa`, { signal })
    .catch((e: unknown) => { if (isApiError(e) && e.status === 403 && e.code !== "admin_2fa_required") return "hidden" as const; throw e; }), [userId]);
}

export type UserTwoFactorState = ReturnType<typeof useUserTwoFactor>;

/**
 * A user's two-factor state on the admin user page, and the way out for
 * someone who lost every second factor: reset it. The password is not
 * touched; the user's sessions end. Mail apps sign in with app passwords
 * only once 2FA is on, and always on a keyed (encrypted) account, whose
 * password never reaches the server.
 *
 * canReset: the viewer may reset it (the "support" permission and a rank
 * above this account). A viewer the server does not show the state to
 * (403) sees nothing here.
 */
export function UserTwoFactor({ state, userId, email, self, encrypted, canReset }: {
  state: UserTwoFactorState; userId: number; email: string; self: boolean; encrypted: boolean; canReset: boolean;
}) {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data: got, error, reload } = state;
  if (got === "hidden") return null;
  const data = got;

  const reset = async () => {
    if (!(await confirm({
      title: t("tfa.resetTitle", { email }),
      body: t("tfa.resetBody"),
      ok: t("tfa.reset"),
    }))) return;
    try {
      await api.post(`/api/admin/users/${userId}/2fa/reset`, {});
      toast(t("tfa.resetDone"));
    } catch (e) { toast.error(e); }
    void reload();
  };

  return (
    <Panel>
      <PanelHead title={t("tfa.title")} icon="shield"
        aside={data && <Status tone={data.enabled ? "ok" : "neutral"}>{data.enabled ? t("word.on") : t("word.off")}</Status>} />
      {error && <Alert tone="error">{error}</Alert>}
      {!data ? !error && <Spinner /> : (
        <div className="stack">
          <Facts items={[
            { label: t("tfa.app"), value: data.totp ? t("tfa.onSince", { date: formatDate(data.totpSince) }) : t("tfa.notSetUp") },
            { label: t("tfa.passkeys"), value: t.number(data.passkeys.length) },
            { label: t("tfa.codesLeft"), value: data.enabled ? t("limit.of", { used: t.number(data.recoveryCodesLeft), max: t.number(10) }) : t("word.none") },
            { label: t("tfa.mailApps"), value: data.enabled || encrypted ? t("tfa.appPasswordsOnly") : t("tfa.passwordOrApp") },
          ]} />
          {data.passkeys.length > 0 && (
            <Rows>{data.passkeys.map(p => (
              <Row key={p.id} icon="key" title={p.name}
                sub={t("tfa.passkeyLine", { host: p.host, date: formatDate(p.createdAt), used: p.lastUsedAt ? t("tfa.lastUsed", { date: formatDate(p.lastUsedAt) }) : t("tfa.notUsed") })} />
            ))}</Rows>
          )}
          {self ? <p className="muted">{t("tfa.self")}</p> : canReset && (
            <ButtonRow>
              <Button variant="danger-ghost" disabled={!data.enabled} onClick={() => void reset()}>{t("tfa.resetButton")}</Button>
            </ButtonRow>
          )}
        </div>
      )}
    </Panel>
  );
}
