// Staff need two-factor sign-in while the instance requires it
// ("auth.require_2fa_admins"): until they turn it on, /api/me lists no
// permissions and every staff route answers admin_2fa_required. Then a
// staff route shows only this hint with the way to the setting, nothing
// that would load: RequireStaff (api/session.tsx) renders StaffLockedPage
// instead of the page, and the admin and desk frames render the hint
// instead of their panels. Shared words only (common.ts), so the support
// desk's chunk can show it too.

import { useSession, staffNeeds2FA } from "@/api";
import { AppPage } from "@/app/AppPage";
import { Alert, ButtonLink, PageTitle } from "@/components/ui";
import { useT } from "@/i18n";
import { cx } from "@/lib/cx";
import "./mail.css";

/** The signed-in team member's role waits for two-factor sign-in. */
export function useStaffLocked(): boolean {
  const s = useSession();
  return s.status === "authenticated" && staffNeeds2FA(s.user);
}

export function StaffTwoFactorAlert({ className }: { className?: string }) {
  const t = useT();
  if (!useStaffLocked()) return null;
  return (
    <Alert tone="warn" icon="shield" stack className={cx("staff-2fa", className)}>
      {t("error.admin_2fa_required")}
      <ButtonLink to="/settings/security" icon="shield">{t("nav.staff2fa")}</ButtonLink>
    </Alert>
  );
}

/** A staff route while the role waits for two-factor sign-in (RequireStaff). */
export function StaffLockedPage() {
  const t = useT();
  return (
    <AppPage title={t("nav.admin")}>
      <PageTitle title={t("nav.admin")} />
      <StaffTwoFactorAlert />
    </AppPage>
  );
}
