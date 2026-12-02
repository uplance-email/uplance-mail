import type { ReactNode } from "react";
import { ActingAccount } from "@/app/AccountMenu";
import { AppPage } from "@/app/AppPage";
import { PageTitle, Panels } from "@/components/ui";
import { AdminTabs } from "./AdminTabs";
import { StaffTwoFactorAlert, useStaffLocked } from "./StaffTwoFactor";
import "@/features/domains/domains.css";

/**
 * Every admin page: its group's pages (AdminTabs; the groups are the app
 * sidebar's Admin entries), the title, then the page. While the viewer's
 * role waits for two-factor sign-in, only the hint shows (the panels would
 * only fail to load).
 */
export function AdminFrame({ title, text, actions, children }: { title: string; text?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  const locked = useStaffLocked();
  return (
    <AppPage title={`${title} · Admin`}>
      {!locked && <AdminTabs />}
      <ActingAccount />
      <PageTitle title={title} text={text} actions={locked ? undefined : actions} />
      <Panels className="dm-panels">
        {locked ? <StaffTwoFactorAlert /> : children}
      </Panels>
    </AppPage>
  );
}
