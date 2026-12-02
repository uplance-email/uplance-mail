import { Link } from "react-router";
import type { ReactNode } from "react";
import { Icon } from "@/components/ui/Icon";
import { cx } from "@/lib/cx";

/**
 * A signed-out page with content (the /ui kit): no top bar or footer, one
 * centred column. back puts a quiet link above it. Signed-in pages use
 * AppPage (@/app/AppPage), which adds the sidebar.
 */
export function Page({ width = "column", back, children }: {
  width?: "column" | "wide";
  back?: { href: string; label: string };
  children: ReactNode;
}) {
  return (
    <main className={cx("page", `page-${width}`)}>
      {back && (
        <Link className="page-back" to={back.href}>
          <Icon name="arrow-left" />
          <span>{back.label}</span>
        </Link>
      )}
      {children}
    </main>
  );
}
