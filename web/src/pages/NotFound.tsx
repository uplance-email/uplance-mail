import { AuthCard, AuthLayout } from "@/components/shell";
import { ButtonLink } from "@/components/ui";
import { LegalLinks } from "@/features/legal/LegalLinks";
import { useT } from "@/i18n";
import { BRAND } from "@/lib/brand";

export function NotFound() {
  const t = useT();
  return (
    <AuthLayout>
      <title>{`${t("notFound.title")} · ${BRAND}`}</title>
      <AuthCard title={t("notFound.title")} text={t("notFound.text")}>
        <ButtonLink to="/" variant="primary" block>{t("notFound.home")}</ButtonLink>
      </AuthCard>
      <LegalLinks />
    </AuthLayout>
  );
}
