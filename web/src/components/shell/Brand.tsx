import { Link } from "react-router";
import { LogoAccessory, useSeason } from "@/components/effects";
import { Icon } from "@/components/ui/Icon";
import { BRAND } from "@/lib/brand";

/** The logo and name, linking home. The season dresses the logo (a Santa hat, a blossom, a pumpkin…). */
export function Brand({ href = "/", large }: { href?: string; large?: boolean }) {
  const season = useSeason();
  return (
    <Link className={large ? "brand brand-lg" : "brand"} to={href} aria-label={BRAND}>
      <span className="brand-mark">
        <Icon name="logo" />
        <LogoAccessory season={season} />
      </span>
      <span>{BRAND}</span>
    </Link>
  );
}
