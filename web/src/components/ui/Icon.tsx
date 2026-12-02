import { cx } from "@/lib/cx";
import { htmlPolicy } from "@/lib/tt";
import { ICON_SPRITE, type IconName } from "./icon-sprite";

export type { IconName };

/** Other names people reach for (Lucide's), mapped onto the sprite's own. */
const ALIASES = {
  "log-out": "logout",
  "external-link": "external",
  "alert-triangle": "alert",
  compose: "pen-square",
  spam: "alert-octagon",
} as const satisfies Record<string, IconName>;

export type IconAlias = keyof typeof ALIASES;

/**
 * One icon from the sprite, the same markup as Drop's Go `icon` helper:
 * <svg class="i" aria-hidden="true"><use href="#i-NAME"/></svg>.
 * Sized by CSS (.i is 16px; .btn, .chip, .icon-tile… resize it).
 */
export function Icon({ name, className }: { name: IconName | IconAlias; className?: string }) {
  const id = name in ALIASES ? ALIASES[name as IconAlias] : name;
  return (
    <svg className={cx("i", className)} aria-hidden="true">
      <use href={`#i-${id}`} />
    </svg>
  );
}

// The sprite is a build-time constant (icon-sprite.ts): trusted as is
// (uplance-static, lib/tt.ts), made once so React sees the same value.
const staticPolicy = htmlPolicy("uplance-static");
let sprite: unknown;

/** The sprite itself, rendered once at the top of <body> by the root layout. */
export function IconSprite() {
  sprite ??= staticPolicy(ICON_SPRITE);
  return (
    <svg xmlns="http://www.w3.org/2000/svg" style={{ display: "none" }} aria-hidden="true">
      <defs dangerouslySetInnerHTML={{ __html: sprite as string }} />
    </svg>
  );
}
