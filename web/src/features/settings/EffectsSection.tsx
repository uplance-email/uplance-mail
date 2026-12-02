import { api } from "@/api";
import { useToast } from "@/components/providers";
import { Field, Section, Select } from "@/components/ui";
import { effectsOptions, readEffectsChoice, saveEffectsChoice, seasonFor, useEffectsChoice, type EffectsChoice } from "@/components/effects";
import { useT } from "./i18n";

/** web.effects on the server: "automatic" is the client's "auto"; "" = never chosen. */
type ServerEffects = "" | "automatic" | Exclude<EffectsChoice, "auto">;

const toServer = (c: EffectsChoice): ServerEffects => (c === "auto" ? "automatic" : c);
const fromServer = (v: string | undefined): EffectsChoice | null => {
  if (!v) return null;
  const c = v === "automatic" ? "auto" : v;
  return effectsOptions.some(o => o.value === c) ? (c as EffectsChoice) : null;
};

/**
 * Applies the account's seasonal look (GET /api/settings/preferences →
 * effects) to this device: the server value wins over the localStorage
 * cache ("uplance-effects"). Called after sign-in when the mail page loads
 * the preferences; nothing happens if the account never chose one.
 */
export function applyServerEffects(effects: string | undefined) {
  const c = fromServer(effects);
  if (c && c !== readEffectsChoice()) saveEffectsChoice(c);
}

/**
 * Settings → Appearance → Seasonal look: the particles, decorations and
 * accent of the time of year, one season all year, or none. Saved with the
 * account (preference web.effects) and cached on the device, so the look is
 * right from the first paint.
 */
export function EffectsSection() {
  const t = useT();
  const toast = useToast();
  const choice = useEffectsChoice();
  const pick = (v: EffectsChoice) => {
    saveEffectsChoice(v);
    api.put("/api/settings/preferences", { effects: toServer(v) }).catch(e => toast.error(e));
  };
  return (
    <Section title={t("effects.title")} text={t("effects.text")}>
      <Field label={t("effects.field")}
        hint={choice === "auto" ? t("effects.now", { season: t(`effects.season.${seasonFor(new Date())}`) }) : t("settings.savedWithAccount")}>
        <Select value={choice} options={effectsOptions.map(o => ({ value: o.value, label: t(`effects.opt.${o.value}`) }))}
          onChange={e => pick(e.target.value as EffectsChoice)} />
      </Field>
    </Section>
  );
}
