import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, errorMessage, isApiError } from "@/api";
import { useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Field, Icon, Input, Section, Segmented, Select, Spinner, Switch, Textarea } from "@/components/ui";
import type { IconName } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { PREVIEW_PATH, storePreview, type HomeContent, type HomeFeature, type HomeLang, type HomeLink, type HomeSections } from "@/features/home/content";
import { useLocale, type Locale } from "@/i18n";
import { AdminFrame } from "../AdminFrame";
import { useT as useAdminT } from "../i18n";
import { useT } from "./i18n";
import "./home-admin.css";

/** GET/PUT /api/admin/home (internal/homecontent). */
type AdminHome = { content: HomeContent; defaults: HomeContent; icons: IconName[]; customized: boolean; updatedAt: string | null };

// The server's limits (internal/homecontent/content.go).
const MAX_FEATURES = 12;
const MAX_LINKS = 6;
const LEN = { heroTitle: 120, heroText: 300, button: 40, stepTitle: 60, stepText: 220, featTitle: 60, featText: 140, linkLabel: 40, url: 300 };

const SECTION_KEYS: (keyof HomeSections)[] = ["steps", "features", "status", "community"];

/** /admin/home — the editable texts and sections of the public homepage. */
export function HomeAdminPage() {
  const t = useT();
  const ta = useAdminT();
  const toast = useToast();
  const uiLocale = useLocale();
  const s = useLoad(signal => api.get<AdminHome>("/api/admin/home", { signal }), []);
  const [form, setForm] = useState<HomeContent | null>(null);
  const [lang, setLang] = useState<Locale>(uiLocale);
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => { if (s.data) setForm(s.data.content); }, [s.data]);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!form) return;
    setBusy(true);
    setError(null);
    setFields({});
    try {
      s.setData(await api.put<AdminHome>("/api/admin/home", form));
      toast(t("h.saved"));
    } catch (err) {
      if (isApiError(err, "validation_failed")) {
        setFields(err.fields);
        setError(t("h.invalid"));
        const first = Object.keys(err.fields)[0];
        if (first?.startsWith("de.") || first?.startsWith("en.")) setLang(first.slice(0, 2) as Locale);
      } else setError(errorMessage(err));
    } finally { setBusy(false); }
  };

  const d = s.data;
  // The preview shows the form as it is now, saved or not: the draft goes to
  // the new tab through localStorage (see features/home/content.ts).
  const openPreview = () => {
    if (form) storePreview(form);
    window.open(form ? PREVIEW_PATH : "/home", "_blank", "noopener");
  };
  const preview = <Button icon="external" onClick={openPreview} title={t("h.previewTip")}>{t("h.preview")}</Button>;
  return (
    <AdminFrame title={ta("nav.admin.home")} text={t("h.text")} actions={preview}>
      {s.error && <Alert tone="error">{s.error}</Alert>}
      {!d || !form ? !s.error && <Spinner /> : (
        <Editor form={form} setForm={setForm} data={d} lang={lang} setLang={setLang} fields={fields}
          error={error} busy={busy} onSubmit={save} />
      )}
    </AdminFrame>
  );
}

function Editor({ form, setForm, data, lang, setLang, fields, error, busy, onSubmit }: {
  form: HomeContent; setForm: (f: (x: HomeContent | null) => HomeContent | null) => void; data: AdminHome;
  lang: Locale; setLang: (l: Locale) => void; fields: Record<string, string>;
  error: string | null; busy: boolean; onSubmit: (e: FormEvent) => void;
}) {
  const t = useT();
  const locale = useLocale();
  const l = form[lang];
  const def = data.defaults[lang];
  const setLangContent = (f: (l: HomeLang) => HomeLang) => setForm(x => x && { ...x, [lang]: f(x[lang]) });
  const err = (path: string) => fields[`${lang}.${path}`];
  const hint = (path: string, fallback?: ReactNode) => {
    const e = err(path);
    return e ? <span className="ha-error">{e}</span> : fallback;
  };
  const errorCount = (lc: Locale) => Object.keys(fields).filter(k => k.startsWith(`${lc}.`)).length;
  const langLabel = (lc: Locale) => {
    const name = t(lc === "de" ? "h.lang.de" : "h.lang.en");
    const n = errorCount(lc);
    return n ? t("h.lang.errors", { lang: name, count: n }) : name;
  };
  const reset = (onClick: () => void) => (
    <ButtonRow end><Button size="sm" variant="plain" icon="refresh" onClick={onClick}>{t("h.reset")}</Button></ButtonRow>
  );

  const setFeature = (i: number, p: Partial<HomeFeature>) =>
    setLangContent(x => ({ ...x, features: x.features.map((f, j) => (j === i ? { ...f, ...p } : f)) }));
  const setLink = (i: number, p: Partial<HomeLink>) =>
    setLangContent(x => ({ ...x, links: x.links.map((f, j) => (j === i ? { ...f, ...p } : f)) }));

  return (
    <form className="stack" onSubmit={onSubmit} noValidate>
      <p className="faint">
        {data.customized && data.updatedAt
          ? t("h.customized", { date: new Date(data.updatedAt).toLocaleString(locale === "de" ? "de-DE" : "en-GB") })
          : t("h.defaults")}
      </p>

      <Section title={t("h.sections")} icon="grid" text={t("h.sections.text")}>
        {SECTION_KEYS.map(k => (
          <Switch key={k} label={t(`h.sections.${k}`)} checked={form.sections[k]}
            onChange={e => setForm(x => x && { ...x, sections: { ...x.sections, [k]: e.target.checked } })} />
        ))}
        {reset(() => setForm(x => x && { ...x, sections: { ...data.defaults.sections } }))}
      </Section>

      <div className="ha-lang">
        <Segmented name="home-lang" label={t("h.language")} value={lang} onChange={setLang}
          options={[{ value: "de", label: langLabel("de") }, { value: "en", label: langLabel("en") }]} />
      </div>

      <Section title={t("h.hero")} icon="house">
        <Field label={t("h.hero.title")} hint={hint("hero.title")}>
          <Input value={l.hero.title} maxLength={LEN.heroTitle} aria-invalid={!!err("hero.title") || undefined}
            onChange={e => setLangContent(x => ({ ...x, hero: { ...x.hero, title: e.target.value } }))} />
        </Field>
        <Field label={t("h.hero.text")} hint={hint("hero.text")}>
          <Textarea autoGrow rows={2} value={l.hero.text} maxLength={LEN.heroText} aria-invalid={!!err("hero.text") || undefined}
            onChange={e => setLangContent(x => ({ ...x, hero: { ...x.hero, text: oneLine(e.target.value) } }))} />
        </Field>
        <div className="ha-pair">
          <Field label={t("h.hero.primary")} hint={hint("hero.primary", t("h.hero.primaryHint"))}>
            <Input value={l.hero.primary} maxLength={LEN.button} aria-invalid={!!err("hero.primary") || undefined}
              onChange={e => setLangContent(x => ({ ...x, hero: { ...x.hero, primary: e.target.value } }))} />
          </Field>
          <Field label={t("h.hero.secondary")} hint={hint("hero.secondary", t("h.hero.secondaryHint"))}>
            <Input value={l.hero.secondary} maxLength={LEN.button} aria-invalid={!!err("hero.secondary") || undefined}
              onChange={e => setLangContent(x => ({ ...x, hero: { ...x.hero, secondary: e.target.value } }))} />
          </Field>
        </div>
        {reset(() => setLangContent(x => ({ ...x, hero: { ...def.hero } })))}
      </Section>

      <Section title={t("h.steps")} icon="list" text={t("h.steps.text")}>
        {hint("steps") && <Alert tone="error">{hint("steps")}</Alert>}
        {l.steps.map((st, i) => (
          <fieldset key={i} className="ha-item">
            <legend>{t("h.step", { n: i + 1 })}</legend>
            <Field label={t("h.step.title")} hint={hint(`steps.${i}.title`)}>
              <Input value={st.title} maxLength={LEN.stepTitle} aria-invalid={!!err(`steps.${i}.title`) || undefined}
                onChange={e => setLangContent(x => ({ ...x, steps: x.steps.map((y, j) => (j === i ? { ...y, title: e.target.value } : y)) }))} />
            </Field>
            <Field label={t("h.step.text")} hint={hint(`steps.${i}.text`)}>
              <Textarea autoGrow rows={2} value={st.text} maxLength={LEN.stepText} aria-invalid={!!err(`steps.${i}.text`) || undefined}
                onChange={e => setLangContent(x => ({ ...x, steps: x.steps.map((y, j) => (j === i ? { ...y, text: oneLine(e.target.value) } : y)) }))} />
            </Field>
          </fieldset>
        ))}
        {reset(() => setLangContent(x => ({ ...x, steps: def.steps.map(y => ({ ...y })) })))}
      </Section>

      <Section title={t("h.features")} icon="sparkles" text={t("h.features.text", { max: MAX_FEATURES })}>
        {hint("features") && <Alert tone="error">{hint("features")}</Alert>}
        {l.features.map((f, i) => (
          <div key={i} className="ha-item ha-row">
            <span className="ha-icon" aria-hidden><Icon name={f.icon} /></span>
            <div className="ha-fields ha-feature">
              <Field label={t("h.feature.icon")} hint={hint(`features.${i}.icon`)}>
                <Select value={f.icon} onChange={e => setFeature(i, { icon: e.target.value as IconName })}
                  options={iconOptions(data.icons, f.icon)} />
              </Field>
              <Field label={t("h.feature.title")} hint={hint(`features.${i}.title`)}>
                <Input value={f.title} maxLength={LEN.featTitle} aria-invalid={!!err(`features.${i}.title`) || undefined}
                  onChange={e => setFeature(i, { title: e.target.value })} />
              </Field>
              <Field label={t("h.feature.text")} hint={hint(`features.${i}.text`)}>
                <Input value={f.text} maxLength={LEN.featText} aria-invalid={!!err(`features.${i}.text`) || undefined}
                  onChange={e => setFeature(i, { text: e.target.value })} />
              </Field>
            </div>
            <Mover i={i} n={l.features.length} onMove={(a, b) => setLangContent(x => ({ ...x, features: move(x.features, a, b) }))}
              onRemove={() => setLangContent(x => ({ ...x, features: x.features.filter((_, j) => j !== i) }))} />
          </div>
        ))}
        <ButtonRow>
          <Button icon="plus" disabled={l.features.length >= MAX_FEATURES}
            onClick={() => setLangContent(x => ({ ...x, features: [...x.features, { icon: "shield", title: "", text: "" }] }))}>
            {t("h.feature.add")}
          </Button>
        </ButtonRow>
        {reset(() => setLangContent(x => ({ ...x, features: def.features.map(y => ({ ...y })) })))}
      </Section>

      <Section title={t("h.links")} icon="message" text={t("h.links.text", { max: MAX_LINKS })}>
        {hint("links") && <Alert tone="error">{hint("links")}</Alert>}
        {l.links.map((k, i) => (
          <div key={i} className="ha-item ha-row">
            <div className="ha-fields ha-link">
              <Field label={t("h.link.label")} hint={hint(`links.${i}.label`)}>
                <Input value={k.label} maxLength={LEN.linkLabel} aria-invalid={!!err(`links.${i}.label`) || undefined}
                  onChange={e => setLink(i, { label: e.target.value })} />
              </Field>
              <Field label={t("h.link.url")} hint={hint(`links.${i}.url`)}>
                <Input type="url" value={k.url} maxLength={LEN.url} placeholder="https://…" spellCheck={false}
                  aria-invalid={!!err(`links.${i}.url`) || undefined} onChange={e => setLink(i, { url: e.target.value })} />
              </Field>
            </div>
            <Mover i={i} n={l.links.length} onMove={(a, b) => setLangContent(x => ({ ...x, links: move(x.links, a, b) }))}
              onRemove={() => setLangContent(x => ({ ...x, links: x.links.filter((_, j) => j !== i) }))} />
          </div>
        ))}
        <ButtonRow>
          <Button icon="plus" disabled={l.links.length >= MAX_LINKS}
            onClick={() => setLangContent(x => ({ ...x, links: [...x.links, { label: "", url: "https://" }] }))}>
            {t("h.link.add")}
          </Button>
        </ButtonRow>
        {reset(() => setLangContent(x => ({ ...x, links: def.links.map(y => ({ ...y })) })))}
      </Section>

      {error && <Alert tone="error">{error}</Alert>}
      <div className="btn-row">
        <Button type="submit" variant="primary" loading={busy}>{t("h.save")}</Button>
      </div>
    </form>
  );
}

/** Up, down, remove for one list item. */
function Mover({ i, n, onMove, onRemove }: { i: number; n: number; onMove: (from: number, to: number) => void; onRemove: () => void }) {
  const t = useT();
  return (
    <div className="ha-mover">
      <Button size="sm" square variant="plain" icon="chevron-down" className="ha-up" aria-label={t("h.up")} tooltip={t("h.up")}
        disabled={i === 0} onClick={() => onMove(i, i - 1)} />
      <Button size="sm" square variant="plain" icon="chevron-down" aria-label={t("h.down")} tooltip={t("h.down")}
        disabled={i === n - 1} onClick={() => onMove(i, i + 1)} />
      <Button size="sm" square variant="plain" icon="trash" aria-label={t("h.remove")} tooltip={t("h.remove")} onClick={onRemove} />
    </div>
  );
}

function move<T>(list: T[], from: number, to: number): T[] {
  if (to < 0 || to >= list.length) return list;
  const out = list.slice();
  const [x] = out.splice(from, 1);
  out.splice(to, 0, x);
  return out;
}

/** The allowed icons; a stored one that is no longer allowed stays selectable so the form shows it. */
function iconOptions(icons: IconName[], current: string) {
  const list = icons.includes(current as IconName) ? icons : [current as IconName, ...icons];
  return list.map(i => ({ value: i, label: i }));
}

/** Texts are single lines; a pasted line break becomes a space. */
function oneLine(v: string): string {
  return v.replace(/[\r\n]+/g, " ");
}
