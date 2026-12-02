// The Discord link on the profile page (/settings/account and
// /settings/profile; backend internal/discord). Hidden while the server has
// no Discord configured, unless the account is still linked (it can always
// disconnect). The callback lands on /settings/account?discord=linked or
// ?discord=error&reason=…; the outcome is shown here once.

import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { api } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonRow, Chip, Facts, Section, Status } from "@/components/ui";
import { useLoad } from "./common";
import { useT } from "./i18nDiscord";
import "./discord.css";

type DiscordStatus = {
  available: boolean;
  linked: boolean;
  username: string;
  linkedAt?: string;
  roles: Array<"verified" | "early_adopter" | "team" | "moderator" | "support">;
};

const REASONS = ["state", "session", "denied", "unavailable", "discord", "taken", "join", "rate", "server"] as const;
type Reason = (typeof REASONS)[number];

export function DiscordSection() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const [params, setParams] = useSearchParams();
  const { data, error, reload } = useLoad<DiscordStatus>("/api/account/discord");
  const [busy, setBusy] = useState(false);
  // The callback's outcome, read once from the URL and then removed from it.
  const [outcome] = useState(() => {
    const r = params.get("reason") ?? "";
    return { kind: params.get("discord"), reason: (REASONS as readonly string[]).includes(r) ? (r as Reason) : null };
  });
  useEffect(() => {
    if (!params.has("discord")) return;
    const next = new URLSearchParams(params);
    next.delete("discord");
    next.delete("reason");
    setParams(next, { replace: true });
  }, [params, setParams]);

  async function connect() {
    setBusy(true);
    try {
      const { url } = await api.post<{ url: string }>("/api/account/discord/start");
      window.location.assign(url);
    } catch (e) {
      toast.error(e);
      setBusy(false);
    }
  }

  async function disconnect() {
    if (!(await confirm({ title: t("dc.confirmTitle"), body: t("dc.confirmBody"), ok: t("dc.disconnect") }))) return;
    setBusy(true);
    try {
      await api.delete("/api/account/discord");
      await reload();
      toast(t("dc.disconnected"));
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  }

  const failed = outcome.kind === "error"
    ? <Alert tone="error">{outcome.reason ? t(`dc.err.${outcome.reason}`) : t("dc.err.other")}</Alert>
    : null;
  // Whether the server offers Discord is only known from a loaded status: a
  // first load that fails stays hidden (it may be a server without
  // Discord), a later one (data from before) shows its error below.
  if (!data || (!data.available && !data.linked)) {
    // Back from Discord with an error (linking switched off meanwhile, or
    // the status not loadable): the outcome is still shown, else the click
    // on "connect" would end without a word.
    if (!failed || (!data && !error)) return null;
    return (
      <Section title={t("dc.title")} icon="message" text={t("dc.text")}>
        <div className="stack dc-body">
          {failed}
          {error && <Alert tone="error">{error}</Alert>}
        </div>
      </Section>
    );
  }
  return (
    <Section title={t("dc.title")} icon="message" text={t("dc.text")}>
      <div className="stack dc-body">
        {outcome.kind === "linked" && data.linked && <Alert tone="info">{t("dc.linked")}</Alert>}
        {failed}
        {error && <Alert tone="error">{error}</Alert>}
        {data.linked ? (
          <>
            <Facts items={[
              { label: t("dc.status"), value: <Status tone="ok"><span className="dc-name">{data.username ? t("dc.connectedAs", { name: data.username }) : t("dc.connected")}</span></Status> },
              {
                label: t("dc.roles"),
                value: data.roles.length === 0 ? <span className="muted">{t("dc.noRoles")}</span> : (
                  <span className="dc-roles">{data.roles.map(r => <Chip key={r} tone="ok" icon="check">{t(`dc.role.${r}`)}</Chip>)}</span>
                ),
              },
              ...(data.linkedAt ? [{ label: t("dc.since"), value: t.date(data.linkedAt, "date") }] : []),
            ]} />
            <ButtonRow end><Button icon="x" loading={busy} onClick={() => void disconnect()}>{t("dc.disconnect")}</Button></ButtonRow>
          </>
        ) : (
          <ButtonRow end>
            <Button variant="primary" icon="link" loading={busy} onClick={() => void connect()}>{busy ? t("dc.connecting") : t("dc.connect")}</Button>
          </ButtonRow>
        )}
        <div className="dc-privacy">
          <div className="dc-privacy-title"><b>{t("dc.privacy.title")}</b></div>
          <ul>
            <li>{t("dc.privacy.id")}</li>
            <li>{t("dc.privacy.role")}</li>
            <li>{t("dc.privacy.mail")}</li>
            <li>{t("dc.privacy.revoke")}</li>
          </ul>
        </div>
      </div>
    </Section>
  );
}
