import { useEffect, useState } from "react";
import { Link } from "react-router";
import { api } from "@/api";
import { LegalLayout, Loading, MailLink, Pending, longDate, standFrom, useLang } from "./LegalLayout";
import type { TransparencyInfo } from "./types";

/**
 * The security contact as security.txt has it: an https:// or mailto: URI is
 * linked as it is, a bare address gets mailto:, anything else is plain text.
 */
export function SecurityContact({ to }: { to: string }) {
  const v = to.trim();
  if (/^https:\/\//i.test(v)) return <a href={v} target="_blank" rel="noopener noreferrer">{v}</a>;
  if (/^mailto:/i.test(v)) return <a href={v}>{v.slice(7)}</a>;
  if (/^[^\s:@<>]+@[^\s:@<>]+$/.test(v)) return <MailLink to={v} />;
  return <>{v}</>;
}

/** The report; null while loading. A failed load counts as "not filled in yet". */
export function useTransparency(): TransparencyInfo | null {
  const [info, setInfo] = useState<TransparencyInfo | null>(null);
  useEffect(() => {
    const ctl = new AbortController();
    api.get<TransparencyInfo>("/api/legal/transparency", { signal: ctl.signal })
      .then(setInfo)
      .catch(() => {
        if (ctl.signal.aborted) return;
        setInfo({
          transparency: { reviewedAt: "", canary: false, period: "", received: 0, disclosed: 0, note: "" },
          configured: false, stale: false, updatedAt: null, securityContact: "",
        });
      });
    return () => ctl.abort();
  }, []);
  return info;
}

/** /transparenz and /transparency — authority requests, warrant canary, security contact. */
export function TransparencyPage() {
  const lang = useLang();
  const info = useTransparency();
  const de = lang === "de";

  let body;
  if (!info) {
    body = <Loading />;
  } else {
    const tr = info.transparency;
    const current = info.configured && tr.canary && !info.stale;
    body = (
      <>
        <p>
          {de
            ? "Auf dieser Seite legen wir offen, wie viele Anfragen von Behörden nach Daten unserer Nutzerinnen und Nutzer wir erhalten und wie viele wir beantwortet haben."
            : "On this page we publish how many requests for user data we have received from authorities and how many we have answered."}
        </p>

        <h2>{de ? "Warrant Canary" : "Warrant canary"}</h2>
        {!info.configured ? (
          <Pending lang={lang} />
        ) : current ? (
          <>
            <p>
              {de
                ? <>Stand {longDate(tr.reviewedAt, lang)}: Wir haben <b>keine geheimen Anordnungen</b> erhalten (etwa National Security Letters, Schweigeverpflichtungen oder Vergleichbares) und wurden nicht gezwungen, Hintertüren einzubauen oder Schlüssel herauszugeben.</>
                : <>As of {longDate(tr.reviewedAt, lang)}, we have received <b>no secret orders</b> (National Security Letters, gag orders or comparable) and have not been forced to build backdoors or hand over keys.</>}
            </p>
            <p>
              {de
                ? "Wir prüfen und erneuern diese Erklärung regelmäßig. Fehlt sie oder ist ihr Datum älter als etwa drei Monate, sollten Sie das als Warnsignal verstehen."
                : "We review and renew this statement regularly. If it is missing or its date is older than about three months, please treat that as a warning."}
            </p>
          </>
        ) : (
          <div className="legal-pending" role="note">
            {de ? "Diese Erklärung wurde nicht erneuert." : "This statement has not been renewed."}
          </div>
        )}

        <h2>{de ? "Anfragen von Behörden" : "Requests from authorities"}</h2>
        {info.configured ? (
          <>
            <dl>
              {tr.period && <><dt>{de ? "Zeitraum" : "Period"}</dt><dd>{tr.period}</dd></>}
              <dt>{de ? "Erhaltene Anfragen" : "Requests received"}</dt><dd>{tr.received}</dd>
              <dt>{de ? "Davon Daten herausgegeben" : "Of which data was disclosed"}</dt><dd>{tr.disclosed}</dd>
            </dl>
            {tr.note && <p>{tr.note}</p>}
          </>
        ) : (
          <Pending lang={lang} />
        )}
        <p>
          {de
            ? "Wer einen Schlüssel für die Ende-zu-Ende-Verschlüsselung einrichtet, speichert seine Nachrichten verschlüsselt. Für Nachrichten, die Ende-zu-Ende-verschlüsselt gespeichert sind, könnten wir nur die verschlüsselten Daten herausgeben, nicht deren Inhalt."
            : "Users who set up an end-to-end encryption key have their messages stored encrypted. For messages stored end-to-end encrypted, we could only hand over the encrypted data, not their content."}
          {de
            ? <> Was unser Server sehen kann und was nicht, beschreibt das <Link to="/whitepaper">Whitepaper</Link>.</>
            : <> What our server can and cannot see is described in the <Link to="/whitepaper">whitepaper</Link>.</>}
        </p>

        <h2>{de ? "Sicherheitslücken melden" : "Reporting security issues"}</h2>
        <p>
          {de ? "Sicherheitslücken melden Sie bitte vertraulich an " : "Please report security issues confidentially to "}
          {info.securityContact ? <SecurityContact to={info.securityContact} /> : (de ? "die im Impressum genannte Adresse" : "the address in the imprint")}
          {de ? ". Die maschinenlesbaren Angaben stehen in " : ". The machine-readable details are in "}
          <a href="/.well-known/security.txt">security.txt</a>.
        </p>
      </>
    );
  }

  return (
    <LegalLayout page="/transparenz" title={de ? "Transparenzbericht" : "Transparency report"} stand={standFrom(info?.updatedAt, lang)}>
      {body}
    </LegalLayout>
  );
}
