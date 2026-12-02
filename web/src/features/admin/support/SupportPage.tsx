import { useEffect, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { api, ApiError, errorMessage, query } from "@/api";
import { AppPage } from "@/app/AppPage";
import { Alert, Button, EmptyState, Input, PageTitle, Spinner, Status, Tabs } from "@/components/ui";
import { AdminTabs } from "../AdminTabs";
import { StaffTwoFactorAlert, useStaffLocked } from "../StaffTwoFactor";
import { useT } from "./i18n";
import type { Filter, Ticket, TicketList, TicketStatus } from "./types";
import "./support.css";

const FILTERS: Filter[] = ["open", "waiting", "solved", "mine", "unread", "all", "spam"];

export function ticketTone(s: TicketStatus) {
  return s === "open" ? "warn" : s === "waiting" ? "ok" : s === "spam" ? "danger" : "neutral";
}

/**
 * The desk's frame: admins and support staff, under the Support group's
 * pages (AdminTabs: tickets, settings). A 403 shows the "no access" state.
 * While the viewer's role waits for two-factor sign-in, only the hint.
 */
export function DeskFrame({ title, text, actions, children }: { title: string; text?: string; actions?: ReactNode; children: ReactNode }) {
  const locked = useStaffLocked();
  return (
    <AppPage title={title}>
      <div className="sup-page">
        {!locked && <AdminTabs />}
        <PageTitle title={title} text={text} actions={locked ? undefined : actions} />
        {locked ? <StaffTwoFactorAlert /> : children}
      </div>
    </AppPage>
  );
}

export function NoAccess() {
  const t = useT();
  return <EmptyState icon="lock" title={t("noAccess")}>{t("noAccess.text")}</EmptyState>;
}

/** /admin/support — the ticket list with filters and search. */
export function SupportPage() {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const filter = (FILTERS.includes(params.get("f") as Filter) ? params.get("f") : "open") as Filter;
  const q = params.get("q") ?? "";
  const [search, setSearch] = useState(q);
  const [list, setList] = useState<TicketList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [forbidden, setForbidden] = useState(false);
  const [more, setMore] = useState(false);

  useEffect(() => {
    const c = new AbortController();
    setList(null);
    setError(null);
    api.get<TicketList>(`/api/admin/support/tickets${query({ filter, q })}`, { signal: c.signal })
      .then(setList, e => {
        if (c.signal.aborted) return;
        if (e instanceof ApiError && e.status === 403) setForbidden(true);
        else setError(errorMessage(e));
      });
    return () => c.abort();
  }, [filter, q]);

  const set = (f: Filter, s: string) => setParams(p => {
    const n = new URLSearchParams(p);
    if (f === "open") n.delete("f"); else n.set("f", f);
    if (s) n.set("q", s); else n.delete("q");
    return n;
  }, { replace: true });

  const loadMore = async () => {
    if (!list?.nextCursor) return;
    setMore(true);
    try {
      const next = await api.get<TicketList>(`/api/admin/support/tickets${query({ filter, q, cursor: list.nextCursor })}`);
      setList({ ...next, items: [...list.items, ...next.items] });
    } catch (e) { setError(errorMessage(e)); } finally { setMore(false); }
  };

  if (forbidden) return <DeskFrame title={t("title")}><NoAccess /></DeskFrame>;
  const c = list?.counts;
  return (
    <DeskFrame title={t("title")} text={t("text")}>
      <div className="sup-bar">
        <div className="sup-tabs">
          <Tabs label={t("filters")} value={filter} onChange={f => set(f, q)}
            items={FILTERS.map(f => ({ id: f, label: <>{t(`f.${f}`)}{c && f !== "all" && c[f] > 0 && <span className="sup-n">{c[f]}</span>}</> }))} />
        </div>
        <form className="sup-search" role="search" onSubmit={e => { e.preventDefault(); set(filter, search.trim()); }}>
          <Input type="search" value={search} placeholder={t("search")} aria-label={t("search")} onChange={e => setSearch(e.target.value)} />
        </form>
      </div>
      {error && <Alert tone="error">{error}</Alert>}
      {!list ? !error && <Spinner /> : list.items.length === 0 ? <EmptyState icon="inbox" title={t("empty")} /> : (
        <div className="panel sup-panel">
          <ul className="sup-list">
            {list.items.map(x => <TicketRow key={x.id} t={x} />)}
          </ul>
          {list.nextCursor && (
            <div className="btn-row sup-more"><Button loading={more} onClick={() => void loadMore()}>{t("action.loadMore")}</Button></div>
          )}
        </div>
      )}
    </DeskFrame>
  );
}

function TicketRow({ t: x }: { t: Ticket }) {
  const t = useT();
  return (
    <li className={x.unread ? "unread" : undefined}>
      <Link to={`/admin/support/${x.id}`}>
        <span className="sup-dot" title={x.unread ? t("unread") : undefined} />
        <span className="sup-main">
          <b title={x.subject}><span className="sup-num">#{x.id}</span> {x.subject}</b>
          <small title={x.requesterName ? `${x.requesterName} · ${x.requesterEmail}` : x.requesterEmail}>
            {x.requesterName ? `${x.requesterName} · ` : ""}{x.requesterEmail || (x.requesterName ? "" : t("anonymous"))}
            {x.category && ` · ${t(`cat.${x.category}` as "cat.")}`}
            {x.source === "app" && ` · ${t("fromApp")}`}
            {x.tags.length > 0 && ` · ${x.tags.join(", ")}`}
          </small>
        </span>
        <span className="sup-side">
          {x.priority > 0 && <Status tone="danger">{t("prio.high")}</Status>}
          <Status tone={ticketTone(x.status)}>{t(`status.${x.status}`)}</Status>
          <small>{x.assignee ? (x.assignee.name || x.assignee.email) : ""}</small>
          <small>{t.date(x.updatedAt, "dateTime")}</small>
        </span>
      </Link>
    </li>
  );
}
