// Sending pools (GET /api/admin/outbound/pools, docs/BULK.md): per pool
// its addresses, which one is active, each address's warm-up day and
// today's count against its cap, and switching the active address.

import { api } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, Chip, EmptyState, Meter, Panel, PanelHead, Row, Rows, Spinner, Status } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import { AdminFrame } from "../AdminFrame";
import { useT } from "./i18n";
import type { Pool, PoolAddr, Pools } from "./types";
import "./pools.css";

export function PoolsPage() {
  const t = useT();
  const toast = useToast();
  const confirm = useConfirm();
  const { data, error, reload } = useLoad(signal => api.get<Pools>("/api/admin/outbound/pools", { signal }), []);

  const activate = async (pool: Pool, a: PoolAddr) => {
    if (!(await confirm({ title: t("switch.title", { pool: pool.name, host: a.host }), body: t("switch.body"), ok: t("addr.makeActive") }))) return;
    try {
      await api.put(`/api/admin/outbound/pools/${encodeURIComponent(pool.name)}/active`, { host: a.host });
      toast(t("switch.done", { pool: pool.name, host: a.host }));
      void reload();
    } catch (e) { toast.error(e); }
  };

  return (
    <AdminFrame title={t("page.title")} text={t("page.text")}>
      {error && <Alert tone="error">{error}</Alert>}
      {!data ? !error && <Spinner /> : data.pools.length === 0 ? (
        <Panel><EmptyState icon="server" title={t("page.none")}>{t("page.noneText")}</EmptyState></Panel>
      ) : (
        <>
          <Alert icon="activity">
            {t("page.warmup", { start: t.number(data.warmup.start), factor: t.number(data.warmup.factor), target: t.number(data.warmup.target) })}
            {data.spfInclude && <> {t("page.spf", { record: `v=spf1 include:${data.spfInclude} -all` })}</>}
          </Alert>
          {data.pools.map(pool => (
            <Panel key={pool.name}>
              <PanelHead title={pool.name} icon="send" aside={<span className="hint">
                {t("pool.users", { count: pool.users })}{pool.tiers.length > 0 && <> · {t("pool.tiers", { list: pool.tiers.join(", ") })}</>}
                {" · "}{t("pool.queued", { count: pool.queued })}
              </span>} />
              <Rows className="pool-addrs">
                {pool.addrs.map(a => (
                  <Row key={a.host} icon="server" title={<span className="mono">{a.ip}</span>}
                    sub={<>
                      <span className="mono">{a.host}</span>
                      {" · "}{a.firstDay ? (a.atTarget ? t("addr.warm") : t("addr.dayValue", { day: a.warmupDay + 1 })) : t("addr.unused")}
                      {a.firstDay && <> · {t("addr.since")} {t.date(a.firstDay + "T00:00:00Z", "date")}</>}
                    </>}
                    aside={<div className="pool-addr-aside">
                      <Meter label={t("addr.today")} detail={t("addr.todayValue", { sent: t.number(a.today), cap: t.number(a.cap) })} value={a.today} max={a.cap || 1} />
                      {a.active
                        ? <Status tone="ok">{t("addr.active")}</Status>
                        : <><Chip>{t("addr.reserve")}</Chip><Button size="sm" onClick={() => void activate(pool, a)}>{t("addr.makeActive")}</Button></>}
                    </div>} />
                ))}
              </Rows>
            </Panel>
          ))}
        </>
      )}
    </AdminFrame>
  );
}
