import { Link } from "react-router";
import { api } from "@/api";
import { useConfirm, useToast } from "@/components/providers";
import { Alert, Button, ButtonLink, Chip, EmptyState, Panel, Spinner, type ChipTone } from "@/components/ui";
import { useLoad } from "@/features/domains/util";
import type { PostingStatus } from "@/features/jobs/types";
import { AdminFrame } from "../AdminFrame";
import { useT } from "./i18n";
import type { AdminPosting } from "./types";
import "./jobs-admin.css";

export const statusTone = (s: PostingStatus): ChipTone => (s === "open" ? "open" : s === "closed" ? "disabled" : "default");

/** Asks, then deletes a posting with its applications. Resolves true when it was deleted. */
export function useDeletePosting() {
  const t = useT();
  const confirm = useConfirm();
  const toast = useToast();
  return async (p: AdminPosting): Promise<boolean> => {
    const n = p.applications?.total ?? 0;
    const ok = await confirm({
      title: t("del.confirm", { title: p.title || t("noTitle") }),
      body: n > 0 ? t("del.body", { count: n }) : t("del.bodyNone"),
      ok: t("a.delete"),
    });
    if (!ok) return false;
    try {
      await api.delete(`/api/admin/jobs/${p.id}`);
      toast(t("deleted"));
      return true;
    } catch (e) { toast.error(e); return false; }
  };
}

/** /admin/jobs — every posting with its status and application counts. */
export function JobsAdminPage() {
  const t = useT();
  const list = useLoad(signal => api.get<{ jobs: AdminPosting[] }>("/api/admin/jobs", { signal }), []);
  const del = useDeletePosting();
  const jobs = list.data?.jobs ?? null;

  return (
    <AdminFrame title={t("title")} text={t("text")}
      actions={<>
        <ButtonLink to="/jobs" icon="external" target="_blank" rel="noopener">{t("openPublic")}</ButtonLink>
        <ButtonLink to="/admin/jobs/new" variant="primary" icon="plus">{t("new")}</ButtonLink>
      </>}>
      {list.error && <Alert tone="error">{list.error}</Alert>}
      {!jobs ? !list.error && <Spinner /> : jobs.length === 0 ? (
        <EmptyState icon="users" title={t("empty")} actions={<ButtonLink to="/admin/jobs/new" variant="primary" icon="plus">{t("new")}</ButtonLink>}>
          {t("empty.text")}
        </EmptyState>
      ) : (
        <Panel flush className="jb-panel">
          <ul className="jb-list">
            {jobs.map(p => {
              const a = p.applications ?? { total: 0, new: 0 };
              const meta = [p.team, p.location, t(`place.${p.workplace}`), t(`type.${p.employmentType}`)].filter(Boolean).join(" · ");
              return (
                <li key={p.id}>
                  <div className="jb-main">
                    <div className="jb-title">
                      <Link to={`/admin/jobs/${p.id}`}>{p.title || t("noTitle")}</Link>
                      <Chip tone={statusTone(p.status)}>{t(`st.${p.status}`)}</Chip>
                    </div>
                    <small>{meta}</small>
                    <small>/jobs/{p.slug} · {t("updated", { date: t.date(p.updatedAt, "date") })}</small>
                  </div>
                  <Link className={a.new > 0 ? "jb-count jb-count-new" : "jb-count"} to={`/admin/jobs/${p.id}#applications`}>
                    {a.total > 0 ? t("apps", { new: a.new, total: a.total }) : t("apps.none")}
                  </Link>
                  <div className="jb-actions">
                    <ButtonLink to={`/admin/jobs/${p.id}`} square icon="edit" aria-label={t("a.edit")} tooltip={t("a.edit")} />
                    {p.status === "open" && (
                      <ButtonLink to={`/jobs/${encodeURIComponent(p.slug)}`} square icon="external" target="_blank" rel="noopener"
                        aria-label={t("a.view")} tooltip={t("a.view")} />
                    )}
                    <Button square variant="danger-ghost" icon="trash" aria-label={t("a.delete")} tooltip={t("a.delete")}
                      onClick={async () => { if (await del(p)) list.setData(d => d && { jobs: d.jobs.filter(x => x.id !== p.id) }); }} />
                  </div>
                </li>
              );
            })}
          </ul>
        </Panel>
      )}
    </AdminFrame>
  );
}
