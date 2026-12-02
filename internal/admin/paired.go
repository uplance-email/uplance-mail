package admin

// Paired address domains (internal/paired): which pairs are configured, and
// the owner's one-time backfill that gives every existing account its
// partner address and copies the role names.
//
//	GET  /api/admin/domains/paired             {env, pairs: [[a, b]], done: ["a:b"]}
//	POST /api/admin/domains/paired/backfill    {dryRun} -> paired.Report (owner only, audited)
//
// Only an explicit "dryRun": false writes; a missing field is a dry run.

import (
	"context"
	"encoding/json"
	"net/http"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/paired"
	"uplancemail/internal/store"
)

func (h *handlers) pairedRoutes() {
	h.a.API.Admin("GET /api/admin/domains/paired", h.getPaired)
	h.a.API.Staff(store.PermOwner, "POST /api/admin/domains/paired/backfill", h.pairedBackfill)
}

func (h *handlers) getPaired(w http.ResponseWriter, r *http.Request) error {
	pairs := paired.Load(h.a.Cfg).List()
	if pairs == nil {
		pairs = [][2]string{}
	}
	done := []string{}
	if v, ok, err := h.st.GetSetting(r.Context(), paired.SettingBackfillDone); err != nil {
		return err
	} else if ok {
		_ = json.Unmarshal([]byte(v), &done)
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"env": paired.Env, "pairs": pairs, "done": done})
	return nil
}

func (h *handlers) pairedBackfill(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		DryRun *bool `json:"dryRun"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	dryRun := in.DryRun == nil || *in.DryRun
	pairs := paired.Load(h.a.Cfg)
	if pairs.Len() == 0 {
		return httpapi.Conflict("no_pairs", "No paired domains are configured ("+paired.Env+").")
	}
	rep, err := RunBackfill(context.WithoutCancel(r.Context()), h.st, pairs, dryRun, func(action string, detail map[string]any) {
		h.audit(r, action, "", detail)
	})
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, rep)
	return nil
}

// pairedSignupGuard refuses to open sign-up on the newer domain of a pair
// before its backfill has completed (paired.SignupBlocked): until then a
// name could be taken there before its owner on the other domain got it.
func (h *handlers) pairedSignupGuard(ctx context.Context, domain string) error {
	blocked, err := paired.Load(h.a.Cfg).SignupBlocked(ctx, h.st, domain)
	if err != nil {
		return err
	}
	if blocked {
		return httpapi.Conflict("pair_backfill_pending",
			"Run the backfill of the paired domains first (Paired address domains, below), then open sign-up here.")
	}
	return nil
}

// RunBackfill runs paired.Backfill with its audit trail: a start entry before
// a real run, and the result (also the partial one of a run that failed).
// The admin panel and the CLI use it alike; ctx should not be cancelled by a
// client going away (a real run must finish what it started).
func RunBackfill(ctx context.Context, st *store.Store, pairs paired.Pairs, dryRun bool, audit func(action string, detail map[string]any)) (*paired.Report, error) {
	const action = "domain.pair_backfill"
	if dryRun {
		rep, err := paired.Backfill(ctx, st, pairs, true)
		if err == nil {
			audit(action+"_dry_run", rep.AuditDetail())
		}
		return rep, err
	}
	pl := make([]string, 0)
	for _, p := range pairs.List() {
		pl = append(pl, p[0]+":"+p[1])
	}
	audit(action+"_start", map[string]any{"pairs": pl})
	rep, err := paired.Backfill(ctx, st, pairs, false)
	if err != nil {
		detail := map[string]any{"error": err.Error()}
		if rep != nil {
			for k, v := range rep.AuditDetail() {
				detail[k] = v
			}
		}
		audit(action+"_failed", detail)
		return nil, err
	}
	audit(action, rep.AuditDetail())
	return rep, nil
}
