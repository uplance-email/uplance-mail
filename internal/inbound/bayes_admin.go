package inbound

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Admin API of the learning filter:
//
//	GET  /api/admin/inbound/bayes            -> BayesStatus
//	PUT  /api/admin/inbound/bayes/settings   <- BayesSettings -> BayesSettings
//	POST /api/admin/inbound/bayes/reset      <- {"scope":"global"|"user"|"all","userId":n} -> BayesStatus

// Daily counters in inbound_stats.
const (
	statBayesSpam      = "bayes_spam"       // classified spam (p >= 0.8)
	statBayesHam       = "bayes_ham"        // classified ham (p <= 0.2)
	statBayesUnsure    = "bayes_unsure"     // classified in between
	statBayesFalsePos  = "bayes_fp"         // classified spam, user said not spam
	statBayesFalseNeg  = "bayes_fn"         // classified ham, user said spam
	statBayesUnsureFix = "bayes_unsure_fix" // classified unsure, user decided
	statBayesLearnSpam = "bayes_learn_spam" // user signals trained as spam
	statBayesLearnHam  = "bayes_learn_ham"  // user signals trained as ham
)

// bayesAccuracyDays is the window of the accuracy figures.
const bayesAccuracyDays = 30

// ModelStats describes one model.
type ModelStats struct {
	UserID    int64     `json:"userId"` // 0 = global
	Email     string    `json:"email,omitempty"`
	Spam      int64     `json:"spam"`   // messages trained as spam
	Ham       int64     `json:"ham"`    // messages trained as ham
	Tokens    int64     `json:"tokens"` // distinct tokens stored
	Ready     bool      `json:"ready"`  // enough training to classify
	UpdatedAt time.Time `json:"updatedAt,omitzero"`
}

// BayesAccuracy is how often users corrected the classifier recently.
type BayesAccuracy struct {
	Days           int      `json:"days"`
	Classified     int64    `json:"classified"` // messages with a probability
	Spam           int64    `json:"spam"`
	Ham            int64    `json:"ham"`
	Unsure         int64    `json:"unsure"`
	FalsePositives int64    `json:"falsePositives"` // said spam, user: not spam
	FalseNegatives int64    `json:"falseNegatives"` // said ham, user: spam
	UnsureResolved int64    `json:"unsureResolved"` // said unsure, user decided
	LearnedSpam    int64    `json:"learnedSpam"`    // user signals trained
	LearnedHam     int64    `json:"learnedHam"`
	Accuracy       *float64 `json:"accuracy"` // 1 - (fp+fn)/(spam+ham); null without verdicts
}

// BayesStatus is the admin overview.
type BayesStatus struct {
	Settings     *BayesSettings `json:"settings"`
	Global       ModelStats     `json:"global"`
	Users        []ModelStats   `json:"users"` // largest first, at most 200
	UserModels   int            `json:"userModels"`
	Accuracy     BayesAccuracy  `json:"accuracy"`
	Queue        int64          `json:"queue"`                  // messages waiting to be trained
	Bootstrapped string         `json:"bootstrapped,omitempty"` // when the one-time bootstrap ran (RFC 3339)
}

func (s *service) bayesStatus(ctx context.Context) (*BayesStatus, error) {
	set := s.bayes.settings()
	out := &BayesStatus{Settings: set, Users: []ModelStats{}, Global: ModelStats{UserID: globalModel}, Queue: s.learner.pending.Load()}
	r := s.st.Reader()
	tokens := map[int64]int64{}
	rows, err := r.QueryContext(ctx, `SELECT user_id, count(*) FROM inbound_bayes_tokens GROUP BY user_id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var u, n int64
		if err := rows.Scan(&u, &n); err != nil {
			rows.Close()
			return nil, err
		}
		tokens[u] = n
	}
	rows.Close()
	rows, err = r.QueryContext(ctx, `SELECT m.user_id, coalesce(u.email, ''), m.spam, m.ham, m.updated_at
		FROM inbound_bayes_models m LEFT JOIN users u ON u.id = m.user_id
		ORDER BY m.user_id = 0 DESC, m.spam + m.ham DESC, m.user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m ModelStats
		var at int64
		if err := rows.Scan(&m.UserID, &m.Email, &m.Spam, &m.Ham, &at); err != nil {
			return nil, err
		}
		m.UpdatedAt = time.UnixMilli(at).UTC()
		m.Tokens = tokens[m.UserID]
		m.Ready = modelCounts{m.Spam, m.Ham}.ready(set)
		if m.UserID == globalModel {
			out.Global = m
			continue
		}
		out.UserModels++
		if len(out.Users) < 200 {
			out.Users = append(out.Users, m)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if v, ok, err := s.st.GetSetting(ctx, bootstrapKey); err == nil && ok {
		out.Bootstrapped = v
	}
	sums, err := s.stats.sums(ctx, bayesAccuracyDays)
	if err != nil {
		return nil, err
	}
	a := &out.Accuracy
	a.Days = bayesAccuracyDays
	a.Spam, a.Ham, a.Unsure = sums[statBayesSpam], sums[statBayesHam], sums[statBayesUnsure]
	a.Classified = a.Spam + a.Ham + a.Unsure
	a.FalsePositives, a.FalseNegatives, a.UnsureResolved = sums[statBayesFalsePos], sums[statBayesFalseNeg], sums[statBayesUnsureFix]
	a.LearnedSpam, a.LearnedHam = sums[statBayesLearnSpam], sums[statBayesLearnHam]
	if decided := a.Spam + a.Ham; decided > 0 {
		v := 1 - float64(min(a.FalsePositives+a.FalseNegatives, decided))/float64(decided)
		a.Accuracy = &v
	}
	return out, nil
}

// sums adds up every metric over the last n days, unflushed counts included.
func (s *stats) sums(ctx context.Context, n int) (map[string]int64, error) {
	since := dayOf(s.now().UTC().AddDate(0, 0, -(n - 1)))
	out := map[string]int64{}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT metric, sum(n) FROM inbound_stats WHERE day >= ? GROUP BY metric`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var v int64
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] += v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	for day, m := range s.pending {
		if day >= since {
			for k, v := range m {
				out[k] += v
			}
		}
	}
	s.mu.Unlock()
	return out, nil
}

func (s *service) bayesRoutes(a *app.App) {
	a.API.Admin("GET /api/admin/inbound/bayes", func(w http.ResponseWriter, r *http.Request) error {
		st, err := s.bayesStatus(r.Context())
		if err != nil {
			return err
		}
		httpapi.JSON(w, http.StatusOK, st)
		return nil
	})
	a.API.Admin("PUT /api/admin/inbound/bayes/settings", func(w http.ResponseWriter, r *http.Request) error {
		in := defaultBayesSettings()
		if err := httpapi.Decode(w, r, in); err != nil {
			return err
		}
		if errs := in.normalize(); errs != nil {
			return httpapi.Invalid(errs)
		}
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		if err := s.st.SetSetting(r.Context(), bayesSettingsKey, string(raw)); err != nil {
			return err
		}
		s.bayes.cur.Store(in)
		u := httpapi.UserFrom(r.Context())
		_ = s.st.Audit(r.Context(), store.AuditEntry{UserID: u.ID, Actor: "web", Action: "inbound.bayes.settings"})
		httpapi.JSON(w, http.StatusOK, in)
		return nil
	})
	a.API.Admin("POST /api/admin/inbound/bayes/reset", func(w http.ResponseWriter, r *http.Request) error {
		var in struct {
			Scope  string `json:"scope"`
			UserID int64  `json:"userId"`
		}
		if err := httpapi.Decode(w, r, &in); err != nil {
			return err
		}
		ctx := r.Context()
		var err error
		switch in.Scope {
		case "global":
			err = s.bayes.reset(ctx, globalModel, false)
		case "all":
			err = s.bayes.reset(ctx, 0, true)
		case "user":
			if in.UserID <= 0 {
				return httpapi.Invalid(map[string]string{"userId": "Choose a user."})
			}
			// One account's model: like every staff action on an account,
			// only below the actor's rank (store.User.MayActOn).
			if _, gerr := a.API.ActOn(ctx, in.UserID); errors.Is(gerr, store.ErrNotFound) {
				return httpapi.Invalid(map[string]string{"userId": "No such user."})
			} else if gerr != nil {
				return gerr
			}
			err = s.bayes.reset(ctx, in.UserID, false)
		default:
			return httpapi.Invalid(map[string]string{"scope": `must be "global", "user" or "all"`})
		}
		if err != nil {
			return err
		}
		u := httpapi.UserFrom(ctx)
		_ = s.st.Audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "inbound.bayes.reset"})
		st, err := s.bayesStatus(ctx)
		if err != nil {
			return err
		}
		httpapi.JSON(w, http.StatusOK, st)
		return nil
	})
}
