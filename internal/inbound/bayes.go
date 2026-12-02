package inbound

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"uplancemail/internal/mailmsg"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
)

// The learning spam filter: a Naive Bayes classifier in the style of
// SpamBayes / Bogofilter (Robinson's token probabilities, Fisher's
// chi-squared combining). Every user has a model trained from their own
// spam / not-spam signals; the global model (user_id 0) learns from all
// users. Mail for a single local user is classified with that user's model
// once it has enough training, otherwise with the global model. Training
// is asynchronous (bayes_learn.go); classification is one indexed lookup
// of the message's tokens.

// bayesSettingsKey holds BayesSettings as JSON.
const bayesSettingsKey = "inbound.bayes"

// BayesSettings is the admin configuration of the learning filter.
type BayesSettings struct {
	Enabled bool    `json:"enabled"` // classify incoming mail (and add X-Spam-Bayes)
	Learn   bool    `json:"learn"`   // train from users' spam / not-spam actions
	Weight  float64 `json:"weight"`  // multiplies the score contribution (+6 / -3 at weight 1); 0-3
	MinSpam int     `json:"minSpam"` // a model is used only after this many spam messages ...
	MinHam  int     `json:"minHam"`  // ... and this many ham messages
}

func defaultBayesSettings() *BayesSettings {
	return &BayesSettings{Enabled: true, Learn: true, Weight: 1, MinSpam: 50, MinHam: 50}
}

func (b *BayesSettings) normalize() map[string]string {
	errs := map[string]string{}
	if b.Weight < 0 || b.Weight > 3 || math.IsNaN(b.Weight) {
		errs["weight"] = "must be 0-3"
	}
	if b.MinSpam < 1 || b.MinSpam > 100000 {
		errs["minSpam"] = "must be 1-100000"
	}
	if b.MinHam < 1 || b.MinHam > 100000 {
		errs["minHam"] = "must be 1-100000"
	}
	if len(errs) == 0 {
		return nil
	}
	return errs
}

func loadBayesSettings(ctx context.Context, st *store.Store) (*BayesSettings, error) {
	s := defaultBayesSettings()
	v, ok, err := st.GetSetting(ctx, bayesSettingsKey)
	if err != nil || !ok || v == "" {
		return s, err
	}
	if err := json.Unmarshal([]byte(v), s); err != nil {
		return defaultBayesSettings(), fmt.Errorf("inbound: stored bayes settings unreadable: %w", err)
	}
	if errs := s.normalize(); errs != nil {
		return defaultBayesSettings(), fmt.Errorf("inbound: stored bayes settings invalid: %v", errs)
	}
	return s, nil
}

// Classifier constants (SpamBayes defaults).
const (
	bayesStrength   = 0.45 // Robinson's s: weight of the prior for rare tokens
	bayesPrior      = 0.5  // Robinson's x: probability of an unknown token
	bayesMinDev     = 0.1  // tokens closer than this to 0.5 are ignored
	bayesMaxClues   = 150  // most extreme tokens used
	bayesSpamCutoff = 0.8  // at or above: spam (scores up to +6)
	bayesHamCutoff  = 0.2  // at or below: ham (scores down to -3)
	bayesMaxPoints  = 6
	bayesMinPoints  = -3
	globalModel     = 0 // user_id of the global model
)

// bayesPoints maps a spam probability to a score contribution: 0 in the
// unsure band, rising linearly to +6 at 1.0 and falling to -3 at 0.0.
func bayesPoints(p, weight float64) float64 {
	var pts float64
	switch {
	case p >= bayesSpamCutoff:
		pts = bayesMaxPoints * (p - bayesSpamCutoff) / (1 - bayesSpamCutoff)
	case p <= bayesHamCutoff:
		pts = bayesMinPoints * (bayesHamCutoff - p) / bayesHamCutoff
	}
	return math.Round(pts*weight*10) / 10
}

// bayesClass names the verdict band of p.
func bayesClass(p float64) string {
	switch {
	case p >= bayesSpamCutoff:
		return "spam"
	case p <= bayesHamCutoff:
		return "ham"
	}
	return "unsure"
}

// modelCounts is the number of messages a model was trained with.
type modelCounts struct{ Spam, Ham int64 }

func (m modelCounts) ready(set *BayesSettings) bool {
	return m.Spam >= int64(set.MinSpam) && m.Ham >= int64(set.MinHam)
}

type tokenCounts struct{ spam, ham int64 }

// Bounds of the models. Sign-up is open, so one account must not be able to
// steer the global model everyone falls back on, nor grow the token table
// without limit.
const (
	bayesGlobalDailyCap = 200       // a user's trainings per 24h that also teach the global model
	bayesUserTokenCap   = 100_000   // token rows of a user's model
	bayesGlobalTokenCap = 2_000_000 // token rows of the global model
)

// bayes is the model store.
type bayes struct {
	st  *store.Store
	now func() time.Time

	// Overrides of the bounds above; 0 = the default (tests lower them).
	globalDailyCap, userTokenCap, globalTokenCap int64

	cur atomic.Pointer[BayesSettings]
}

func orDefault(v, def int64) int64 {
	if v > 0 {
		return v
	}
	return def
}

// tokenCap is the most token rows model may hold.
func (b *bayes) tokenCap(model int64) int64 {
	if model == globalModel {
		return orDefault(b.globalTokenCap, bayesGlobalTokenCap)
	}
	return orDefault(b.userTokenCap, bayesUserTokenCap)
}

func (b *bayes) settings() *BayesSettings { return b.cur.Load() }

func (b *bayes) counts(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, userID int64) (modelCounts, error) {
	var c modelCounts
	err := q.QueryRowContext(ctx, `SELECT spam, ham FROM inbound_bayes_models WHERE user_id = ?`, userID).Scan(&c.Spam, &c.Ham)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return c, err
}

// lookup reads the counts of the hashed tokens in one model.
func (b *bayes) lookup(ctx context.Context, userID int64, hashes []int64) (map[int64]tokenCounts, error) {
	out := make(map[int64]tokenCounts, len(hashes))
	const chunk = 500
	for i := 0; i < len(hashes); i += chunk {
		part := hashes[i:min(i+chunk, len(hashes))]
		args := make([]any, 0, len(part)+1)
		args = append(args, userID)
		for _, h := range part {
			args = append(args, h)
		}
		rows, err := b.st.Reader().QueryContext(ctx, `SELECT token, spam, ham FROM inbound_bayes_tokens
			WHERE user_id = ? AND token IN (?`+strings.Repeat(",?", len(part)-1)+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var h int64
			var c tokenCounts
			if err := rows.Scan(&h, &c.spam, &c.ham); err != nil {
				rows.Close()
				return nil, err
			}
			out[h] = c
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// bayesResult is one classification.
type bayesResult struct {
	Ready  bool    // a model had enough training; Prob is meaningful
	Model  string  // "user" or "global"
	Prob   float64 // spam probability 0..1
	Clues  int     // tokens that decided
	Counts modelCounts
}

// header is the value of X-Spam-Bayes.
func (r *bayesResult) header(points float64) string {
	if !r.Ready {
		return fmt.Sprintf("untrained (spam=%d ham=%d)", r.Counts.Spam, r.Counts.Ham)
	}
	return fmt.Sprintf("%.4f (%s, %s, %d clues, %+.1f)", r.Prob, bayesClass(r.Prob), r.Model, r.Clues, points)
}

// classify picks the model (userID's when ready, else the global one; userID
// 0 = global only) and computes the spam probability of the tokens.
func (b *bayes) classify(ctx context.Context, userID int64, hashes []int64, set *BayesSettings) (*bayesResult, error) {
	r := b.st.Reader()
	model, name := int64(globalModel), "global"
	gc, err := b.counts(ctx, r, globalModel)
	if err != nil {
		return nil, err
	}
	c := gc
	if userID != globalModel {
		uc, err := b.counts(ctx, r, userID)
		if err != nil {
			return nil, err
		}
		if uc.ready(set) {
			model, name, c = userID, "user", uc
		}
	}
	res := &bayesResult{Model: name, Counts: c, Prob: 0.5}
	if !c.ready(set) {
		return res, nil
	}
	res.Ready = true
	counts, err := b.lookup(ctx, model, hashes)
	if err != nil {
		return nil, err
	}
	res.Prob, res.Clues = combine(counts, c)
	return res, nil
}

// tokenProb is Robinson's f(w): the token's spam ratio, pulled towards the
// prior while it has been seen only a few times.
func tokenProb(t tokenCounts, c modelCounts) float64 {
	sr := math.Min(1, float64(t.spam)/math.Max(1, float64(c.Spam)))
	hr := math.Min(1, float64(t.ham)/math.Max(1, float64(c.Ham)))
	if sr+hr == 0 {
		return bayesPrior
	}
	p := sr / (sr + hr)
	n := float64(t.spam + t.ham)
	return (bayesStrength*bayesPrior + n*p) / (bayesStrength + n)
}

// combine is Fisher's method over the most extreme token probabilities
// (SpamBayes chi2_spamprob).
func combine(counts map[int64]tokenCounts, c modelCounts) (float64, int) {
	probs := make([]float64, 0, len(counts))
	for _, t := range counts {
		p := tokenProb(t, c)
		if math.Abs(p-0.5) >= bayesMinDev {
			probs = append(probs, p)
		}
	}
	if len(probs) == 0 {
		return 0.5, 0
	}
	sort.Slice(probs, func(i, j int) bool { return math.Abs(probs[i]-0.5) > math.Abs(probs[j]-0.5) })
	if len(probs) > bayesMaxClues {
		probs = probs[:bayesMaxClues]
	}
	var lnS, lnH float64
	for _, p := range probs {
		lnS += math.Log(1 - p)
		lnH += math.Log(p)
	}
	n := len(probs)
	s := 1 - chi2Q(-2*lnS, 2*n)
	h := 1 - chi2Q(-2*lnH, 2*n)
	return (s - h + 1) / 2, n
}

// chi2Q is the probability that chi-squared with v (even) degrees of
// freedom is at least x2.
func chi2Q(x2 float64, v int) float64 {
	m := x2 / 2
	sum := math.Exp(-m)
	term := sum
	for i := 1; i < v/2; i++ {
		term *= m / float64(i)
		sum += term
	}
	return math.Min(sum, 1)
}

// ---------------------------------------------------------------- training

const (
	classHam  = 0
	classSpam = 1
)

// trainOutcome says what a training call changed.
type trainOutcome int

const (
	trainUnchanged trainOutcome = iota // already trained the same way
	trainLearned                       // first training of the message
	trainReversed                      // was trained the other way: unlearned and relearned
)

// classDelta is the (spam, ham) count change of learning (sign 1) or
// unlearning (sign -1) one message of class.
func classDelta(class int, sign int64) (int64, int64) {
	if class == classSpam {
		return sign, 0
	}
	return 0, sign
}

// train records that userID's message (blob) is spam or ham, updating the
// user's and the global model. A message trained the other way before is
// unlearned first; one trained the same way is left alone. Only the first
// globalDailyCap trainings of a user per 24h reach the global model; the
// trained row remembers what the global model holds of this one (column
// global, see globalHolds*), so a later reversal unlearns from it only what
// was learned there, and a message is never counted twice.
//
// shared is false when the server cannot tell that hashes are the message's
// own tokens (text the browser decrypted): then only the user's model
// changes. The global model is neither taught nor unlearned from such text,
// since made-up tokens would let any account steer (or wear down) the model
// everyone falls back on; a verified earlier contribution stays there, and
// the row keeps saying so.
func (b *bayes) train(ctx context.Context, userID, blobID int64, hashes []int64, spam, shared bool, source string) (trainOutcome, error) {
	class := classHam
	if spam {
		class = classSpam
	}
	out := trainUnchanged
	now := b.now()
	day := now.Unix() / 86400
	err := b.st.Write(ctx, func(tx *store.Tx) error {
		out = trainUnchanged
		var old, oldGlobal int
		exists := true
		err := tx.QueryRowContext(ctx, `SELECT class, global FROM inbound_bayes_trained WHERE user_id = ? AND blob_id = ?`,
			userID, blobID).Scan(&old, &oldGlobal)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			exists = false
			out = trainLearned
		case err != nil:
			return err
		case old != class:
			out = trainReversed
		}
		// held: the class the global model holds of this message, or -1.
		held := -1
		if exists {
			switch oldGlobal {
			case globalHoldsClass:
				held = old
			case globalHoldsOther:
				held = classHam + classSpam - old
			}
		}
		if out == trainUnchanged && (!shared || held == class) {
			return nil
		}
		var dSpam, dHam int64
		switch out {
		case trainLearned:
			dSpam, dHam = classDelta(class, 1)
		case trainReversed:
			s, h := classDelta(class, 1)
			us, uh := classDelta(old, -1)
			dSpam, dHam = s+us, h+uh
		}
		// The global model: a verified training it does not hold yet
		// replaces what it holds of the message, within the user's daily
		// share. What it already holds is never taught again.
		newHeld := held
		var gSpam, gHam int64
		if shared && held != class {
			if held >= 0 {
				gSpam, gHam = classDelta(held, -1)
				newHeld = -1
			}
			// The user's recent trainings that reached it (this one
			// included if it is a recent reversal).
			var recent int64
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM inbound_bayes_trained
				WHERE user_id = ? AND global <> 0 AND trained_at >= ?`,
				userID, now.Add(-24*time.Hour).UnixMilli()).Scan(&recent); err != nil {
				return err
			}
			if recent < orDefault(b.globalDailyCap, bayesGlobalDailyCap) {
				s, h := classDelta(class, 1)
				gSpam, gHam = gSpam+s, gHam+h
				newHeld = class
			}
		}
		for _, d := range []struct{ model, spam, ham int64 }{{userID, dSpam, dHam}, {globalModel, gSpam, gHam}} {
			if d.spam == 0 && d.ham == 0 {
				continue
			}
			added, err := applyTokens(ctx, tx, d.model, hashes, d.spam, d.ham, day, b.tokenCap(d.model))
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO inbound_bayes_models (user_id, spam, ham, updated_at, tokens) VALUES (?, ?, ?, ?, ?)
				ON CONFLICT (user_id) DO UPDATE SET spam = max(spam + ?, 0), ham = max(ham + ?, 0), updated_at = excluded.updated_at,
					tokens = tokens + excluded.tokens`,
				d.model, max(d.spam, 0), max(d.ham, 0), now.UnixMilli(), added, d.spam, d.ham); err != nil {
				return err
			}
		}
		global := globalHoldsNothing
		switch {
		case newHeld == class:
			global = globalHoldsClass
		case newHeld >= 0:
			global = globalHoldsOther
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO inbound_bayes_trained (user_id, blob_id, class, source, trained_at, global) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (user_id, blob_id) DO UPDATE SET class = excluded.class, source = excluded.source, trained_at = excluded.trained_at,
				global = excluded.global`,
			userID, blobID, class, source, now.UnixMilli(), global)
		return err
	})
	return out, err
}

// What the global model holds of a trained message (inbound_bayes_trained
// .global). globalHoldsOther is left by an unverified reversal: the row's
// class changed, the global model's verified contribution did not.
const (
	globalHoldsNothing = 0
	globalHoldsClass   = 1 // the row's class
	globalHoldsOther   = 2 // the other class
)

// applyTokens adds dSpam / dHam (each -1, 0 or +1) to the tokens of model
// and returns how many token rows it created. A model holding limit rows
// only updates the tokens it already knows, so the table stays bounded
// however much is trained (prune frees room again).
func applyTokens(ctx context.Context, tx *store.Tx, model int64, hashes []int64, dSpam, dHam, day, limit int64) (int64, error) {
	learn := dSpam > 0 || dHam > 0
	seen := int64(0) // unlearning leaves seen alone
	if learn {
		seen = day
	}
	upd, err := tx.PrepareContext(ctx, `UPDATE inbound_bayes_tokens SET spam = max(spam + ?, 0), ham = max(ham + ?, 0), seen = max(seen, ?)
		WHERE user_id = ? AND token = ?`)
	if err != nil {
		return 0, err
	}
	defer upd.Close()
	var missing []int64
	for _, h := range hashes {
		res, err := upd.ExecContext(ctx, dSpam, dHam, seen, model, h)
		if err != nil {
			return 0, err
		}
		if n, err := res.RowsAffected(); err == nil && n == 0 && learn {
			missing = append(missing, h)
		}
	}
	if len(missing) == 0 {
		return 0, nil
	}
	var rows int64
	err = tx.QueryRowContext(ctx, `SELECT tokens FROM inbound_bayes_models WHERE user_id = ?`, model).Scan(&rows)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	missing = missing[:max(0, min(int64(len(missing)), limit-rows))]
	ins, err := tx.PrepareContext(ctx, `INSERT INTO inbound_bayes_tokens (user_id, token, spam, ham, seen) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (user_id, token) DO NOTHING`)
	if err != nil {
		return 0, err
	}
	defer ins.Close()
	var added int64
	for _, h := range missing {
		res, err := ins.ExecContext(ctx, model, h, max(dSpam, 0), max(dHam, 0), day)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		added += n
	}
	return added, nil
}

// prune removes tokens that carry no information any more: seen once and
// not for two weeks, untouched for a year, zeroed by unlearning, or of a
// deleted user. It works in batches so other writers are not starved.
func (b *bayes) prune(ctx context.Context) (int64, error) {
	day := b.now().Unix() / 86400
	var total int64
	for i := 0; i < 200; i++ {
		var n int64
		err := b.st.Write(ctx, func(tx *store.Tx) error {
			n = 0
			rows, err := tx.QueryContext(ctx, `DELETE FROM inbound_bayes_tokens WHERE (user_id, token) IN (
				SELECT user_id, token FROM inbound_bayes_tokens
				WHERE (spam + ham <= 1 AND seen < ?) OR seen < ? OR (spam = 0 AND ham = 0)
					OR (user_id <> 0 AND user_id NOT IN (SELECT id FROM users))
				LIMIT 5000) RETURNING user_id`, day-14, day-365)
			if err != nil {
				return err
			}
			// Keep the models' row counts (the token cap) in step.
			freed := map[int64]int64{}
			for rows.Next() {
				var u int64
				if err := rows.Scan(&u); err != nil {
					rows.Close()
					return err
				}
				freed[u]++
				n++
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return err
			}
			for u, k := range freed {
				if _, err := tx.ExecContext(ctx, `UPDATE inbound_bayes_models SET tokens = max(tokens - ?, 0) WHERE user_id = ?`, k, u); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return total, err
		}
		total += n
		if n < 5000 {
			break
		}
	}
	err := b.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_bayes_models WHERE user_id <> 0 AND user_id NOT IN (SELECT id FROM users)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM inbound_bayes_trained WHERE trained_at < ? OR user_id NOT IN (SELECT id FROM users)`,
			b.now().AddDate(-1, 0, 0).UnixMilli())
		return err
	})
	return total, err
}

// reset forgets a model: the global one (userID 0) or one user's. all
// wipes every model and training record.
func (b *bayes) reset(ctx context.Context, userID int64, all bool) error {
	return b.st.Write(ctx, func(tx *store.Tx) error {
		if all {
			for _, q := range []string{`DELETE FROM inbound_bayes_tokens`, `DELETE FROM inbound_bayes_models`, `DELETE FROM inbound_bayes_trained`} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return err
				}
			}
			return nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_bayes_tokens WHERE user_id = ?`, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_bayes_models WHERE user_id = ?`, userID); err != nil {
			return err
		}
		if userID != globalModel {
			// Retraining the user's messages must count again.
			_, err := tx.ExecContext(ctx, `DELETE FROM inbound_bayes_trained WHERE user_id = ?`, userID)
			return err
		}
		// The global model holds nothing any more: a reversal must not
		// unlearn from it what an earlier training added.
		_, err := tx.ExecContext(ctx, `UPDATE inbound_bayes_trained SET global = 0`)
		return err
	})
}

// ---------------------------------------------------------------- check

// bodyKey stores the parsed body (spamCheck) for the Bayes check.
type bodyKey struct{}

// bayesPointsKey stores the score the Bayes check added (float64).
type bayesPointsKey struct{}

// bayesCheck classifies the message and adds the result to the score.
type bayesCheck struct{ svc *service }

func (*bayesCheck) Name() string { return "bayes" }

func (c *bayesCheck) CheckData(ctx context.Context, m *smtpin.Message) smtpin.Decision {
	set := c.svc.bayes.settings()
	if !set.Enabled || c.svc.trusted(m.Session) {
		return smtpin.Continue()
	}
	body, _ := m.Session.Get(bodyKey{}).(*mailmsg.Body)
	hashes := hashTokens(tokenize(m.Header, body, c.svc.hostname))
	res, err := c.svc.bayes.classify(ctx, singleUser(m.Session.Rcpts), hashes, set)
	if err != nil {
		c.svc.log.Warn("bayes classification", "err", err)
		return smtpin.Continue()
	}
	var pts float64
	if res.Ready {
		pts = bayesPoints(res.Prob, set.Weight)
		if pts != 0 {
			m.AddScore(pts, "bayes="+bayesClass(res.Prob))
			m.Session.Set(bayesPointsKey{}, pts) // the verdict keeps them out of the reject decision
		}
		c.svc.stats.inc("bayes_" + bayesClass(res.Prob))
	}
	m.AddHeader("X-Spam-Bayes", res.header(pts))
	return smtpin.Continue()
}

// singleUser returns the local user all recipients belong to, or 0 when
// the message goes to several users (or none): the global model decides.
func singleUser(rcpts []smtpin.Recipient) int64 {
	var u int64
	for _, r := range rcpts {
		if r.Route == nil {
			continue
		}
		for _, id := range r.Route.Users {
			if u != 0 && u != id {
				return globalModel
			}
			u = id
		}
	}
	return u
}

// parseBayesHeader reads the probability back from a stored X-Spam-Bayes
// value; ok is false for "untrained" or a missing field.
func parseBayesHeader(v string) (float64, bool) {
	f := strings.Fields(v)
	if len(f) == 0 {
		return 0, false
	}
	p, err := strconv.ParseFloat(f[0], 64)
	if err != nil || p < 0 || p > 1 {
		return 0, false
	}
	return p, true
}
