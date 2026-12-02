package dmarcreports

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/crypt"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

const (
	batchSize    = 200 // messages per mailbox and run
	rdnsBatch    = 100 // lookups per run
	rdnsTTL      = 7 * 24 * time.Hour
	rdnsTimeout  = 4 * time.Second
	kickDebounce = 3 * time.Second
)

// loop runs the scan on a timer, on Kick, and shortly after new mail in a
// report mailbox.
func (s *service) loop(ctx context.Context) {
	sub := s.a.Bus.SubscribeAll(256)
	defer sub.Close()
	tick := time.NewTicker(s.interval)
	defer tick.Stop()
	soon := time.NewTimer(5 * time.Second) // first run shortly after start
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	defer soon.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-prune.C:
			s.prune(ctx, time.Now())
		case <-tick.C:
			s.RunOnce(ctx)
		case <-s.kick:
			s.RunOnce(ctx)
		case <-soon.C:
			s.prune(ctx, time.Now())
			s.RunOnce(ctx)
		case ev := <-sub.C:
			if sub.Overflowed() || (ev.Type == events.MessageAdded && s.isWatched(ev.UserID)) {
				soon.Reset(kickDebounce)
			}
		}
	}
}

func (s *service) isWatched(userID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.watched[userID]
}

// RunOnce scans every report mailbox, then resolves pending reverse DNS.
func (s *service) RunOnce(ctx context.Context) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	s.mu.Lock()
	s.status.Running = true
	s.mu.Unlock()
	defer func() {
		now := time.Now().UTC()
		s.mu.Lock()
		s.status.Running = false
		s.status.LastRunAt = &now
		s.mu.Unlock()
	}()

	addrs, err := s.mailboxes(ctx)
	if err != nil {
		s.a.Log.Warn("dmarcreports: settings", "err", err)
		return
	}
	watched := map[int64]bool{}
	for _, addr := range addrs {
		u, err := s.st.UserByEmail(ctx, addr)
		if err != nil {
			s.fail(addr, "", fmt.Errorf("report mailbox: %w", err))
			continue
		}
		watched[u.ID] = true
		if err := s.scanUser(ctx, u, addr); err != nil && ctx.Err() == nil {
			s.a.Log.Warn("dmarcreports: scan", "mailbox", addr, "err", err)
			s.fail(addr, "", err)
		}
	}
	s.mu.Lock()
	s.watched = watched
	s.mu.Unlock()
	s.resolvePending(ctx)
}

func (s *service) fail(mailbox, subject string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := IngestFail{At: time.Now().UTC(), Mailbox: mailbox, Subject: subject, Error: err.Error()}
	s.status.RecentError = append([]IngestFail{f}, s.status.RecentError...)
	if len(s.status.RecentError) > 10 {
		s.status.RecentError = s.status.RecentError[:10]
	}
}

type pendingMsg struct {
	id   int64
	uid  uint32
	size int64
}

// scanUser handles the not yet marked messages in the user's INBOX.
func (s *service) scanUser(ctx context.Context, u *store.User, addr string) error {
	inbox, err := s.st.MailboxBySpecialUse(ctx, u.ID, "inbox")
	if err != nil {
		return fmt.Errorf("inbox: %w", err)
	}
	for range 25 { // a backlog of up to 5000 messages per run
		n, err := s.scanBatch(ctx, u, inbox.ID, addr)
		if err != nil || n < batchSize {
			return err
		}
	}
	return nil
}

func (s *service) scanBatch(ctx context.Context, u *store.User, mailboxID int64, addr string) (int, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id, uid, size FROM messages
		WHERE mailbox_id = ? AND (' ' || lower(keywords) || ' ') NOT LIKE ? AND (flags & ?) = 0
		ORDER BY uid LIMIT ?`, mailboxID, "% "+strings.ToLower(Keyword)+" %", int(store.FlagDeleted), batchSize)
	if err != nil {
		return 0, err
	}
	var todo []pendingMsg
	for rows.Next() {
		var p pendingMsg
		if err := rows.Scan(&p.id, &p.uid, &p.size); err != nil {
			rows.Close()
			return 0, err
		}
		todo = append(todo, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, p := range todo {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if err := s.handleMessage(ctx, u, mailboxID, addr, p); err != nil {
			return 0, err
		}
	}
	return len(todo), nil
}

// errUnauthenticated: a report mail that did not pass DMARC at our MX.
var errUnauthenticated = errors.New("report mail not authenticated (no DMARC pass at our MX): reports not stored")

// handleMessage parses one message, stores its reports and sets the
// keyword. Parse problems are recorded, not retried.
func (s *service) handleMessage(ctx context.Context, u *store.User, mailboxID int64, addr string, p pendingMsg) error {
	var res *MailResult
	var perr error
	subject := ""
	if p.size > MaxMessageSize {
		perr = fmt.Errorf("message larger than %d bytes", MaxMessageSize)
	} else {
		m, err := s.st.MessageByID(ctx, u.ID, p.id)
		if errors.Is(err, store.ErrNotFound) {
			return nil // moved or deleted meanwhile
		}
		if err != nil {
			return err
		}
		// Report mailboxes are never keyed; a sealed message here is recorded
		// as unreadable instead of being retried forever.
		f, err := s.st.OpenMessage(ctx, m)
		if errors.Is(err, crypt.ErrLocked) {
			perr = err
		} else if err != nil {
			return err
		} else {
			res, perr = ParseMessage(f)
			f.Close()
			if res != nil && res.Subject == "" {
				res.Subject = m.Subject
			}
		}
	}
	if res != nil {
		subject = res.Subject
	}
	// Only authenticated report mail counts (auth.go).
	sender := ""
	if res != nil {
		auth := reportAuth(res.AuthResults, s.a.Cfg.Hostname)
		if auth.checked && auth.sender == "" && res.count() > 0 {
			perr, res = errUnauthenticated, nil
		} else {
			sender = auth.sender
		}
	}
	var stored, dups, tlsStored, tlsDups int64
	// Each DMARC report in transactions of its own (db.go); the TLS
	// reports (small) and the keyword in the last one. A retry after a
	// failure in between finds the stored reports known.
	if res != nil {
		for _, fb := range res.Reports {
			ok, err := s.insertReport(ctx, fb, addr, res.Subject, sender)
			if err != nil {
				return err
			}
			if ok {
				stored++
			} else {
				dups++
			}
		}
	}
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		tlsStored, tlsDups = 0, 0
		if res != nil {
			for _, tr := range res.TLSReports {
				ok, err := insertTLSReport(ctx, tx, tr, addr, res.Subject, sender)
				if err != nil {
					return err
				}
				if ok {
					tlsStored++
				} else {
					tlsDups++
				}
			}
		}
		_, err := tx.StoreFlags(ctx, store.StoreFlagsParams{MailboxID: mailboxID, Sel: store.UIDSel{UIDs: []uint32{p.uid}},
			Op: store.FlagsAdd, Keywords: []string{Keyword}})
		return err
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.status.Scanned++
	s.status.Stored += stored
	s.status.Duplicates += dups
	s.status.TLSStored += tlsStored
	s.status.TLSDuplicates += tlsDups
	s.mu.Unlock()
	var bad error
	switch {
	case perr != nil && !errors.Is(perr, ErrNoReport):
		bad = perr
	case res != nil && len(res.Errors) > 0:
		bad = errors.Join(res.Errors...)
	}
	if bad != nil {
		s.mu.Lock()
		s.status.Failed++
		s.mu.Unlock()
		s.fail(addr, subject, bad)
		s.a.Log.Info("dmarcreports: unusable report mail", "mailbox", addr, "uid", p.uid, "err", bad)
	}
	if stored > 0 || tlsStored > 0 {
		s.a.Log.Info("dmarcreports: stored reports", "mailbox", addr, "uid", p.uid, "new", stored, "duplicates", dups,
			"tlsNew", tlsStored, "tlsDuplicates", tlsDups)
	}
	return nil
}

// resolvePending looks up reverse DNS for source IPs not in the cache.
func (s *service) resolvePending(ctx context.Context) {
	if s.dns == nil {
		return
	}
	ips, err := pendingRDNS(ctx, s.st.Reader(), time.Now().Add(-rdnsTTL).UnixMilli(), rdnsBatch)
	if err != nil || len(ips) == 0 {
		return
	}
	names := make([]string, len(ips))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			lctx, cancel := context.WithTimeout(ctx, rdnsTimeout)
			defer cancel()
			if hosts, err := s.dns.LookupAddr(lctx, ip); err == nil && len(hosts) > 0 {
				names[i] = clean(strings.TrimSuffix(hosts[0], "."), 253)
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		for i, ip := range ips {
			if _, err := tx.ExecContext(ctx, `INSERT INTO dmarcreports_rdns (ip, name, looked_up) VALUES (?, ?, ?)
				ON CONFLICT (ip) DO UPDATE SET name = excluded.name, looked_up = excluded.looked_up`, ip, names[i], tx.Now()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.a.Log.Warn("dmarcreports: rdns cache", "err", err)
	}
}
