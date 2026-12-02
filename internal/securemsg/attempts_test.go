package securemsg_test

import (
	"context"
	"crypto/rand"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/securemsg"
)

// secureLink makes a password message to x@remote.test and answers its link.
func secureLink(t *testing.T) (*apptest.Env, access, string) {
	t.Helper()
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	c := env.Login("alice@example.test", pw)
	acc := newAccess()
	create := map[string]any{"blob": passwordBlob(t, "Subject: s\r\n\r\nx", "a long password 123"), "access": acc.body, "expiresDays": 7,
		"recipients": []map[string]string{{"email": "x@remote.test"}}}
	if st := c.Post("/api/secure/messages", create, nil); st != http.StatusCreated {
		t.Fatal(st)
	}
	return env, acc, links(t, out.raw)["x@remote.test"]
}

func randomKey() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}

// Parallel guesses cannot overshoot the link's limit: every attempt is
// reserved in the database before the key is compared (audit: 300 parallel
// wrong guesses were all compared, with max_attempts 5).
func TestParallelGuessesStayWithinTheLimit(t *testing.T) {
	env, acc, link := secureLink(t)
	securemsg.SetTryLimit(env.App, 100000) // the database reservation alone
	const n = 300
	codes := make([]int, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	inFlight := make(chan struct{}, 64) // under the listen backlog of every OS
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cl := env.Client()
			<-start
			inFlight <- struct{}{}
			defer func() { <-inFlight }()
			codes[i] = cl.Do(http.MethodPost, "/api/secure/s/"+link+"/open", map[string]any{"access": randomKey()}, nil, nil)
		}(i)
	}
	close(start)
	wg.Wait()
	hist := map[int]int{}
	for _, c := range codes {
		hist[c]++
	}
	if evaluated := hist[http.StatusForbidden] + hist[http.StatusGone] + hist[http.StatusOK]; evaluated > securemsg.DefaultMaxAttempts {
		t.Fatalf("%d guesses evaluated (max %d): %v", evaluated, securemsg.DefaultMaxAttempts, hist)
	}
	if hist[http.StatusGone] != 1 {
		t.Fatalf("the link did not burn once: %v", hist)
	}
	if st := env.Client().Do(http.MethodPost, "/api/secure/s/"+link+"/open", map[string]any{"access": acc.key}, nil, nil); st != http.StatusNotFound {
		t.Fatalf("right password after the burn: HTTP %d", st)
	}
}

// A limited attempt is never compared: the right password gets the same
// answer as a wrong one (audit: only wrong attempts were limited, so a 200
// among 429s gave the password away).
func TestLimitedRightPasswordIsRefusedToo(t *testing.T) {
	env, acc, link := secureLink(t)
	ctx := context.Background()
	if err := env.App.Store.SetSetting(ctx, securemsg.SettingMaxAttempts, "20"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	securemsg.SetClock(env.App, func() time.Time { return now })
	cl := env.Client()
	try := func(key []byte) int {
		return cl.Do(http.MethodPost, "/api/secure/s/"+link+"/open", map[string]any{"access": key}, nil, nil)
	}
	for range 10 {
		if st := try(randomKey()); st != http.StatusForbidden {
			t.Fatalf("wrong password: HTTP %d", st)
		}
	}
	if wrong, right := try(randomKey()), try(acc.key); wrong != http.StatusTooManyRequests || right != wrong {
		t.Fatalf("limited: wrong HTTP %d, right HTTP %d", wrong, right)
	}
	now = now.Add(time.Minute + time.Second)
	if st := try(acc.key); st != http.StatusOK {
		t.Fatalf("right password after the wait: HTTP %d", st)
	}
	// A success gives back its own attempt only: the 10 wrong ones stay.
	var info securemsg.PublicInfo
	if st := cl.Get("/api/secure/s/"+link, &info); st != http.StatusOK || info.AttemptsLeft != 10 {
		t.Fatalf("info: HTTP %d, %d attempts left (want 10)", st, info.AttemptsLeft)
	}
}

// The sender's display name in the notification text is quoted and cannot
// carry a link or line breaks of its own.
func TestNotificationName(t *testing.T) {
	for in, want := range map[string]string{
		"Alice Weber":                       "Alice Weber",
		"Bank\r\nVisit https://evil.test/x": "Bank Visit",
		"Support evil.test/login now":       "Support now",
		"x\u202e<y>\"z\"":                   "x 'y''z'",
		"mail me@evil.test":                 "mail",
	} {
		if got := securemsg.BodyName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := securemsg.BodyName(strings.Repeat("a", 100)); len(got) != 64 {
		t.Errorf("long name: %d", len(got))
	}
}
