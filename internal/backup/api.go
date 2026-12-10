package backup

import (
	"context"
	"errors"
	"net/http"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
)

func (s *Service) routes(a *app.App) {
	a.API.Admin("GET /api/admin/backup", s.getStatus)
	a.API.Admin("POST /api/admin/backup/run", s.postRun)
	a.API.Admin("GET /api/admin/backup/remote", s.getRemote)
}

// configDTO is the configuration without secrets.
type configDTO struct {
	Endpoint     string   `json:"endpoint"` // with scheme
	Bucket       string   `json:"bucket"`
	Region       string   `json:"region"`
	PathStyle    bool     `json:"pathStyle"`
	Prefix       string   `json:"prefix"`
	AccessKeySet bool     `json:"accessKeySet"`
	SecretKeySet bool     `json:"secretKeySet"`
	Encryption   string   `json:"encryption"` // age | passphrase | ""
	Recipients   []string `json:"recipients"` // age public keys
	Schedule     string   `json:"schedule"`   // HH:MM server time, or "off"
	TimeZone     string   `json:"timeZone"`
	KeepDaily    int      `json:"keepDaily"`
	KeepWeekly   int      `json:"keepWeekly"`
	KeepMonthly  int      `json:"keepMonthly"`
	Host         string   `json:"host"`
}

type statusDTO struct {
	Configured  bool       `json:"configured"`
	Missing     []string   `json:"missing"`
	Problems    []string   `json:"problems"`
	Unavailable string     `json:"unavailable"` // configured, but the bucket cannot be used (offline, bad endpoint)
	EnvVars     []envVar   `json:"envVars"`
	Config      configDTO  `json:"config"`
	Running     *Run       `json:"running"`
	NextRun     *time.Time `json:"nextRun"`
	LastSuccess *time.Time `json:"lastSuccess"`
	Runs        []Run      `json:"runs"`
}

type envVar struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Set      bool   `json:"set"`
	Default  string `json:"default"`
	Help     string `json:"help"`
}

// EnvVars documents every variable (for the "not configured" page).
func (s *Service) envVars(getenv func(string) string) []envVar {
	set := func(k string) bool { return getenv(k) != "" }
	return []envVar{
		{EnvEndpoint, true, set(EnvEndpoint), "", "S3 endpoint, e.g. https://s3.example.net"},
		{EnvBucket, true, set(EnvBucket), "", "Bucket name"},
		{EnvAccessKey, true, set(EnvAccessKey), "", "Access key id"},
		{EnvSecretKey, true, set(EnvSecretKey), "", "Secret key"},
		{EnvRegion, false, set(EnvRegion), "", `Region ("garage" for Garage)`},
		{EnvPathStyle, false, set(EnvPathStyle), "true", "Path-style bucket URLs"},
		{EnvPrefix, false, set(EnvPrefix), "uplance-mail/", "Key prefix inside the bucket"},
		{EnvRecipients, true, set(EnvRecipients), "", "age public keys (post-quantum age1pq1… recommended, or age1…; not mixed), comma separated — or a passphrase:"},
		{EnvPassphrase, false, set(EnvPassphrase), "", "Passphrase (age scrypt, 16+ characters) if no age key is set"},
		{EnvSchedule, false, set(EnvSchedule), "03:30", `Daily time (server time) or "off"`},
		{EnvKeepDaily, false, set(EnvKeepDaily), "7", "Daily archives to keep"},
		{EnvKeepWeekly, false, set(EnvKeepWeekly), "4", "Weekly archives to keep"},
		{EnvKeepMonthly, false, set(EnvKeepMonthly), "6", "Monthly archives to keep"},
	}
}

func (s *Service) status(ctx context.Context, getenv func(string) string) (*statusDTO, error) {
	c := s.cfg
	ep := ""
	if c.Endpoint != "" {
		ep = "https://" + c.Endpoint
		if !c.Secure {
			ep = "http://" + c.Endpoint
		}
	}
	zone, _ := s.now().Zone()
	d := &statusDTO{
		Configured: c.Ready(), Missing: nonNil(c.Missing), Problems: nonNil(c.Problems), EnvVars: s.envVars(getenv),
		Config: configDTO{Endpoint: ep, Bucket: c.Bucket, Region: c.Region, PathStyle: c.PathStyle, Prefix: c.Prefix,
			AccessKeySet: c.AccessKey != "", SecretKeySet: c.SecretKey != "", Encryption: c.Encryption(),
			Recipients: nonNil(c.RecipientKeys), Schedule: c.Schedule(), TimeZone: zone,
			KeepDaily: c.Keep.Daily, KeepWeekly: c.Keep.Weekly, KeepMonthly: c.Keep.Monthly, Host: safeHost(s.host)},
		Running: s.Running(),
	}
	if _, err := s.Bucket(); err != nil && c.Ready() {
		d.Unavailable = err.Error()
	}
	if c.Ready() && d.Unavailable == "" && !c.ScheduleOff {
		t := c.NextRun(s.now()).UTC()
		d.NextRun = &t
	}
	var err error
	if d.LastSuccess, err = s.lastSuccess(ctx); err != nil {
		return nil, err
	}
	if d.Runs, err = s.Runs(ctx, 30); err != nil {
		return nil, err
	}
	return d, nil
}

func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

func (s *Service) getStatus(w http.ResponseWriter, r *http.Request) error {
	d, err := s.status(r.Context(), s.getenv)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

func (s *Service) postRun(w http.ResponseWriter, r *http.Request) error {
	actor := ""
	if u := httpapi.UserFrom(r.Context()); u != nil {
		actor = u.Email
	}
	run, err := s.StartRun(TriggerAdmin, actor)
	if err != nil {
		return apiErr(err)
	}
	httpapi.JSON(w, http.StatusAccepted, run)
	return nil
}

func (s *Service) getRemote(w http.ResponseWriter, r *http.Request) error {
	b, err := s.Bucket()
	if err != nil {
		return apiErr(err)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	items, err := ListRemote(ctx, b, s.cfg.Prefix)
	if err != nil {
		s.log.Warn("backup: list bucket", "err", err)
		return &httpapi.Error{Status: http.StatusBadGateway, Code: "bucket_unreachable", Message: "The backup bucket could not be listed: " + err.Error()}
	}
	if items == nil {
		items = []Remote{}
	}
	var total int64
	for _, it := range items {
		total += it.Size
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": items, "totalBytes": total})
	return nil
}

func apiErr(err error) error {
	switch {
	case errors.Is(err, ErrNotConfigured):
		return httpapi.Conflict("not_configured", "Backups are not configured: set the UPLANCEMAIL_BACKUP_* environment variables.")
	case errors.Is(err, ErrRunning):
		return httpapi.Conflict("running", "A backup is already running.")
	}
	return httpapi.Conflict("unavailable", err.Error())
}
