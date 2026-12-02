package news

import (
	"context"
	"strings"
)

// extras ties the parts built on top of the posts to them: the Telegram
// bot (bot.go), the status page (status.go) and the release notes
// (release.go).
type extras struct{ s *service }

func (s *service) extraRoutes() {
	s.ext.s = s
	s.bot.ctx, s.bot.cancel = context.WithCancel(context.Background())
	s.st.state = map[string]*probeState{}
	s.st.probes = s.defaultProbes()
	s.cfg.offline = s.a.Cfg.Offline()
	s.initUptime()
	api := s.a.API
	api.Public("POST /api/telegram/webhook", s.webhook)
	api.Admin("GET /api/admin/news/telegram", s.getBot)
	api.Admin("POST /api/admin/news/telegram/webhook", s.postWebhook)
	api.Admin("GET /api/admin/status", s.getStatusAdmin)
	api.Admin("PUT /api/admin/status/settings", s.putStatusSettings)
	api.Admin("POST /api/admin/status/incidents", s.createIncident)
	api.Admin("POST /api/admin/status/incidents/{id}/updates", s.postUpdate)
	api.Admin("POST /api/admin/status/incidents/{id}/publish", s.publishIncident)
	api.Public("GET /api/public/status", s.getPublicStatus)
}

func (s *service) start(ctx context.Context) error {
	if err := s.checkRelease(ctx); err != nil {
		s.log.Warn("news: release notes", "err", err)
	}
	if !s.cfg.offline {
		s.a.Go("news-status", func() error { s.runChecks(ctx); return nil })
		if s.up.target != nil {
			s.a.Go("news-uptime", func() error { s.runUptime(ctx); return nil })
		}
		if s.cfg.botToken != "" && strings.HasPrefix(s.a.Cfg.PublicURL, "https://") {
			s.background(func(bctx context.Context) {
				if err := s.registerWebhook(bctx); err != nil {
					_, reason := errCode(err)
					s.log.Warn("news: telegram webhook not registered", "reason", s.cfg.redact(reason))
				}
			})
		}
	}
	return nil
}

func (s *service) stop() {
	s.bot.cancel()
	s.bot.wg.Wait()
}
