package app

import (
	"strings"
	"testing"

	"uplancemail/internal/config"
)

func TestCheckProd(t *testing.T) {
	prod := func(env map[string]string, tlsMode string) *config.Config {
		c := config.ForTest(t.TempDir(), env)
		c.Env, c.TLSMode = config.EnvProd, tlsMode
		return c
	}
	online := map[string]string{config.EnvOffline: "0"}
	if err := checkProd(prod(online, "selfsigned")); err == nil || !strings.Contains(err.Error(), "selfsigned") {
		t.Fatalf("selfsigned in prod: %v", err)
	}
	if err := checkProd(prod(map[string]string{config.EnvOffline: "1"}, "files")); err == nil || !strings.Contains(err.Error(), config.EnvOffline) {
		t.Fatalf("offline in prod: %v", err)
	}
	if err := checkProd(prod(online, "acme")); err != nil {
		t.Fatalf("valid prod config: %v", err)
	}
	if err := checkProd(config.ForTest(t.TempDir(), nil)); err != nil {
		t.Fatalf("dev: %v", err)
	}
}
