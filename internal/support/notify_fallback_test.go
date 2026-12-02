package support

import "testing"

// The shared bot token and the owner's private chat are the fallbacks.
func TestNotifierSharedFallbacks(t *testing.T) {
	n := testNotifier(map[string]string{"UPLANCEMAIL_TELEGRAM_BOT_TOKEN": "1:shared", "UPLANCEMAIL_TELEGRAM_ADMIN_CHAT": "4242"})
	if n.tgToken != "1:shared" || n.tgChat != "4242" {
		t.Fatalf("fallbacks: %q %q", n.tgToken, n.tgChat)
	}
	n = testNotifier(map[string]string{"UPLANCEMAIL_SUPPORT_TELEGRAM_BOT_TOKEN": "2:own", "UPLANCEMAIL_TELEGRAM_BOT_TOKEN": "1:shared",
		"UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID": "-100", "UPLANCEMAIL_TELEGRAM_ADMIN_CHAT": "4242"})
	if n.tgToken != "2:own" || n.tgChat != "-100" {
		t.Fatalf("own values: %q %q", n.tgToken, n.tgChat)
	}
	if n = testNotifier(map[string]string{"UPLANCEMAIL_TELEGRAM_ADMIN_CHAT": "-100"}); n.tgChat != "" {
		t.Fatalf("a group id is no admin chat: %q", n.tgChat)
	}
}
