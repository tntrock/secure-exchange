package config

import (
	"os"
	"strings"
	"testing"
)

// The worker parses untrusted files: docker-compose.yml must hand it every variable it uses and no other secret.
func TestComposeWorkerEnv(t *testing.T) {
	b, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, block, ok := strings.Cut(string(b), "\n  worker:\n")
	block, _, ok2 := strings.Cut(block, "\n  clamav:\n")
	if !ok || !ok2 {
		t.Fatal("worker service not found")
	}
	have := map[string]bool{}
	for _, l := range strings.Split(block, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "env_file") {
			t.Error("worker must not get the whole .env")
		}
		if k, _, ok := strings.Cut(l, ":"); ok && strings.HasPrefix(k, "SX_") {
			have[k] = true
		}
	}
	uses := func(k string) bool {
		for _, p := range []string{"SX_BASE_URL", "SX_DATABASE_URL", "SX_MASTER_KEYS", "SX_ACTIVE_KEY_ID", "SX_STORAGE",
			"SX_S3_", "SX_PREVIEW_", "SX_RENDER_DPI", "SX_SCAN_", "SX_CLAMD_"} {
			if strings.HasPrefix(k, p) {
				return true
			}
		}
		return false
	}
	want := map[string]bool{}
	_, _ = LoadWorker(func(k string) string {
		if uses(k) {
			want[k] = true
		}
		return ""
	})
	for k := range want {
		if !have[k] {
			t.Errorf("%s is not passed to the worker", k)
		}
	}
	for k := range have {
		if !want[k] {
			t.Errorf("%s is passed to the worker, which does not need it", k)
		}
	}
}
