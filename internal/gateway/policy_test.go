package gateway

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestAtomicReload(t *testing.T) {
	dir := t.TempDir()
	policy := `- name: release
  display: Release
  channel: C0123456789
  perMinute: 1
  github: {repository: x/y, repositoryId: "123", ref: refs/heads/main, workflow: .github/workflows/test.yml, event: push}
`
	put(t, dir, "one", policy)
	mount := t.TempDir()
	if err := os.Symlink(dir, filepath.Join(mount, "..data")); err != nil {
		t.Fatal(err)
	}
	w, err := Watch(mount, "aud", "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	old := w.current.Load()
	old.config.Grants[0].limiter.Allow()
	put(t, dir, "two", policy)
	if w.reload() == nil || old != w.current.Load() {
		t.Fatal("duplicate grant replaced active policy")
	}
	put(t, dir, "two", "- not-a-field: true")
	if w.reload() == nil || old != w.current.Load() {
		t.Fatal("invalid grant replaced active policy")
	}
	put(t, dir, "two", strings.Replace(policy, "name: release", "name: other", 1))
	if err := w.reload(); err != nil {
		t.Fatal(err)
	}
	active := w.current.Load()
	if active.revision == old.revision || len(active.config.Grants) != 2 || active.config.Grants[0].limiter.Allow() {
		t.Fatal("unexpected reload or reset quota")
	}
	put(t, dir, "one", "[]")
	put(t, dir, "two", "[]")
	if w.reload() != nil || len(w.current.Load().config.Grants) != 0 {
		t.Fatal("failed to revoke grants")
	}
	rec := httptest.NewRecorder()
	w.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), w.current.Load().revision) {
		t.Fatal(rec.Body.String())
	}
}

func TestCases(t *testing.T) {
	dir := t.TempDir()
	cases := t.TempDir()
	put(t, dir, "demo", `- name: demo
  channel: C0123456789
  display: Demo
  perMinute: 2
  kubernetes: {namespace: demo, serviceAccount: sender}
`)
	c, err := Directory(dir, "aud")
	if err != nil {
		t.Fatal(err)
	}
	allow := `- grant: demo
  kubernetes: {namespace: demo, serviceAccount: sender}
  want: C0123456789
`
	put(t, cases, "allow", allow)
	if CheckCases(c, cases) == nil {
		t.Fatal("no denial test")
	}
	put(t, cases, "deny", strings.ReplaceAll(strings.Replace(allow, "sender", "other", 1), "C0123456789", "deny"))
	if err := CheckCases(c, cases); err != nil {
		t.Fatal(err)
	}
	put(t, cases, "allow", strings.Replace(allow, "C0123456789", "C1234567890", 1))
	if CheckCases(c, cases) == nil {
		t.Fatal("wrong channel")
	}
}
