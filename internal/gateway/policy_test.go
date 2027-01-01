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

func TestInlineCases(t *testing.T) {
	dir := t.TempDir()
	const policy = `- name: demo
  display: Demo
  channel: C0123456789
  perMinute: 10
  kubernetes: {namespace: demo, serviceAccount: sender}
  tests:
    - kubernetes: {namespace: demo, serviceAccount: other}
      want: deny
- name: release
  display: Release
  channel: C1234567890
  perMinute: 2
  github: {repository: org/app, repositoryId: "123", ref: refs/heads/main, workflow: .github/workflows/test.yml, event: push}
  tests:
    - github: {repository: org/app, repositoryId: "123", ref: refs/heads/main, workflow: .github/workflows/test.yml, event: push}
      want: C1234567890
`
	put(t, dir, "grants", policy)
	c, err := Directory(dir, "aud")
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCases(c, ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ old, replacement, message string }{
		{"serviceAccount: other", "serviceAccount: sender", "demo.tests[0]: expected deny, got C0123456789"},
		{"want: C1234567890", "want: C0123456789", "release.tests[0]: expected C0123456789, got C1234567890"},
		{"serviceAccount: other", "serviceAccount: ''", "invalid service account"},
		{"want: deny", "want: ''", "want must be a channel ID or deny"},
		{"want: deny", "grant: release\n      want: deny", "field grant not found"},
	} {
		put(t, dir, "grants", strings.Replace(policy, tc.old, tc.replacement, 1))
		got, err := Directory(dir, "aud")
		if err == nil {
			err = CheckCases(got, "")
		}
		if err == nil || !strings.Contains(err.Error(), tc.message) {
			t.Errorf("replacement %q: got %v, want %q", tc.replacement, err, tc.message)
		}
	}
}

func TestAdditionalCases(t *testing.T) {
	c := sample(t)
	if err := CheckCases(c, ""); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	const retired = `- grant: retired
  kubernetes: {namespace: demo, serviceAccount: sender}
  want: deny
`
	put(t, dir, "cases", retired)
	path := filepath.Join(dir, "cases.yaml")
	if err := CheckCases(c, path); err != nil {
		t.Fatal(err)
	}
	if err := CheckCases(c, dir); err == nil {
		t.Fatal("directory mode must still require full coverage")
	}
	put(t, dir, "cases", strings.Replace(retired, "deny", "C0123456789", 1))
	if err := CheckCases(c, path); err == nil {
		t.Fatal("allowed a retired grant")
	}
	put(t, dir, "cases", retired)
	c.Grants[0].Tests = []grantCase{{GitHub: c.Grants[0].GitHub, Want: "deny"}}
	if err := CheckCases(c, path); err == nil {
		t.Fatal("external cases skipped inline cases")
	}
}

func TestCheckOnlyEditsDoNotReload(t *testing.T) {
	dir := t.TempDir()
	const base = `- name: demo
  display: Demo
  channel: C0123456789
  perMinute: 1
  github: {repository: org/app, repositoryId: "123", ref: refs/heads/main, workflow: .github/workflows/test.yml, event: push}
`
	put(t, dir, "demo", base)
	w, err := Watch(dir, "aud", "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	before := w.current.Load()
	put(t, dir, "demo", base+`  tests:
    - kubernetes: {namespace: demo, serviceAccount: sender}
      want: C0123456789
`)
	if err := w.reload(); err != nil || before != w.current.Load() {
		t.Fatalf("editing only a test changed the active policy: %v", err)
	}
}
