package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"go.yaml.in/yaml/v3"
)

// Read the kubelet's current generation once so a rotation cannot mix files.
func readLists[T any](dir string) ([]T, error) {
	if target, err := filepath.EvalSymlinks(filepath.Join(dir, "..data")); err == nil {
		dir = target
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []T
	found := false
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		if e.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("unexpected symlink %s", e.Name())
		}
		list, err := readList[T](filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		found = true
		out = append(out, list...)
	}
	if !found {
		return nil, errors.New("missing YAML policy files")
	}
	return out, nil
}

func Directory(dir, audience string) (*Config, error) {
	grants, err := readLists[Grant](dir)
	if err != nil {
		return nil, err
	}
	return validate(&Config{Audience: audience, Grants: grants})
}

func readList[T any](path string) ([]T, error) {
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := yaml.NewDecoder(bytes.NewReader(buf))
	d.KnownFields(true)
	var list []T
	if err := d.Decode(&list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if list == nil || d.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("expected one list in %s", path)
	}
	return list, nil
}

type grantCase struct {
	Kubernetes *Kubernetes `yaml:"kubernetes"`
	GitHub     *GitHub     `yaml:"github"`
	Want       string      `yaml:"want"`
}

type expectation struct {
	Grant string    `yaml:"grant"`
	Case  grantCase `yaml:",inline"`
}

func (t grantCase) check(g *Grant) error {
	// A malformed caller must not make a denial test pass.
	if err := validateIdentity(t.GitHub, t.Kubernetes); err != nil {
		return err
	}
	if t.Want != "deny" && !channelPattern.MatchString(t.Want) {
		return errors.New("want must be a channel ID or deny")
	}
	got := "deny"
	if g != nil {
		if k := t.Kubernetes; k != nil && g.Kubernetes != nil && k.username() == g.Kubernetes.username() {
			got = g.Channel
		}
		if h := t.GitHub; h != nil && g.GitHub != nil && g.GitHub.matches(claims{
			Repository: h.Repository, ID: h.RepositoryID, Ref: h.Ref,
			Workflow: h.Repository + "/" + h.Workflow + "@" + h.Ref, Event: h.Event,
		}) {
			got = g.Channel
		}
	}
	if got != t.Want {
		return fmt.Errorf("expected %s, got %s", t.Want, got)
	}
	return nil
}

// CheckCases runs only the supplied cases, after authentication and without network calls.
// Inline cases always target their enclosing grant. External cases can cover revoked grants.
func CheckCases(c *Config, path string) error {
	grants := make(map[string]*Grant, len(c.Grants))
	type coverage struct{ allow, deny bool }
	covered := make(map[string]coverage)
	check := func(name string, t grantCase) error {
		if err := t.check(grants[name]); err != nil {
			return err
		}
		seen := covered[name]
		if t.Want == "deny" {
			seen.deny = true
		} else {
			seen.allow = true
		}
		covered[name] = seen
		return nil
	}
	for i := range c.Grants {
		g := &c.Grants[i]
		grants[g.Name] = g
		for j, t := range g.Tests {
			if err := check(g.Name, t); err != nil {
				return fmt.Errorf("%s.tests[%d]: %w", g.Name, j, err)
			}
		}
	}
	if path == "" {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	var tests []expectation
	switch {
	case info.IsDir():
		tests, err = readLists[expectation](path)
	case info.Mode().IsRegular():
		tests, err = readList[expectation](path)
	default:
		return fmt.Errorf("%s: expected a test file or directory", path)
	}
	if err != nil {
		return err
	}
	for i, t := range tests {
		if !namePattern.MatchString(t.Grant) {
			return fmt.Errorf("%s[%d]: invalid grant name", path, i)
		}
		if err := check(t.Grant, t.Case); err != nil {
			return fmt.Errorf("%s[%d] for %s: %w", path, i, t.Grant, err)
		}
	}
	// Existing -tests DIR users rely on both outcomes being covered for every grant.
	if info.IsDir() {
		for _, g := range c.Grants {
			if seen := covered[g.Name]; !seen.allow || !seen.deny {
				return fmt.Errorf("missing allow or deny test for %s", g.Name)
			}
		}
	}
	return nil
}

type snapshot struct {
	handler  http.Handler
	revision string
	config   *Config
}
type Watcher struct {
	current              atomic.Pointer[snapshot]
	failed               atomic.Bool
	dir, audience, token string
	log                  *slog.Logger
}

func Watch(dir, audience, token string, log *slog.Logger) (*Watcher, error) {
	w := &Watcher{dir: dir, audience: audience, token: token, log: log}
	return w, w.reload()
}
func (w *Watcher) reload() error {
	c, err := Directory(w.dir, w.audience)
	if err != nil {
		return err
	}
	data, _ := json.Marshal(c)
	rev := fmt.Sprintf("%x", sha256.Sum256(data))[:16]
	if prev := w.current.Load(); prev != nil {
		if rev == prev.revision {
			return nil
		}
		// Reuse buckets across edits, so unrelated changes do not reset quotas.
		for _, g := range prev.config.Grants {
			for i, next := range c.Grants {
				if next.Name == g.Name && next.PerMinute == g.PerMinute {
					c.Grants[i].limiter = g.limiter
				}
			}
		}
	}
	a, err := NewAuth(c)
	if err != nil {
		return err
	}
	w.current.Store(&snapshot{New(c, a, w.token, w.log), rev, c})
	w.log.Info("policy loaded", "revision", rev, "grants", len(c.Grants))
	return nil
}
func (w *Watcher) Run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := w.reload()
			if w.failed.Swap(err != nil) != (err != nil) {
				w.log.Info("policy reload state changed", "failed", err != nil)
			}
		}
	}
}
func (w *Watcher) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	active := w.current.Load()
	if r.URL.Path == "/metrics" && r.Method == "GET" {
		ok := 1
		if w.failed.Load() {
			ok = 0
		}
		rw.Header().Set("Content-Type", "text/plain; version=0.0.4")
		fmt.Fprintf(rw, "slackgw_policy_info{revision=%q} 1\nslackgw_policy_reload_success %d\n", active.revision, ok)
		return
	}
	active.handler.ServeHTTP(rw, r)
}
