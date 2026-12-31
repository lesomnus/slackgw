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
		buf, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		d := yaml.NewDecoder(bytes.NewReader(buf))
		d.KnownFields(true)
		var list []T
		if err := d.Decode(&list); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if list == nil || d.Decode(new(any)) != io.EOF {
			return nil, fmt.Errorf("expected one list in %s", e.Name())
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

type expectation struct {
	Grant      string      `yaml:"grant"`
	Kubernetes *Kubernetes `yaml:"kubernetes"`
	GitHub     *GitHub     `yaml:"github"`
	Want       string      `yaml:"want"`
}

// CheckCases checks exact identities after authentication, without network calls.
func CheckCases(c *Config, dir string) error {
	tests, err := readLists[expectation](dir)
	if err != nil {
		return err
	}
	checked := map[string]bool{}
	denied := map[string]bool{}
	for i, t := range tests {
		if (t.GitHub == nil) == (t.Kubernetes == nil) || t.Grant == "" || t.Want == "" {
			return fmt.Errorf("invalid test %d", i+1)
		}
		got := "deny"
		for _, g := range c.Grants {
			if g.Name != t.Grant {
				continue
			}
			if k := t.Kubernetes; k != nil && g.Kubernetes != nil && k.username() == g.Kubernetes.username() {
				got = g.Channel
			}
			if h := t.GitHub; h != nil && g.GitHub != nil && g.GitHub.matches(claims{Repository: h.Repository, ID: h.RepositoryID, Ref: h.Ref, Workflow: h.Repository + "/" + h.Workflow + "@" + h.Ref, Event: h.Event}) {
				got = g.Channel
			}
		}
		if got != t.Want {
			return fmt.Errorf("test %d for %s: expected %s, got %s", i+1, t.Grant, t.Want, got)
		}
		if got != "deny" {
			checked[t.Grant] = true
		} else {
			denied[t.Grant] = true
		}
	}
	for _, g := range c.Grants {
		if !checked[g.Name] || !denied[g.Name] {
			return fmt.Errorf("missing allow or deny test for %s", g.Name)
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
