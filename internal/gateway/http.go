package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

type server struct {
	grants map[string]Grant
	auth   *Auth
	client *http.Client
	token  string
	log    *slog.Logger
}

func New(c *Config, a *Auth, token string, logger *slog.Logger) http.Handler {
	s := &server{grants: make(map[string]Grant), auth: a, token: token, log: logger, client: &http.Client{
		Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	for _, g := range c.Grants {
		s.grants[g.Name] = g
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	mux.HandleFunc("POST /v1/messages", s.send)
	return mux
}

func (s *server) send(w http.ResponseWriter, r *http.Request) {
	status := http.StatusBadRequest
	var grant, principal, ts string
	sent := 0
	defer func() {
		s.log.Info("message", "grant", grant, "principal", principal, "status", status, "ts", ts, "sent", sent)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == 200 {
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "ts": ts, "sent": sent})
		} else {
			json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": http.StatusText(status), "sent": sent})
		}
	}()
	var msg message
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	d.DisallowUnknownFields()
	if d.Decode(&msg) != nil || d.Decode(new(any)) != io.EOF || !msg.valid() {
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" || len(r.Header.Values("Authorization")) != 1 {
		status = 401
		return
	}
	g, ok := s.grants[msg.Grant]
	if !ok {
		status = 403
		return
	}
	grant = g.Name
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	var err error
	principal, err = s.auth.check(ctx, g, token)
	switch {
	case err == errInvalid:
		status = 401
	case err != nil:
		status = 503
	case principal == "":
		status = 403
	case len(msg.Replies) > 0 && !g.AllowReplies:
		status = 403
	case !g.limiter.Allow():
		status = 429
	default:
		ts, status = s.post(ctx, w, g, msg.content, "")
		if status != 200 {
			return
		}
		sent++
		for _, reply := range msg.Replies {
			if err := g.limiter.Wait(ctx); err != nil {
				status = 429
				return
			}
			_, status = s.post(ctx, w, g, reply, ts)
			if status != 200 {
				return
			}
			sent++
		}
	}
}

func plain(text string) map[string]string {
	return map[string]string{"type": "plain_text", "text": text}
}

func (s *server) post(ctx context.Context, w http.ResponseWriter, g Grant, c content, parent string) (string, int) {
	// The notification fallback contains no caller input. Never accept raw blocks.
	label := g.Display
	payload := map[string]any{
		"channel": g.Channel, "text": g.Display, "mrkdwn": false, "parse": "none",
		"unfurl_links": false, "unfurl_media": false,
	}
	if parent != "" {
		payload["thread_ts"] = parent
		label = ""
	}
	payload["blocks"] = c.blocks(label)
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://slack.com/api/chat.postMessage", bytes.NewReader(body))
	if err != nil {
		return "", 502
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+s.token)
	res, err := s.client.Do(req)
	if err != nil {
		return "", 502
	}
	defer res.Body.Close()
	if res.StatusCode == 429 {
		if retry := res.Header.Get("Retry-After"); retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		return "", 429
	}
	var result struct {
		OK bool   `json:"ok"`
		TS string `json:"ts"`
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&result) != nil || !result.OK || result.TS == "" {
		return "", 502
	}
	return result.TS, 200
}
