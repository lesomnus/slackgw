package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	mux.HandleFunc("POST /v1/{grant}/chat.postMessage", s.send)
	return mux
}

// Keys that select the destination, the sender or the credential.
var reserved = []string{"channel", "username", "icon_url", "icon_emoji", "as_user", "token"}

// decode requires a single JSON object. Callers must forward the re-marshalled
// map, never the raw bytes, so that duplicate keys cannot reach Slack.
func decode(r io.Reader) (map[string]json.RawMessage, bool) {
	var payload map[string]json.RawMessage
	d := json.NewDecoder(r)
	if d.Decode(&payload) != nil || payload == nil || d.Decode(new(any)) != io.EOF {
		return nil, false
	}
	for _, key := range reserved {
		if _, ok := payload[key]; ok {
			return nil, false
		}
	}
	return payload, true
}

func (s *server) send(w http.ResponseWriter, r *http.Request) {
	status, code := http.StatusBadRequest, "invalid_payload"
	var grant, principal string
	var relayed *slackResponse
	defer func() {
		attrs := []any{"grant", grant, "principal", principal, "status", status}
		var body []byte
		if relayed != nil {
			body = relayed.body
			attrs = append(attrs, "ok", relayed.OK, "ts", relayed.TS, "error", fmt.Sprintf("%.64s", relayed.Error))
		} else {
			body, _ = json.Marshal(map[string]any{"ok": false, "error": code})
		}
		s.log.Info("message", attrs...)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write(body)
	}()
	payload, ok := decode(http.MaxBytesReader(w, r.Body, 256<<10))
	if !ok {
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" || len(r.Header.Values("Authorization")) != 1 {
		status, code = 401, "invalid_auth"
		return
	}
	g, ok := s.grants[r.PathValue("grant")]
	if !ok {
		status, code = 403, "not_allowed"
		return
	}
	grant = g.Name
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	var err error
	principal, err = s.auth.check(ctx, g, token)
	switch {
	case err == errInvalid:
		status, code = 401, "invalid_auth"
	case err != nil:
		status, code = 503, "review_unavailable"
	case principal == "":
		status, code = 403, "not_allowed"
	case !g.limiter.Allow():
		status, code = 429, "rate_limited"
	default:
		relayed, err = s.post(ctx, g, payload)
		if err != nil {
			status, code = 502, "slack_unavailable"
			return
		}
		status = relayed.status
		if relayed.retryAfter != "" {
			w.Header().Set("Retry-After", relayed.retryAfter)
		}
	}
}

type slackResponse struct {
	status     int
	retryAfter string
	body       []byte

	OK    bool   `json:"ok"`
	TS    string `json:"ts"`
	Error string `json:"error"`
}

func (s *server) post(ctx context.Context, g Grant, payload map[string]json.RawMessage) (*slackResponse, error) {
	payload["channel"], _ = json.Marshal(g.Channel)
	payload["username"], _ = json.Marshal(g.Display)
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://slack.com/api/chat.postMessage", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+s.token)
	res, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var out *slackResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, errors.New("expected a JSON object")
	}
	out.status, out.retryAfter, out.body = res.StatusCode, res.Header.Get("Retry-After"), body
	return out, nil
}
