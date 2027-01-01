package gateway

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	authv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	authclient "k8s.io/client-go/kubernetes/typed/authentication/v1"
)

func sample(t *testing.T) *Config {
	t.Helper()
	f, err := os.Open("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPolicy(t *testing.T) {
	data, err := os.ReadFile("../../examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{"repositoryId", "repoId"}, {"perMinute: 10", "perMinute: 10\n    allowReplies: true"}, {"monitoring", "release"}, {"perMinute: 10", "perMinute: 0"}, {"github:", "kubernetes: {}\n    github:"}, {"C0123456789", "#random"}, {"audience:", "---\n{}\n---\naudience:"}} {
		if _, err := Load(strings.NewReader(strings.Replace(string(data), change[0], change[1], 1))); err == nil {
			t.Errorf("accepted %v", change)
		}
	}
}

type reviewer struct {
	authclient.TokenReviewInterface
	t *testing.T
}

func (r reviewer) Create(_ context.Context, req *authv1.TokenReview, _ metav1.CreateOptions) (*authv1.TokenReview, error) {
	if len(req.Spec.Audiences) != 1 || req.Spec.Audiences[0] != "https://notify.example.org" {
		r.t.Fatal("wrong audience")
	}
	status := authv1.TokenReviewStatus{Authenticated: true, Audiences: req.Spec.Audiences, User: authv1.UserInfo{Username: "system:serviceaccount:monitoring:reporter"}}
	switch req.Spec.Token {
	case "correct":
	case "other":
		status.User.Username = "system:serviceaccount:other:reporter"
	case "missing-audience":
		status.Audiences = nil
	case "unavailable":
		return nil, io.EOF
	default:
		status.Authenticated = false
	}
	return &authv1.TokenReview{Status: status}, nil
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// gateway returns a fresh handler whose requests to Slack are answered by slack.
func gateway(t *testing.T, logs io.Writer, slack transport) http.Handler {
	t.Helper()
	c := sample(t)
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = slack
	return New(c, &Auth{audience: c.Audience, reviews: reviewer{t: t}}, "bot-secret", slog.New(slog.NewJSONHandler(logs, nil)))
}

func send(h http.Handler, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func answer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

const monitoring = "/v1/monitoring/chat.postMessage"

func TestForward(t *testing.T) {
	const fields = `"text":"hi <!channel> https://example.org","blocks":[{"type":"section","text":{"type":"mrkdwn","text":"<https://example.org|private>"}}],"thread_ts":"1.23","unknown":12345678901234567890`
	const reply = `{"ok":true, "ts":"1.23","message":{"text":"private"}}` + "\n"
	var logs bytes.Buffer
	calls := 0
	h := gateway(t, &logs, func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != "https://slack.com/api/chat.postMessage" || req.Header.Get("Authorization") != "Bearer bot-secret" {
			t.Fatal("incorrect outbound request")
		}
		decode := func(r io.Reader) (v map[string]any) {
			d := json.NewDecoder(r)
			d.UseNumber()
			if err := d.Decode(&v); err != nil {
				t.Fatal(err)
			}
			return v
		}
		got := decode(req.Body)
		want := decode(strings.NewReader(`{"channel":"C0123456789","username":"Monitoring",` + fields + `}`))
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		return answer(200, reply), nil
	})
	w := send(h, monitoring, "correct", "{"+fields+"}")
	if calls != 1 || w.Code != 200 || w.Body.String() != reply || w.Header().Get("Content-Type") != "application/json" {
		t.Fatal(calls, w.Code, w.Body)
	}
	for _, s := range []string{"correct", "bot-secret", "private"} {
		if strings.Contains(logs.String(), s) {
			t.Fatal("logged sensitive field")
		}
	}
	for _, s := range []string{`"grant":"monitoring"`, `"principal":"system:serviceaccount:monitoring:reporter"`, `"status":200`, `"ok":true`, `"ts":"1.23"`} {
		if !strings.Contains(logs.String(), s) {
			t.Errorf("missing %s in %s", s, logs.String())
		}
	}
}

func TestDuplicateKeysCollapse(t *testing.T) {
	h := gateway(t, io.Discard, func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		if strings.Count(string(body), `"text"`) != 1 {
			t.Errorf("forwarded duplicate keys: %s", body)
		}
		return answer(200, `{"ok":true,"ts":"1.23"}`), nil
	})
	if w := send(h, monitoring, "correct", `{"text":"a","text":"b"}`); w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestReject(t *testing.T) {
	h := gateway(t, io.Discard, func(*http.Request) (*http.Response, error) {
		t.Error("unexpected request to Slack")
		return nil, io.EOF
	})
	const msg = `{"text":"test"}`
	type test struct {
		path, token, body string
		status            int
		code              string
	}
	tests := []test{
		{monitoring, "", msg, 401, "invalid_auth"},
		{monitoring, "bad", msg, 401, "invalid_auth"},
		{monitoring, "missing-audience", msg, 401, "invalid_auth"},
		{monitoring, "other", msg, 403, "not_allowed"},
		{"/v1/unknown/chat.postMessage", "correct", msg, 403, "not_allowed"},
		{monitoring, "unavailable", msg, 503, "review_unavailable"},
	}
	for _, body := range []string{
		"", "[]", `"x"`, "null", "{", msg + msg, msg + "x",
		`{"text":"x","channel":"C9876543210"}`,
		`{"channel":"C9876543210","text":"x","channel":"C0123456789"}`,
		`{"\u0063hannel":"C9876543210"}`,
		`{"channel":null}`, `{"username":"x"}`, `{"icon_url":"x"}`, `{"icon_emoji":"x"}`, `{"as_user":true}`, `{"token":"x"}`,
		`{"text":"` + strings.Repeat("x", 256<<10) + `"}`,
	} {
		tests = append(tests, test{monitoring, "correct", body, 400, "invalid_payload"})
	}
	for _, tc := range tests {
		w := send(h, tc.path, tc.token, tc.body)
		var got struct {
			OK    *bool
			Error string
		}
		err := json.Unmarshal(w.Body.Bytes(), &got)
		if err != nil || w.Code != tc.status || got.OK == nil || *got.OK || got.Error != tc.code {
			t.Errorf("%s %q %.80s: got %d %s", tc.path, tc.token, tc.body, w.Code, w.Body)
		}
	}
	if w := send(h, "/v1/messages", "correct", msg); w.Code != 404 {
		t.Errorf("old path: got %d", w.Code)
	}
}

func TestRateLimit(t *testing.T) {
	calls := 0
	h := gateway(t, io.Discard, func(*http.Request) (*http.Response, error) {
		calls++
		return answer(200, `{"ok":true,"ts":"1.23"}`), nil
	})
	if w := send(h, monitoring, "correct", `{"text":"x"}`); w.Code != 200 {
		t.Fatal(w.Code)
	}
	w := send(h, monitoring, "correct", `{"text":"x"}`)
	if w.Code != 429 || w.Body.String() != `{"error":"rate_limited","ok":false}` || calls != 1 {
		t.Fatal(w.Code, w.Body, calls)
	}
}

func TestGitHub(t *testing.T) {
	c := sample(t)
	g := c.Grants[0]
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &Auth{verifier: oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, &oidc.Config{ClientID: c.Audience})}
	for _, tc := range []struct {
		field string
		value any
	}{
		{"", nil}, {"repository_id", "456"}, {"repository", "other/widget"}, {"ref", "refs/heads/test"}, {"workflow_ref", "other"}, {"job_workflow_ref", "other"}, {"event_name", "pull_request_target"}, {"iss", "other"}, {"aud", "other"}, {"exp", 1},
	} {
		wf := "example/widget/.github/workflows/release.yml@refs/heads/main"
		payload := map[string]any{"iss": issuer, "aud": c.Audience, "exp": time.Now().Add(time.Minute).Unix(), "repository": "example/widget", "repository_id": "123456789", "ref": "refs/heads/main", "event_name": "push", "workflow_ref": wf, "job_workflow_ref": wf}
		if tc.field != "" {
			payload[tc.field] = tc.value
		}
		data, _ := json.Marshal(payload)
		signed, err := signer.Sign(data)
		if err != nil {
			t.Fatal(err)
		}
		token, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		name, err := a.check(t.Context(), g, token)
		if (tc.field == "") != (name != "" && err == nil) {
			t.Fatalf("unexpected result for %q: %v", tc.field, err)
		}
	}
}

func TestSlackResponses(t *testing.T) {
	const unavailable = `{"error":"slack_unavailable","ok":false}`
	long := `{"ok":false,"error":"` + strings.Repeat("x", 100) + `"}`
	for _, tc := range []struct {
		status     int
		body       string
		wantStatus int
		wantBody   string
	}{
		{200, `{"ok":false,"error":"channel_not_found"}`, 200, `{"ok":false,"error":"channel_not_found"}`},
		{429, `{"ok":false,"error":"ratelimited"}`, 429, `{"ok":false,"error":"ratelimited"}`},
		{500, `{"ok":false}`, 500, `{"ok":false}`},
		{200, long, 200, long},
		{200, "<html>", 502, unavailable},
		{200, "null", 502, unavailable},
		{200, "[]", 502, unavailable},
		{0, "", 502, unavailable}, // transport error
	} {
		var logs bytes.Buffer
		h := gateway(t, &logs, func(*http.Request) (*http.Response, error) {
			if tc.status == 0 {
				return nil, io.EOF
			}
			res := answer(tc.status, tc.body)
			if tc.status == 429 {
				res.Header.Set("Retry-After", "30")
			}
			return res, nil
		})
		w := send(h, monitoring, "correct", `{"text":"x"}`)
		if w.Code != tc.wantStatus || w.Body.String() != tc.wantBody {
			t.Errorf("%d %s: got %d %s", tc.status, tc.body, w.Code, w.Body)
		}
		if (w.Header().Get("Retry-After") == "30") != (tc.status == 429) {
			t.Errorf("%d: Retry-After %q", tc.status, w.Header().Get("Retry-After"))
		}
		if strings.Contains(tc.body, "channel_not_found") && !strings.Contains(logs.String(), `"error":"channel_not_found"`) || strings.Contains(logs.String(), strings.Repeat("x", 65)) {
			t.Errorf("unexpected log %s", logs.String())
		}
	}
}
