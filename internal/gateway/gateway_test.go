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
	for _, change := range [][2]string{{"repositoryId", "repoId"}, {"monitoring", "release"}, {"perMinute: 10", "perMinute: 0"}, {"github:", "kubernetes: {}\n    github:"}, {"C0123456789", "#random"}, {"audience:", "---\n{}\n---\naudience:"}} {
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

func TestMessages(t *testing.T) {
	c := sample(t)
	a := &Auth{audience: c.Audience, reviews: reviewer{t: t}}
	var logs bytes.Buffer
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	calls := 0
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != "https://slack.com/api/chat.postMessage" || req.Header.Get("Authorization") != "Bearer bot-secret" {
			t.Fatal("incorrect outbound request")
		}
		var body struct {
			Channel, Text string
			Blocks        []struct{ Text struct{ Type, Text string } }
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Channel != "C0123456789" || body.Text != "Monitoring" || len(body.Blocks) != 2 || body.Blocks[0].Text.Text != "Monitoring" || body.Blocks[1].Text.Type != "plain_text" || body.Blocks[1].Text.Text != "<!channel> private" {
			t.Fatalf("wrong Slack payload %+v", body)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true,"ts":"1.23"}`))}, nil
	})
	h := New(c, a, "bot-secret", slog.New(slog.NewJSONHandler(&logs, nil)))
	const msg = `{"grant":"monitoring","text":"<!channel> private"}`
	for _, test := range []struct {
		token, body string
		status      int
	}{
		{"", msg, 401}, {"bad", msg, 401}, {"other", msg, 403}, {"missing-audience", msg, 401}, {"unavailable", msg, 503},
		{"correct", `{"grant":"other","text":"test"}`, 403},
		{"correct", `{"grant":"monitoring","channel":"C9876543210","text":"test"}`, 400},
		{"correct", msg + msg, 400}, {"correct", msg, 200}, {"correct", msg, 429},
	} {
		req := httptest.NewRequest("POST", "/v1/messages", strings.NewReader(test.body))
		req.Header.Set("Authorization", "Bearer "+test.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != test.status {
			t.Fatalf("expected %d, got %d", test.status, w.Code)
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	for _, s := range []string{"correct", "bot-secret", "private"} {
		if strings.Contains(logs.String(), s) {
			t.Fatal("logged sensitive field")
		}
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

func TestSlackErrors(t *testing.T) {
	for _, status := range []int{200, 429, 500} {
		s := server{client: &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"ok":false,"error":"invalid_auth"}`))}, nil
		})}}
		_, got := s.post(t.Context(), httptest.NewRecorder(), Grant{}, content{Text: "test"}, "")
		if status == 429 && got != 429 || status != 429 && got != 502 {
			t.Fatal(got)
		}
	}
}
