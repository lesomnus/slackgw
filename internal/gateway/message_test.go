package gateway

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestThread(t *testing.T) {
	for _, fail := range []bool{false, true} {
		c := sample(t)
		c.Grants[1].AllowReplies = true
		auth := &Auth{audience: c.Audience, reviews: reviewer{t: t}}
		old := http.DefaultTransport
		defer func() { http.DefaultTransport = old }()
		calls := 0
		http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
			calls++
			var body struct {
				Channel string
				Parent  string `json:"thread_ts"`
				Blocks  []struct {
					Type string
					Rows [][]map[string]string
				}
			}
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body.Channel != "C0123456789" {
				t.Fatal(body)
			}
			result := `{"ok":true,"ts":"10.12"}`
			if calls == 1 {
				if body.Parent != "" || body.Blocks[0].Type != "header" || body.Blocks[2].Type != "context" {
					t.Fatal(body)
				}
			} else {
				if body.Parent != "10.12" || body.Blocks[1].Rows[1][0]["type"] != "raw_text" {
					t.Fatal(body)
				}
				result = `{"ok":true,"ts":"20.34"}`
				if fail {
					result = `{"ok":false}`
				}
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(result))}, nil
		})
		h := New(c, auth, "bot", slog.New(slog.NewTextHandler(io.Discard, nil)))
		req := httptest.NewRequest("POST", "/v1/messages", strings.NewReader(`{"grant":"monitoring","text":"Summary","fields":["count"],"context":"7d","replies":[{"text":"Details","table":[["name","count"],["<!channel>","5"]]}]}`))
		req.Header.Set("Authorization", "Bearer correct")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if calls != 2 {
			t.Fatal(calls)
		}
		if fail {
			if w.Code != 502 || !strings.Contains(w.Body.String(), `"sent":1`) {
				t.Fatal(w.Body)
			}
		} else if w.Code != 200 || !strings.Contains(w.Body.String(), `"ts":"10.12"`) {
			t.Fatal(w.Body)
		}
		http.DefaultTransport = old
	}
}

func TestInvalidThread(t *testing.T) {
	c := sample(t)
	h := New(c, &Auth{audience: c.Audience, reviews: reviewer{t: t}}, "bot", slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, test := range []struct {
		extra string
		code  int
	}{
		{`"thread_ts":"1.23"`, 400}, {`"replies":[{"text":"x","channel":"C00000000"}]`, 400},
		{`"replies":[{"text":"x","table":[["a"],["a","b"]]}]`, 400},
		{`"replies":[{"text":"x"}]`, 403},
	} {
		req := httptest.NewRequest("POST", "/v1/messages", strings.NewReader(`{"grant":"monitoring","text":"hello",`+test.extra+`}`))
		req.Header.Set("Authorization", "Bearer correct")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != test.code {
			t.Fatal(w.Code, test)
		}
	}
}
