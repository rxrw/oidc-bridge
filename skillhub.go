package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// SkillHub owns session lifetime, logout and all API authentication.
// Only an interactive navigation may start an OIDC exchange.
type skillHub struct {
	gateOnly
	c config
}

func skillInteractive(r *http.Request) bool {
	if r.Method != "GET" || r.Header.Get("Authorization") != "" || !strings.Contains(r.Header.Get("Accept"), "text/html") {
		return false
	}
	switch r.URL.Path {
	case "/":
		return len(r.CookiesNamed("SESSION")) == 0
	case "/login":
		return r.URL.Query().Get("local") != "1"
	case "/_pocket/login":
		return true
	}
	return false
}
func (s skillHub) start(ctx context.Context) (string, []*http.Cookie) {
	cl := http.Client{Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	call := func(path string, body []byte, ck *http.Cookie) (*http.Response, error) {
		method := "GET"
		if body != nil {
			method = "POST"
		}
		r, e := http.NewRequestWithContext(ctx, method, s.c.Backend+"/api/v1/auth/"+path, bytes.NewReader(body))
		if e != nil {
			return nil, e
		}
		r.Host = strings.TrimPrefix(s.c.Site, "https://")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("Origin", s.c.Site)
		if ck != nil {
			r.AddCookie(ck)
		}
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-XSRF-TOKEN", ck.Value)
		}
		return cl.Do(r)
	}
	a, e := call("me", nil, nil)
	if e != nil {
		return "", nil
	}
	a.Body.Close()
	var token *http.Cookie
	for _, v := range a.Cookies() {
		if v.Name == "XSRF-TOKEN" {
			token = v
		}
	}
	if a.StatusCode != 401 || token == nil || token.Value == "" {
		return "", nil
	}
	data, _ := json.Marshal(map[string]string{"username": s.c.Username, "password": s.c.Password})
	b, e := call("local/login", data, token)
	if e != nil {
		return "", nil
	}
	b.Body.Close()
	if b.StatusCode != 200 {
		return "", nil
	}
	for _, v := range b.Cookies() {
		if v.Name == "SESSION" && v.Value != "" {
			d, e := call("me", nil, v)
			if e != nil {
				return "", nil
			}
			defer d.Body.Close()
			var j struct {
				Code int
				Data struct{ UserID string }
			}
			if d.StatusCode == 200 && json.NewDecoder(d.Body).Decode(&j) == nil && j.Code == 0 && j.Data.UserID == s.c.UserID && s.c.UserID != "" {
				v.HttpOnly = true
				return v.Value, []*http.Cookie{v, token}
			}
		}
	}
	return "", nil
}
