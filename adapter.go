package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"time"
)

// One instance binds one OIDC subject to one upstream.
type adapter interface {
	start(context.Context) (string, []*http.Cookie)
	matches(*http.Request, string) bool
	logout(*http.Request) bool
	prepare(*http.Request) bool
}
type gateOnly struct{}

func (gateOnly) start(context.Context) (string, []*http.Cookie) { return rand.Text(), nil }
func (gateOnly) matches(_ *http.Request, id string) bool        { return id != "" }
func (gateOnly) logout(*http.Request) bool                      { return false }
func (gateOnly) prepare(*http.Request) bool                     { return true }

type metabase struct {
	c       config
	backend string
}

func (m metabase) start(ctx context.Context) (string, []*http.Cookie) {
	cs := m.login(ctx)
	for _, c := range cs {
		if c.Name == "metabase.SESSION" {
			c.HttpOnly = true
			return c.Value, cs
		}
	}
	return "", nil
}
func (m metabase) matches(r *http.Request, id string) bool {
	cs := r.CookiesNamed("metabase.SESSION")
	return id != "" && len(cs) == 1 && cs[0].Value == id
}
func (m metabase) logout(r *http.Request) bool {
	return r.Method == "DELETE" && r.URL.Path == "/api/session"
}
func (m metabase) prepare(r *http.Request) bool {
	r.Header.Del("Authorization")
	r.Header.Del("X-Api-Key")
	r.Header.Del("X-Metabase-Session")
	return !(r.Method == "POST" && r.URL.Path == "/api/session")
}
func (b metabase) login(ctx context.Context) []*http.Cookie {
	data, _ := json.Marshal(map[string]string{"username": b.c.Username, "password": b.c.Password})
	req, e := http.NewRequestWithContext(ctx, "POST", b.backend+"/api/session", bytes.NewReader(data))
	if e != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := (&http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if e != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil
	}
	return res.Cookies()
}
