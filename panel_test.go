package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPanel(t *testing.T) {
	a := &bridge{c: config{Site: "https://admin.test", Mode: "gate"}, app: gateOnly{}, entries: map[string]item{}}
	b := &bridge{c: config{Site: "https://app.test", Mode: "dify"}, entries: map[string]item{}, app: gateOnly{}}
	p := &panel{apps: routes{"app.test": b}, site: a.c.Site, path: t.TempDir() + "/state", csrf: "nonce"}
	a.proxy = p
	b.panel = p
	rs := routes{"admin.test": a, "app.test": b}
	key := a.save(item{session: "ok", expires: time.Now().Add(time.Minute)})
	req := func(method, path, token, action string, status int) {
		f := url.Values{"host": {"app.test"}, "action": {action}, "csrf": {token}}
		r := httptest.NewRequest(method, path, strings.NewReader(f.Encode()))
		r.Header.Set("Origin", a.c.Site)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if token != "" {
			r.AddCookie(&http.Cookie{Name: gate, Value: key})
		}
		w := httptest.NewRecorder()
		rs.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: %d", path, w.Code)
		}
		if status == 200 && !strings.Contains(w.Body.String(), "app.test") {
			t.Fatal("missing app")
		}
	}
	req("GET", "https://unknown.test/", "", "", 403)
	req("GET", a.c.Site+"/", "", "", 401)
	req("GET", a.c.Site+"/", "ok", "", 200)
	req("POST", a.c.Site+"/set", "wrong", "pause", 403)
	req("POST", a.c.Site+"/set", "nonce", "pause", 303)
	req("GET", b.c.Site+"/_pocket/callback", "ok", "", 503)
	var saved map[string]bool
	data, _ := os.ReadFile(p.path)
	if json.Unmarshal(data, &saved) != nil || !saved[b.c.Site] {
		t.Fatal("not saved")
	}
	req("GET", b.c.Site+"/", "nonce", "", 401)
	req("POST", a.c.Site+"/set", "nonce", "resume", 303)
	if b.paused(httptest.NewRecorder()) {
		t.Fatal("not resumed")
	}
}
