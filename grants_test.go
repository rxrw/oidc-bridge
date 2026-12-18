package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestBindingFlow(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var f map[string]string
		if json.NewDecoder(r.Body).Decode(&f) != nil || f["username"] != "reader" || f["password"] != "test-secret" {
			w.WriteHeader(401)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "metabase.SESSION", Value: "reader-session"})
	}))
	defer server.Close()
	path := t.TempDir() + "/grants"
	key := make([]byte, 32)
	v, e := openVault(path, key)
	if e != nil {
		t.Fatal(e)
	}
	p := &panel{vault: v, site: "https://admin.test", csrf: "abc"}
	b := &bridge{panel: p, entries: map[string]item{}, c: config{Site: "https://app.test", Backend: server.URL, Mode: "metabase", Owner: "admin", Username: "owner"}, app: metabase{}}
	p.apps = routes{"app.test": b}
	g := grant{Subject: "reader-id", Username: "reader", Site: b.c.Site}
	if !p.change(b, g, false, "") || p.change(b, g, false, "") {
		t.Fatal("create")
	}
	if _, ok := b.lookup("unknown"); ok {
		t.Fatal("unknown")
	}
	bad := g
	bad.Subject = "admin"
	if p.change(b, bad, false, "") {
		t.Fatal("owner")
	}
	w := httptest.NewRecorder()
	b.login(w, httptest.NewRequest("GET", b.c.Site+callback, nil), g.Subject, item{})
	m := regexp.MustCompile("name=\"csrf\" value=\"([^\"]+)").FindStringSubmatch(w.Body.String())
	if len(m) != 2 {
		t.Fatal(w.Body.String())
	}
	f := url.Values{"csrf": {m[1]}, "password": {"test-secret"}}
	post := func() int {
		r := httptest.NewRequest("POST", b.c.Site+"/_pocket/bind", strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", b.c.Site)
		r.AddCookie(w.Result().Cookies()[0])
		out := httptest.NewRecorder()
		b.ServeHTTP(out, r)
		return out.Code
	}
	if post() != 303 || post() != 403 {
		t.Fatal("binding or replay")
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "test-secret") {
		t.Fatal("plaintext")
	}
	saved, e := openVault(path, key)
	if e != nil || saved.grants[index(g.Site, g.Subject)].Password != "test-secret" {
		t.Fatal("reload")
	}
	out := httptest.NewRecorder()
	p.ServeHTTP(out, httptest.NewRequest("GET", p.site+"/", nil))
	if strings.Contains(out.Body.String(), "test-secret") || !strings.Contains(out.Body.String(), "reader-id") || !strings.Contains(out.Body.String(), "</html>") {
		t.Fatal("panel")
	}
	g, _ = b.lookup(g.Subject)
	if !p.change(b, g, true, g.Version) || len(b.entries) != 0 {
		t.Fatal("revoke")
	}
}
