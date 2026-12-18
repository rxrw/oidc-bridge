package main

import (
	"golang.org/x/oauth2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const site = "https://app.example.org"
const issuer = "https://id.example.org"

func TestBoundary(t *testing.T) {
	b := &bridge{c: config{Site: site}, app: metabase{}, entries: map[string]item{}, auth: oauth2.Config{Endpoint: oauth2.Endpoint{AuthURL: issuer + "/authorize"}}, proxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), gate) || r.Header.Get("X-Metabase-Session") != "" {
			t.Fatal("credential leaked")
		}
		w.WriteHeader(204)
	})}
	k := b.save(item{expires: time.Now().Add(time.Minute), session: "valid"})
	for _, x := range []struct {
		method, path, sid string
		want              int
	}{{"GET", "/api/user/current", "", 401}, {"GET", callback + "?state=bad&code=x", "", 403}, {"GET", "/", "", 302}, {"GET", "/api/user/current", "wrong", 401}, {"GET", "/api/user/current", "valid", 204}, {"DELETE", "/api/session", "valid", 204}, {"GET", "/api/user/current", "valid", 401}} {
		r := httptest.NewRequest(x.method, site+x.path, nil)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Origin", site)
		r.Header.Set("X-Metabase-Session", "bad")
		if x.sid != "" {
			r.AddCookie(&http.Cookie{Name: gate, Value: k})
			r.AddCookie(&http.Cookie{Name: "metabase.SESSION", Value: x.sid})
		}
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		if w.Code != x.want {
			t.Fatalf("%s: %d", x.path, w.Code)
		}
		if x.want == 302 && !strings.Contains(w.Header().Get("Location"), "code_challenge_method=S256") {
			t.Fatal("missing PKCE")
		}
	}
}
