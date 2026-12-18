package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"
)

func setTokens(w http.ResponseWriter, value string) {
	for _, n := range []string{"access_token", "refresh_token", "csrf_token"} {
		http.SetCookie(w, &http.Cookie{Name: "__Host-" + n, Value: value, Path: "/", Secure: true})
	}
}

func TestRotation(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie(gate); err == nil {
			t.Error("bridge cookie exposed")
		}
		if r.URL.Path == refresh {
			setTokens(w, "next")
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL)
	proxy := httputil.NewSingleHostReverseProxy(u)
	b := bridge{c: config{Site: site, Mode: "dify"}, app: console{config: config{Mode: "dify"}}, proxy: proxy, entries: map[string]item{}}
	proxy.ModifyResponse = b.rotate
	init := httptest.NewRecorder()
	setTokens(init, "first")
	id, cs := bind(init.Result().Cookies())
	key := b.save(item{expires: time.Now().Add(time.Minute), session: id})
	post := func(p string, cookies []*http.Cookie, want int) []*http.Cookie {
		r := httptest.NewRequest("POST", site+p, nil)
		r.Header.Set("Origin", site)
		r.AddCookie(&http.Cookie{Name: gate, Value: key})
		for _, v := range cookies {
			r.AddCookie(v)
		}
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: %d", p, w.Code)
		}
		return w.Result().Cookies()
	}
	post(difyLogin, cs, 403)
	post(refresh, append(cs, cs[0]), 401)
	next := post(refresh, cs[1:], 200)
	if len(next) != 3 || !next[0].HttpOnly || next[2].HttpOnly {
		t.Fatal("cookie flags")
	}
	post(refresh, cs, 401)
	post("/console/api/logout", next, 200)
	post(refresh, next, 401)
}

func TestRagLogin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		data, _ := base64.StdEncoding.DecodeString(body["password"])
		dec, err := rsa.DecryptPKCS1v15(nil, key, data)
		if err != nil || string(dec) != base64.StdEncoding.EncodeToString([]byte("example")) {
			t.Error("bad encryption")
		}
		w.Header().Set("Authorization", "bound")
		w.Write([]byte(`{"code":0,"data":{"email":"test@example.org"}}`))
	}))
	defer s.Close()
	a := console{config: config{Site: site, Backend: s.URL, Mode: "ragflow", Username: "test@example.org", Password: "example"}, key: &key.PublicKey}
	id, _ := a.start(t.Context())
	if id != "bound" {
		t.Fatal("login")
	}
	a.Username = "different@example.org"
	if v, _ := a.start(t.Context()); v != "" {
		t.Fatal("wrong user accepted")
	}
	b := bridge{c: a.config, app: a, entries: map[string]item{}, proxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "bound" || strings.Contains(r.Header.Get("Cookie"), gate) {
			t.Error("wrong session")
		}
	})}
	k := b.save(item{session: id, expires: time.Now().Add(time.Minute)})
	for _, tc := range []struct {
		p    string
		want int
	}{{ragLogin, 403}, {"/api/v1/auth/logout", 200}, {"/api/v1/users/me", 401}} {
		r := httptest.NewRequest("POST", site+tc.p, nil)
		r.Header.Set("Origin", site)
		r.Header.Set("Authorization", "bad")
		r.AddCookie(&http.Cookie{Name: gate, Value: k})
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatal(w.Code)
		}
	}
}

func TestMachine(t *testing.T) {
	b := bridge{c: config{Mode: "dify", Site: site}, app: console{}, proxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "Bearer app-test" {
			t.Fatal("machine access modified")
		}
		w.WriteHeader(204)
	})}
	for _, p := range []string{"/v1/chat-messages", "/mcp/server/example", "/mcp/server/../../console/api/login", "/console/api/login"} {
		r := httptest.NewRequest("POST", site+p, nil)
		r.Header.Set("Authorization", "Bearer app-test")
		r.AddCookie(&http.Cookie{Name: "access_token", Value: "bad"})
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		if (w.Code == 204) != (p == "/v1/chat-messages" || p == "/mcp/server/example") {
			t.Fatal(p, w.Code)
		}
	}
}
