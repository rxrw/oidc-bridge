package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const callback = "/_pocket/callback"
const flow = "__Host-pbflow"
const gate = "__Host-pbgate"

type config struct{ Site, Issuer, Backend, Mode, IssuerDial, DNS, Client, Secret, Owner, Username, Password, UserID string }
type item struct {
	subject, version            string
	expires                     time.Time
	state, nonce, pkce, session string
}
type bridge struct {
	c        config
	auth     oauth2.Config
	verifier *oidc.IDTokenVerifier
	app      adapter
	proxy    http.Handler
	mu       sync.Mutex
	entries  map[string]item
	panel    *panel
}

func (b *bridge) save(x item) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, v := range b.entries {
		if time.Now().After(v.expires) {
			delete(b.entries, k)
		}
	}
	if len(b.entries) >= 4096 {
		return ""
	}
	k := rand.Text()
	b.entries[k] = x
	return k
}
func (b *bridge) get(r *http.Request, name string, consume bool) item {
	c, e := r.Cookie(name)
	if e != nil {
		return item{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	x := b.entries[c.Value]
	if consume {
		delete(b.entries, c.Value)
	}
	if time.Now().After(x.expires) {
		return item{}
	}
	return x
}
func cookie(w http.ResponseWriter, n, v string, age int) {
	http.SetCookie(w, &http.Cookie{Name: n, Value: v, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func deny(w http.ResponseWriter) { http.Error(w, "Access denied", 403) }
func (b *bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/_pocket/tabler.css" && r.Method == "GET" {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(styles)
		return
	}
	if r.URL.Path == "/_pocket/bind" {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "POST" || r.Header.Get("Origin") != b.c.Site || "https://"+r.Host != b.c.Site {
			deny(w)
			return
		}
		if b.paused(w) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		x := b.get(r, flow, true)
		cookie(w, flow, "", -1)
		if x.version == "" || x.subject == b.c.Owner || x.nonce == "" || r.ParseForm() != nil || r.PostForm.Get("csrf") != x.nonce {
			deny(w)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		b.login(w, r.WithContext(ctx), x.subject, x)
		return
	}
	if b.c.Mode == "skillhub" && r.URL.Path != callback && !skillInteractive(r) {
		if "https://"+r.Host != b.c.Site {
			deny(w)
			return
		}
		cs := r.Cookies()
		r.Header.Del("Cookie")
		for _, v := range cs {
			if v.Name != flow && v.Name != gate {
				r.AddCookie(v)
			}
		}
		r.Header.Del("X-Forwarded-User")
		r.Header.Del("X-Remote-User")
		b.proxy.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if "https://"+r.Host != b.c.Site {
		deny(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if r.URL.Path == callback {
		if b.paused(w) {
			return
		}
		x := b.get(r, flow, true)
		cookie(w, flow, "", -1)
		q := r.URL.Query()
		if r.Method != "GET" || x.state == "" || x.state != q.Get("state") || q.Get("code") == "" {
			deny(w)
			return
		}
		t, e := b.auth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(x.pkce))
		if e != nil {
			deny(w)
			return
		}
		raw, _ := t.Extra("id_token").(string)
		id, e := b.verifier.Verify(ctx, raw)
		if e != nil || id.Nonce != x.nonce || id.Subject == "" {
			deny(w)
			return
		}
		b.login(w, r.WithContext(ctx), id.Subject, item{})
		return
	}
	if b.machineAPI(r) {
		r.Header.Del("Cookie")
		r.Header.Del("X-Forwarded-User")
		r.Header.Del("X-Remote-User")
		b.proxy.ServeHTTP(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" && r.Header.Get("Origin") != b.c.Site {
		deny(w)
		return
	}
	if r.URL.Path == "/_pocket/logout" {
		if r.Method != "POST" {
			deny(w)
			return
		}
		b.get(r, gate, true)
		cookie(w, gate, "", -1)
		w.WriteHeader(204)
		return
	}
	x := b.get(r, gate, false)
	if b.c.Mode == "skillhub" {
		x = item{}
	}
	if x.session == "" || !b.app.matches(r, x.session) {
		if r.Method != "GET" || strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/console/api/") || strings.HasPrefix(r.URL.Path, "/v1/") || !strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.Error(w, "Unauthorized", 401)
			return
		}
		if b.paused(w) {
			return
		}
		f := item{expires: time.Now().Add(5 * time.Minute), state: rand.Text(), nonce: rand.Text(), pkce: oauth2.GenerateVerifier()}
		key := b.save(f)
		if key == "" {
			deny(w)
			return
		}
		cookie(w, flow, key, 300)
		http.Redirect(w, r, b.auth.AuthCodeURL(f.state, oidc.Nonce(f.nonce), oauth2.S256ChallengeOption(f.pkce)), 302)
		return
	}
	if b.app.logout(r) {
		b.get(r, gate, true)
		cookie(w, gate, "", -1)
	}
	if b.c.Mode == "ragflow" || b.c.Mode == "dify" {
		g, _ := r.Cookie(gate)
		r = r.WithContext(context.WithValue(context.WithValue(r.Context(), sessionKey{}, x.session), gateKey{}, g.Value))
	}
	if !b.app.prepare(r) {
		deny(w)
		return
	}
	cs := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cs {
		if c.Name != gate && c.Name != flow && !(b.c.Mode == "ragflow" && c.Name == "ragflow_auth") {
			r.AddCookie(c)
		}
	}

	for _, n := range []string{"X-Forwarded-User", "X-Remote-User"} {
		r.Header.Del(n)
	}
	b.proxy.ServeHTTP(w, r)
}
func (c config) validate() error {
	for _, raw := range []string{c.Site, c.Backend} {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || raw != u.Scheme+"://"+u.Host || (u.Scheme != "https" && !(raw == c.Backend && u.Scheme == "http")) {
			return errors.New("invalid origin")
		}
	}
	if !strings.HasPrefix(c.Site, "https://") || !validIssuer(c.Issuer) || c.Site == c.Backend || c.Site == c.Issuer || c.Client == "" || c.Secret == "" || c.Owner == "" {
		return errors.New("invalid OIDC settings")
	}
	_, err := buildAdapter(c)
	return err
}
func transport(c config) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if c.DNS != "" {
		d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, c.DNS)
		}}
	}
	iss, _ := url.Parse(c.Issuer)
	target := iss.Host
	if iss.Port() == "" {
		target = net.JoinHostPort(iss.Hostname(), "443")
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if c.IssuerDial != "" && addr == target {
			addr = c.IssuerDial
		}
		return d.DialContext(ctx, network, addr)
	}
	return tr
}
func newBridge(c config) *bridge {
	app, e := buildAdapter(c)
	if e != nil {
		log.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	auth, verifier, e := (identity{c.Issuer, c.Client, c.Secret, c.Site}).discover(ctx)
	if e != nil {
		log.Fatal("Discovery unavailable")
	}
	u, _ := url.Parse(c.Backend)
	proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(u)
		pr.Out.Host = strings.TrimPrefix(c.Site, "https://")
		pr.Out.Header.Set("X-Forwarded-Proto", "https")
		pr.Out.Header.Set("X-Forwarded-Host", pr.Out.Host)
	}}
	b := &bridge{c: c, entries: map[string]item{}, app: app, proxy: proxy, auth: auth, verifier: verifier}
	if c.Mode == "dify" {
		proxy.ModifyResponse = b.rotate
	}
	log.Print("ready: ", c.Mode)
	return b
}
func readConfig(path string) config {
	var c config
	d, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(d, &c) != nil {
		log.Fatal("bad configuration: ", path)
	}
	if e = c.validate(); e != nil {
		log.Fatal(e)
	}
	return c
}
func main() {
	var handler http.Handler
	if len(os.Args) == 1 {
		c := readConfig("/run/bridge.json")
		http.DefaultTransport = transport(c)
		handler = newBridge(c)
	} else {
		handler = multi(os.Args[1:])
	}
	log.Fatal((&http.Server{Addr: ":8080", Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second}).ListenAndServe())
}

func (b *bridge) finish(w http.ResponseWriter, r *http.Request, sub, sid string, cs []*http.Cookie) {
	if sid == "" {
		http.Error(w, "Local login unavailable", 502)
		return
	}
	if b.c.Mode == "skillhub" {
		for _, c := range cs {
			c.Secure = true
			c.Domain = ""
			c.Path = "/"
			c.SameSite = http.SameSiteLaxMode
			http.SetCookie(w, c)
		}
		http.Redirect(w, r, b.c.Site+"/", 303)
		return
	}
	k := b.save(item{expires: time.Now().Add(2 * time.Hour), subject: sub, session: sid})
	if k == "" {
		deny(w)
		return
	}
	for _, c := range cs {
		c.Secure = true
		c.Domain = ""
		c.Path = "/"
		c.SameSite = http.SameSiteLaxMode
		if c.Name == gate || c.Name == flow {
			continue
		}
		http.SetCookie(w, c)
	}
	cookie(w, gate, k, 7200)
	if b.c.Mode == "ragflow" {
		bootstrap(w)
		return
	}
	http.Redirect(w, r, b.c.Site+"/", 303)
	return
}
