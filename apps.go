package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"
)

//go:embed ragflow-public.pem
var frontendKey []byte

type console struct {
	config
	key *rsa.PublicKey
}

func newConsole(c config, raw []byte) (console, error) {
	a := console{config: c}
	if c.Mode == "ragflow" {
		block, _ := pem.Decode(raw)
		if block == nil {
			return a, errors.New("invalid public key")
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		pub, ok := k.(*rsa.PublicKey)
		if err != nil || !ok || pub.N.BitLen() < 2048 {
			return a, errors.New("invalid RSA key")
		}
		a.key = pub
	}
	return a, nil
}

const refresh = "/console/api/refresh-token"
const difyLogin = "/console/api/login"
const ragLogin = "/api/v1/auth/login"

type binding struct{ Access, Refresh, Prefix string }

func tokens(cs []*http.Cookie) (binding, *http.Cookie) {
	var b binding
	var csrf *http.Cookie
	seen := map[string]bool{}
	for _, c := range cs {
		n := strings.TrimPrefix(c.Name, "__Host-")
		if n != "access_token" && n != "refresh_token" && n != "csrf_token" {
			continue
		}
		prefix := strings.TrimSuffix(c.Name, n)
		if seen[n] || len(seen) > 0 && prefix != b.Prefix || c.Value == "" || c.MaxAge < 0 || c.Valid() != nil {
			return binding{}, nil
		}
		b.Prefix = prefix
		seen[n] = true
		switch n {
		case "access_token":
			b.Access = c.Value
		case "refresh_token":
			b.Refresh = c.Value
		case "csrf_token":
			csrf = c
		}
	}
	return b, csrf
}
func bind(cs []*http.Cookie) (string, []*http.Cookie) {
	b, c := tokens(cs)
	if b.Access == "" || b.Refresh == "" || c == nil {
		return "", nil
	}
	out := []*http.Cookie{}
	for _, v := range cs {
		if v == c || v.Name == b.Prefix+"access_token" || v.Name == b.Prefix+"refresh_token" {
			v.HttpOnly = v != c
			v.Domain = ""
			v.Path = "/"
			v.Secure = true
			v.SameSite = http.SameSiteLaxMode
			out = append(out, v)
		}
	}
	data, _ := json.Marshal(b)
	return string(data), out
}

func (a console) start(ctx context.Context) (string, []*http.Cookie) {
	endpoint := difyLogin
	password := base64.StdEncoding.EncodeToString([]byte(a.Password))
	if a.Mode == "ragflow" {
		endpoint = ragLogin
		enc, err := rsa.EncryptPKCS1v15(rand.Reader, a.key, []byte(password))
		if err != nil {
			return "", nil
		}
		password = base64.StdEncoding.EncodeToString(enc)
	}
	data, _ := json.Marshal(map[string]string{"email": a.Username, "password": password})
	req, err := http.NewRequestWithContext(ctx, "POST", a.Backend+endpoint, bytes.NewReader(data))
	if err != nil {
		return "", nil
	}
	req.Host = strings.TrimPrefix(a.Site, "https://")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", a.Site)
	req.Header.Set("X-Forwarded-Proto", "https")
	cl := http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := cl.Do(req)
	if err != nil {
		return "", nil
	}
	defer res.Body.Close()
	var reply struct {
		Result string
		Code   *int
		Data   struct {
			Email string
		}
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&reply) != nil {
		return "", nil
	}
	if a.Mode == "dify" {
		if reply.Result != "success" {
			return "", nil
		}
		return bind(res.Cookies())
	}
	auth := strings.TrimSpace(res.Header.Get("Authorization"))
	if reply.Code == nil || *reply.Code != 0 || !strings.EqualFold(reply.Data.Email, a.Username) || auth == "" {
		return "", nil
	}
	return auth, nil
}

func (a console) matches(r *http.Request, id string) bool {
	if a.Mode == "ragflow" {
		return id != ""
	}
	var want binding
	got, _ := tokens(r.Cookies())
	return json.Unmarshal([]byte(id), &want) == nil && want.Refresh != "" && got.Refresh == want.Refresh && got.Prefix == want.Prefix && (got.Access == want.Access || got.Access == "" && r.URL.Path == refresh)
}
func (a console) logout(r *http.Request) bool {
	return r.Method == "POST" && (a.Mode == "ragflow" && r.URL.Path == "/api/v1/auth/logout" || a.Mode == "dify" && r.URL.Path == "/console/api/logout")
}

type sessionKey struct{}
type gateKey struct{}

func (a console) prepare(r *http.Request) bool {
	p := strings.ToLower(r.URL.Path)
	if path.Clean(p) != strings.TrimSuffix(p, "/") && p != "/" || strings.ContainsAny(p, "\\%;") {
		return false
	}
	p = strings.TrimSuffix(p, "/")
	r.Header.Del("Authorization")
	r.Header.Del("X-Api-Key")
	if a.Mode == "dify" {
		return p != difyLogin && p != "/console/api/email-code-login" && (p != refresh || r.URL.Path == refresh && r.Method == "POST")
	}
	if p == ragLogin || strings.HasPrefix(p, "/api/v1/admin/") {
		return false
	}
	if strings.HasPrefix(p, "/api/v1/") || strings.HasPrefix(p, "/v1/") {
		if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" {
			return false
		}
		id, _ := r.Context().Value(sessionKey{}).(string)
		if id == "" {
			return false
		}
		r.Header.Set("Authorization", id)
	}
	return true
}

// Only the frontend's signed-in flag is stored in JS. Never expose the upstream token.
func bootstrap(w http.ResponseWriter) {
	nonce := rand.Text()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; frame-ancestors 'none'; base-uri 'none'")
	io.WriteString(w, `<!doctype html><script nonce="`+nonce+`">localStorage.setItem("Authorization","PocketBridge");localStorage.setItem("token","PocketBridge");localStorage.removeItem("userInfo");location.replace("/")</script>`)
}

func (b *bridge) rotate(res *http.Response) error {
	if res.Request.URL.Path != refresh || res.StatusCode != 200 {
		return nil
	}
	id, cs := bind(res.Cookies())
	key, found := res.Request.Context().Value(gateKey{}).(string)
	if !found || id == "" {
		return errors.New("invalid rotation")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	x, ok := b.entries[key]
	if !ok || x.session != res.Request.Context().Value(sessionKey{}) || time.Now().After(x.expires) {
		return errors.New("stale rotation")
	}
	x.session = id
	b.entries[key] = x
	res.Header.Del("Set-Cookie")
	for _, c := range cs {
		res.Header.Add("Set-Cookie", c.String())
	}
	return nil
}

// Machine endpoints keep their original upstream authentication, never the owner's session.
func (b *bridge) machineAPI(r *http.Request) bool {
	p := r.URL.Path
	if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" || r.URL.RawPath != "" || path.Clean(p) != p || strings.ContainsAny(p, "%;\\") {
		return false
	}
	if _, err := r.Cookie(gate); err == nil {
		return false
	}
	auth := r.Header.Get("Authorization")
	switch b.c.Mode {
	case "dify":
		return strings.HasPrefix(p, "/mcp/server/") || strings.HasPrefix(p, "/v1/") && strings.HasPrefix(auth, "Bearer app-")
	case "ragflow":
		return strings.HasPrefix(p, "/api/v1/") && strings.HasPrefix(auth, "Bearer ragflow-")
	}
	return false
}
