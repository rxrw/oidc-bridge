package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

func TestFlow(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		mode, sub string
		want      int
	}{{"dify", "owner", 303}, {"dify", "other", 403}, {"ragflow", "owner", 200}, {"ragflow", "other", 403}, {"metabase", "owner", 303}, {"gate", "owner", 303}, {"gate", "other", 403}, {"metabase", "other", 403}} {
		t.Run(tc.mode+"-"+tc.sub, func(t *testing.T) {
			var token string
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/token":
					if r.FormValue("code_verifier") == "" {
						t.Error("no PKCE")
					}
					json.NewEncoder(w).Encode(map[string]string{"access_token": "test", "id_token": token})
				case difyLogin, ragLogin:
					if tc.sub != "owner" {
						t.Error("unauthorized local login")
					}
					if r.URL.Path == difyLogin {
						setTokens(w, "one")
						w.Write([]byte(`{"result":"success"}`))
					} else {
						w.Header().Set("Authorization", "private-auth")
						w.Write([]byte(`{"code":0,"data":{"email":"user@test.example","access_token":"private-access"}}`))
					}
				case "/api/session":
					if tc.sub != "owner" || tc.mode != "metabase" {
						t.Error("unexpected credential use")
					}
					http.SetCookie(w, &http.Cookie{Name: "metabase.SESSION", Value: "bound"})
				default:
					t.Error("unexpected route")
				}
			}))
			defer s.Close()
			cfg := config{Site: site, Owner: "owner", Backend: s.URL, Mode: tc.mode, Username: "user@test.example", Password: "test"}
			var a adapter = gateOnly{}
			if tc.mode == "metabase" {
				a = metabase{cfg, s.URL}
			}
			if tc.mode == "dify" || tc.mode == "ragflow" {
				app, err := newConsole(cfg, frontendKey)
				if err != nil {
					t.Fatal(err)
				}
				a = app
			}
			verifier := oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, &oidc.Config{ClientID: "test"})
			b := &bridge{c: cfg, entries: map[string]item{}, app: a, verifier: verifier, auth: oauth2.Config{ClientID: "test", Endpoint: oauth2.Endpoint{AuthURL: issuer + "/authorize", TokenURL: s.URL + "/token"}}, proxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.mode == "ragflow" && r.Header.Get("Authorization") != "private-auth" {
					t.Error("missing credentials")
				}
				if strings.Contains(r.Header.Get("Cookie"), gate) {
					t.Error("gate cookie forwarded")
				}
				w.WriteHeader(204)
			})}
			visit := func(path string, cs []*http.Cookie) *http.Response {
				r := httptest.NewRequest("GET", site+path, nil)
				r.Header.Set("Accept", "text/html")
				for _, c := range cs {
					r.AddCookie(c)
				}
				w := httptest.NewRecorder()
				b.ServeHTTP(w, r)
				return w.Result()
			}
			first := visit("/", nil)
			loc, _ := url.Parse(first.Header.Get("Location"))
			q := loc.Query()
			claims, _ := json.Marshal(map[string]any{"iss": issuer, "aud": "test", "sub": tc.sub, "nonce": q.Get("nonce"), "exp": time.Now().Unix() + 60})
			signed, e := signer.Sign(claims)
			if e != nil {
				t.Fatal(e)
			}
			token, _ = signed.CompactSerialize()
			path := callback + "?code=test&state=" + q.Get("state")
			res := visit(path, first.Cookies())
			if res.StatusCode != tc.want {
				t.Fatal(res.StatusCode)
			}
			if visit(path, first.Cookies()).StatusCode != 403 {
				t.Fatal("replay accepted")
			}
			if tc.want == 200 {
				body, _ := io.ReadAll(res.Body)
				if strings.Contains(string(body), "private-") || !strings.Contains(string(body), "PocketBridge") {
					t.Fatal("invalid bootstrap")
				}
			}
			if tc.want != 403 && visit("/api/v1/users/me", res.Cookies()).StatusCode != 204 {
				t.Fatal("session failed")
			}
		})
	}
}
func TestConfig(t *testing.T) {
	c := config{Site: site, Issuer: issuer, Client: "a", Secret: "b", Owner: "c", Mode: "gate", Backend: "http://app:3000"}
	if c.validate() != nil {
		t.Fatal("valid config rejected")
	}
	for _, mode := range []string{"unknown", "metabase", ""} {
		c.Mode = mode
		if c.validate() == nil {
			t.Fatal(mode)
		}
	}
	c.Mode = "gate"
	c.Site = "http://unsafe.example.org"
	if c.validate() == nil {
		t.Fatal("accepted HTTP")
	}
}
