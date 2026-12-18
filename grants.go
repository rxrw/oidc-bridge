package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type grant struct{ Site, Subject, Username, UserID, Password, Version string }
type vault struct {
	box    cipher.AEAD
	path   string
	grants map[string]grant
}

func openVault(path string, key []byte) (vault, error) {
	block, e := aes.NewCipher(key)
	if e != nil {
		return vault{}, e
	}
	box, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return vault{}, e
	}
	v := vault{box, path, map[string]grant{}}
	d, e := os.ReadFile(path)
	if os.IsNotExist(e) {
		return v, nil
	}
	if e != nil {
		return v, e
	}
	d, e = box.Open(nil, nil, d, []byte("pocket-bridge/v1"))
	if e != nil {
		return v, e
	}
	if json.Unmarshal(d, &v.grants) != nil || v.grants == nil {
		return v, errors.New("invalid grants")
	}
	return v, nil
}
func index(site, sub string) string { return site + "\x00" + sub }
func (p *panel) change(b *bridge, g grant, remove bool, expected string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.box == nil || g.Subject == "" || g.Subject == b.c.Owner || g.Site != b.c.Site || strings.ContainsAny(g.Subject, " \r\n\t\x00") {
		return false
	}
	k := index(g.Site, g.Subject)
	old := p.grants[k]
	if old.Version != expected {
		return false
	}
	next := map[string]grant{}
	for id, v := range p.grants {
		next[id] = v
	}
	if remove {
		if expected == "" {
			return false
		}
		delete(next, k)
	} else {
		if g.Username == "" || strings.EqualFold(g.Username, b.c.Username) || b.c.Mode == "gate" || b.c.Mode == "skillhub" && (g.UserID == "" || g.UserID == b.c.UserID) {
			return false
		}
		for id, v := range next {
			if id != k && v.Site == g.Site && (strings.EqualFold(v.Username, g.Username) || g.UserID != "" && v.UserID == g.UserID) {
				return false
			}
		}
		g.Version = rand.Text()
		next[k] = g
	}
	d, e := json.Marshal(next)
	if e != nil {
		return false
	}
	d = p.box.Seal(nil, nil, d, []byte("pocket-bridge/v1"))
	path := p.vault.path
	if os.WriteFile(path+".tmp", d, 0600) != nil || os.Rename(path+".tmp", path) != nil {
		return false
	}
	p.grants = next
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, x := range b.entries {
		if x.subject == g.Subject {
			delete(b.entries, key)
		}
	}
	log.Printf("binding site=%s removed=%t", g.Site, remove)
	return true
}
func (b *bridge) lookup(sub string) (grant, bool) {
	if b.panel == nil || sub == "" || sub == b.c.Owner {
		return grant{}, false
	}
	b.panel.mu.RLock()
	defer b.panel.mu.RUnlock()
	g, ok := b.panel.grants[index(b.c.Site, sub)]
	return g, ok && g.Subject == sub && g.Site == b.c.Site && g.Version != ""
}
func (b *bridge) login(w http.ResponseWriter, r *http.Request, sub string, pending item) {
	app := b.app
	version := ""
	if sub != b.c.Owner {
		g, ok := b.lookup(sub)
		if !ok {
			deny(w)
			return
		}
		if g.Password == "" && pending.version == "" {
			token := rand.Text()
			key := b.save(item{subject: sub, version: g.Version, nonce: token, expires: time.Now().Add(5 * time.Minute)})
			if key == "" {
				deny(w)
				return
			}
			cookie(w, flow, key, 300)
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
			_ = bindView.Execute(w, struct{ Username, Token string }{g.Username, token})
			return
		}
		if pending.version != "" {
			if pending.version != g.Version || g.Password != "" || r.PostForm.Get("password") == "" {
				deny(w)
				return
			}
			g.Password = r.PostForm.Get("password")
		}
		c := b.c
		c.Username = g.Username
		c.Password = g.Password
		c.UserID = g.UserID
		bound, err := buildAdapter(c)
		if err != nil || !plugins[c.Mode].requiresLogin {
			deny(w)
			return
		}
		app = bound
		version = g.Version
		sid, cs := app.start(r.Context())
		if sid == "" {
			http.Error(w, "应用登录失败，请重新登录", 502)
			return
		}
		if pending.version != "" {
			if !b.panel.change(b, g, false, version) {
				deny(w)
				return
			}
		}
		b.panel.mu.RLock()
		defer b.panel.mu.RUnlock()
		current := b.panel.grants[index(g.Site, sub)]
		if current.Password != g.Password || current.Username != g.Username || current.UserID != g.UserID || b.panel.disabled[g.Site] || pending.version == "" && current.Version != version {
			deny(w)
			return
		}
		b.finish(w, r, sub, sid, cs)
		return
	}
	sid, cs := app.start(r.Context())
	b.finish(w, r, sub, sid, cs)
}
