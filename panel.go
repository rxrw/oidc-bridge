package main

import (
	"crypto/rand"
	"embed"
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type routes map[string]*bridge

func (rs routes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b := rs[r.Host]
	if b == nil {
		deny(w)
		return
	}
	b.ServeHTTP(w, r)
}

type panel struct {
	vault
	mu               sync.RWMutex
	apps             routes
	disabled         map[string]bool
	csrf, path, site string
}

func multi(files []string) routes {
	if len(files) < 2 {
		log.Fatal("expected admin then apps")
	}
	admin := readConfig(files[0])
	if admin.Mode != "gate" {
		log.Fatal("admin must be gate")
	}
	http.DefaultTransport = transport(admin)
	rs := routes{}
	p := &panel{apps: routes{}, disabled: map[string]bool{}, csrf: rand.Text(), path: "/state/paused.json", site: admin.Site}
	if key, e := os.ReadFile("/run/bridge.key"); e == nil {
		p.vault, e = openVault("/state/grants.enc", key)
		if e != nil {
			log.Fatal("cannot open grants")
		}
	} else if !os.IsNotExist(e) {
		log.Fatal(e)
	} else if _, e = os.Stat("/state/grants.enc"); !os.IsNotExist(e) {
		log.Fatal("missing vault key")
	}
	if d, e := os.ReadFile(p.path); e == nil {
		if json.Unmarshal(d, &p.disabled) != nil || p.disabled == nil {
			log.Fatal("invalid state")
		}
	} else if !os.IsNotExist(e) {
		log.Fatal(e)
	}
	for i, f := range files {
		c := readConfig(f)
		h := strings.TrimPrefix(c.Site, "https://")
		if rs[h] != nil || c.DNS != admin.DNS || c.IssuerDial != admin.IssuerDial || c.Issuer != admin.Issuer {
			log.Fatal("duplicate host or inconsistent issuer transport")
		}
		b := newBridge(c)
		if i == 0 {
			b.proxy = p
		} else {
			b.panel = p
			p.apps[h] = b
		}
		rs[h] = b
	}
	return rs
}
func (b *bridge) paused(w http.ResponseWriter) bool {
	if b.panel == nil {
		return false
	}
	p := b.panel
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.disabled[b.c.Site] {
		return false
	}
	http.Error(w, "OIDC 登录已暂停", 503)
	return true
}

type row struct {
	Site, Mode, Name string
	Paused           bool
	Active           int
}

func (p *panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "POST" && r.URL.Path == "/set" {
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if r.Header.Get("Origin") != p.site || r.ParseForm() != nil || r.PostForm.Get("csrf") != p.csrf {
			deny(w)
			return
		}
		h, a := r.PostForm.Get("host"), r.PostForm.Get("action")
		b := p.apps[h]
		if b != nil && (a == "grant" || a == "remove") {
			f := r.PostForm
			g := grant{Site: b.c.Site, Subject: strings.TrimSpace(f.Get("subject")), Username: strings.TrimSpace(f.Get("username")), Password: f.Get("password"), UserID: strings.TrimSpace(f.Get("userid"))}
			if !p.change(b, g, a == "remove", f.Get("version")) {
				http.Error(w, "无法保存：检查身份、重复账号或刷新后重试", 409)
				return
			}
			http.Redirect(w, r, "/#people", 303)
			return
		}
		if b == nil || (a != "pause" && a != "resume") {
			deny(w)
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		next := map[string]bool{}
		for k, v := range p.disabled {
			next[k] = v
		}
		next[b.c.Site] = a == "pause"
		d, _ := json.Marshal(next)
		if os.WriteFile(p.path+".tmp", d, 0600) != nil || os.Rename(p.path+".tmp", p.path) != nil {
			http.Error(w, "状态未保存", 500)
			return
		}
		p.disabled = next
		log.Print(h, " ", a)
		http.Redirect(w, r, "/", 303)
		return
	}
	if r.Method != "GET" || r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	rows := map[string]row{}
	enabled, total := 0, 0
	type member struct {
		Host, Subject, Username, Version string
		Ready                            bool
	}
	var members []member
	p.mu.RLock()
	for h, b := range p.apps {
		n := 0
		b.mu.Lock()
		for _, x := range b.entries {
			if x.session != "" && time.Now().Before(x.expires) {
				n++
			}
		}
		b.mu.Unlock()
		if !p.disabled[b.c.Site] {
			enabled++
		}
		total += n
		for _, g := range p.grants {
			if g.Site == b.c.Site {
				members = append(members, member{h, g.Subject, g.Username, g.Version, g.Password != ""})
			}
		}
		rows[h] = row{b.c.Site, b.c.Mode, plugins[b.c.Mode].name, p.disabled[b.c.Site], n}
	}
	p.mu.RUnlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := view.Execute(w, struct {
		Rows           map[string]row
		Token          string
		Enabled, Total int
		Members        []member
		Vault          bool
	}{rows, p.csrf, enabled, total, members, p.box != nil}); err != nil {
		log.Print("render failed")
	}
}

//go:embed ui/tabler.min.css
var styles []byte

//go:embed ui/*.html
var files embed.FS
var view = template.Must(template.ParseFS(files, "ui/panel.html"))
var bindView = template.Must(template.ParseFS(files, "ui/bind.html"))
