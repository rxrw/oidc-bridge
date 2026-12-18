package main

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Identity configuration deliberately excludes local application credentials.
type identity struct{ Issuer, Client, Secret, Site string }

func (i identity) discover(ctx context.Context) (oauth2.Config, *oidc.IDTokenVerifier, error) {
	p, err := oidc.NewProvider(ctx, i.Issuer)
	if err != nil {
		return oauth2.Config{}, nil, err
	}
	return oauth2.Config{ClientID: i.Client, ClientSecret: i.Secret, Endpoint: p.Endpoint(), RedirectURL: i.Site + callback, Scopes: []string{"openid"}}, p.Verifier(&oidc.Config{ClientID: i.Client}), nil
}
func validIssuer(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawPath != "" || raw != "https://"+u.Host+u.Path || strings.ContainsAny(raw, "?#\\ ") {
		return false
	}
	for _, s := range strings.Split(u.Path, "/") {
		if s == "." || s == ".." {
			return false
		}
	}
	return true
}

// Static registration keeps executable plugins inside the reviewed binary.
type plugin struct {
	name                 string
	requiresLogin, pinID bool
	build                func(config) (adapter, error)
}

func buildConsole(c config) (adapter, error) { return newConsole(c, frontendKey) }

var plugins = map[string]plugin{
	"gate":     {"Gateway", false, false, func(config) (adapter, error) { return gateOnly{}, nil }},
	"metabase": {"Metabase", true, false, func(c config) (adapter, error) { return metabase{c, c.Backend}, nil }},
	"skillhub": {"SkillHub", true, true, func(c config) (adapter, error) { return skillHub{c: c}, nil }},
	"ragflow":  {"RAGFlow", true, false, buildConsole},
	"dify":     {"Dify", true, false, buildConsole},
}

func buildAdapter(c config) (adapter, error) {
	p, ok := plugins[c.Mode]
	if !ok {
		return nil, errors.New("unknown adapter")
	}
	if p.pinID && c.UserID == "" {
		return nil, errors.New("missing expected user id")
	}
	if p.requiresLogin && (c.Username == "" || c.Password == "") {
		return nil, errors.New("missing application credentials")
	}
	if !p.requiresLogin && (c.Username != "" || c.Password != "") {
		return nil, errors.New("unexpected credentials")
	}
	c.Secret = ""
	c.Client = ""
	return p.build(c)
}
