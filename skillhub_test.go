package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSkillEntry(t *testing.T) {
	for _, p := range []string{"/api/v1/auth/me", "/login?local=1", "/nginx-health", "/", "/login", "/device", "/_pocket/login"} {
		r := httptest.NewRequest("GET", p, nil)
		r.Header.Set("Accept", "text/html")
		if skillInteractive(r) != (p == "/" || p == "/login" || p == "/_pocket/login") {
			t.Fatal(p)
		}
		r.Header.Set("Authorization", "Bearer machine")
		if skillInteractive(r) {
			t.Fatal(p)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept", "text/html")
	r.AddCookie(&http.Cookie{Name: "SESSION", Value: "native"})
	if skillInteractive(r) {
		t.Fatal("existing session")
	}
}
