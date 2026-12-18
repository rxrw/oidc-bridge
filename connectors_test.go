package main

import "testing"

func TestIssuerPaths(t *testing.T) {
	for _, s := range []string{"https://id.example.org", "https://id.example.org/realms/demo", "https://id.example.org/application/o/app/"} {
		if !validIssuer(s) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"http://id.test", "https://id.test/?", "https://id.test/#x", "https://me@id.test", "https://id.test/../app", "https://id.test/%2e%2e"} {
		if validIssuer(s) {
			t.Fatal(s)
		}
	}
}
func TestRegisteredAdapters(t *testing.T) {
	for _, mode := range []string{"metabase", "ragflow", "dify", "skillhub"} {
		c := config{Mode: mode, Username: "demo", Password: "dummy", UserID: "1"}
		if _, e := buildAdapter(c); e != nil {
			t.Fatal(mode, e)
		}
		c.Password = ""
		if _, e := buildAdapter(c); e == nil {
			t.Fatal(mode)
		}
	}
}
