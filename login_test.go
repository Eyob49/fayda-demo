package main

import (
	"net/url"
	"strings"
	"testing"
)

func TestBuildAuthURL(t *testing.T) {
	cfg := Config{
		ClientID:              "my-client",
		RedirectURI:           "http://localhost:3000/callback",
		AuthorizationEndpoint: "https://idp.example/authorize",
	}
	raw := buildAuthURL(cfg, "st", "no", "ch")

	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	q := u.Query()

	want := map[string]string{
		"client_id":             "my-client",
		"response_type":         "code",
		"redirect_uri":          "http://localhost:3000/callback",
		"scope":                 "openid profile email",
		"state":                 "st",
		"nonce":                 "no",
		"code_challenge":        "ch",
		"code_challenge_method": "S256",
	}
	for k, v := range want {
		if got := q.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if strings.Contains(raw, "+") {
		t.Error("URL contains '+', spaces should be %20")
	}
}
