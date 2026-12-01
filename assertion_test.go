package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func testKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	jwk := jose.JSONWebKey{Key: key, KeyID: "test-key", Algorithm: "RS256", Use: "sig"}
	raw, err := jwk.MarshalJSON()
	if err != nil {
		t.Fatalf("marshaling JWK: %v", err)
	}
	return key, base64.StdEncoding.EncodeToString(raw)
}

func TestGenerateClientAssertion(t *testing.T) {
	key, keyB64 := testKey(t)
	const clientID = "my-client"
	const endpoint = "https://idp.example/token"

	assertion, err := generateClientAssertion(clientID, endpoint, keyB64)
	if err != nil {
		t.Fatalf("generateClientAssertion() error: %v", err)
	}

	tok, err := jwt.ParseSigned(assertion, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("parsing assertion: %v", err)
	}
	var claims jwt.Claims
	if err := tok.Claims(&key.PublicKey, &claims); err != nil {
		t.Fatalf("signature check failed: %v", err)
	}

	err = claims.Validate(jwt.Expected{
		Issuer:      clientID,
		Subject:     clientID,
		AnyAudience: jwt.Audience{endpoint},
		Time:        time.Now(),
	})
	if err != nil {
		t.Errorf("claims invalid: %v", err)
	}
	if claims.ID == "" {
		t.Error("jti is empty")
	}
	if lifetime := claims.Expiry.Time().Sub(claims.IssuedAt.Time()); lifetime > 5*time.Minute {
		t.Errorf("lifetime = %v, want 5 minutes or less", lifetime)
	}
}

func TestAssertionsHaveUniqueJTI(t *testing.T) {
	_, keyB64 := testKey(t)

	jtiOf := func() string {
		a, err := generateClientAssertion("c", "https://idp.example/token", keyB64)
		if err != nil {
			t.Fatal(err)
		}
		tok, _ := jwt.ParseSigned(a, []jose.SignatureAlgorithm{jose.RS256})
		var c jwt.Claims
		_ = tok.UnsafeClaimsWithoutVerification(&c)
		return c.ID
	}
	firstJTI := jtiOf()
	secondJTI := jtiOf()
	if firstJTI == secondJTI {
		t.Error("two assertions had the same jti")
	}
}

func TestParsePrivateKeyRejectsGarbage(t *testing.T) {
	if _, err := parsePrivateKey("not base64 !!!"); err == nil {
		t.Error("expected an error for invalid base64")
	}
}
