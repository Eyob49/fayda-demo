package main

import (
	"crypto/rsa"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func signJWT(t *testing.T, key *rsa.PrivateKey, claims any) string {
	t.Helper()
	return signJWTAlg(t, key, jose.RS256, claims)
}

func signJWTAlg(t *testing.T, key *rsa.PrivateKey, alg jose.SignatureAlgorithm, claims any) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func testJWKS(key *rsa.PrivateKey) *jose.JSONWebKeySet {
	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
	}}
}

func TestVerifyIDToken(t *testing.T) {
	key, _ := testKey(t)
	other, _ := testKey(t)
	jwks := testJWKS(key)
	now := time.Now()

	mk := func(signWith *rsa.PrivateKey, iss, aud, nonce string, exp time.Time) string {
		return signJWT(t, signWith, idClaims{
			Claims: jwt.Claims{
				Issuer:   iss,
				Audience: jwt.Audience{aud},
				IssuedAt: jwt.NewNumericDate(now),
				Expiry:   jwt.NewNumericDate(exp),
			},
			Nonce: nonce,
		})
	}
	future := now.Add(time.Hour)

	tests := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{"valid", mk(key, "https://idp.example", "my-client", "n1", future), false},
		{"wrong nonce", mk(key, "https://idp.example", "my-client", "other", future), true},
		{"wrong audience", mk(key, "https://idp.example", "someone-else", "n1", future), true},
		{"wrong issuer", mk(key, "https://evil.example", "my-client", "n1", future), true},
		{"expired", mk(key, "https://idp.example", "my-client", "n1", now.Add(-time.Hour)), true},
		{"signed with another key", mk(other, "https://idp.example", "my-client", "n1", future), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := verifyIDToken(tt.token, jwks, "https://idp.example", "my-client", "n1", now)
			if (err != nil) != tt.wantErr {
				t.Errorf("error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestVerifyUserInfo(t *testing.T) {
	key, _ := testKey(t)
	other, _ := testKey(t)
	jwks := testJWKS(key)

	good := signJWT(t, key, map[string]any{"sub": "abc", "name": "Test User"})
	info, err := verifyUserInfo(good, jwks)
	if err != nil {
		t.Fatalf("verifyUserInfo() error: %v", err)
	}
	if info["name"] != "Test User" || info["sub"] != "abc" {
		t.Errorf("unexpected claims: %v", info)
	}

	bad := signJWT(t, other, map[string]any{"sub": "abc"})
	if _, err := verifyUserInfo(bad, jwks); err == nil {
		t.Error("expected an error for a token signed with the wrong key")
	}

	if _, err := verifyUserInfo("a.b.c.d.e", jwks); err == nil {
		t.Error("expected an error for encrypted user info")
	}
}

func TestVerifyIDTokenAcceptsPS256(t *testing.T) {
	key, _ := testKey(t)
	now := time.Now()

	token := signJWTAlg(t, key, jose.PS256, idClaims{
		Claims: jwt.Claims{
			Issuer:   "https://idp.example",
			Audience: jwt.Audience{"my-client"},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
		},
		Nonce: "n1",
	})
	if _, err := verifyIDToken(token, testJWKS(key), "https://idp.example", "my-client", "n1", now); err != nil {
		t.Errorf("PS256 token rejected: %v", err)
	}
}
