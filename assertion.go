package main

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type rawJWK struct {
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
	D   string `json:"d"`
	P   string `json:"p"`
	Q   string `json:"q"`
}

func decodeBig(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

// parsePrivateKey decodes the base64 JWK from PRIVATE_KEY.
// It rebuilds the RSA key from n, e, d, p, q so Go recomputes the CRT values itself.
func parsePrivateKey(b64 string) (*jose.JSONWebKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("decoding base64: %w", err)
	}
	var r rawJWK
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("parsing JWK: %w", err)
	}

	var n, e, d, p, q *big.Int
	for _, f := range []struct {
		dst  **big.Int
		src  string
		name string
	}{{&n, r.N, "n"}, {&e, r.E, "e"}, {&d, r.D, "d"}, {&p, r.P, "p"}, {&q, r.Q, "q"}} {
		if f.src == "" {
			return nil, fmt.Errorf("JWK is missing %q (private key required)", f.name)
		}
		v, err := decodeBig(f.src)
		if err != nil {
			return nil, fmt.Errorf("decoding %q: %w", f.name, err)
		}
		*f.dst = v
	}

	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: n, E: int(e.Int64())},
		D:         d,
		Primes:    []*big.Int{p, q},
	}
	priv.Precompute()
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("validating RSA key: %w", err)
	}

	return &jose.JSONWebKey{Key: priv, KeyID: r.Kid, Algorithm: "RS256", Use: "sig"}, nil
}

// generateClientAssertion builds the signed JWT used to authenticate at the token endpoint.
// A new one is needed for every token request (new jti each time).
func generateClientAssertion(clientID, tokenEndpoint, privateKeyB64 string) (string, error) {
	jwk, err := parsePrivateKey(privateKeyB64)
	if err != nil {
		return "", fmt.Errorf("private key: %w", err)
	}

	priv, ok := jwk.Key.(*rsa.PrivateKey)
	if !ok {
		return "", errors.New("private key is not an RSA key")
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: priv},
		(&jose.SignerOptions{}).WithType("JWT"),
	)

	jti, err := randomString(16)
	if err != nil {
		return "", fmt.Errorf("creating jti: %w", err)
	}

	now := time.Now()
	claims := jwt.Claims{
		Issuer:   clientID,
		Subject:  clientID,
		Audience: jwt.Audience{tokenEndpoint},
		IssuedAt: jwt.NewNumericDate(now),
		Expiry:   jwt.NewNumericDate(now.Add(5 * time.Minute)),
		ID:       jti,
	}

	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("signing assertion: %w", err)
	}
	return token, nil
}
