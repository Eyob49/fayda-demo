package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type idClaims struct {
	jwt.Claims
	Nonce string `json:"nonce"`
}

var allowedAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.PS256}

// keyFor picks the verification key that matches the token's kid.
func keyFor(jwks *jose.JSONWebKeySet, tok *jwt.JSONWebToken) (*jose.JSONWebKey, error) {
	if len(tok.Headers) == 0 {
		return nil, errors.New("token has no header")
	}
	kid := tok.Headers[0].KeyID
	if keys := jwks.Key(kid); len(keys) > 0 {
		return &keys[0], nil
	}
	if kid == "" && len(jwks.Keys) == 1 {
		return &jwks.Keys[0], nil
	}
	return nil, fmt.Errorf("no key in JWKS matches kid %q", kid)
}

func verifyIDToken(raw string, jwks *jose.JSONWebKeySet, issuer, clientID, nonce string, now time.Time) (idClaims, error) {
	tok, err := jwt.ParseSigned(raw, allowedAlgs)
	if err != nil {
		return idClaims{}, fmt.Errorf("parsing ID token: %w", err)
	}
	key, err := keyFor(jwks, tok)
	if err != nil {
		return idClaims{}, err
	}
	var c idClaims
	if err := tok.Claims(key.Key, &c); err != nil {
		return idClaims{}, fmt.Errorf("verifying ID token signature: %w", err)
	}
	err = c.Validate(jwt.Expected{
		Issuer:      issuer,
		AnyAudience: jwt.Audience{clientID},
		Time:        now,
	})
	if err != nil {
		return idClaims{}, fmt.Errorf("validating ID token claims: %w", err)
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {
		return idClaims{}, errors.New("nonce mismatch")
	}
	return c, nil
}

func fetchUserInfo(ctx context.Context, endpoint, accessToken string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("calling userinfo endpoint: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("reading userinfo response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		// Userinfo errors have an empty body; the reason is in this header.
		return "", fmt.Errorf("userinfo returned %d: %s", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	return strings.TrimSpace(string(body)), nil
}

func verifyUserInfo(raw string, jwks *jose.JSONWebKeySet) (map[string]any, error) {
	// A JWE has 5 dot-separated parts, a JWS has 3.
	if strings.Count(raw, ".") == 4 {
		return nil, errors.New("user info is encrypted (JWE); decryption is not implemented yet")
	}
	tok, err := jwt.ParseSigned(raw, allowedAlgs)
	if err != nil {
		return nil, fmt.Errorf("parsing user info: %w", err)
	}
	key, err := keyFor(jwks, tok)
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := tok.Claims(key.Key, &claims); err != nil {
		return nil, fmt.Errorf("verifying user info signature: %w", err)
	}
	return claims, nil
}

// completeSignIn runs everything after the token exchange and returns the verified user claims.
func (a *app) completeSignIn(ctx context.Context, tokens tokenResponse, nonce string) (map[string]any, error) {
	disc, err := fetchDiscovery(ctx, discoveryURL(a.cfg))
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	jwks, err := fetchJWKS(ctx, disc.JWKSURI)
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}

	issuer := disc.Issuer
	if a.cfg.Issuer != "" {
		issuer = a.cfg.Issuer
	}
	if _, err := verifyIDToken(tokens.IDToken, jwks, issuer, a.cfg.ClientID, nonce, time.Now()); err != nil {
		return nil, err
	}
	raw, err := fetchUserInfo(ctx, a.cfg.UserinfoEndpoint, tokens.AccessToken)
	if err != nil {
		return nil, err
	}
	info, err := verifyUserInfo(raw, jwks)
	if err != nil {
		return nil, err
	}

	return info, nil
}
