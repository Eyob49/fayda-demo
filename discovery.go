package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/go-jose/go-jose/v4"
)

type discovery struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// discoveryURL uses DISCOVERY_URL if set, otherwise derives it from the authorization endpoint's host.
func discoveryURL(cfg Config) string {
	if cfg.DiscoveryURL != "" {
		return cfg.DiscoveryURL
	}
	u, err := url.Parse(cfg.AuthorizationEndpoint)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/.well-known/openid-configuration"
}

func getJSON(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("building request: %w", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("calling %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned %d", rawURL, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("decoding response from %s: %w", rawURL, err)
	}
	return nil
}

func fetchDiscovery(ctx context.Context, rawURL string) (discovery, error) {
	var d discovery
	if err := getJSON(ctx, rawURL, &d); err != nil {
		return discovery{}, err
	}
	if d.Issuer == "" || d.JWKSURI == "" {
		return discovery{}, fmt.Errorf("discovery document is missing issuer or jwks_uri")
	}
	return d, nil
}

func fetchJWKS(ctx context.Context, uri string) (*jose.JSONWebKeySet, error) {
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := getJSON(ctx, uri, &doc); err != nil {
		return nil, err
	}
	return parseJWKS(doc.Keys)
}

// parseJWKS builds a key set while ignoring the x5c certificate chain.
// Some providers publish certificates that Go's strict x509 parser rejects
// (for example a negative serial number). We only need the public key (n, e).
func parseJWKS(keys []map[string]any) (*jose.JSONWebKeySet, error) {
	var set jose.JSONWebKeySet
	for _, k := range keys {
		delete(k, "x5c")
		raw, err := json.Marshal(k)
		if err != nil {
			continue
		}
		var jwk jose.JSONWebKey
		if err := jwk.UnmarshalJSON(raw); err != nil {
			continue // skip keys we can't use
		}
		set.Keys = append(set.Keys, jwk)
	}
	if len(set.Keys) == 0 {
		return nil, fmt.Errorf("JWKS contains no usable keys")
	}
	return &set, nil
}
