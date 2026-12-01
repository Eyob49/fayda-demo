package main

import (
	"fmt"
	"os"
)

type Config struct {
	ClientID              string
	RedirectURI           string
	AuthorizationEndpoint string
	TokenEndpoint         string
	UserinfoEndpoint      string
	PrivateKey            string
	DiscoveryURL          string
	Issuer                string
}

func loadConfig() (Config, error) {
	cfg := Config{
		ClientID:              os.Getenv("CLIENT_ID"),
		RedirectURI:           os.Getenv("REDIRECT_URI"),
		AuthorizationEndpoint: os.Getenv("AUTHORIZATION_ENDPOINT"),
		TokenEndpoint:         os.Getenv("TOKEN_ENDPOINT"),
		UserinfoEndpoint:      os.Getenv("USERINFO_ENDPOINT"),
		PrivateKey:            os.Getenv("PRIVATE_KEY"),
		DiscoveryURL:          os.Getenv("DISCOVERY_URL"),
		Issuer:                os.Getenv("ISSUER"),
	}

	required := map[string]string{
		"CLIENT_ID":              cfg.ClientID,
		"REDIRECT_URI":           cfg.RedirectURI,
		"AUTHORIZATION_ENDPOINT": cfg.AuthorizationEndpoint,
		"TOKEN_ENDPOINT":         cfg.TokenEndpoint,
		"USERINFO_ENDPOINT":      cfg.UserinfoEndpoint,
		"PRIVATE_KEY":            cfg.PrivateKey,
	}
	for name, value := range required {
		if value == "" {
			return Config{}, fmt.Errorf("%s is not set", name)
		}
	}
	return cfg, nil
}
