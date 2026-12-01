package main

import (
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type app struct {
	cfg      Config
	sessions *sessionStore
}

func buildAuthURL(cfg Config, state, nonce, challenge string) string {
	q := url.Values{}
	q.Set("client_id", cfg.ClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", cfg.RedirectURI)
	q.Set("scope", "openid profile email")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	// Encode() writes spaces as "+", the Fayda docs use %20.
	return cfg.AuthorizationEndpoint + "?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}

func (a *app) handleLogin(w http.ResponseWriter, r *http.Request) {
	verifier, err := newVerifier()
	if err != nil {
		log.Printf("login: verifier: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	state, err := randomString(32)
	if err != nil {
		log.Printf("login: state: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randomString(32)
	if err != nil {
		log.Printf("login: nonce: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sessionID, err := randomString(32)
	if err != nil {
		log.Printf("login: session id: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	a.sessions.save(sessionID, authSession{
		Verifier:  verifier,
		State:     state,
		Nonce:     nonce,
		CreatedAt: time.Now(),
	})

	http.SetCookie(w, &http.Cookie{
		Name:     "fayda_session",
		Value:    sessionID,
		Path:     "/",
		MaxAge:   300,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		// Secure: true, // turn this on when you deploy behind HTTPS
	})

	http.Redirect(w, r, buildAuthURL(a.cfg, state, nonce, challengeFor(verifier)), http.StatusFound)
}
