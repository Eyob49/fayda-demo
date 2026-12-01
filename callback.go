package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

type oauthError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

var httpClient = &http.Client{Timeout: 30 * time.Second}

// exchangeCode trades the authorization code for tokens at the token endpoint.
// The code is single use: never retry with the same code.
func exchangeCode(ctx context.Context, cfg Config, code, verifier string) (tokenResponse, error) {
	assertion, err := generateClientAssertion(cfg.ClientID, cfg.TokenEndpoint, cfg.PrivateKey)
	if err != nil {
		return tokenResponse{}, fmt.Errorf("client assertion: %w", err)
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", cfg.RedirectURI)
	form.Set("client_id", cfg.ClientID)
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", assertion)
	form.Set("code_verifier", verifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := httpClient.Do(req)
	if err != nil {
		return tokenResponse{}, fmt.Errorf("calling token endpoint: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return tokenResponse{}, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		var oe oauthError
		_ = json.Unmarshal(body, &oe)
		return tokenResponse{}, fmt.Errorf("token endpoint returned %d: %s (%s)",
			resp.StatusCode, oe.Error, oe.ErrorDescription)
	}

	var tok tokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return tokenResponse{}, fmt.Errorf("parsing token response: %w", err)
	}
	if tok.AccessToken == "" || tok.IDToken == "" {
		return tokenResponse{}, fmt.Errorf("token response is missing access_token or id_token")
	}
	return tok, nil
}

func (a *app) handleCallback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("fayda_session")
	if err != nil {
		http.Error(w, "no sign-in in progress, start again at /", http.StatusBadRequest)
		return
	}
	// take() deletes the session, so a callback URL can only be used once.
	sess, ok := a.sessions.take(cookie.Value)
	http.SetCookie(w, &http.Cookie{Name: "fayda_session", Value: "", Path: "/", MaxAge: -1})
	if !ok {
		http.Error(w, "unknown or already used sign-in, start again at /", http.StatusBadRequest)
		return
	}
	if time.Since(sess.CreatedAt) > 5*time.Minute {
		http.Error(w, "sign-in expired, start again at /", http.StatusBadRequest)
		return
	}

	q := r.URL.Query()

	// Always check state first, even when the callback carries an error.
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(sess.State)) != 1 {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}

	if e := q.Get("error"); e != "" {
		log.Printf("callback error from Fayda: %s", e)
		http.Error(w, "sign-in was not completed: "+e, http.StatusBadRequest)
		return
	}

	code := q.Get("code")
	if code == "" {
		http.Error(w, "missing authorization code", http.StatusBadRequest)
		return
	}

	tokens, err := exchangeCode(r.Context(), a.cfg, code, sess.Verifier)
	if err != nil {
		log.Printf("token exchange failed: %v", err)
		http.Error(w, "sign-in failed", http.StatusBadGateway)
		return
	}

	info, err := a.completeSignIn(r.Context(), tokens, sess.Nonce)
	if err != nil {
		log.Printf("completing sign-in failed: %v", err)
		http.Error(w, "sign-in failed", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	resultTmpl.Execute(w, struct{ Name, Email, Sub string }{
		Name:  claimString(info, "name"),
		Email: claimString(info, "email"),
		Sub:   claimString(info, "sub"),
	})
}

func claimString(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

var resultTmpl = template.Must(template.New("result").Parse(`<h1>Signed in with Fayda</h1>
<p>Name: {{.Name}}</p>
<p>Email: {{.Email}}</p>
<p>Subject (sub): {{.Sub}}</p>
<p><a href="/">Back</a></p>`))
