package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExchangeCode(t *testing.T) {
	_, keyB64 := testKey(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
			t.Errorf("content type = %q", ct)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parsing form: %v", err)
		}
		want := map[string]string{
			"grant_type":            "authorization_code",
			"code":                  "abc",
			"redirect_uri":          "http://localhost:3000/callback",
			"client_id":             "my-client",
			"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
			"code_verifier":         "ver",
		}
		for k, v := range want {
			if got := r.PostForm.Get(k); got != v {
				t.Errorf("%s = %q, want %q", k, got, v)
			}
		}
		if r.PostForm.Get("client_assertion") == "" {
			t.Error("client_assertion is empty")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"at","id_token":"idt","token_type":"Bearer","expires_in":3600}`)
	}))
	defer srv.Close()

	cfg := Config{
		ClientID:      "my-client",
		RedirectURI:   "http://localhost:3000/callback",
		TokenEndpoint: srv.URL,
		PrivateKey:    keyB64,
	}
	tok, err := exchangeCode(context.Background(), cfg, "abc", "ver")
	if err != nil {
		t.Fatalf("exchangeCode() error: %v", err)
	}
	if tok.AccessToken != "at" || tok.IDToken != "idt" || tok.ExpiresIn != 3600 {
		t.Errorf("unexpected token response: %+v", tok)
	}
}

func TestExchangeCodeError(t *testing.T) {
	_, keyB64 := testKey(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant","error_description":"bad code"}`)
	}))
	defer srv.Close()

	cfg := Config{ClientID: "c", TokenEndpoint: srv.URL, PrivateKey: keyB64}
	_, err := exchangeCode(context.Background(), cfg, "abc", "ver")
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "invalid_grant") {
		t.Errorf("error should mention invalid_grant, got: %v", err)
	}
}

func TestCallbackRejectsWrongState(t *testing.T) {
	a := &app{sessions: newSessionStore()}
	a.sessions.save("sid", authSession{State: "right", CreatedAt: time.Now()})

	req := httptest.NewRequest("GET", "/callback?code=x&state=wrong", nil)
	req.AddCookie(&http.Cookie{Name: "fayda_session", Value: "sid"})
	rec := httptest.NewRecorder()

	a.handleCallback(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}
