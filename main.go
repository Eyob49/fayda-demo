package main

import (
	"fmt"
	"log"
	"net/http"

	"github.com/joho/godotenv"
)

func main() {
	if err := godotenv.Load(); err != nil {
		log.Fatalf("loading .env: %v", err)
	}
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	if _, err := parsePrivateKey(cfg.PrivateKey); err != nil {
		log.Fatalf("PRIVATE_KEY: %v", err)
	}

	a := &app{cfg: cfg, sessions: newSessionStore()}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", a.handleLogin)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<h1>Fayda demo</h1><a href="/login">Sign in with Fayda</a>`)
	})
	mux.HandleFunc("GET /callback", a.handleCallback)

	log.Printf("listening on :3000 (redirect URI: %s)", cfg.RedirectURI)
	log.Fatal(http.ListenAndServe(":3000", mux))
}
