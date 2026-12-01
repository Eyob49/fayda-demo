package main

import (
	"sync"
	"time"
)

type authSession struct {
	Verifier  string
	State     string
	Nonce     string
	CreatedAt time.Time
}

type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]authSession
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: make(map[string]authSession)}
}

func (s *sessionStore) save(id string, sess authSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[id] = sess
}

// take returns the session and deletes it, so one login attempt can only be used once.
func (s *sessionStore) take(id string) (authSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if ok {
		delete(s.sessions, id)
	}
	return sess, ok
}
