package main

import "testing"

func TestChallengeFor(t *testing.T) {
	// Test vector from RFC 7636, Appendix B
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	if got := challengeFor(verifier); got != want {
		t.Errorf("challengeFor() = %s, want %s", got, want)
	}
}

func TestNewVerifier(t *testing.T) {
	v, err := newVerifier()
	if err != nil {
		t.Fatalf("newVerifier() error: %v", err)
	}
	if len(v) < 43 || len(v) > 128 {
		t.Errorf("verifier length = %d, want between 43 and 128", len(v))
	}
}

func TestRandomStringIsUnique(t *testing.T) {
	a, _ := randomString(32)
	b, _ := randomString(32)
	if a == b {
		t.Error("two random strings were identical")
	}
}
