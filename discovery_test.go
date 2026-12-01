package main

import (
	"encoding/json"
	"testing"
)

func TestParseJWKSIgnoresX5C(t *testing.T) {
	key, _ := testKey(t)
	pub := testJWKS(key).Keys[0]

	raw, err := pub.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["x5c"] = []any{"bm90IGEgcmVhbCBjZXJ0aWZpY2F0ZQ=="} // junk certificate

	set, err := parseJWKS([]map[string]any{m})
	if err != nil {
		t.Fatalf("parseJWKS() error: %v", err)
	}
	if len(set.Keys) != 1 || set.Keys[0].KeyID != "k1" {
		t.Errorf("unexpected key set: %+v", set.Keys)
	}
}

func TestParseJWKSNoUsableKeys(t *testing.T) {
	if _, err := parseJWKS([]map[string]any{{"kty": "nonsense"}}); err == nil {
		t.Error("expected an error when no key is usable")
	}
}
