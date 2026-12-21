package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2"
)

const readPolicy = `{
        "now":1000,"issued":1000,"expires":1300,
        "rights":[["notes","read"],["photo","read"]],
        "restrict":{"resource":"notes","before":1120},
        "notes_only":{"resource":"notes"},"check_at":[1119,1120]
    }`

func cases(t *testing.T) recipe {
	t.Helper()
	var r recipe
	err := json.Unmarshal([]byte(readPolicy), &r)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAuthorityLifetime(t *testing.T) {
	r := cases(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issue(r, key)
	if err != nil {
		t.Fatal(err)
	}
	// A later restriction must still respect the parent expiry.
	for _, deadline := range []int64{0, 1400} {
		restricted, err := narrow(token, r.NotesOnly.Resource, deadline)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []struct {
			at   int64
			want string
		}{
			{999, "before-issue"}, {1000, "allow"}, {1299, "allow"}, {1300, "expired"},
		} {
			decision, err := (request{"notes-only", restricted, "notes", q.at}).decide(pub)
			if err != nil || decision != q.want {
				t.Errorf("notes-only at %d with restriction %d: got %q, %v, want %q", q.at, deadline, decision, err, q.want)
			}
		}
	}
}

func TestMissingRight(t *testing.T) {
	r := cases(t)
	r.Rights[1][0] = "other"
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issue(r, key)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := (request{"original-photo", token, "photo", 1000}).decide(pub)
	if err != nil || decision != "no-match" {
		t.Fatalf("unmatched right: got %q, %v", decision, err)
	}
}

func TestOnlyNamedRefusalsCount(t *testing.T) {
	for _, sample := range []struct {
		err  error
		want string
	}{
		{biscuit.ErrNoMatchingPolicy, "no-match"}, {biscuit.ErrPolicyDenied, "denied"},
	} {
		got, err := decision(sample.err)
		if err != nil || got != sample.want {
			t.Fatalf("got %q, %v, want %q", got, err, sample.want)
		}
	}
	for _, reason := range []string{
		"timeout", "biscuit: verification failed: failed to verify block #2 check #0: unexpected",
		"biscuit: verification failed: failed to verify block #1 check #0: one, failed to verify block #1 check #1: two",
	} {
		if _, err := decision(errors.New(reason)); err == nil {
			t.Fatalf("unexpected decision on %q", reason)
		}
	}
}
