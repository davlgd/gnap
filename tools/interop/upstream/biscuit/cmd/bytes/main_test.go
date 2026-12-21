package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
)

// Native samples exercise the Go command in isolation. Only the comparison
// driver sends Rust-issued tokens to this command.
func key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("test key")
	}
	return k
}

func sample(t *testing.T, k ed25519.PrivateKey) frame {
	t.Helper()
	in := frame{Profile: "gnap-biscuit-bytes/1", Root: base64.URLEncoding.EncodeToString(k.Public().(ed25519.PublicKey)), Tokens: make(map[string]string)}
	r := &in.Recipe
	r.RootID, r.Issuer, r.Audience = 1, "issuer", "files"
	r.Method, r.Proof = "GET", "httpsig PS256"
	r.Issued, r.Now, r.Expires = 1000, 1000, 1300
	r.Rights = [][]string{{"notes", "read"}, {"photo", "read"}}
	r.Restrict.Resource, r.Restrict.Before = "notes", 1120
	r.NotesOnly.Resource = "notes"
	r.CheckAt = []int64{1119, 1120}
	facts, err := parser.FromStringBlock(`
 gnap_profile("gnap-biscuit-file-v1"); gnap_issuer("issuer"); gnap_audience("files");
 gnap_iat(1000); gnap_exp(1300); right("notes","read"); right("photo","read");`)
	builder := biscuit.NewBuilder(k, biscuit.WithRootKeyID(r.RootID))
	if err != nil || builder.AddBlock(facts) != nil {
		t.Fatal("test authority")
	}
	parent, err := builder.Build()
	if err != nil {
		t.Fatal("test issuance")
	}
	encode := func(name string, b *biscuit.Biscuit) {
		raw, err := b.Serialize()
		if err != nil {
			t.Fatal("test serialization")
		}
		in.Tokens[name] = base64.URLEncoding.EncodeToString(raw)
	}
	encode("parent", parent)
	for name, extra := range map[string]string{"restricted": "check if time($t), $t < 1120;", "notes-only": ""} {
		block := parent.CreateBlock()
		checks, err := parser.FromStringBlock(`check if resource("notes"); ` + extra)
		if err != nil || block.AddBlock(checks) != nil {
			t.Fatal("test checks")
		}
		child, err := parent.Append(rand.Reader, block.Build())
		if err != nil {
			t.Fatal("test attenuation")
		}
		encode(name, child)
	}
	return in
}

func TestOriginalTokenControlsTheDecision(t *testing.T) {
	k := key(t)
	in := sample(t, k)
	// Native children have no root ID. Verify them with their known public key.
	root := biscuit.WithSingularRootPublicKey(k.Public().(ed25519.PublicKey))
	expected := map[string]string{
		"parent-decode": "decoded", "parent-verify": "verified",
		"restricted-decode": "decoded", "restricted-verify": "verified",
		"notes-only-decode": "decoded", "notes-only-verify": "verified",
		"original-notes": "allow", "original-photo": "allow", "restricted-notes": "allow", "restricted-photo": "resource",
		"before-cutoff": "allow", "at-cutoff": "time", "no-shorter-deadline": "allow",
	}
	check := func() {
		t.Helper()
		report, err := in.evaluate(root)
		if err != nil || !maps.Equal(report, expected) {
			t.Fatal("unexpected file observations")
		}
	}
	check()
	// The same signed parent applies only to its configured issuer and audience.
	for _, field := range []*string{&in.Recipe.Issuer, &in.Recipe.Audience} {
		saved := *field
		*field = "other"
		report, err := in.evaluate(root)
		if err != nil || report["original-notes"] != "no-match" {
			t.Fatal("accepted a different authority context")
		}
		*field = saved
	}
	// Change only the recipe. A freshly issued substitute would allow both.
	in.Recipe.Rights[1][0] = "other"
	in.Recipe.Restrict.Before = 1121
	in.Recipe.CheckAt = []int64{1120, 1121}
	expected["original-photo"] = "no-match"
	expected["before-cutoff"] = "time"
	check()
	// A resource-only restriction cannot extend the authority's original expiry.
	in.Recipe.Expires = 1400
	in.Recipe.Restrict.Before = 1300
	in.Recipe.CheckAt = []int64{1299, 1300}
	expected["no-shorter-deadline"] = "no-match"
	check()
}

func TestExpectedRestrictionsBelongToOneParent(t *testing.T) {
	k := key(t)
	root := biscuit.WithSingularRootPublicKey(k.Public().(ed25519.PublicKey))
	in, other := sample(t, k), sample(t, k)
	in.Tokens["restricted"] = other.Tokens["restricted"]
	if report, err := in.evaluate(root); err == nil || err.Error() != "different parent" || report != nil {
		t.Fatal("accepted a different authority")
	}
	in.Tokens["restricted"] = in.Tokens["notes-only"]
	if report, err := in.evaluate(root); err == nil || err.Error() != "unexpected restrictions" || report != nil {
		t.Fatal("accepted a missing time restriction")
	}
}

func TestVerificationPrecedesPolicy(t *testing.T) {
	in := sample(t, key(t))
	in.Root = base64.URLEncoding.EncodeToString(key(t).Public().(ed25519.PublicKey))
	report, err := in.compare()
	if err != nil || len(report) != 6 {
		t.Fatal("unexpected observations for another root")
	}
	for name := range in.Tokens {
		if report[name+"-decode"] != "decoded" || report[name+"-verify"] != "refused" {
			t.Fatal("policy ran before verification")
		}
	}
}

func TestBoundedInput(t *testing.T) {
	data, err := json.Marshal(sample(t, key(t)))
	if err != nil || len(data) >= maxFrame {
		t.Fatal("test fixture")
	}
	padded := append(data, bytes.Repeat([]byte(" "), maxFrame-len(data))...)
	if _, err := exchange(bytes.NewReader(padded)); err != nil {
		t.Fatal("rejected a full frame")
	}
	for _, extra := range [][]byte{append(padded, ' '), append(data, '{', '}')} {
		if out, err := exchange(bytes.NewReader(extra)); err == nil || len(out) != 0 {
			t.Fatal("accepted excess input")
		}
	}
}

// Go v2.2.2 does not carry the root ID into a block it appends itself.
// Keep the receiver's configured ID requirement when that lookup fails.
func TestNativeAppendStopsBeforePolicy(t *testing.T) {
	in := sample(t, key(t))
	for name, encoded := range in.Tokens {
		raw, err := base64.URLEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal("sample encoding")
		}
		parsed, err := biscuit.Unmarshal(raw)
		if err != nil || (parsed.RootKeyID() != nil) != (name == "parent") {
			t.Fatal("unexpected native root ID")
		}
	}
	report, err := in.compare()
	expected := map[string]string{
		"parent-decode": "decoded", "parent-verify": "verified", "original-notes": "allow", "original-photo": "allow",
		"restricted-decode": "decoded", "restricted-verify": "refused",
		"notes-only-decode": "decoded", "notes-only-verify": "refused",
	}
	if err != nil || !maps.Equal(report, expected) {
		t.Fatal("unexpected result for a native child without a root identifier")
	}
}
