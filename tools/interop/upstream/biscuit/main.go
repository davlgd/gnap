// Compare the portable file decisions with Eclipse Biscuit Go. Only a
// synthetic policy recipe crosses the pipe. Go issues its own local token.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
)

const maxRecipeBytes = 4096

type recipe struct {
	Now      int64
	Issued   int64
	Expires  int64
	Rights   [][]string
	Restrict struct {
		Resource string
		Before   int64
	}
	NotesOnly struct{ Resource string } `json:"notes_only"`
	CheckAt   []int64                   `json:"check_at"`
}

type input struct {
	Profile string
	Recipe  recipe
}

func issue(r recipe, key ed25519.PrivateKey) (*biscuit.Biscuit, error) {
	builder := biscuit.NewBuilder(key)
	for _, right := range r.Rights {
		parsed, err := parser.FromStringBlockWithParams(
			`right({path}, {action});`,
			parser.ParametersMap{"path": biscuit.String(right[0]), "action": biscuit.String(right[1])},
		)
		if err != nil {
			return nil, err
		}
		if err := builder.AddBlock(parsed); err != nil {
			return nil, err
		}
	}
	lifetime, err := parser.FromStringBlockWithParams(
		`check if time($now), $now >= {start}; check if time($now), $now < {end};`,
		parser.ParametersMap{"start": biscuit.Integer(r.Issued), "end": biscuit.Integer(r.Expires)},
	)
	if err != nil {
		return nil, err
	}
	if err := builder.AddBlock(lifetime); err != nil {
		return nil, err
	}
	return builder.Build()
}

func narrow(parent *biscuit.Biscuit, path string, before int64) (*biscuit.Biscuit, error) {
	checks := `check if resource({path});`
	values := parser.ParametersMap{"path": biscuit.String(path)}
	if before != 0 {
		checks += ` check if time($now), $now < {deadline};`
		values["deadline"] = biscuit.Integer(before)
	}
	parsed, err := parser.FromStringBlockWithParams(checks, values)
	if err != nil {
		return nil, err
	}
	block := parent.CreateBlock()
	if err := block.AddBlock(parsed); err != nil {
		return nil, err
	}
	return parent.Append(rand.Reader, block.Build())
}

type request struct {
	name     string
	token    *biscuit.Biscuit
	resource string
	now      int64
}

func (q request) decide(root ed25519.PublicKey) (string, error) {
	auth, err := q.token.Authorizer(root)
	if err != nil {
		return "", err
	}
	// Only the authority provides rights. The appended blocks contain checks.
	facts, err := parser.FromStringAuthorizerWithParams(`
 resource({path});
 operation("read");
 time({now});
 allow if resource($r), operation($op), right($r, $op);
 `, parser.ParametersMap{"path": biscuit.String(q.resource), "now": biscuit.Integer(q.now)})
	if err != nil {
		return "", err
	}
	auth.AddAuthorizer(facts)
	return decision(auth.Authorize())
}

func decision(err error) (string, error) {
	switch {
	case errors.Is(err, biscuit.ErrNoMatchingPolicy):
		return "no-match", nil
	case errors.Is(err, biscuit.ErrPolicyDenied):
		return "denied", nil
	case err == nil:
		return "allow", nil
	}
	// This version returns a formatted error for an unsatisfied block check.
	// A parser failure, timeout or unrelated authorization error is not a denial.
	for _, check := range []struct{ block, reason string }{
		{"0 check #0", "before-issue"},
		{"0 check #1", "expired"},
		{"#1 check #0", "resource"},
		{"#1 check #1", "time"},
	} {
		prefix := "biscuit: verification failed: failed to verify block " + check.block + ": "
		if strings.HasPrefix(err.Error(), prefix) && strings.Count(err.Error(), "failed to verify") == 1 {
			return check.reason, nil
		}
	}
	return "", err
}

func evaluate(r recipe) (map[string]string, error) {
	if len(r.Rights) != 2 || len(r.Rights[0]) != 2 || len(r.Rights[1]) != 2 || len(r.CheckAt) != 2 ||
		r.Issued <= 0 || r.Expires <= r.Issued || r.Restrict.Before <= 0 || r.Rights[0][1] != "read" || r.Rights[1][1] != "read" {
		return nil, fmt.Errorf("expected a two-file read policy")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	original, err := issue(r, key)
	if err != nil {
		return nil, err
	}
	limited, err := narrow(original, r.Restrict.Resource, r.Restrict.Before)
	if err != nil {
		return nil, err
	}
	notesOnly, err := narrow(original, r.NotesOnly.Resource, 0)
	if err != nil {
		return nil, err
	}
	notes, photo := r.Rights[0][0], r.Rights[1][0]
	decisions := make(map[string]string)
	for _, q := range []request{
		{"original-notes", original, notes, r.Now},
		{"original-photo", original, photo, r.Now},
		{"restricted-notes", limited, notes, r.Now},
		{"restricted-photo", limited, photo, r.Now},
		{"before-cutoff", limited, notes, r.CheckAt[0]},
		{"at-cutoff", limited, notes, r.CheckAt[1]},
		{"no-shorter-deadline", notesOnly, notes, r.CheckAt[1]},
	} {
		outcome, err := q.decide(pub)
		if err != nil {
			return nil, err
		}
		decisions[q.name] = outcome
	}
	return decisions, nil
}

func main() {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, maxRecipeBytes+1))
	var in input
	if err != nil || len(data) > maxRecipeBytes || json.Unmarshal(data, &in) != nil || in.Profile != "gnap-biscuit-policy/1" {
		fmt.Fprintln(os.Stderr, "invalid policy input")
		os.Exit(1)
	}
	result, err := evaluate(in.Recipe)
	if err != nil || json.NewEncoder(os.Stdout).Encode(result) != nil {
		fmt.Fprintln(os.Stderr, "policy evaluation failed")
		os.Exit(1)
	}
}
