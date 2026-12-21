// Receive the three Rust tokens unchanged. Go never issues a replacement.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
)

const (
	maxFrame  = 72 * 1024
	maxToken  = 16 * 1024
	maxReport = 4096
	rootBytes = 32
)

type frame struct {
	Profile string
	Recipe  struct {
		Issuer   string
		Audience string
		Method   string
		Proof    string
		RootID   uint32 `json:"root_key_id"`
		Skew     int64  `json:"clock_skew"`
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
	Root   string
	Tokens map[string]string
}

type read struct {
	name     string
	resource string
	now      int64
}

// Compare the ancestry in memory only, after normal verification.
func checkBlocks(token *biscuit.Biscuit, restrictions int, authority []byte) ([]byte, error) {
	checks := token.Checks()
	if len(checks) == 0 || len(checks[0]) != 0 || restrictions == 0 && len(checks) != 1 ||
		restrictions > 0 && (len(checks) != 2 || len(checks[1]) != restrictions) {
		return nil, errors.New("unexpected restrictions")
	}
	parent := token.RevocationIds()[0]
	if authority != nil && !bytes.Equal(authority, parent) {
		return nil, errors.New("different parent")
	}
	return parent, nil
}

// The signed authority carries the rights and dates. The appended blocks carry
// the resource and time checks. The two policy engines consult the same clock.
func (in *frame) decide(auth biscuit.Authorizer, q read) (string, error) {
	facts, err := parser.FromStringAuthorizerWithParams(`
 resource({path});
 operation("read");
 time({now});
 allow if gnap_profile("gnap-biscuit-file-v1"), gnap_issuer({issuer}), gnap_audience({audience}),
          gnap_iat($issued), gnap_exp($expiry), time($t), $t >= $issued, $t < $expiry,
          resource($r), operation($op), right($r, $op);
 `, parser.ParametersMap{"path": biscuit.String(q.resource), "now": biscuit.Integer(q.now),
		"issuer": biscuit.String(in.Recipe.Issuer), "audience": biscuit.String(in.Recipe.Audience)})
	if err != nil {
		return "", err
	}
	auth.AddAuthorizer(facts)
	err = auth.Authorize()
	switch {
	case err == nil:
		return "allow", nil
	case errors.Is(err, biscuit.ErrNoMatchingPolicy):
		return "no-match", nil
	case errors.Is(err, biscuit.ErrPolicyDenied):
		return "denied", nil
	}
	// This release identifies failed checks in a formatted error.
	const prefix = "biscuit: verification failed: failed to verify block #1 check "
	if strings.Count(err.Error(), "failed to verify") == 1 {
		if strings.HasPrefix(err.Error(), prefix+"#0: ") {
			return "resource", nil
		}
		if strings.HasPrefix(err.Error(), prefix+"#1: ") {
			return "time", nil
		}
	}
	return "", err
}

func (in *frame) compare() (map[string]string, error) {
	r := in.Recipe
	key, err := base64.URLEncoding.Strict().DecodeString(in.Root)
	if err != nil || len(key) != rootBytes || in.Profile != "gnap-biscuit-bytes/1" || len(in.Tokens) != 3 ||
		r.Method != "GET" || r.Proof != "httpsig PS256" || r.Skew != 0 || r.RootID != 1 ||
		len(r.Rights) != 2 || len(r.Rights[0]) != 2 || len(r.Rights[1]) != 2 ||
		r.Rights[0][1] != "read" || r.Rights[1][1] != "read" || len(r.CheckAt) != 2 ||
		r.Issued != r.Now || r.Now >= r.Restrict.Before || r.Restrict.Before >= r.Expires ||
		r.CheckAt[0] != r.Restrict.Before-1 || r.CheckAt[1] != r.Restrict.Before {
		return nil, errors.New("invalid policy input")
	}
	return in.evaluate(biscuit.WithRootPublicKeys(map[uint32]ed25519.PublicKey{r.RootID: key}, nil))
}

func (in *frame) evaluate(root biscuit.PublickKeyByIDProjection) (map[string]string, error) {
	r := in.Recipe
	notes, photo := r.Rights[0][0], r.Rights[1][0]
	if notes == photo || r.Restrict.Resource != notes || r.NotesOnly.Resource != notes {
		return nil, errors.New("invalid resources")
	}
	report := make(map[string]string)
	var authority []byte
	for _, sample := range []struct {
		name   string
		checks int
		reads  []read
	}{
		{"parent", 0, []read{{"original-notes", notes, r.Now}, {"original-photo", photo, r.Now}}},
		{"restricted", 2, []read{{"restricted-notes", notes, r.Now}, {"restricted-photo", photo, r.Now},
			{"before-cutoff", notes, r.CheckAt[0]}, {"at-cutoff", notes, r.CheckAt[1]}}},
		{"notes-only", 1, []read{{"no-shorter-deadline", notes, r.CheckAt[1]}}},
	} {
		wire, err := base64.URLEncoding.Strict().DecodeString(in.Tokens[sample.name])
		if err != nil || len(wire) == 0 || len(wire) > maxToken {
			return nil, errors.New("invalid token frame")
		}
		token, err := biscuit.Unmarshal(wire)
		if err != nil {
			report[sample.name+"-decode"] = "refused"
			continue
		}
		report[sample.name+"-decode"] = "decoded"
		for i, q := range sample.reads {
			// Each evaluation gets a fresh authorizer from the ordinary verification path.
			auth, err := token.AuthorizerFor(root)
			if err != nil {
				if i != 0 {
					return nil, err
				}
				report[sample.name+"-verify"] = "refused"
				break
			}
			if i == 0 {
				authority, err = checkBlocks(token, sample.checks, authority)
				if err != nil {
					return nil, err
				}
				report[sample.name+"-verify"] = "verified"
			}
			answer, err := in.decide(auth, q)
			if err != nil {
				return nil, err
			}
			report[q.name] = answer
		}
	}
	return report, nil
}

func exchange(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxFrame+1))
	if err != nil || len(data) > maxFrame {
		return nil, errors.New("invalid frame")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var in frame
	if decoder.Decode(&in) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid input")
	}
	result, err := in.compare()
	if err != nil {
		return nil, err
	}
	return json.Marshal(result)
}

func main() {
	data, err := exchange(os.Stdin)
	if err != nil || len(data) > maxReport {
		fmt.Fprintln(os.Stderr, "Biscuit comparison failed")
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(data); err != nil {
		fmt.Fprintln(os.Stderr, "Biscuit report failed")
		os.Exit(1)
	}
}
