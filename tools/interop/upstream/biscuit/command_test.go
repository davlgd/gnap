package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Use the same input pipe and JSON names as the comparison driver.
func TestPolicyCommand(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "policy")
	if out, err := exec.Command("go", "build", "-mod=readonly", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	const document = `{"profile":"gnap-biscuit-policy/1","recipe":` + readPolicy + `}`
	const size = 4096
	padded := document + strings.Repeat(" ", size-len(document))
	want := map[string]string{
		"original-notes": "allow", "original-photo": "allow", "restricted-notes": "allow",
		"restricted-photo": "resource", "before-cutoff": "allow", "at-cutoff": "time", "no-shorter-deadline": "allow",
	}
	for _, raw := range []string{document, padded} {
		cmd := exec.Command(binary)
		cmd.Stdin = strings.NewReader(raw)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%d bytes: %v", len(raw), err)
		}
		var decisions map[string]string
		if err := json.Unmarshal(out, &decisions); err != nil || !maps.Equal(decisions, want) {
			t.Errorf("%d bytes: got %q, %v, want %v", len(raw), out, err, want)
		}
	}
	for _, tc := range []struct{ name, input, reason string }{
		{"extra byte", padded + " ", "invalid policy input"},
		{"other profile", strings.Replace(document, "/1", "/2", 1), "invalid policy input"},
		{"incomplete", document[:len(document)-1], "invalid policy input"},
		{"other action", strings.Replace(document, `"read"`, `"write"`, 1), "policy evaluation failed"},
		{"missing file", strings.Replace(document, `,["photo","read"]`, "", 1), "policy evaluation failed"},
	} {
		cmd := exec.Command(binary)
		cmd.Stdin = strings.NewReader(tc.input)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if failure, ok := err.(*exec.ExitError); !ok || failure.ExitCode() != 1 || stdout.Len() != 0 || stderr.String() != tc.reason+"\n" {
			t.Errorf("%s: got %q, %q, %v, want exit 1 and %q", tc.name, stdout.String(), stderr.String(), err, tc.reason)
		}
	}
}
