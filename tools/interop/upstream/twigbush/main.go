// Route one SDK discovery request through the upstream AS without a listener.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"unicode/utf8"

	"github.com/TwigBush/gnap-go/internal/server"
)

const maxFrame = 16 * 1024

type request struct {
	Method  string
	URL     string
	Headers [][2]string
	Body    json.RawMessage
}

type reply struct {
	Status  int         `json:"status"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body"`
}

// Only public discovery inputs and a digest leave the private pipe.
type receipt struct {
	Method string   `json:"method"`
	URL    string   `json:"url"`
	Status int      `json:"status"`
	Media  []string `json:"media"`
	Digest string   `json:"digest"`
}

func (q request) allowed() bool {
	switch q.URL {
	case "https://as.example/grants", "https://as.example/grants?test=1":
		return q.Method == http.MethodOptions
	case "https://as.example/.well-known/gnap-as-rs":
		return q.Method == http.MethodGet
	}
	return false
}

func route(input io.Reader, output io.Writer) bool {
	frame, err := io.ReadAll(io.LimitReader(input, maxFrame+1))
	var q request
	if err != nil || len(frame) > maxFrame || json.Unmarshal(frame, &q) != nil || !q.allowed() ||
		q.Headers == nil || len(q.Headers) != 0 || !bytes.Equal(q.Body, []byte("null")) {
		return false
	}

	// Both SDK methods produce no headers or body. Confirm that the router
	// received that exact request, including the original query.
	var observed receipt
	observe := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != http.NoBody || len(r.Header) != 0 || r.TLS == nil {
				return
			}
			observed.Method, observed.URL = r.Method, r.URL.String()
			next.ServeHTTP(w, r)
		})
	}
	// The seven fields are configured as in cmd/as/main.go. No store is
	// needed for discovery, and the adapter accepts no other operation.
	handler := server.BuildASRouter(server.Deps{}, server.Options{
		EnableCORS:               true,
		InteractionStartModes:    []string{"redirect", "user_code"},
		InteractionFinishMethods: []string{"redirect"},
		KeyProofs:                []string{"httpsig", "jws"},
		SubIDFormats:             []string{"public", "pairwise"},
		AssertionFormats:         []string{"jwt"},
		KeyRotationSupported:     true,
	}, observe)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(q.Method, q.URL, nil))
	res := recorder.Result()
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxFrame+1))
	if err != nil || len(body) > maxFrame || !utf8.Valid(body) || observed.Method != q.Method || observed.URL != q.URL {
		return false
	}
	// The SDK and its receipt both distinguish an empty list from a missing field.
	result := reply{Status: res.StatusCode, Headers: [][2]string{}, Body: string(body)}
	for name, values := range res.Header {
		for _, value := range values {
			result.Headers = append(result.Headers, [2]string{name, value})
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > maxFrame {
		return false
	}
	hash := sha256.Sum256(body)
	observed.Status = res.StatusCode
	observed.Media = append([]string{}, res.Header.Values("Content-Type")...)
	observed.Digest = "sha-256=:" + base64.StdEncoding.EncodeToString(hash[:]) + ":"
	logfile, err := os.OpenFile("routes.jsonl", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	err = json.NewEncoder(logfile).Encode(observed)
	if logfile.Close() != nil || err != nil {
		return false
	}
	_, err = output.Write(encoded)
	return err == nil
}

func main() {
	log.SetOutput(io.Discard)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !route(os.Stdin, os.Stdout) {
		os.Exit(1)
	}
}
