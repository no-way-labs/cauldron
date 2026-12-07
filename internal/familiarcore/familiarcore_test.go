package familiarcore

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestMergeRoles(t *testing.T) {
	got := mergeRoles([]ChatMessage{
		{Role: RoleUser, Content: "a"},
		{Role: RoleUser, Content: "b"},
		{Role: RoleAssistant, Content: "c"},
		{Role: RoleAssistant, Content: "d"},
	})
	want := []ChatMessage{
		{Role: RoleUser, Content: "a\nb"},
		{Role: RoleAssistant, Content: "c\nd"},
	}
	if len(got) != len(want) {
		t.Fatalf("merged length = %d", len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("merged[%d] = %#v, want %#v", i, got[i], want[i])
		}
	}
}

func TestClaudeRequestShapeAndResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("anthropic-version") != "2023-06-01" || r.Header.Get("x-api-key") != "key" {
			t.Errorf("missing Anthropic headers: %v", r.Header)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if body["max_tokens"] != float64(4096) || body["model"] != "test-model" {
			t.Errorf("request body = %#v", body)
		}
		system, ok := body["system"].([]any)
		if !ok || len(system) != 1 {
			t.Errorf("system is not a one-block array: %#v", body["system"])
		}
		messages, ok := body["messages"].([]any)
		if !ok || len(messages) != 2 {
			t.Errorf("role merging failed: %#v", body["messages"])
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"content":[{"type":"text","text":"hello"}]}`)
	}))
	defer server.Close()

	config := (Config{
		ClaudeURL: server.URL, HTTPClient: server.Client(), Model: "test-model",
		SystemPrompt: "system",
	}).withDefaults()
	client := &clients{config: config}
	response, err := client.chat(context.Background(), "key", []ChatMessage{
		{Role: RoleUser, Content: "one"},
		{Role: RoleUser, Content: "two"},
		{Role: RoleAssistant, Content: "three"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if response != "hello" {
		t.Fatalf("response = %q", response)
	}
}

func TestClaudeMalformedShapeReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"content":"not-an-array"}`)
	}))
	defer server.Close()
	config := (Config{ClaudeURL: server.URL, HTTPClient: server.Client()}).withDefaults()
	_, err := (&clients{config: config}).chat(context.Background(), "key", nil)
	if err == nil {
		t.Fatal("malformed Claude response accepted")
	}
}

func TestRunEndToEndAgainstStubServers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sent := make(chan string, 1)
	var polls atomic.Int32
	var keyReads atomic.Int32

	bot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			io.WriteString(w, `{"status":"ok"}`)
		case "/nick":
			io.WriteString(w, `{"nick":"familiar"}`)
		case "/messages":
			if polls.Add(1) == 1 {
				io.WriteString(w, `[{"id":1,"timestamp":1,"sender":"alice","content":"hello","type":"msg"}]`)
			} else {
				io.WriteString(w, `[]`)
			}
		case "/send":
			body, _ := io.ReadAll(r.Body)
			sent <- string(body)
			io.WriteString(w, `{"status":"sent"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer bot.Close()

	claude := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") == "stale-key" {
			http.Error(w, "expired", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("x-api-key") != "fresh-key" {
			t.Errorf("unexpected refreshed API key %q", r.Header.Get("x-api-key"))
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		messages := body["messages"].([]any)
		first := messages[0].(map[string]any)
		if first["content"] != "alice: hello" || first["role"] != "user" {
			t.Errorf("unexpected Claude history: %#v", messages)
		}
		io.WriteString(w, `{"content":[{"type":"text","text":"hi alice"}]}`)
	}))
	defer claude.Close()

	var logs bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{
			BotBaseURL: bot.URL, ClaudeURL: claude.URL,
			HTTPClient: bot.Client(), Logger: &logs,
			APIKey: func() (string, bool) {
				if keyReads.Add(1) == 1 {
					return "stale-key", true
				}
				return "fresh-key", true
			},
			HealthDelay: time.Nanosecond, PollWait: time.Nanosecond,
			PollErrorDelay: time.Nanosecond, Cooldown: time.Nanosecond,
		})
	}()

	select {
	case message := <-sent:
		if message != "hi alice" {
			t.Fatalf("sent = %q", message)
		}
		cancel()
	case <-time.After(3 * time.Second):
		t.Fatal("familiar did not answer")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("familiar did not stop")
	}
	if !bytes.Contains(logs.Bytes(), []byte("Joined as: familiar")) {
		t.Fatalf("missing log line: %s", logs.Bytes())
	}
	if keyReads.Load() < 2 {
		t.Fatal("401 response did not refresh ANTHROPIC_API_KEY")
	}
}

func TestReadLimited(t *testing.T) {
	if _, err := readLimited(bytes.NewReader(make([]byte, 5)), 4); err == nil {
		t.Fatal("oversized body accepted")
	}
}

func TestExplicitZeroCooldownIsPreserved(t *testing.T) {
	config := (Config{Cooldown: 0, CooldownSet: true}).withDefaults()
	if config.Cooldown != 0 {
		t.Fatalf("explicit cooldown = %s, want zero", config.Cooldown)
	}
	if got := (Config{}).withDefaults().Cooldown; got != 2*time.Second {
		t.Fatalf("default cooldown = %s, want 2s", got)
	}
}

func TestDefaultHTTPClientEnforcesTLS13PostQuantumKeyExchange(t *testing.T) {
	cfg := (Config{}).withDefaults()
	transport, ok := cfg.HTTPClient.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatalf("default HTTP client lacks explicit TLS config")
	}
	tlsCfg := transport.TLSClientConfig
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %#x, want TLS 1.3 (%#x)", tlsCfg.MinVersion, tls.VersionTLS13)
	}
	allowed := map[tls.CurveID]bool{
		tls.SecP384r1MLKEM1024: true,
		tls.X25519MLKEM768:     true,
		tls.SecP256r1MLKEM768:  true,
	}
	if len(tlsCfg.CurvePreferences) != len(allowed) {
		t.Fatalf("CurvePreferences = %v, want only PQ hybrid groups", tlsCfg.CurvePreferences)
	}
	for _, curve := range tlsCfg.CurvePreferences {
		if !allowed[curve] {
			t.Fatalf("non-PQ curve enabled in CurvePreferences: %v", curve)
		}
	}

	// Verify live TLS 1.3 PQ server succeeds while TLS 1.2 and classical-only
	// TLS 1.3 servers are rejected.
	makeClient := func(srv *httptest.Server) *http.Client {
		base := srv.Client().Transport.(*http.Transport).Clone()
		pqCfg := NewPQTLSConfig()
		pqCfg.RootCAs = base.TLSClientConfig.RootCAs
		base.TLSClientConfig = pqCfg
		return &http.Client{Timeout: 2 * time.Second, Transport: base}
	}

	// 1. TLS 1.3 with PQ hybrid (SecP384r1MLKEM1024) must succeed.
	pqServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	pqServer.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
	}
	pqServer.StartTLS()
	defer pqServer.Close()
	resp, err := makeClient(pqServer).Get(pqServer.URL)
	if err != nil {
		t.Fatalf("PQ TLS 1.3 request failed: %v", err)
	}
	resp.Body.Close()

	// 2. TLS 1.2-only server must be rejected.
	tls12Server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tls12Server.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	tls12Server.StartTLS()
	defer tls12Server.Close()
	if resp, err := makeClient(tls12Server).Get(tls12Server.URL); err == nil {
		resp.Body.Close()
		t.Fatal("TLS 1.2 server was accepted")
	}

	// 3. Classical-only TLS 1.3 server (X25519 without ML-KEM) must be rejected.
	classicalServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	classicalServer.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	classicalServer.StartTLS()
	defer classicalServer.Close()
	if resp, err := makeClient(classicalServer).Get(classicalServer.URL); err == nil {
		resp.Body.Close()
		t.Fatal("classical-only TLS 1.3 server was accepted")
	}
}
