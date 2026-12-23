package main

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/myguard-labs/gazor/razor"
)

func quietLog() *log.Logger { return log.New(io.Discard, "", 0) }

func post(h http.Handler, path, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func cfgFor(host string, port int) serveConfig {
	return serveConfig{timeout: 3 * time.Second, newClient: func() *razor.Client {
		return &razor.Client{Server: host, Port: port, Timeout: 3 * time.Second, Log: func(string) {}}
	}}
}

func TestHandlerVerdicts(t *testing.T) {
	for spam, want := range map[bool]string{true: `{"action":"reject","spam":true}`, false: `{"action":"accept","spam":false}`} {
		h := newHandler(cfgFor(fakeRazor(t, spam)), newMetrics(), quietLog())
		rec := post(h, "/check", spamMail)
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != want {
			t.Errorf("spam=%v: %d %s", spam, rec.Code, rec.Body)
		}
	}
}

// TestHandlerLimit holds the only slot with a backend that never answers.
func TestHandlerLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	entered := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			entered <- c
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	cfg := cfgFor("127.0.0.1", addr.Port)
	cfg.maxConc = 1
	h := newHandler(cfg, newMetrics(), quietLog())

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/check", strings.NewReader(spamMail)).WithContext(ctx))
		first <- rec.Code
	}()
	var conn net.Conn
	select {
	case conn = <-entered:
	case code := <-first:
		t.Fatalf("the first request ended with %d before it reached the backend", code)
	}
	defer conn.Close()
	if rec := post(h, "/check", spamMail); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("second request = %d, want 503", rec.Code)
	}

	// The caller going away must end the backend work and free the slot.
	start := time.Now()
	cancel()
	if code := <-first; code != http.StatusBadGateway {
		t.Errorf("cancelled request = %d, want 502", code)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the slot was held for %s after the caller left", d)
	}
	if rec := post(h, "/check", ""); rec.Code == http.StatusServiceUnavailable {
		t.Error("the slot was not freed")
	}
}

func TestHandlerMethodsAndOrigin(t *testing.T) {
	h := newHandler(deadCfg(), newMetrics(), quietLog())
	for _, c := range []struct {
		method, path string
		code         int
		allow        string
	}{
		{"GET", "/healthz", 200, ""},
		{"HEAD", "/metrics", 200, ""},
		{"POST", "/healthz", 405, "GET, HEAD"},
		{"POST", "/metrics", 405, "GET, HEAD"},
		{"GET", "/check", 405, "POST"},
		{"GET", "/report", 405, "POST"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != c.code || rec.Header().Get("Allow") != c.allow {
			t.Errorf("%s %s = %d, Allow %q", c.method, c.path, rec.Code, rec.Header().Get("Allow"))
		}
	}
	for _, p := range []string{"/check", "/report", "/revoke"} {
		if rec := post(h, p, probe, "Origin", "https://evil.example"); rec.Code != http.StatusForbidden {
			t.Errorf("%s from a web page = %d, want 403", p, rec.Code)
		}
		if rec := post(h, p, probe); rec.Code == http.StatusForbidden {
			t.Errorf("%s without Origin was refused", p)
		}
	}
}

func TestHandlerTokenOnEveryMessageEndpoint(t *testing.T) {
	cfg := deadCfg()
	cfg.token = "sek"
	h := newHandler(cfg, newMetrics(), quietLog())
	for _, p := range []string{"/check", "/report", "/revoke"} {
		for tok, want := range map[string]int{"": 401, "se": 401, "sekk": 401, "sek": 502} {
			if rec := post(h, p, probe, "X-GAZOR-Token", tok); rec.Code != want {
				t.Errorf("%s with token %q = %d, want %d", p, tok, rec.Code, want)
			}
		}
	}
}

func TestRemoveStaleSocket(t *testing.T) {
	dir := t.TempDir()
	if err := removeStaleSocket(filepath.Join(dir, "none")); err != nil {
		t.Errorf("missing path: %v", err)
	}

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeStaleSocket(file); err == nil {
		t.Error("a regular file must be refused")
	}
	if b, _ := os.ReadFile(file); string(b) != "keep" {
		t.Error("the regular file was touched")
	}

	sock := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock})
	if err != nil {
		t.Fatal(err)
	}
	if err := removeStaleSocket(sock); err == nil {
		t.Error("a live socket must be refused")
	}
	ln.SetUnlinkOnClose(false)
	_ = ln.Close()
	if err := removeStaleSocket(sock); err != nil {
		t.Errorf("stale socket: %v", err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Error("the stale socket is still there")
	}
}

func TestCLIUsageHidesSecrets(t *testing.T) {
	t.Setenv("GAZOR_TOKEN", "tok-XYZZY")
	t.Setenv("GAZOR_PASS", "pass-XYZZY")
	t.Setenv("RAZOR_PASS", "pass-XYZZY")
	_, out, errb := runCLI(t, []string{"--help"}, "")
	if !strings.Contains(errb, "-token") {
		t.Fatalf("no usage text: %q", errb)
	}
	if strings.Contains(out+errb, "XYZZY") {
		t.Error("the usage text shows a secret")
	}
}

func TestCLITokenFromEnvironment(t *testing.T) {
	// A wildcard bind is refused without a token, and an unusable port shows that
	// the token check was passed.
	args := []string{"serve", "--listen", "0.0.0.0:99999"}
	if code, _, _ := runCLI(t, args, ""); code != 2 {
		t.Errorf("without a token: exit %d, want 2", code)
	}
	t.Setenv("GAZOR_TOKEN", "sek")
	if code, _, _ := runCLI(t, args, ""); code != 1 {
		t.Errorf("with GAZOR_TOKEN: exit %d, want 1", code)
	}
	if code, _, _ := runCLI(t, append(args, "--token="), ""); code != 2 {
		t.Errorf("an explicit empty --token must win over GAZOR_TOKEN: exit %d, want 2", code)
	}
}

func TestCLIArguments(t *testing.T) {
	if code, _, errb := runCLI(t, []string{"sig", "extra"}, spamMail); code != 2 || !strings.Contains(errb, "extra") {
		t.Errorf("trailing argument: exit %d, %q", code, errb)
	}
	if code, out, _ := runCLI(t, []string{"sig", "--version"}, spamMail); code != 0 || strings.Contains(out, "e4") {
		t.Errorf("sig --version: exit %d, %q", code, out)
	}
}

func TestCLIBadEnvironmentIsReported(t *testing.T) {
	for key, val := range map[string]string{
		"GAZOR_TIMEOUT": "500", "GAZOR_PORT": "x", "GAZOR_VERBOSE": "maybe",
		"GAZOR_MAX_CONCURRENT": "many", "GAZOR_LOG_STDOUT": "2",
	} {
		t.Run(key, func(t *testing.T) {
			if _, _, errb := runCLI(t, []string{"sig"}, spamMail); errb != "" {
				t.Fatalf("control: %q", errb)
			}
			t.Setenv(key, val)
			if _, _, errb := runCLI(t, []string{"sig"}, spamMail); !strings.Contains(errb, key) {
				t.Errorf("no warning for %s=%s: %q", key, val, errb)
			}
		})
	}
}

func TestCLIBadMinCf(t *testing.T) {
	h, p := fakeRazor(t, true)
	args := []string{"--server", h, "--port", strconv.Itoa(p), "--timeout", "3s", "--min-cf", "ac+ten", "check"}
	if code, _, errb := runCLI(t, args, spamMail); code != 2 || !strings.Contains(errb, "ac+ten") {
		t.Errorf("exit %d, %q", code, errb)
	}
}
