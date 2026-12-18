package main

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/singpass/mockpass/internal/discovery"
)

func TestDefaultVersionIsDev(t *testing.T) {
	if version != "dev" {
		t.Fatalf("version = %q, want %q", version, "dev")
	}
}

func TestRunServesUntilContextCancelled(t *testing.T) {
	listener := listenOnLoopback(t)
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	runErr := make(chan error, 1)
	go func() { runErr <- run(ctx, slog.New(slog.NewTextHandler(&logs, nil)), listener, testSettings(t)) }()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+listener.Addr().String()+"/unknown", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNotFound)
	}

	cancel()
	if err := waitFor(t, runErr); err != nil {
		t.Fatalf("run returned %v, want nil", err)
	}
	for _, want := range []string{"version=dev", testUseNotice} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs missing %q:\n%s", want, logs.String())
		}
	}
}

func TestRunReloadsEditedConfig(t *testing.T) {
	listener := listenOnLoopback(t)
	settings := testSettings(t)
	ctx, cancel := context.WithCancel(t.Context())
	runErr := make(chan error, 1)
	go func() { runErr <- run(ctx, slog.New(slog.DiscardHandler), listener, settings) }()
	discoveryURL := "http://" + listener.Addr().String() + "/fapi/.well-known/openid-configuration"
	waitForStatus(t, discoveryURL, http.StatusOK)

	if err := os.WriteFile(settings.configPath, []byte("apps: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForStatus(t, discoveryURL, http.StatusInternalServerError)

	cancel()
	if err := waitFor(t, runErr); err != nil {
		t.Fatalf("run returned %v, want nil", err)
	}
}

func waitForStatus(t *testing.T, url string, want int) {
	t.Helper()
	// spare keep-alive dials sit unused in the pool, and Shutdown waits on such new conns
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	deadline := time.Now().Add(shutdownTimeout)
	got := 0
	for time.Now().Before(deadline) {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if response, err := client.Do(request); err == nil {
			response.Body.Close()
			if got = response.StatusCode; got == want {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("GET %s = %d, want %d", url, got, want)
}

func TestRunReturnsServeError(t *testing.T) {
	listener := listenOnLoopback(t)
	listener.Close()

	if err := run(t.Context(), slog.New(slog.DiscardHandler), listener, testSettings(t)); err == nil {
		t.Fatal("run returned nil, want serve error")
	}
}

func TestRunStopsOnInvalidConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "mockpass.yaml")
	if err := os.WriteFile(configPath, []byte("apps: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	invalid := testSettings(t)
	invalid.configPath = configPath

	err := run(t.Context(), slog.New(slog.DiscardHandler), listenOnLoopback(t), invalid)

	if err == nil || !strings.Contains(err.Error(), configPath) {
		t.Fatalf("run returned %v, want config error naming %s", err, configPath)
	}
}

func TestServeShutsDownOnSIGTERM(t *testing.T) {
	logs := &firstWriteSignal{written: make(chan struct{})}
	serveErr := make(chan error, 1)
	go func() { serveErr <- serve(slog.New(slog.NewTextHandler(logs, nil)), "127.0.0.1:0", testSettings(t)) }()

	select {
	case <-logs.written:
	case err := <-serveErr:
		t.Fatalf("serve returned %v before starting", err)
	case <-time.After(shutdownTimeout):
		t.Fatal("serve did not start")
	}
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}

	if err := waitFor(t, serveErr); err != nil {
		t.Fatalf("serve returned %v, want nil", err)
	}
}

func TestServeReturnsListenError(t *testing.T) {
	if err := serve(slog.New(slog.DiscardHandler), "invalid-addr", testSettings(t)); err == nil {
		t.Fatal("serve returned nil, want listen error")
	}
}

type firstWriteSignal struct {
	once    sync.Once
	written chan struct{}
}

func (w *firstWriteSignal) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.written) })
	return len(p), nil
}

func TestSettingsFromEnv(t *testing.T) {
	t.Setenv("MOCK_CONFIG_FILE", "acme.yaml")
	t.Setenv("MOCK_ISSUER", "http://mockpass:5156/fapi/")
	t.Setenv("MOCK_AUTO_LOGIN", " S1234567D ")

	got, err := settingsFromEnv()

	if err != nil || got.configPath != "/config/acme.yaml" || got.issuer.String() != "http://mockpass:5156/fapi" ||
		got.autoLogin != "S1234567D" {
		t.Fatalf("settingsFromEnv() = %+v, %v", got, err)
	}
}

func TestSettingsFromEnvRejectsInvalidValues(t *testing.T) {
	tests := map[string]struct{ configFile, issuer string }{
		"config file path": {configFile: "../acme.yaml"},
		"issuer":           {issuer: "mockpass:5156"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Setenv("MOCK_CONFIG_FILE", test.configFile)
			t.Setenv("MOCK_ISSUER", test.issuer)

			if _, err := settingsFromEnv(); err == nil {
				t.Fatal("settingsFromEnv() returned no error")
			}
		})
	}
}

func testSettings(t *testing.T) settings {
	t.Helper()
	issuer, err := discovery.ParseIssuer("")
	if err != nil {
		t.Fatal(err)
	}
	return settings{configPath: filepath.Join(t.TempDir(), "mockpass.yaml"), issuer: issuer}
}

func listenOnLoopback(t *testing.T) net.Listener {
	t.Helper()
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func waitFor(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(2 * shutdownTimeout):
		t.Fatal("timed out waiting for shutdown")
		return nil
	}
}
