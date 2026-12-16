package startup

import (
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

type receivedPing struct {
	method      string
	path        string
	contentType string
	body        map[string]any
}

func newPingServer(t *testing.T, status int) (*httptest.Server, <-chan receivedPing) {
	t.Helper()
	received := make(chan receivedPing, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ping := receivedPing{method: r.Method, path: r.URL.Path, contentType: r.Header.Get("Content-Type")}
		if err := json.NewDecoder(r.Body).Decode(&ping.body); err != nil {
			t.Errorf("decode ping body: %v", err)
		}
		w.WriteHeader(status)
		received <- ping
	}))
	t.Cleanup(server.Close)
	return server, received
}

func waitForPing(t *testing.T, received <-chan receivedPing) receivedPing {
	t.Helper()
	select {
	case ping := <-received:
		return ping
	case <-time.After(callTimeout):
		t.Fatal("no ping received")
		return receivedPing{}
	}
}

func TestSendPingPostsOnlyVersionOSArchCI(t *testing.T) {
	server, received := newPingServer(t, http.StatusNoContent)
	logger, logs := bufferLogger()

	SendPing(t.Context(), logger, Ping{URL: server.URL + "/mockpass/ping", Version: "v1.2.3", CI: true})

	ping := waitForPing(t, received)
	want := map[string]any{"version": "v1.2.3", "os": runtime.GOOS, "arch": runtime.GOARCH, "ci": true}
	if ping.method != http.MethodPost || ping.path != "/mockpass/ping" || ping.contentType != "application/json" {
		t.Errorf("got %s %s with Content-Type %q, want POST /mockpass/ping with application/json", ping.method, ping.path, ping.contentType)
	}
	if !maps.Equal(ping.body, want) {
		t.Errorf("body = %v, want %v", ping.body, want)
	}
	for _, field := range []string{pingNotice, "version=v1.2.3", "os=" + runtime.GOOS, "arch=" + runtime.GOARCH, "ci=true"} {
		if !strings.Contains(logs.String(), field) {
			t.Errorf("logs missing %q:\n%s", field, logs.String())
		}
	}
}

func TestSendPingSkips(t *testing.T) {
	server, received := newPingServer(t, http.StatusNoContent)
	tests := map[string]Ping{
		"telemetry off":            {URL: server.URL, Telemetry: "off", Version: "v1.2.3"},
		"telemetry off upper case": {URL: server.URL, Telemetry: "OFF", Version: "v1.2.3"},
		"telemetry false":          {URL: server.URL, Telemetry: "fAlse", Version: "v1.2.3"},
		"telemetry 0":              {URL: server.URL, Telemetry: "0", Version: "v1.2.3"},
		"telemetry no":             {URL: server.URL, Telemetry: "No", Version: "v1.2.3"},
		"telemetry off with crlf":  {URL: server.URL, Telemetry: " off\r", Version: "v1.2.3"},
		"unset url":                {Version: "v1.2.3"},
	}
	for name, ping := range tests {
		t.Run(name, func(t *testing.T) {
			logger, logs := bufferLogger()

			SendPing(t.Context(), logger, ping)

			if logs.Len() != 0 {
				t.Errorf("want no logs, got:\n%s", logs.String())
			}
		})
	}
	select {
	case ping := <-received:
		t.Fatalf("got ping %v, want none", ping)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestTelemetryStaysEnabledForOtherValues(t *testing.T) {
	for _, value := range []string{"", "on", "true", "1", "yes", "f"} {
		if telemetryDisabled(value) {
			t.Errorf("telemetryDisabled(%q) = true, want false", value)
		}
	}
}

func TestSendPingIsSilentOnServerError(t *testing.T) {
	server, received := newPingServer(t, http.StatusInternalServerError)

	sendPing(t.Context(), newClient(), server.URL, pingBody{Version: "v1.2.3"})

	waitForPing(t, received)
}

func TestSendPingIsSilentOnTimeout(t *testing.T) {
	server := newBlockingServer(t)
	client := newClient()
	client.Timeout = 50 * time.Millisecond
	returned := make(chan struct{})

	go func() {
		sendPing(t.Context(), client, server.URL, pingBody{Version: "v1.2.3"})
		close(returned)
	}()

	select {
	case <-returned:
	case <-time.After(callTimeout):
		t.Fatal("sendPing did not give up after the client timeout")
	}
}

func TestSendPingIsSilentWhenUnreachable(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()

	sendPing(t.Context(), newClient(), server.URL, pingBody{Version: "v1.2.3"})
}

func TestSendPingNeverBlocks(t *testing.T) {
	server := newBlockingServer(t)
	returned := make(chan struct{})

	go func() {
		SendPing(t.Context(), slog.New(slog.DiscardHandler), Ping{URL: server.URL, Version: "v1.2.3"})
		close(returned)
	}()

	select {
	case <-returned:
	case <-time.After(callTimeout / 2):
		t.Fatal("SendPing blocked on the request")
	}
}
