package startup

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type releaseServer struct {
	*httptest.Server
	requests atomic.Int32
	method   atomic.Value
}

func newReleaseServer(t *testing.T, status int, location string) *releaseServer {
	t.Helper()
	server := &releaseServer{}
	server.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.requests.Add(1)
		server.method.Store(r.Method)
		if location != "" {
			w.Header().Set("Location", location)
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	return server
}

func newBlockingServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// server only detects client disconnect once body is consumed
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	return server
}

func bufferLogger() (*slog.Logger, *bytes.Buffer) {
	var logs bytes.Buffer
	return slog.New(slog.NewTextHandler(&logs, nil)), &logs
}

func TestCheckReleaseLogsBannerWhenOutdated(t *testing.T) {
	server := newReleaseServer(t, http.StatusFound, "/acme/mockpass/releases/tag/v1.10.0")
	logger, logs := bufferLogger()

	newer := checkRelease(t.Context(), logger, newClient(), server.URL+"/acme/mockpass/releases/latest", "v1.9.3")

	want := Release{Latest: "v1.10.0", NotesURL: server.URL + "/acme/mockpass/releases/tag/v1.10.0"}
	if newer == nil || *newer != want {
		t.Errorf("newer = %+v, want %+v", newer, want)
	}

	for _, want := range []string{
		"level=WARN",
		"running=v1.9.3",
		"latest=v1.10.0",
		"release_notes=" + server.URL + "/acme/mockpass/releases/tag/v1.10.0",
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs missing %q:\n%s", want, logs.String())
		}
	}
	if server.requests.Load() != 1 || server.method.Load() != http.MethodHead {
		t.Errorf("requests = %d, method = %v, want one HEAD and no redirect follow", server.requests.Load(), server.method.Load())
	}
}

func TestCheckReleaseIsSilent(t *testing.T) {
	tests := map[string]struct {
		status   int
		location string
		running  string
	}{
		"current":             {status: http.StatusFound, location: "/releases/tag/v1.2.3", running: "v1.2.3"},
		"running newer":       {status: http.StatusFound, location: "/releases/tag/v1.2.3", running: "v1.3.0"},
		"server error":        {status: http.StatusInternalServerError, location: "/releases/tag/v9.0.0", running: "v1.2.3"},
		"not found":           {status: http.StatusNotFound, location: "/releases/tag/v9.0.0", running: "v1.2.3"},
		"ok without redirect": {status: http.StatusOK, location: "/releases/tag/v9.0.0", running: "v1.2.3"},
		"no location":         {status: http.StatusFound, running: "v1.2.3"},
		"no releases":         {status: http.StatusFound, location: "/releases", running: "v1.2.3"},
		"non-semver latest":   {status: http.StatusFound, location: "/releases/tag/nightly", running: "v1.2.3"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			server := newReleaseServer(t, test.status, test.location)
			logger, logs := bufferLogger()

			newer := checkRelease(t.Context(), logger, newClient(), server.URL+"/releases/latest", test.running)

			if logs.Len() != 0 || newer != nil {
				t.Fatalf("want no logs and no newer release, got %+v:\n%s", newer, logs.String())
			}
		})
	}
}

func TestCheckReleaseSkipsWithoutRequest(t *testing.T) {
	server := newReleaseServer(t, http.StatusFound, "/releases/tag/v9.0.0")
	tests := map[string]struct{ releasesURL, running string }{
		"dev build":          {releasesURL: server.URL, running: "dev"},
		"non-semver running": {releasesURL: server.URL, running: "v1.2"},
		"unset url":          {running: "v1.2.3"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			logger, logs := bufferLogger()

			checkRelease(t.Context(), logger, newClient(), test.releasesURL, test.running)

			if logs.Len() != 0 {
				t.Errorf("want no logs, got:\n%s", logs.String())
			}
		})
	}
	if server.requests.Load() != 0 {
		t.Fatalf("requests = %d, want 0", server.requests.Load())
	}
}

func TestCheckReleaseIsSilentOnTimeout(t *testing.T) {
	server := newBlockingServer(t)
	logger, logs := bufferLogger()
	client := newClient()
	client.Timeout = 50 * time.Millisecond

	checkRelease(t.Context(), logger, client, server.URL, "v1.2.3")

	if logs.Len() != 0 {
		t.Fatalf("want no logs, got:\n%s", logs.String())
	}
}

func TestCheckReleaseIsSilentWhenUnreachable(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()
	logger, logs := bufferLogger()

	checkRelease(t.Context(), logger, newClient(), server.URL, "v1.2.3")

	if logs.Len() != 0 {
		t.Fatalf("want no logs, got:\n%s", logs.String())
	}
}

func TestCheckReleaseNeverBlocks(t *testing.T) {
	server := newBlockingServer(t)
	returned := make(chan struct{})

	go func() {
		CheckRelease(t.Context(), slog.New(slog.DiscardHandler), server.URL, "v1.2.3")
		close(returned)
	}()

	select {
	case <-returned:
	case <-time.After(callTimeout / 2):
		t.Fatal("CheckRelease blocked on the request")
	}
}

func TestCheckReleaseExposesNewerRelease(t *testing.T) {
	server := newReleaseServer(t, http.StatusFound, "/releases/tag/v2.0.0")
	check := CheckRelease(t.Context(), slog.New(slog.DiscardHandler), server.URL+"/releases/latest", "v1.0.0")
	deadline := time.Now().Add(5 * time.Second)
	for check.Newer() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if newer := check.Newer(); newer == nil || newer.Latest != "v2.0.0" {
		t.Errorf("newer = %+v", newer)
	}
}

func TestNilReleaseCheckHasNoNewerRelease(t *testing.T) {
	var check *ReleaseCheck
	if newer := check.Newer(); newer != nil {
		t.Errorf("newer = %+v", newer)
	}
}

func TestParseVersion(t *testing.T) {
	tests := map[string]bool{
		"v1.2.3":       true,
		"1.2.3":        true,
		"v10.20.30":    true,
		"dev":          false,
		"":             false,
		"v1.2":         false,
		"v1.2.3.4":     false,
		"v1.2.3-rc.1":  false,
		"v1.-2.3":      false,
		"v1.+2.3":      false,
		"v1.2.x":       false,
		"releases":     false,
		"vv1.2.3":      false,
		"v1.2.3+build": false,
	}
	for tag, wantOK := range tests {
		if _, ok := parseVersion(tag); ok != wantOK {
			t.Errorf("parseVersion(%q) ok = %v, want %v", tag, ok, wantOK)
		}
	}
}
