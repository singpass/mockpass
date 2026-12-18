package requestlog_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/requestlog"
)

func serve(t *testing.T, log *requestlog.Log, handler http.HandlerFunc, request *http.Request) {
	t.Helper()
	log.Middleware(handler).ServeHTTP(httptest.NewRecorder(), request)
}

func TestLogsRequestAndResponseVerbatim(t *testing.T) {
	log := requestlog.New()
	form := url.Values{"client_assertion": {"eyJ.assertion"}, "code": {"the-code"}, "grant_type": {"authorization_code"}}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/fapi/token?trace=1", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("DPoP", "eyJ.proof")

	var handlerSaw string
	serve(t, log, func(w http.ResponseWriter, r *http.Request) {
		handlerSaw = r.PostFormValue("code")
		w.Header().Set("Location", "https://rp.example/cb?code=the-code&state=s1")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"at","token_type":"DPoP"}`)
	}, request)

	if handlerSaw != "the-code" {
		t.Fatalf("handler read code %q, want the original body", handlerSaw)
	}
	request.Header.Set("DPoP", "changed after logging")
	entry := log.Newest()[0]
	if entry.RequestBody != form.Encode() || entry.Query != "trace=1" || entry.RequestHeaders.Get("DPoP") != "eyJ.proof" ||
		entry.ResponseHeaders.Get("Location") != "https://rp.example/cb?code=the-code&state=s1" ||
		entry.ResponseBody != `{"access_token":"at","token_type":"DPoP"}` || entry.Status != http.StatusOK {
		t.Errorf("entry = %+v", entry)
	}
}

func TestSummarisesHTMLAndKeepsOtherBodies(t *testing.T) {
	log := requestlog.New()
	serve(t, log, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html>session</html>")
	}, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fapi/auth", nil))
	serve(t, log, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/jwt")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = io.WriteString(w, "eyJ.jwe")
	}, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fapi/userinfo", nil))

	entries := log.Newest()
	if entries[1].ResponseBody != "(HTML page)" || entries[0].ResponseBody != "eyJ.jwe" || entries[0].Status != http.StatusSeeOther {
		t.Errorf("entries = %+v", entries)
	}
}

func TestLogsOnlyFAPIAndKeys(t *testing.T) {
	log := requestlog.New()
	for _, path := range []string{"/_mock/apps", "/.well-known/keys", "/fapi/.well-known/openid-configuration", "/favicon.ico"} {
		serve(t, log, func(http.ResponseWriter, *http.Request) {}, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	}

	entries := log.Newest()
	if len(entries) != 2 || entries[0].Path != "/fapi/.well-known/openid-configuration" || entries[1].Path != "/.well-known/keys" {
		t.Errorf("entries = %+v", entries)
	}
}

func TestKeepsOnlyTheNewestEntries(t *testing.T) {
	log := requestlog.New()
	for i := range requestlog.Capacity + 5 {
		target := "/fapi/par?n=" + strconv.Itoa(i)
		serve(t, log, func(http.ResponseWriter, *http.Request) {}, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
	}

	entries := log.Newest()
	if len(entries) != requestlog.Capacity || entries[0].Query != "n="+strconv.Itoa(requestlog.Capacity+4) ||
		entries[len(entries)-1].Query != "n=5" {
		t.Errorf("len = %d, newest = %q, oldest = %q", len(entries), entries[0].Query, entries[len(entries)-1].Query)
	}
}

func TestCapsLoggedBodies(t *testing.T) {
	log := requestlog.New()
	large := strings.Repeat("a", 20<<10)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/fapi/par", strings.NewReader("state="+large))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	var handlerRead int
	serve(t, log, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		handlerRead = len(body)
		w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
		_, _ = io.WriteString(w, "state="+large)
	}, request)

	entry := log.Newest()[0]
	if handlerRead != len(large)+len("state=") || len(entry.RequestBody) != 8<<10 || len(entry.ResponseBody) != 8<<10 {
		t.Errorf("handler read %d, logged request %d, response %d bytes", handlerRead, len(entry.RequestBody), len(entry.ResponseBody))
	}
}
