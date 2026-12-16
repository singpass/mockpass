package server_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/discovery"
	"github.com/singpass/mockpass/internal/server"
)

const (
	discoveryPath = "/fapi/.well-known/openid-configuration"
	keysPath      = "/.well-known/keys"
)

func TestUnknownRouteReturnsNotFound(t *testing.T) {
	if recorder := get(t, newHandler(t, config.NewStore(&config.Config{})), "/unknown"); recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNotFound)
	}
}

func TestServesConfigSchema(t *testing.T) {
	recorder := get(t, newHandler(t, config.NewStore(&config.Config{})), "/_mock/schema.json")

	want, err := config.Schema()
	if err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "application/schema+json" ||
		!bytes.Equal(recorder.Body.Bytes(), want) {
		t.Fatalf("status = %d, content type = %q, body = %s", recorder.Code, recorder.Header().Get("Content-Type"), recorder.Body)
	}
}

func TestDiscoveryAdvertisesIssuerEndpointsAndKeys(t *testing.T) {
	recorder := get(t, newHandler(t, config.NewStore(&config.Config{})), discoveryPath)

	assertWellKnown(t, recorder)
	var document map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"issuer":                                "http://localhost:5156/fapi",
		"pushed_authorization_request_endpoint": "http://localhost:5156/fapi/par",
		"jwks_uri":                              "http://localhost:5156/.well-known/keys",
		"authorization_response_iss_parameter_supported": true,
	}
	for field, value := range want {
		if document[field] != value {
			t.Errorf("%s = %v, want %v", field, document[field], value)
		}
	}
}

func TestKeysAreServedOutsideFAPIPath(t *testing.T) {
	handler := newHandler(t, config.NewStore(&config.Config{}))

	recorder := get(t, handler, keysPath)

	assertWellKnown(t, recorder)
	if !strings.Contains(recorder.Body.String(), `"kid":"mockpass-server-signing-key"`) {
		t.Errorf("keys body = %s", recorder.Body.String())
	}
	if recorder := get(t, handler, "/fapi"+keysPath); recorder.Code != http.StatusNotFound {
		t.Errorf("/fapi%s status = %d, want 404", keysPath, recorder.Code)
	}
}

func TestPartnerRoutesFailLoudWhileConfigIsInvalid(t *testing.T) {
	store := config.NewStore(&config.Config{})
	store.Fail(errors.New("/config/mockpass.yaml line 13: apps[0].allowedAcr: allowedAcr must not be lower than assuranceLevel"))
	handler := newHandler(t, store)

	for _, path := range []string{discoveryPath, keysPath, "/fapi/par"} {
		t.Run(path, func(t *testing.T) {
			recorder := get(t, handler, path)

			var body map[string]string
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if recorder.Code != http.StatusInternalServerError || body["error"] != "server_error" ||
				!strings.Contains(body["error_description"], "mockpass.yaml line 13") {
				t.Fatalf("status = %d, body = %v", recorder.Code, body)
			}
			if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
		})
	}
}

func TestMockRoutesStayUpWhileConfigIsInvalid(t *testing.T) {
	store := config.NewStore(&config.Config{})
	store.Fail(errors.New("broken"))
	handler := newHandler(t, store)

	if recorder := get(t, handler, "/_mock/"); recorder.Code != http.StatusSeeOther {
		t.Errorf("/_mock/ status = %d, want 303", recorder.Code)
	}
	if recorder := get(t, handler, "/_mock/schema.json"); recorder.Code != http.StatusOK {
		t.Errorf("/_mock/schema.json status = %d, want 200", recorder.Code)
	}
}

func TestPagesShowTheConfigErrorAsHTML(t *testing.T) {
	store := config.NewStore(&config.Config{})
	store.Fail(errors.New("/config/mockpass.yaml line 13: broken"))

	recorder := get(t, newHandler(t, store), "/fapi/auth")

	if recorder.Code != http.StatusInternalServerError || !strings.HasPrefix(recorder.Header().Get("Content-Type"), "text/html") ||
		!strings.Contains(recorder.Body.String(), "mockpass.yaml line 13") {
		t.Fatalf("status = %d, headers = %v, body = %s", recorder.Code, recorder.Header(), recorder.Body)
	}
}

func TestServesPAR(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/fapi/par", http.NoBody)

	newHandler(t, config.NewStore(&config.Config{})).ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), `"error":"bad_request"`) {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
	}
}

func newHandler(t *testing.T, store *config.Store) http.Handler {
	t.Helper()
	issuer, err := discovery.ParseIssuer("")
	if err != nil {
		t.Fatal(err)
	}
	return server.New(server.Options{Store: store, Issuer: issuer, ConfigPath: filepath.Join(t.TempDir(), "mockpass.yaml")})
}

func get(t *testing.T, handler http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody))
	return recorder
}

func assertWellKnown(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "max-age=21600, must-revalidate, no-transform, public" {
		t.Errorf("Cache-Control = %q", got)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
}

func TestRequestLogShowsFAPIRequestsIncludingConfigFailures(t *testing.T) {
	store := config.NewStore(&config.Config{})
	handler := newHandler(t, store)
	get(t, handler, discoveryPath)
	store.Fail(errors.New("broken"))
	get(t, handler, "/fapi/userinfo")

	body := get(t, handler, "/_mock/requests").Body.String()

	if !strings.Contains(body, "GET "+discoveryPath+"</code> → 200") || !strings.Contains(body, "GET /fapi/userinfo</code> → 500") ||
		strings.Contains(body, "GET /_mock/requests") {
		t.Errorf("body:\n%s", body)
	}
}

func TestSingpassUnavailableBlocksFAPIAndKeysButNotMock(t *testing.T) {
	handler := newHandler(t, config.NewStore(&config.Config{}))
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	if recorder := post("/_mock/scenarios", url.Values{"singpass-unavailable": {"on"}}); recorder.Code != http.StatusSeeOther {
		t.Fatalf("switch on: status = %d", recorder.Code)
	}

	for _, path := range []string{discoveryPath, keysPath, "/fapi/auth", "/fapi/par"} {
		recorder := get(t, handler, path)
		var body struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(recorder.Body.Bytes(), &body)
		if recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") != "1" ||
			body.Error != "internal_server_error" || !strings.HasPrefix(body.Description, "[mock] The Singpass unavailable scenario is on") {
			t.Errorf("%s: status = %d, headers = %v, body = %s", path, recorder.Code, recorder.Header(), recorder.Body)
		}
	}
	if recorder := get(t, handler, "/_mock/scenarios"); recorder.Code != http.StatusOK {
		t.Errorf("/_mock/scenarios status = %d", recorder.Code)
	}
	if body := get(t, handler, "/_mock/requests").Body.String(); !strings.Contains(body, "GET "+keysPath+"</code> → 503") {
		t.Errorf("request log missing the blocked keys request:\n%s", body)
	}

	post("/_mock/scenarios", url.Values{})

	assertWellKnown(t, get(t, handler, discoveryPath))
}
