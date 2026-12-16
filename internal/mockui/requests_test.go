package mockui_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/mockui"
	"github.com/singpass/mockpass/internal/requestlog"
)

func TestRequestsPageListsNewestFirst(t *testing.T) {
	requests := requestlog.New()
	logged := requests.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request","access_token":"leak"}`))
	}))
	for _, target := range []string{"/fapi/par?first", "/fapi/token?second"} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, nil)
		request.Header.Set("Authorization", "DPoP secret")
		logged.ServeHTTP(httptest.NewRecorder(), request)
	}
	handler := requestsUI(t, requests)

	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/requests", nil), http.StatusOK)

	second, first := strings.Index(body, "POST /fapi/token?second"), strings.Index(body, "POST /fapi/par?first")
	if second < 0 || first < second || !strings.Contains(body, "→ 400") || !strings.Contains(body, "Authorization: DPoP secret") ||
		!strings.Contains(body, "invalid_request") || !strings.Contains(body, "leak") ||
		strings.Contains(body, "saved straight into your mockpass config file") {
		t.Errorf("body:\n%s", body)
	}
}

func TestRequestsPageWhenEmpty(t *testing.T) {
	body := expectBody(t, request(t, requestsUI(t, requestlog.New()), http.MethodGet, "/_mock/requests", nil), http.StatusOK)

	if !strings.Contains(body, "No requests yet.") {
		t.Errorf("body:\n%s", body)
	}
}

func requestsUI(t *testing.T, requests *requestlog.Log) http.Handler {
	t.Helper()
	return register(mockui.Options{ConfigPath: writeConfig(t, appsYAML), Store: config.NewStore(&config.Config{}), Requests: requests})
}
