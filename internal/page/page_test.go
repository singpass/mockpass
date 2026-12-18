package page

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRenderWritesTheErrorPage(t *testing.T) {
	recorder := httptest.NewRecorder()

	Render(recorder, http.StatusInternalServerError, "error", ErrorPage{Error: "server_error", Detail: "line 3: <broken>"})

	body := recorder.Body.String()
	if recorder.Code != http.StatusInternalServerError || recorder.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
		recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d, headers = %v", recorder.Code, recorder.Header())
	}
	if !strings.Contains(body, "server_error") || !strings.Contains(body, "line 3: &lt;broken&gt;") || strings.Contains(body, "Error code") {
		t.Errorf("body = %s", body)
	}
}

func TestRenderReportsTemplateErrors(t *testing.T) {
	recorder := httptest.NewRecorder()

	Render(recorder, http.StatusOK, "error", struct{}{})

	if recorder.Code != http.StatusInternalServerError || !strings.Contains(recorder.Body.String(), "render error") {
		t.Errorf("status = %d, body = %s", recorder.Code, recorder.Body)
	}
}
