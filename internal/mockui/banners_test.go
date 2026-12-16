package mockui_test

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/mockui"
	"github.com/singpass/mockpass/internal/startup"
)

func TestPagesShowConfigErrorBanner(t *testing.T) {
	store := config.NewStore(&config.Config{})
	store.Fail(errors.New("mockpass.yaml line 13: apps[0].assuranceLevel: assuranceLevel must be 1, 2 or 3"))
	handler := register(mockui.Options{ConfigPath: writeConfig(t, appsYAML), Store: store})

	for _, path := range []string{"/_mock/apps", "/_mock/apps/0", "/_mock/users", "/_mock/users/new"} {
		body := expectBody(t, request(t, handler, http.MethodGet, path, nil), http.StatusOK)
		if !strings.Contains(body, "The mockpass config file is invalid") || !strings.Contains(body, "mockpass.yaml line 13") {
			t.Errorf("%s body missing config error banner:\n%s", path, body)
		}
	}
}

func TestSavedListHidesStaleConfigError(t *testing.T) {
	store := config.NewStore(&config.Config{})
	store.Fail(errors.New("broken"))
	handler := register(mockui.Options{ConfigPath: writeConfig(t, appsYAML), Store: store})

	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/apps?saved", nil), http.StatusOK)

	if strings.Contains(body, "config file is invalid") || !strings.Contains(body, "Saved.") {
		t.Errorf("body:\n%s", body)
	}
}

func TestPagesHideBannersWhenConfigValidAndCurrent(t *testing.T) {
	handler, _ := newUI(t, appsYAML)
	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/apps", nil), http.StatusOK)
	if strings.Contains(body, "config file is invalid") || strings.Contains(body, "is available") {
		t.Errorf("body:\n%s", body)
	}
}

func TestPagesShowUpdateBanner(t *testing.T) {
	releases := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/releases/tag/v9.9.9", http.StatusFound)
	}))
	t.Cleanup(releases.Close)
	release := startup.CheckRelease(t.Context(), slog.New(slog.DiscardHandler), releases.URL+"/releases/latest", "v1.0.0")
	for deadline := time.Now().Add(5 * time.Second); release.Newer() == nil && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	handler := register(mockui.Options{ConfigPath: writeConfig(t, appsYAML), Store: config.NewStore(&config.Config{}), Release: release})

	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/users/0", nil), http.StatusOK)

	if !strings.Contains(body, "Mockpass v9.9.9 is available.") || !strings.Contains(body, `href="`+releases.URL+`/releases/tag/v9.9.9"`) {
		t.Errorf("body:\n%s", body)
	}
}
