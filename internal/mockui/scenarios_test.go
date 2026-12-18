package mockui_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/mockui"
	"github.com/singpass/mockpass/internal/scenario"
)

func scenariosUI(t *testing.T) (http.Handler, *scenario.Switches) {
	t.Helper()
	switches := scenario.New(nil)
	options := mockui.Options{ConfigPath: writeConfig(t, appsYAML), Store: config.NewStore(&config.Config{}), Scenarios: switches}
	return register(options), switches
}

func TestScenariosPageShowsBothOff(t *testing.T) {
	handler, _ := scenariosUI(t)

	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/scenarios", nil), http.StatusOK)

	for _, want := range []string{
		`name="singpass-unavailable" value="on">`, `name="myinfo-unavailable" value="on">`, "Singpass unavailable", "Myinfo unavailable",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q:\n%s", want, body)
		}
	}
}

func TestSaveScenariosSwitchesThemOnAndOff(t *testing.T) {
	handler, switches := scenariosUI(t)

	recorder := request(t, handler, http.MethodPost, "/_mock/scenarios", url.Values{"myinfo-unavailable": {"on"}})

	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/_mock/scenarios?saved" ||
		!switches.On(scenario.MyinfoUnavailable) || switches.On(scenario.SingpassUnavailable) {
		t.Fatalf("status = %d, location = %q", recorder.Code, recorder.Header().Get("Location"))
	}
	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/scenarios?saved", nil), http.StatusOK)
	if !strings.Contains(body, `name="myinfo-unavailable" value="on" checked>`) || !strings.Contains(body, "Saved.") {
		t.Errorf("body:\n%s", body)
	}

	request(t, handler, http.MethodPost, "/_mock/scenarios", url.Values{})

	if switches.On(scenario.MyinfoUnavailable) {
		t.Error("myinfo-unavailable still on after saving with the box unticked")
	}
}

func TestSaveScenariosRejectsCrossSitePost(t *testing.T) {
	handler, switches := scenariosUI(t)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_mock/scenarios", strings.NewReader("singpass-unavailable=on"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusForbidden || switches.On(scenario.SingpassUnavailable) {
		t.Errorf("status = %d, singpass unavailable = %t", recorder.Code, switches.On(scenario.SingpassUnavailable))
	}
}
