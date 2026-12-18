package scenario_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/scenario"
)

func TestSwitchesStartOffAndLogChanges(t *testing.T) {
	var logs bytes.Buffer
	switches := scenario.New(slog.New(slog.NewTextHandler(&logs, nil)))
	for _, name := range scenario.Names {
		if switches.On(name) {
			t.Errorf("%s on at start", name)
		}
	}

	switches.Set(scenario.SingpassUnavailable, true)
	switches.Set(scenario.SingpassUnavailable, true)

	logged := logs.String()
	if !switches.On(scenario.SingpassUnavailable) || switches.On(scenario.MyinfoUnavailable) ||
		strings.Count(logged, "outage scenario switched") != 1 || !strings.Contains(logged, "scenario=singpass-unavailable on=true") {
		t.Errorf("logs:\n%s", logs.String())
	}
	switches.Set(scenario.SingpassUnavailable, false)
	if switches.On(scenario.SingpassUnavailable) || !strings.Contains(logs.String(), "on=false") {
		t.Errorf("logs:\n%s", logs.String())
	}
}

func TestFiresLogsOnlyWhenOn(t *testing.T) {
	var logs bytes.Buffer
	switches := scenario.New(slog.New(slog.NewTextHandler(&logs, nil)))
	if switches.Fires(scenario.MyinfoUnavailable, "/fapi/userinfo") || logs.Len() != 0 {
		t.Fatalf("fired while off, logs:\n%s", logs.String())
	}

	switches.Set(scenario.MyinfoUnavailable, true)

	if !switches.Fires(scenario.MyinfoUnavailable, "/fapi/userinfo") ||
		!strings.Contains(logs.String(), `"outage scenario active" scenario=myinfo-unavailable path=/fapi/userinfo`) {
		t.Errorf("logs:\n%s", logs.String())
	}
}

func TestNilLoggerIsAllowed(t *testing.T) {
	switches := scenario.New(nil)
	switches.Set(scenario.MyinfoUnavailable, true)
	if !switches.Fires(scenario.MyinfoUnavailable, "/fapi/userinfo") {
		t.Error("scenario not on")
	}
}
