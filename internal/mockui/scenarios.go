package mockui

import (
	"net/http"

	"github.com/singpass/mockpass/internal/page"
	"github.com/singpass/mockpass/internal/scenario"
)

const scenariosPath = "/_mock/scenarios"

var scenarioDetails = map[scenario.Name]struct{ label, effect string }{
	scenario.SingpassUnavailable: {
		label:  "Singpass unavailable",
		effect: "Every /fapi endpoint and the keys endpoint return 503 internal_server_error with Retry-After. /_mock stays up.",
	},
	scenario.MyinfoUnavailable: {
		label: "Myinfo unavailable",
		effect: "Login and consent work. Userinfo for a Myinfo app with data scopes returns 502 upstream_dependency_error, " +
			"as live does when Myinfo fails.",
	},
}

type scenariosPage struct {
	Banners
	Action    string
	Saved     bool
	Scenarios []scenarioOption
}

type scenarioOption struct {
	Name   scenario.Name
	Label  string
	Effect string
	On     bool
}

func (h *Handler) showScenarios(w http.ResponseWriter, r *http.Request) {
	options := make([]scenarioOption, len(scenario.Names))
	for i, name := range scenario.Names {
		details := scenarioDetails[name]
		options[i] = scenarioOption{Name: name, Label: details.label, Effect: details.effect, On: h.options.Scenarios.On(name)}
	}
	page.Render(w, http.StatusOK, "scenarios", scenariosPage{
		Banners: h.banners(), Action: scenariosPath, Saved: r.URL.Query().Has("saved"), Scenarios: options,
	})
}

func (h *Handler) saveScenarios(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	for _, name := range scenario.Names {
		h.options.Scenarios.Set(name, r.PostForm.Get(string(name)) == "on")
	}
	http.Redirect(w, r, scenariosPath+"?saved", http.StatusSeeOther)
}
