package mockui

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/singpass/mockpass/internal/config"
)

const (
	jwksTypeEndpoint = "endpoint"
	jwksTypeObject   = "object"
	highAssurance    = 3
)

var (
	assuranceLevels = []int{1, 2, highAssurance}
	defaultACR      = map[int][]int{1: {1, 2}, 2: {2}, highAssurance: {highAssurance}}
	appTypeLabels   = map[config.AppType]string{config.AppTypeLogin: "Login", config.AppTypeMyinfo: "Myinfo (v5)"}
	methodLabels    = map[config.AuthMethod]string{
		config.AuthMethodQRPasskey:        "QR and Passkey",
		config.AuthMethodUsernamePassword: "Username Password",
	}
)

var appsEditor = editor[config.App]{
	section:  "apps",
	listPath: "/_mock/apps",
	listPage: "apps",
	formPage: "app",
	list:     appsList,
	items:    func(cfg *config.Config) *[]config.App { return &cfg.Apps },
	blank:    blankApp,
	fromForm: appFromForm,
	render:   appFormPage,
	labels: map[string]string{
		"clientId":                   "Client ID",
		"appType":                    "App type",
		"authenticationContextTypes": "Authentication context types",
		"purpose":                    "App purpose(s)",
		"assuranceLevel":             "Assurance level",
		"allowedAcr":                 "Allowed ACR values",
		"authenticationMethods":      "Authentication method",
		"redirectUrls":               "Redirect URL(s)",
		"jwks":                       "Token-based authentication",
	},
}

type appsPage struct {
	listHeader
	Apps []appSummary
}

type appSummary struct {
	Index    int
	ClientID string
	Name     string
	AppType  string
	Enabled  bool
}

type appForm struct {
	itemForm
	Name            string
	ClientID        string
	RedirectURLs    string
	AppLaunchURLs   string
	JWKSType        string
	JWKSEndpoint    string
	JWKSObject      string
	Scopes          string
	Purpose         string
	Enabled         bool
	ShowConsent     bool
	HighAssurance   bool
	AppTypes        []option
	ContextTypes    []option
	AssuranceLevels []option
	AllowedACR      []option
	Methods         []option
}

func appsList(cfg *config.Config, header listHeader) any {
	summaries := make([]appSummary, len(cfg.Apps))
	for i, app := range cfg.Apps {
		summaries[i] = appSummary{Index: i, ClientID: app.ClientID, Name: app.Name, AppType: appTypeLabels[app.AppType], Enabled: app.IsEnabled()}
	}
	return appsPage{listHeader: header, Apps: summaries}
}

// SDP's default assurance level is 1 on STG and 2 on PRD
func blankApp(cfg *config.Config) config.App {
	level := 1
	if cfg.Profile == config.ProfilePRD {
		level = 2
	}
	return config.App{
		ClientID:              config.NewClientID(),
		AppType:               config.AppTypeLogin,
		Scopes:                []string{"openid"},
		AssuranceLevel:        level,
		AllowedACR:            defaultACR[level],
		AuthenticationMethods: config.AuthMethods,
	}
}

func appFromForm(form formValues, original config.App) (config.App, []string) {
	app := original
	app.Name = strings.TrimSpace(form.get("name"))
	app.ClientID = strings.TrimSpace(form.get("clientId"))
	app.AppType = config.AppType(form.get("appType"))
	app.AuthenticationContextTypes = form["authenticationContextTypes"]
	app.RedirectURLs = lines(form.get("redirectUrls"))
	app.AppLaunchURLs = lines(form.get("appLaunchUrls"))
	app.Scopes = strings.Fields(form.get("scopes"))
	app.Purpose = strings.TrimSpace(form.get("purpose"))
	app.AssuranceLevel, _ = strconv.Atoi(form.get("assuranceLevel"))
	app.AllowedACR = nil
	for _, value := range form["allowedAcr"] {
		if acr, err := strconv.Atoi(value); err == nil {
			app.AllowedACR = append(app.AllowedACR, acr)
		}
	}
	app.AuthenticationMethods = nil
	for _, value := range form["authenticationMethods"] {
		app.AuthenticationMethods = append(app.AuthenticationMethods, config.AuthMethod(value))
	}
	enabled := form.get("enabled") == "true"
	if original.Enabled != nil || !enabled {
		app.Enabled = &enabled
	}
	showConsent := form.get("showConsent") == "true"
	if original.ShowConsent != nil || !showConsent {
		app.ShowConsent = &showConsent
	}
	if form.get("jwksType") != jwksTypeObject {
		app.JWKS = config.JWKS{Endpoint: strings.TrimSpace(form.get("jwksEndpoint"))}
		return app, nil
	}
	app.JWKS = config.JWKS{}
	if err := json.Unmarshal([]byte(form.get("jwksObject")), &app.JWKS.Object); err != nil {
		return app, []string{"Token-based authentication: the JWKS object must be valid JSON: " + err.Error()}
	}
	return app, nil
}

func appFormPage(form itemForm, app config.App) any {
	page := appForm{
		itemForm:      form,
		Name:          app.Name,
		ClientID:      app.ClientID,
		RedirectURLs:  strings.Join(app.RedirectURLs, "\n"),
		AppLaunchURLs: strings.Join(app.AppLaunchURLs, "\n"),
		JWKSType:      jwksTypeEndpoint,
		JWKSEndpoint:  app.JWKS.Endpoint,
		Scopes:        strings.Join(app.Scopes, " "),
		Purpose:       app.Purpose,
		Enabled:       app.IsEnabled(),
		ShowConsent:   app.ConsentShown(),
		HighAssurance: app.AssuranceLevel == highAssurance,
		AppTypes: options(config.AppTypes, func(appType config.AppType) string { return appTypeLabels[appType] },
			func(appType config.AppType) bool { return appType == app.AppType }),
		ContextTypes: options(config.ContextTypes, func(contextType string) string { return contextType },
			func(contextType string) bool { return slices.Contains(app.AuthenticationContextTypes, contextType) }),
		AssuranceLevels: options(assuranceLevels, func(level int) string { return "AAL " + strconv.Itoa(level) },
			func(level int) bool { return level == app.AssuranceLevel }),
		AllowedACR: options(assuranceLevels, func(level int) string { return "ACR " + strconv.Itoa(level) },
			func(level int) bool { return slices.Contains(app.AllowedACR, level) }),
		Methods: options(config.AuthMethods, func(method config.AuthMethod) string { return methodLabels[method] },
			func(method config.AuthMethod) bool { return slices.Contains(app.AuthenticationMethods, method) }),
	}
	if object, err := json.MarshalIndent(app.JWKS.Object, "", "  "); app.JWKS.Object != nil && err == nil {
		page.JWKSType, page.JWKSObject = jwksTypeObject, string(object)
	}
	if form.Posted != nil && form.Posted.get("jwksType") == jwksTypeObject {
		page.JWKSType, page.JWKSObject = jwksTypeObject, form.Posted.get("jwksObject")
	}
	return page
}
