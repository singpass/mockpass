package config_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/config"
)

func validLoginApp() config.App {
	return config.App{
		ClientID:                   "0123456789abcdef0123456789abcdef",
		AppType:                    config.AppTypeLogin,
		RedirectURLs:               []string{"http://localhost:3000/callback"},
		JWKS:                       config.JWKS{Endpoint: "http://localhost:3000/jwks"},
		Scopes:                     []string{"openid"},
		AuthenticationContextTypes: []string{"APP_AUTHENTICATION_DEFAULT"},
		AssuranceLevel:             2,
		AllowedACR:                 []int{2, 3},
		AuthenticationMethods:      []config.AuthMethod{config.AuthMethodQRPasskey},
	}
}

func validMyinfoApp() config.App {
	app := validLoginApp()
	app.AppType = config.AppTypeMyinfo
	app.AuthenticationContextTypes = nil
	app.Purpose = "Account opening"
	return app
}

func TestValidateAcceptsValidApps(t *testing.T) {
	cfg := &config.Config{Profile: config.ProfileSTG, Apps: []config.App{validLoginApp(), validMyinfoApp()}}
	cfg.Apps[1].ClientID = "fedcba9876543210fedcba9876543210"

	if issues := config.Validate(cfg); len(issues) != 0 {
		t.Fatalf("issues = %+v", issues)
	}
}

func TestValidateAppRules(t *testing.T) {
	tests := map[string]struct {
		app         func() config.App
		profile     config.Profile
		wantField   string
		wantMessage string
	}{
		"clientId shorter than 32": {
			app:       withLogin(func(app *config.App) { app.ClientID = "short" }),
			wantField: "clientId", wantMessage: "clientId must contain exactly 32 characters.",
		},
		"clientId with invalid characters": {
			app:       withLogin(func(app *config.App) { app.ClientID = "0123456789abcdef0123456789abcde!" }),
			wantField: "clientId", wantMessage: "Client ID should contain only alphanumeric characters",
		},
		"unknown appType": {
			app:       withLogin(func(app *config.App) { app.AppType = "sign" }),
			wantField: "appType", wantMessage: "appType must be login or myinfo.",
		},
		"assuranceLevel out of range": {
			app:       withLogin(func(app *config.App) { app.AssuranceLevel = 0 }),
			wantField: "assuranceLevel", wantMessage: "assuranceLevel must be 1, 2 or 3.",
		},
		"no allowedAcr": {
			app:       withLogin(func(app *config.App) { app.AllowedACR = nil }),
			wantField: "allowedAcr", wantMessage: "allowedAcr must have at least one entry.",
		},
		"allowedAcr out of range": {
			app:       withLogin(func(app *config.App) { app.AllowedACR = []int{2, 4} }),
			wantField: "allowedAcr", wantMessage: "allowedAcr values must be 1, 2 or 3.",
		},
		"allowedAcr below assuranceLevel": {
			app:       withLogin(func(app *config.App) { app.AllowedACR = []int{1, 2} }),
			wantField: "allowedAcr", wantMessage: "allowedAcr must not be lower than assuranceLevel.",
		},
		"no authentication method": {
			app:       withLogin(func(app *config.App) { app.AuthenticationMethods = nil }),
			wantField: "authenticationMethods", wantMessage: "Cannot exclude every login method.",
		},
		"unknown authentication method": {
			app:       withLogin(func(app *config.App) { app.AuthenticationMethods = []config.AuthMethod{"face"} }),
			wantField: "authenticationMethods", wantMessage: `unknown value "face"`,
		},
		"Login app with unknown context type": {
			app:       withLogin(func(app *config.App) { app.AuthenticationContextTypes = []string{"APP_UNKNOWN"} }),
			wantField: "authenticationContextTypes", wantMessage: `unknown value "APP_UNKNOWN"`,
		},
		"Login app with purpose": {
			app:       withLogin(func(app *config.App) { app.Purpose = "Account opening" }),
			wantField: "purpose", wantMessage: "purpose must be empty for Login apps.",
		},
		"Myinfo app with context type": {
			app:       withMyinfo(func(app *config.App) { app.AuthenticationContextTypes = []string{"APP_AUTHENTICATION_DEFAULT"} }),
			wantField: "authenticationContextTypes", wantMessage: "must be empty for Myinfo apps.",
		},
		"Myinfo app without purpose": {
			app:       withMyinfo(func(app *config.App) { app.Purpose = " " }),
			wantField: "purpose", wantMessage: "Myinfo apps must have exactly 1 purpose.",
		},
		"Myinfo purpose over 350 characters": {
			app:       withMyinfo(func(app *config.App) { app.Purpose = strings.Repeat("a", 351) }),
			wantField: "purpose", wantMessage: "purpose must contain at most 350 characters.",
		},
		"no redirect URL": {
			app:       withLogin(func(app *config.App) { app.RedirectURLs = nil }),
			wantField: "redirectUrls", wantMessage: "redirectUrls must have at least one entry.",
		},
		"more than 300 redirect URLs": {
			app:       withLogin(func(app *config.App) { app.RedirectURLs = make([]string, 301) }),
			wantField: "redirectUrls", wantMessage: "redirectUrls must contain at most 300 entries.",
		},
		"unparseable redirect URL": {
			app:       withLogin(func(app *config.App) { app.RedirectURLs = []string{"/callback"} }),
			wantField: "redirectUrls", wantMessage: "String value could not be parsed as a URL.",
		},
		"redirect URL without host": {
			app:       withLogin(func(app *config.App) { app.RedirectURLs = []string{"https:///callback"} }),
			wantField: "redirectUrls", wantMessage: "String value could not be parsed as a URL.",
		},
		"custom scheme redirect URL": {
			app:       withLogin(func(app *config.App) { app.RedirectURLs = []string{"myapp://callback"} }),
			wantField: "redirectUrls", wantMessage: "Only HTTP and HTTPS URLs are allowed.",
		},
		"redirect URL containing Singpass": {
			app:       withLogin(func(app *config.App) { app.RedirectURLs = []string{"https://MySingpass.example.com/callback"} }),
			wantField: "redirectUrls", wantMessage: `do not include the substrings "singpass", "corppass", or "myinfo"`,
		},
		"redirect URL containing Corppass": {
			app:       withLogin(func(app *config.App) { app.RedirectURLs = []string{"https://corppass.example.com/callback"} }),
			wantField: "redirectUrls", wantMessage: `do not include the substrings`,
		},
		"redirect URL containing Myinfo": {
			app:       withLogin(func(app *config.App) { app.RedirectURLs = []string{"http://myinfo.localhost/callback"} }),
			wantField: "redirectUrls", wantMessage: `do not include the substrings`,
		},
		"http redirect URL on prd profile": {
			app:       withLogin(func(*config.App) {}),
			profile:   config.ProfilePRD,
			wantField: "redirectUrls", wantMessage: "Only HTTPS URLs are allowed.",
		},
		"no JWKS": {
			app:       withLogin(func(app *config.App) { app.JWKS = config.JWKS{} }),
			wantField: "jwks", wantMessage: "jwks must have either endpoint or object.",
		},
		"unparseable JWKS endpoint": {
			app:       withLogin(func(app *config.App) { app.JWKS.Endpoint = "not a url" }),
			wantField: "jwks", wantMessage: "Invalid JWKS endpoint.",
		},
		"JWKS object without keys": {
			app:       withLogin(func(app *config.App) { app.JWKS = config.JWKS{Object: map[string]any{"keys": []any{}}} }),
			wantField: "jwks", wantMessage: "jwks.object must have a non-empty keys list.",
		},
		"both JWKS endpoint and object": {
			app:       withLogin(func(app *config.App) { app.JWKS.Object = map[string]any{"keys": []any{}} }),
			wantField: "jwks", wantMessage: "jwks must have either endpoint or object.",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			profile := test.profile
			if profile == "" {
				profile = config.ProfileSTG
			}

			issues := config.Validate(&config.Config{Profile: profile, Apps: []config.App{test.app()}})

			if len(issues) != 1 || issues[0].Location() != "apps[0]."+test.wantField || !strings.Contains(issues[0].Message, test.wantMessage) {
				t.Fatalf("issues = %+v, want one issue on %s containing %q", issues, test.wantField, test.wantMessage)
			}
		})
	}
}

func TestValidateAcceptsLoginAppWithoutContextTypes(t *testing.T) {
	app := validLoginApp()
	app.AuthenticationContextTypes = nil

	if issues := config.Validate(&config.Config{Profile: config.ProfileSTG, Apps: []config.App{app}}); len(issues) != 0 {
		t.Fatalf("issues = %+v", issues)
	}
}

func TestValidateRejectsDuplicateClientID(t *testing.T) {
	issues := config.Validate(&config.Config{Profile: config.ProfileSTG, Apps: []config.App{validLoginApp(), validLoginApp()}})

	if len(issues) != 1 || issues[0].Location() != "apps[1].clientId" || issues[0].Message != "clientId must be unique." {
		t.Fatalf("issues = %+v", issues)
	}
}

func TestValidateRejectsUnknownProfile(t *testing.T) {
	issues := config.Validate(&config.Config{Profile: "dev"})

	if len(issues) != 1 || issues[0].Location() != "profile" {
		t.Fatalf("issues = %+v", issues)
	}
}

func TestLoadDefaultsProfileToSTG(t *testing.T) {
	cfg := loadFile(t, "mockpass.yaml", strings.Replace(loginAppYAML, "profile: prd\n", "", 1))

	if cfg.Profile != config.ProfileSTG {
		t.Errorf("profile = %q, want stg", cfg.Profile)
	}
}

func TestLoadReportsRuleViolationsWithLine(t *testing.T) {
	content := strings.Replace(loginAppYAML, "allowedAcr: [2, 3]", "allowedAcr: [1]", 1)
	path := writeFile(t, "mockpass.yaml", content)

	_, err := config.Load(slog.New(slog.DiscardHandler), path)

	want := path + " line 13: apps[0].allowedAcr: allowedAcr must not be lower than assuranceLevel."
	if err == nil || err.Error() != want {
		t.Fatalf("error = %v, want %q", err, want)
	}
}

func TestLoadReportsMissingFieldAtItsAppLine(t *testing.T) {
	content := strings.Replace(loginAppYAML, "    jwks: { endpoint: https://app.example.com/jwks }\n", "", 1)
	path := writeFile(t, "mockpass.yaml", content)

	_, err := config.Load(slog.New(slog.DiscardHandler), path)

	if err == nil || !strings.Contains(err.Error(), path+" line 6: apps[0].jwks:") {
		t.Fatalf("error = %v, want jwks issue at line 6", err)
	}
}

func TestIsEnabledDefaultsToTrue(t *testing.T) {
	disabled := false
	tests := map[string]struct {
		enabled *bool
		want    bool
	}{"unset": {nil, true}, "false": {&disabled, false}}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			app := validLoginApp()
			app.Enabled = test.enabled
			if app.IsEnabled() != test.want {
				t.Errorf("IsEnabled() = %v, want %v", app.IsEnabled(), test.want)
			}
		})
	}
}

func withLogin(change func(*config.App)) func() config.App {
	return func() config.App {
		app := validLoginApp()
		change(&app)
		return app
	}
}

func withMyinfo(change func(*config.App)) func() config.App {
	return func() config.App {
		app := validMyinfoApp()
		change(&app)
		return app
	}
}
