package config_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/config"
)

const loginAppYAML = `profile: prd
users:
  - uinfin: S1234567D
    name: TAN AH KOW
apps:
  - clientId: 0123456789abcdef0123456789abcdef
    appType: login
    redirectUrls: [https://app.example.com/callback]
    jwks: { endpoint: https://app.example.com/jwks }
    scopes: [openid, name]
    authenticationContextTypes: [APP_AUTHENTICATION_DEFAULT]
    assuranceLevel: 2
    allowedAcr: [2, 3]
    authenticationMethods: [qr-passkey]
`

func TestPathIsFileNameInsideConfigFolder(t *testing.T) {
	tests := map[string]string{"": "/config/mockpass.yaml", "acme.yml": "/config/acme.yml"}
	for fileName, want := range tests {
		if got, err := config.Path(fileName); err != nil || got != want {
			t.Errorf("Path(%q) = %q, %v; want %q", fileName, got, err, want)
		}
	}
}

func TestPathRejectsPaths(t *testing.T) {
	for _, fileName := range []string{"/config/mockpass.yaml", "../mockpass.yaml", "sub/mockpass.yaml"} {
		if _, err := config.Path(fileName); err == nil {
			t.Errorf("Path(%q) returned no error", fileName)
		}
	}
}

func TestPathRejectsNonYAMLFiles(t *testing.T) {
	for _, fileName := range []string{"mockpass.json", "mockpass"} {
		if _, err := config.Path(fileName); err == nil {
			t.Errorf("Path(%q) returned no error", fileName)
		}
	}
}

func TestLoadYAML(t *testing.T) {
	cfg := loadFile(t, "mockpass.yaml", loginAppYAML)

	if cfg.Profile != "prd" || len(cfg.Users) != 1 || cfg.Users[0].Name != "TAN AH KOW" {
		t.Errorf("profile/users = %q %+v", cfg.Profile, cfg.Users)
	}
	app := cfg.Apps[0]
	if app.ClientID != "0123456789abcdef0123456789abcdef" || app.JWKS.Endpoint != "https://app.example.com/jwks" ||
		!reflect.DeepEqual(app.AllowedACR, []int{2, 3}) {
		t.Errorf("app = %+v", app)
	}
}

func TestLoadReportsFileAndLine(t *testing.T) {
	tests := map[string]struct {
		content  string
		wantLine string
	}{
		"syntax error":                 {content: "apps:\n\t- clientId: abc\n", wantLine: "line 2"},
		"unknown field":                {content: "apps:\n  - clientId: abc\n    colour: red\n", wantLine: "line 3"},
		"wrong type":                   {content: "apps:\n  - assuranceLevel: high\n", wantLine: "line 2"},
		"second document syntax error": {content: "apps: []\n---\napps:\n\t- clientId: abc\n", wantLine: "line 4"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			path := writeFile(t, "mockpass.yaml", test.content)

			_, err := config.Load(slog.New(slog.DiscardHandler), path)

			if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), test.wantLine) {
				t.Fatalf("error = %v, want file %s and %s", err, path, test.wantLine)
			}
		})
	}
}

func TestLoadRejectsEmptyFile(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", "")

	if _, err := config.Load(slog.New(slog.DiscardHandler), path); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("error = %v, want empty file error", err)
	}
}

func TestLoadAcceptsEmptyTrailingDocument(t *testing.T) {
	loadFile(t, "mockpass.yaml", loginAppYAML+"---\n")
}

func TestLoadRejectsSecondDocument(t *testing.T) {
	for _, extra := range []string{"---\napps: []\n", "---\n---\napps: []\n"} {
		path := writeFile(t, "mockpass.yaml", loginAppYAML+extra)

		if _, err := config.Load(slog.New(slog.DiscardHandler), path); err == nil || !strings.Contains(err.Error(), "one YAML document") {
			t.Errorf("%q: error = %v, want single document error", extra, err)
		}
	}
}

func TestLoadWritesStarterFileWhenMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mockpass.yaml")
	var logs bytes.Buffer

	cfg, err := config.Load(slog.New(slog.NewTextHandler(&logs, nil)), path)
	if err != nil {
		t.Fatal(err)
	}

	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("starter file not written: %v", err)
	}
	if !bytes.Contains(written, []byte("\n# Starter config")) {
		t.Errorf("starter file lost its comments:\n%s", written)
	}
	if !strings.Contains(logs.String(), "wrote starter config file") {
		t.Errorf("logs = %s", logs.String())
	}
	assertStarter(t, cfg)
	if reloaded, err := config.Load(slog.New(slog.DiscardHandler), path); err != nil || !reflect.DeepEqual(reloaded, cfg) {
		t.Errorf("reload = %+v, %v", reloaded, err)
	}
}

func TestLoadRunsOnUnsavedStarterWhenStarterCannotBeWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing-folder", "mockpass.yaml")
	var logs bytes.Buffer

	cfg, err := config.Load(slog.New(slog.NewTextHandler(&logs, nil)), path)
	if err != nil {
		t.Fatal(err)
	}

	assertStarter(t, cfg)
	for _, want := range []string{"could not write the starter config file", "sudo chown"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs missing %q: %s", want, logs.String())
		}
	}
}

func TestStarterPublicKeysMatchPublishedPrivateKeys(t *testing.T) {
	data, err := os.ReadFile("../../keys/starter-client.private.jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	var private struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(data, &private); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(slog.New(slog.DiscardHandler), filepath.Join(t.TempDir(), "mockpass.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	for _, app := range cfg.Apps {
		public, ok := app.JWKS.Object["keys"].([]any)
		if !ok || len(public) != len(private.Keys) {
			t.Fatalf("%s: public keys = %v", app.ClientID, app.JWKS.Object)
		}
		for i, key := range public {
			publicKey, _ := key.(map[string]any)
			for _, field := range []string{"kid", "use", "alg", "crv", "x", "y"} {
				if publicKey[field] != private.Keys[i][field] {
					t.Errorf("%s key %d %s = %v, private has %v", app.ClientID, i, field, publicKey[field], private.Keys[i][field])
				}
			}
			if _, hasPrivatePart := publicKey["d"]; hasPrivatePart {
				t.Errorf("%s key %d publishes its private part", app.ClientID, i)
			}
		}
	}
}

func assertStarter(t *testing.T, cfg *config.Config) {
	t.Helper()
	if len(cfg.Apps) != 2 || cfg.Apps[0].AppType != "login" || cfg.Apps[1].AppType != "myinfo" {
		t.Errorf("starter apps = %+v", cfg.Apps)
	}
	if len(cfg.Users) != 3 {
		t.Errorf("starter users = %+v", cfg.Users)
	}
}

func loadFile(t *testing.T, name, content string) *config.Config {
	t.Helper()
	cfg, err := config.Load(slog.New(slog.DiscardHandler), writeFile(t, name, content))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
