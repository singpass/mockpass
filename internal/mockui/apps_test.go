package mockui_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/mockui"
)

const appsYAML = `# partner comment
users:
  - uinfin: S1234567D
apps:
  - clientId: 0123456789abcdef0123456789abcdef
    appType: login
    name: Acme Login
    redirectUrls: [https://app.example.com/callback]
    jwks: { endpoint: https://app.example.com/jwks }
    scopes: [openid, name]
    assuranceLevel: 2
    allowedAcr: [2, 3]
    authenticationMethods: [qr-passkey]
`

func TestRootRedirectsToApps(t *testing.T) {
	handler, _ := newUI(t, appsYAML)
	recorder := request(t, handler, http.MethodGet, "/_mock/", nil)
	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/_mock/apps" {
		t.Errorf("status = %d, location = %q", recorder.Code, recorder.Header().Get("Location"))
	}
}

func TestAppsListShowsApps(t *testing.T) {
	disabled := strings.Replace(appsYAML, "[qr-passkey]\n", "[qr-passkey]\n    enabled: false\n", 1)
	handler, _ := newUI(t, disabled)
	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/apps?saved", nil), http.StatusOK)
	for _, want := range []string{`href="/_mock/apps/0"`, "Acme Login", "0123456789abcdef0123456789abcdef", "Inactive", "Saved.", "Add app"} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q:\n%s", want, body)
		}
	}
}

func TestAppFormShowsSDPFields(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/apps/0", nil), http.StatusOK)
	for _, want := range []string{
		`name="version" value="` + fileVersion(t, path) + `"`,
		`value="Acme Login"`, "Redirect URL(s)", "https://app.example.com/callback</textarea>",
		`value="endpoint" checked`, `value="https://app.example.com/jwks"`, `value="openid name"`,
		`<option value="2" selected>AAL 2</option>`, `value="3" checked> ACR 3`, `value="qr-passkey" checked> QR and Passkey`,
		`value="username-password"> Username Password`, `name="enabled" value="true" checked`, `id="aal3-badge" hidden`,
		`name="showConsent" value="true" checked`,
		"resets your allowed ACR values to their defaults",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
}

var generatedClientIDPattern = regexp.MustCompile(`name="clientId" value="[A-Za-z0-9]{32}"`)

func TestNewAppFormUsesSDPDefaults(t *testing.T) {
	handler, _ := newUI(t, appsYAML)
	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/apps/new", nil), http.StatusOK)
	for _, want := range []string{
		"Add app", `<option value="1" selected>AAL 1</option>`, `value="1" checked> ACR 1`, `value="2" checked> ACR 2`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q", want)
		}
	}
	if !generatedClientIDPattern.MatchString(body) {
		t.Errorf("body has no generated client ID: %s", body)
	}
}

func TestAppFormNotFound(t *testing.T) {
	handler, configPath := newUI(t, appsYAML)
	current := url.Values{"version": {fileVersion(t, configPath)}}
	for _, path := range []string{"/_mock/apps/1", "/_mock/apps/-1", "/_mock/apps/x"} {
		if recorder := request(t, handler, http.MethodGet, path, nil); recorder.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d", path, recorder.Code)
		}
		if recorder := request(t, handler, http.MethodPost, path, current); recorder.Code != http.StatusNotFound {
			t.Errorf("POST %s = %d", path, recorder.Code)
		}
	}
}

func TestSaveAppWritesFileKeepingComments(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	form := appValues(t, path)
	form.Set("name", "Acme Renamed")
	form.Set("assuranceLevel", "3")
	form["allowedAcr"] = []string{"3"}

	recorder := request(t, handler, http.MethodPost, "/_mock/apps/0", form)

	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/_mock/apps?saved" {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
	}
	want := strings.NewReplacer("name: Acme Login", "name: Acme Renamed", "assuranceLevel: 2", "assuranceLevel: 3",
		"allowedAcr: [2, 3]", "allowedAcr: [3]").Replace(appsYAML)
	if got := readFile(t, path); got != want {
		t.Errorf("file:\n%s\nwant:\n%s", got, want)
	}
}

func TestAddApp(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	form := appValues(t, path)
	form.Set("clientId", "fedcba9876543210fedcba9876543210")
	form.Set("appType", "myinfo")
	form.Set("purpose", "Testing Myinfo")
	form.Set("jwksType", "object")
	form.Set("jwksObject", `{"keys": [{"kty": "EC", "kid": "sig"}]}`)

	if recorder := request(t, handler, http.MethodPost, "/_mock/apps/new", form); recorder.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
	}
	cfg, _, err := config.ReadForEdit(path)
	if err != nil || len(cfg.Apps) != 2 {
		t.Fatalf("config = %+v, %v", cfg, err)
	}
	added := cfg.Apps[1]
	if added.AppType != config.AppTypeMyinfo || added.Purpose != "Testing Myinfo" || added.JWKS.Endpoint != "" || added.JWKS.Object == nil ||
		added.Enabled != nil || added.ShowConsent != nil {
		t.Errorf("added app = %+v", added)
	}
}

func TestSaveAppDisables(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	form := appValues(t, path)
	form.Del("enabled")
	if recorder := request(t, handler, http.MethodPost, "/_mock/apps/0", form); recorder.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
	}
	if got := readFile(t, path); !strings.Contains(got, "    enabled: false\n") {
		t.Errorf("file:\n%s", got)
	}
}

func TestSaveAppHidesConsent(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	form := appValues(t, path)
	form.Del("showConsent")
	if recorder := request(t, handler, http.MethodPost, "/_mock/apps/0", form); recorder.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
	}
	if got := readFile(t, path); !strings.Contains(got, "    showConsent: false\n") {
		t.Errorf("file:\n%s", got)
	}
	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/apps/0", nil), http.StatusOK)
	if strings.Contains(body, `name="showConsent" value="true" checked`) {
		t.Error("consent box still ticked after saving it unticked")
	}
}

func TestSaveAppShowsValidationMessages(t *testing.T) {
	tests := map[string]struct {
		change func(url.Values)
		want   string
	}{
		"short client ID": {
			change: func(form url.Values) { form.Set("clientId", "short") },
			want:   "Client ID: clientId must contain exactly 32 characters.",
		},
		"ACR below AAL": {
			change: func(form url.Values) { form["allowedAcr"] = []string{"1"} },
			want:   "Allowed ACR values: allowedAcr must not be lower than assuranceLevel.",
		},
		"no method": {
			change: func(form url.Values) { form.Del("authenticationMethods") },
			want:   "Authentication method: Cannot exclude every login method.",
		},
		"invalid JWKS object": {
			change: func(form url.Values) { form.Set("jwksType", "object"); form.Set("jwksObject", "{") },
			want:   "Token-based authentication: the JWKS object must be valid JSON",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			handler, path := newUI(t, appsYAML)
			form := appValues(t, path)
			test.change(form)
			body := expectBody(t, request(t, handler, http.MethodPost, "/_mock/apps/0", form), http.StatusUnprocessableEntity)
			if !strings.Contains(body, test.want) {
				t.Errorf("body missing %q:\n%s", test.want, body)
			}
			if got := readFile(t, path); got != appsYAML {
				t.Errorf("file changed:\n%s", got)
			}
		})
	}
}

func TestSaveAppReportsIssuesElsewhereInFile(t *testing.T) {
	handler, path := newUI(t, appsYAML+"  - clientId: short\n    appType: login\n")
	body := expectBody(t, request(t, handler, http.MethodPost, "/_mock/apps/0", appValues(t, path)), http.StatusUnprocessableEntity)
	if !strings.Contains(body, "Elsewhere in the config file, apps[1].clientId: clientId must contain exactly 32 characters.") {
		t.Errorf("body:\n%s", body)
	}
}

func TestSaveAppShowsDuplicateClientIDOnEditedApp(t *testing.T) {
	_, app, _ := strings.Cut(appsYAML, "apps:\n")
	second := strings.Replace(app, "0123456789abcdef", "fedcba9876543210", 2)
	handler, path := newUI(t, appsYAML+second)
	form := appValues(t, path)
	form.Set("clientId", "fedcba9876543210fedcba9876543210")
	body := expectBody(t, request(t, handler, http.MethodPost, "/_mock/apps/0", form), http.StatusUnprocessableEntity)
	if !strings.Contains(body, "Client ID: clientId must be unique.") || strings.Contains(body, "Elsewhere") {
		t.Errorf("body:\n%s", body)
	}
}

func TestSaveAppConflictShowsErrorWithoutSaving(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	form := appValues(t, path)
	form.Set("name", "Stale Edit")
	changed := strings.Replace(appsYAML, "Acme Login", "Edited By Hand", 1)
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}

	body := expectBody(t, request(t, handler, http.MethodPost, "/_mock/apps/0", form), http.StatusConflict)

	expectConflictPage(t, body, "/_mock/apps")
	if got := readFile(t, path); got != changed {
		t.Errorf("file overwritten:\n%s", got)
	}
}

func TestSaveAppReportsWriteError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	handler, path := newUI(t, appsYAML)
	form := appValues(t, path)
	form.Set("name", "Acme Renamed")
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	body := expectBody(t, request(t, handler, http.MethodPost, "/_mock/apps/0", form), http.StatusUnprocessableEntity)
	if !strings.Contains(body, "mount it read-write") {
		t.Errorf("body:\n%s", body)
	}
}

func TestUnreadableConfigShowsErrorPage(t *testing.T) {
	handler, _ := newUI(t, "apps:\n\t- clientId: abc\n")
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		body := expectBody(t, request(t, handler, method, "/_mock/apps/0", url.Values{}), http.StatusInternalServerError)
		if !strings.Contains(body, "Cannot open the mockpass config file for editing") {
			t.Errorf("%s body:\n%s", method, body)
		}
	}
}

func newUI(t *testing.T, content string) (handler http.Handler, path string) {
	t.Helper()
	path = writeConfig(t, content)
	return register(mockui.Options{ConfigPath: path, Store: config.NewStore(&config.Config{})}), path
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mockpass.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func register(options mockui.Options) http.Handler {
	mux := http.NewServeMux()
	mockui.New(options).Register(mux)
	return mux
}

func appValues(t *testing.T, path string) url.Values {
	t.Helper()
	return url.Values{
		"version":               {fileVersion(t, path)},
		"name":                  {"Acme Login"},
		"clientId":              {"0123456789abcdef0123456789abcdef"},
		"appType":               {"login"},
		"redirectUrls":          {"https://app.example.com/callback\n"},
		"jwksType":              {"endpoint"},
		"jwksEndpoint":          {"https://app.example.com/jwks"},
		"scopes":                {"openid name"},
		"assuranceLevel":        {"2"},
		"allowedAcr":            {"2", "3"},
		"authenticationMethods": {"qr-passkey"},
		"enabled":               {"true"},
		"showConsent":           {"true"},
	}
}

func request(t *testing.T, handler http.Handler, method, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func expectBody(t *testing.T, recorder *httptest.ResponseRecorder, status int) string {
	t.Helper()
	if recorder.Code != status {
		t.Fatalf("status = %d, want %d, body = %s", recorder.Code, status, recorder.Body)
	}
	return recorder.Body.String()
}

func fileVersion(t *testing.T, path string) string {
	t.Helper()
	return config.Version([]byte(readFile(t, path)))
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAddAppConflictShowsErrorWithoutSaving(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	form := appValues(t, path)
	form.Set("clientId", "fedcba9876543210fedcba9876543210")
	if err := os.WriteFile(path, []byte(appsYAML+"# edited by hand\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	body := expectBody(t, request(t, handler, http.MethodPost, "/_mock/apps/new", form), http.StatusConflict)

	expectConflictPage(t, body, "/_mock/apps")
	if got := readFile(t, path); got != appsYAML+"# edited by hand\n" {
		t.Errorf("file overwritten:\n%s", got)
	}
}

func TestSaveAppConflictOnRemovedAppShowsError(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	form := appValues(t, path)
	if err := os.WriteFile(path, []byte("apps: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := expectBody(t, request(t, handler, http.MethodPost, "/_mock/apps/0", form), http.StatusConflict)
	expectConflictPage(t, body, "/_mock/apps")
}

func expectConflictPage(t *testing.T, body, listPath string) {
	t.Helper()
	if !strings.Contains(body, config.ErrConflict.Error()) || !strings.Contains(body, `href="`+listPath+`"`) ||
		strings.Contains(body, "<form") {
		t.Errorf("body:\n%s", body)
	}
}

func TestSaveAppRejectsCrossSitePost(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	form := appValues(t, path)
	form.Set("name", "Attacker")
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_mock/apps/0", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden || readFile(t, path) != appsYAML {
		t.Errorf("status = %d, file:\n%s", recorder.Code, readFile(t, path))
	}
}
