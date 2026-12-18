package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/config"
)

const anchoredYAML = `apps:
  - clientId: 0123456789abcdef0123456789abcdef
    appType: login
    redirectUrls: [https://app.example.com/callback]
    jwks: &shared { endpoint: https://app.example.com/jwks }
    scopes: [openid]
    assuranceLevel: 2
    allowedAcr: [2]
    authenticationMethods: [qr-passkey]
  - clientId: fedcba9876543210fedcba9876543210
    appType: login
    redirectUrls: [https://app.example.com/callback]
    jwks: *shared
    scopes: [openid]
    assuranceLevel: 2
    allowedAcr: [2]
    authenticationMethods: [qr-passkey]
`

func TestSaveChangesOnlyEditedLines(t *testing.T) {
	starter := readStarter(t)
	tests := map[string]struct {
		edit func(*config.Config)
		want string
	}{
		"rename an app": {
			edit: func(cfg *config.Config) { cfg.Apps[0].Name = "Renamed App" },
			want: strings.Replace(starter, "name: Starter Login App", "name: Renamed App", 1),
		},
		"add a redirect URL": {
			edit: func(cfg *config.Config) {
				cfg.Apps[1].RedirectURLs = append(cfg.Apps[1].RedirectURLs, "http://localhost:4000/callback")
			},
			want: replaceNth(starter, "redirectUrls: [http://localhost:3000/callback]",
				"redirectUrls: ['http://localhost:3000/callback', 'http://localhost:4000/callback']", 2),
		},
		"add a user": {
			edit: func(cfg *config.Config) {
				cfg.Users = append(cfg.Users, config.User{UINFIN: "S7654321A", Name: "NEW USER"})
			},
			want: strings.Replace(starter, "    foreignIdCoi: MY\n", "    foreignIdCoi: MY\n  - uinfin: S7654321A\n    name: NEW USER\n", 1),
		},
		"change the client ID after a blank line": {
			edit: func(cfg *config.Config) { cfg.Apps[1].ClientID = "wjSjAja0QhOfpBMKCkCb61kpYtaxj6qU" },
			want: strings.Replace(starter, "clientId: wjSjAja0QhOfpBMKCkCb61kpYtaxj6qT", "clientId: wjSjAja0QhOfpBMKCkCb61kpYtaxj6qU", 1),
		},
		"no change": {edit: func(*config.Config) {}, want: starter},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			path := writeFile(t, "mockpass.yaml", starter)
			saveEdit(t, path, test.edit)
			if got := readFile(t, path); got != test.want {
				t.Errorf("saved file:\n%s\nwant:\n%s", got, test.want)
			}
		})
	}
}

func TestSaveKeepsCRLFLineEndings(t *testing.T) {
	crlf := strings.ReplaceAll(readStarter(t), "\n", "\r\n")
	path := writeFile(t, "mockpass.yaml", crlf)
	saveEdit(t, path, func(cfg *config.Config) { cfg.Apps[0].Name = "Renamed App" })
	if got, want := readFile(t, path), strings.Replace(crlf, "Starter Login App", "Renamed App", 1); got != want {
		t.Errorf("saved file:\n%q", got)
	}
}

func TestSaveKeepsLineComment(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", strings.Replace(loginAppYAML, "name: TAN AH KOW", "name: TAN AH KOW # main tester", 1))
	saveEdit(t, path, func(cfg *config.Config) { cfg.Users[0].Name = "LIM AH SENG" })
	if got := readFile(t, path); !strings.Contains(got, "    name: LIM AH SENG # main tester\n") {
		t.Errorf("saved file:\n%s", got)
	}
}

func TestSaveRewritesLayoutItCannotPatch(t *testing.T) {
	compact := strings.ReplaceAll(loginAppYAML, "\n  ", "\n")
	path := writeFile(t, "mockpass.yaml", compact)
	saveEdit(t, path, func(cfg *config.Config) { cfg.Apps[0].Name = "Renamed App" })
	cfg, _, err := config.ReadForEdit(path)
	if err != nil || cfg.Apps[0].Name != "Renamed App" || cfg.Users[0].Name != "TAN AH KOW" {
		t.Fatalf("after save, ReadForEdit = %+v, %v", cfg, err)
	}
}

func TestSaveReturnsNewVersion(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", loginAppYAML)
	cfg, version, err := config.ReadForEdit(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Users[0].Name = "LIM AH SENG"
	saved, err := config.Save(path, version, cfg)
	if err != nil || saved != config.Version([]byte(readFile(t, path))) || saved == version {
		t.Errorf("Save = %q, %v; old version %q", saved, err, version)
	}
}

func TestSaveRefusesWhenFileChanged(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", loginAppYAML)
	cfg, version, err := config.ReadForEdit(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(loginAppYAML, "TAN AH KOW", "EDITED BY HAND", 1)
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Save(path, version, cfg); !errors.Is(err, config.ErrConflict) {
		t.Errorf("Save error = %v, want ErrConflict", err)
	}
	assertFile(t, path, changed)
}

func TestSaveRefusesReadOnlyFile(t *testing.T) {
	skipIfRoot(t)
	path := writeFile(t, "mockpass.yaml", loginAppYAML)
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	assertSaveNotWritable(t, path)
}

func TestSaveRefusesReadOnlyFolder(t *testing.T) {
	skipIfRoot(t)
	path := writeFile(t, "mockpass.yaml", loginAppYAML)
	folder := filepath.Dir(path)
	if err := os.Chmod(folder, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0o700) })
	assertSaveNotWritable(t, path)
}

func TestSaveRefusesInvalidEdit(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", loginAppYAML)
	cfg, version, err := config.ReadForEdit(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Apps[0].AssuranceLevel = 5
	if _, err := config.Save(path, version, cfg); err == nil || !strings.Contains(err.Error(), "assuranceLevel must be 1, 2 or 3.") {
		t.Errorf("Save error = %v", err)
	}
	assertFile(t, path, loginAppYAML)
}

func TestSaveEditsAnchoredValueOnlyWhereEdited(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", anchoredYAML)
	saveEdit(t, path, func(cfg *config.Config) { cfg.Apps[0].JWKS.Endpoint = "https://other.example.com/jwks" })
	cfg, _, err := config.ReadForEdit(path)
	if err != nil || cfg.Apps[0].JWKS.Endpoint != "https://other.example.com/jwks" ||
		cfg.Apps[1].JWKS.Endpoint != "https://app.example.com/jwks" {
		t.Fatalf("after save, ReadForEdit = %+v, %v", cfg, err)
	}
}

func TestSaveFillsEmptyFile(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", "")
	cfg, _, err := config.ReadForEdit(writeFile(t, "source.yaml", loginAppYAML))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.Save(path, config.Version(nil), cfg); err != nil {
		t.Fatal(err)
	}
	if saved, _, err := config.ReadForEdit(path); err != nil || saved.Apps[0].ClientID != cfg.Apps[0].ClientID {
		t.Errorf("after save, ReadForEdit = %+v, %v", saved, err)
	}
}

func TestSaveKeepsAnchorOnChangedValue(t *testing.T) {
	anchored := strings.Replace(strings.Replace(anchoredYAML, "assuranceLevel: 2", "assuranceLevel: &level 2", 1),
		"assuranceLevel: 2", "assuranceLevel: *level", 1)
	path := writeFile(t, "mockpass.yaml", anchored)
	saveEdit(t, path, func(cfg *config.Config) {
		for i := range cfg.Apps {
			cfg.Apps[i].AssuranceLevel, cfg.Apps[i].AllowedACR = 3, []int{3}
		}
	})
	if got := readFile(t, path); !strings.Contains(got, "assuranceLevel: &level 3") || !strings.Contains(got, "assuranceLevel: *level") {
		t.Errorf("saved file:\n%s", got)
	}
}

func TestSaveKeepsScalarTypedDifferentlyFromField(t *testing.T) {
	withNumber := strings.Replace(loginAppYAML, "    name: TAN AH KOW\n", "    name: TAN AH KOW\n    mobileno: 6591234567\n", 1)
	path := writeFile(t, "mockpass.yaml", withNumber)
	saveEdit(t, path, func(cfg *config.Config) { cfg.Apps[0].Name = "Renamed App" })
	if got := readFile(t, path); !strings.Contains(got, "    mobileno: 6591234567\n") {
		t.Errorf("saved file:\n%s", got)
	}
}

func TestSaveWritesThroughSymlink(t *testing.T) {
	target := writeFile(t, "real.yaml", loginAppYAML)
	link := filepath.Join(t.TempDir(), "mockpass.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	saveEdit(t, link, func(cfg *config.Config) { cfg.Users[0].Name = "LIM AH SENG" })
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link replaced: %v, %v", info, err)
	}
	if got := readFile(t, target); !strings.Contains(got, "LIM AH SENG") {
		t.Errorf("target file:\n%s", got)
	}
}

func TestEditIssuesValidatesWithoutFillingDefaults(t *testing.T) {
	cfg, _, err := config.ReadForEdit(writeFile(t, "mockpass.yaml", "apps: []\nusers:\n  - uinfin: S1234567D\n  - uinfin: S1234567D\n"))
	if err != nil {
		t.Fatal(err)
	}
	issues := config.EditIssues(cfg)
	if len(issues) != 1 || issues[0].Location() != "users[1].uinfin" || cfg.Profile != "" || cfg.Users[0].UUID != "" {
		t.Errorf("EditIssues = %+v, config after = %+v", issues, cfg)
	}
}

func TestSaveReportsMissingFile(t *testing.T) {
	if _, err := config.Save(filepath.Join(t.TempDir(), "mockpass.yaml"), "", &config.Config{}); err == nil {
		t.Error("Save on a missing file returned no error")
	}
}

func TestReadForEditKeepsFileValues(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", "apps: []\nusers:\n  - uinfin: S1234567D\n")
	cfg, _, err := config.ReadForEdit(path)
	if err != nil || cfg.Profile != "" || cfg.Users[0].UUID != "" || cfg.Users[0].AccountType != "" {
		t.Errorf("ReadForEdit = %+v, %v; want no defaults filled in", cfg, err)
	}
}

func TestReadForEditReportsInvalidFile(t *testing.T) {
	for name, path := range map[string]string{
		"missing": filepath.Join(t.TempDir(), "mockpass.yaml"),
		"syntax":  writeFile(t, "mockpass.yaml", "apps:\n\t- clientId: abc\n"),
	} {
		if _, _, err := config.ReadForEdit(path); err == nil {
			t.Errorf("%s: ReadForEdit returned no error", name)
		}
	}
}

func saveEdit(t *testing.T, path string, edit func(*config.Config)) {
	t.Helper()
	cfg, version, err := config.ReadForEdit(path)
	if err != nil {
		t.Fatal(err)
	}
	edit(cfg)
	if _, err := config.Save(path, version, cfg); err != nil {
		t.Fatal(err)
	}
}

func assertSaveNotWritable(t *testing.T, path string) {
	t.Helper()
	cfg, version, err := config.ReadForEdit(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Users[0].Name = "LIM AH SENG"
	if _, err := config.Save(path, version, cfg); !errors.Is(err, config.ErrNotWritable) {
		t.Errorf("Save error = %v, want ErrNotWritable", err)
	}
	assertFile(t, path, loginAppYAML)
}

func assertFile(t *testing.T, path, want string) {
	t.Helper()
	if got := readFile(t, path); got != want {
		t.Errorf("file changed:\n%s", got)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func readStarter(t *testing.T) string {
	t.Helper()
	return readFile(t, "starter.yaml")
}

func replaceNth(text, old, replacement string, n int) string {
	index := 0
	for range n - 1 {
		index += strings.Index(text[index:], old) + len(old)
	}
	return text[:index] + strings.Replace(text[index:], old, replacement, 1)
}

func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
}
