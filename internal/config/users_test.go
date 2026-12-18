package config_test

import (
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/singpass/mockpass/internal/config"
)

const explicitUUID = "0b9e1d8c-36a4-4a6e-9f63-2d5c1e7a4b10"

func TestDerivedUUIDIsStableAcrossLoadsAndFiles(t *testing.T) {
	first := loadFile(t, "mockpass.yaml", "users:\n  - uinfin: S1234567D\napps: []\n")
	second := loadFile(t, "other.yaml", "users:\n  - uinfin: s1234567d\n  - uinfin: F1234567N\napps: []\n")

	derived := first.Users[0].UUID
	if _, err := uuid.Parse(derived); err != nil {
		t.Fatalf("uuid %q: %v", derived, err)
	}
	if second.Users[0].UUID != derived {
		t.Errorf("uuid for same UINFIN = %q, want %q", second.Users[0].UUID, derived)
	}
	if second.Users[1].UUID == derived {
		t.Errorf("different UINFINs share uuid %q", derived)
	}
}

func TestStarterUserUUIDsAreFixed(t *testing.T) {
	cfg, err := config.Load(slog.New(slog.DiscardHandler), filepath.Join(t.TempDir(), "mockpass.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	if got := cfg.Users[0].UUID; got != "88b4dad9-d9eb-846a-97ba-40f2386b8ae3" {
		t.Errorf("starter citizen uuid = %q", got)
	}
}

func TestUserDefaults(t *testing.T) {
	cfg := loadFile(t, "mockpass.yaml", `users:
  - uinfin: S1234567D
    uuid: "{0B9E1D8C-36A4-4A6E-9F63-2D5C1E7A4B10}"
  - uinfin: " Y1234567P "
    accountType: foreign
    foreignId: G730Z-H5P96
    foreignIdCoi: MY
apps: []
`)

	if cfg.Users[0].UUID != explicitUUID {
		t.Errorf("explicit uuid not kept in canonical form: %q", cfg.Users[0].UUID)
	}
	if cfg.Users[1].UINFIN != "Y1234567P" {
		t.Errorf("uinfin not trimmed: %q", cfg.Users[1].UINFIN)
	}
	if cfg.Users[0].AccountType != config.AccountTypeStandard || cfg.Users[1].AccountType != config.AccountTypeForeign {
		t.Errorf("account types = %q, %q", cfg.Users[0].AccountType, cfg.Users[1].AccountType)
	}
}

func TestValidateUserRules(t *testing.T) {
	tests := map[string]struct {
		users       []config.User
		wantField   string
		wantMessage string
	}{
		"missing uinfin":   {[]config.User{{Name: "TAN"}}, "users[0].uinfin", "uinfin is required."},
		"duplicate uinfin": {[]config.User{{UINFIN: "S1234567D"}, {UINFIN: "s1234567d"}}, "users[1].uinfin", "uinfin must be unique."},
		"duplicate uuid": {
			[]config.User{{UINFIN: "S1234567D", UUID: explicitUUID}, {UINFIN: "F1234567N", UUID: strings.ToUpper(explicitUUID)}},
			"users[1].uuid", "uuid must be unique.",
		},
		"invalid uuid": {[]config.User{{UINFIN: "S1234567D", UUID: "abc"}}, "users[0].uuid", "uuid must be a valid UUID."},
		"foreign account without foreignId": {
			[]config.User{{UINFIN: "Y1234567P", AccountType: config.AccountTypeForeign, ForeignIDCOI: "MY"}},
			"users[0].foreignId", "foreignId is required for foreign accounts.",
		},
		"foreign account without foreignIdCoi": {
			[]config.User{{UINFIN: "Y1234567P", AccountType: config.AccountTypeForeign, ForeignID: "G730Z-H5P96"}},
			"users[0].foreignIdCoi", "foreignIdCoi is required for foreign accounts.",
		},
		"unknown myinfo attribute": {
			[]config.User{{UINFIN: "S1234567D", Myinfo: map[string]any{"sex": nil, "colour": "red"}}}, "users[0].myinfo.colour",
			"myinfo.colour is not a Myinfo v5 key; check its spelling.",
		},
		"unknown nested myinfo key": {
			[]config.User{{UINFIN: "S1234567D", Myinfo: map[string]any{"sex": map[string]any{"cod": "F"}}}}, "users[0].myinfo.sex.cod",
			"myinfo.sex.cod is not a Myinfo v5 key; check its spelling.",
		},
		"derived myinfo attribute": {
			[]config.User{{UINFIN: "S1234567D", Myinfo: map[string]any{"partialuinfin": "*****567D"}}}, "users[0].myinfo.partialuinfin",
			"myinfo.partialuinfin comes from the user's uinfin; set uinfin instead.",
		},
		"unknown account type": {
			[]config.User{{UINFIN: "S1234567D", AccountType: "pr"}}, "users[0].accountType", "accountType must be standard or foreign.",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			issues := config.Validate(&config.Config{Profile: config.ProfileSTG, Users: test.users})

			if len(issues) != 1 || issues[0].Location() != test.wantField || issues[0].Message != test.wantMessage {
				t.Fatalf("issues = %+v, want %s: %s", issues, test.wantField, test.wantMessage)
			}
		})
	}
}

func TestValidateIgnoresForeignIDOnStandardAccount(t *testing.T) {
	users := []config.User{{UINFIN: "S1234567D", AccountType: config.AccountTypeStandard, ForeignID: "G730Z-H5P96"}}

	if issues := config.Validate(&config.Config{Profile: config.ProfileSTG, Users: users}); len(issues) != 0 {
		t.Fatalf("issues = %+v", issues)
	}
}

func TestLoadReportsOnlyUINFINForDuplicateUINFINWithoutUUID(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", "users:\n  - uinfin: S1234567D\n  - uinfin: s1234567d\napps: []\n")

	_, err := config.Load(slog.New(slog.DiscardHandler), path)

	if err == nil || err.Error() != path+" line 3: users[1].uinfin: uinfin must be unique." {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadReportsUserIssueLine(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", "users:\n  - uinfin: S1234567D\n  - name: TAN\napps: []\n")

	_, err := config.Load(slog.New(slog.DiscardHandler), path)

	if err == nil || !strings.Contains(err.Error(), path+" line 3: users[1].uinfin: uinfin is required.") {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadReportsMyinfoKeyLines(t *testing.T) {
	path := writeFile(t, "mockpass.yaml", "users:\n  - uinfin: S1234567D\n    myinfo:\n      sex: {cod: F}\n"+
		"      hdbownership:\n        - noofowners: {value: 2}\n        - adress: {}\n      noa.basic: {}\napps: []\n")

	_, err := config.Load(slog.New(slog.DiscardHandler), path)

	for _, want := range []string{
		path + " line 4: users[0].myinfo.sex.cod: ",
		path + " line 7: users[0].myinfo.hdbownership[1].adress: ",
		path + " line 8: users[0].myinfo.noa.basic: ",
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
}

func TestLoadKeepsMyinfoAttributes(t *testing.T) {
	cfg := loadFile(t, "mockpass.yaml", "users:\n  - uinfin: S1234567D\n    myinfo:\n      sex: {code: F}\n      dob: null\napps: []\n")

	if got := cfg.Users[0].Myinfo; got["sex"].(map[string]any)["code"] != "F" || got["dob"] != nil {
		t.Errorf("myinfo = %v", got)
	}
}
