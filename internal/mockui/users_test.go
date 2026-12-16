package mockui_test

import (
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/config"
)

func TestUsersListShowsUsers(t *testing.T) {
	handler, _ := newUI(t, strings.Replace(appsYAML, "  - uinfin: S1234567D\n", "  - uinfin: S1234567D\n    name: TAN AH KOW\n", 1))
	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/users?saved", nil), http.StatusOK)
	for _, want := range []string{`href="/_mock/users/0"`, "S1234567D", "TAN AH KOW", "Standard", "Saved.", "Add user"} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q:\n%s", want, body)
		}
	}
}

func TestUserFormShowsFields(t *testing.T) {
	handler, _ := newUI(t, appsYAML)
	body := expectBody(t, request(t, handler, http.MethodGet, "/_mock/users/0", nil), http.StatusOK)
	for _, want := range []string{"Edit user", `name="uinfin" value="S1234567D"`, `<option value="standard" selected>Standard</option>`} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q:\n%s", want, body)
		}
	}
}

func TestEditUserKeepsOtherLines(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	form := userValues(t, path)
	form.Set("name", "LIM AH SENG")

	if recorder := request(t, handler, http.MethodPost, "/_mock/users/0", form); recorder.Code != http.StatusSeeOther ||
		recorder.Header().Get("Location") != "/_mock/users?saved" {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
	}
	want := strings.Replace(appsYAML, "  - uinfin: S1234567D\n", "  - uinfin: S1234567D\n    name: LIM AH SENG\n", 1)
	if got := readFile(t, path); got != want {
		t.Errorf("file:\n%s\nwant:\n%s", got, want)
	}
}

func TestEditUserKeepsMyinfo(t *testing.T) {
	handler, path := newUI(t, strings.Replace(appsYAML, "  - uinfin: S1234567D\n", "  - uinfin: S1234567D\n    myinfo:\n      sex: null\n", 1))
	form := userValues(t, path)
	form.Set("name", "LIM AH SENG")

	if recorder := request(t, handler, http.MethodPost, "/_mock/users/0", form); recorder.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
	}
	if got := readFile(t, path); !strings.Contains(got, "    myinfo:\n      sex: null\n") {
		t.Errorf("file lost myinfo:\n%s", got)
	}
}

func TestAddForeignUser(t *testing.T) {
	handler, path := newUI(t, appsYAML)
	form := userValues(t, path)
	form.Set("uinfin", "F1234567N")
	form.Set("accountType", "foreign")
	form.Set("foreignId", "P1234567")
	form.Set("foreignIdCoi", "MY")

	if recorder := request(t, handler, http.MethodPost, "/_mock/users/new", form); recorder.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
	}
	cfg, _, err := config.ReadForEdit(path)
	if err != nil || len(cfg.Users) != 2 {
		t.Fatalf("config = %+v, %v", cfg, err)
	}
	want := config.User{UINFIN: "F1234567N", AccountType: config.AccountTypeForeign, ForeignID: "P1234567", ForeignIDCOI: "MY"}
	if !reflect.DeepEqual(cfg.Users[1], want) {
		t.Errorf("added user = %+v", cfg.Users[1])
	}
}

func TestSaveUserShowsValidationMessages(t *testing.T) {
	tests := map[string]struct {
		change func(url.Values)
		want   string
	}{
		"duplicate NRIC": {
			change: func(form url.Values) { form.Set("uinfin", "s1234567d") },
			want:   "NRIC/FIN: uinfin must be unique.",
		},
		"foreign without ID": {
			change: func(form url.Values) { form.Set("uinfin", "F1234567N"); form.Set("accountType", "foreign") },
			want:   "Foreign ID: foreignId is required for foreign accounts.",
		},
		"invalid UUID": {
			change: func(form url.Values) { form.Set("uinfin", "F1234567N"); form.Set("uuid", "not-a-uuid") },
			want:   "UUID: uuid must be a valid UUID.",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			handler, path := newUI(t, appsYAML)
			form := userValues(t, path)
			test.change(form)
			body := expectBody(t, request(t, handler, http.MethodPost, "/_mock/users/new", form), http.StatusUnprocessableEntity)
			if !strings.Contains(body, test.want) {
				t.Errorf("body missing %q:\n%s", test.want, body)
			}
			if got := readFile(t, path); got != appsYAML {
				t.Errorf("file changed:\n%s", got)
			}
		})
	}
}

func TestSaveUserShowsDuplicateOnEditedUser(t *testing.T) {
	handler, path := newUI(t, strings.Replace(appsYAML, "  - uinfin: S1234567D\n", "  - uinfin: S1234567D\n  - uinfin: S7654321A\n", 1))
	form := userValues(t, path)
	form.Set("uinfin", "S7654321A")
	body := expectBody(t, request(t, handler, http.MethodPost, "/_mock/users/0", form), http.StatusUnprocessableEntity)
	if !strings.Contains(body, "NRIC/FIN: uinfin must be unique.") || strings.Contains(body, "Elsewhere") {
		t.Errorf("body:\n%s", body)
	}
}

func userValues(t *testing.T, path string) url.Values {
	t.Helper()
	return url.Values{"version": {fileVersion(t, path)}, "uinfin": {"S1234567D"}, "accountType": {"standard"}}
}
