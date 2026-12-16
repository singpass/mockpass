package fapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/singpass/mockpass/internal/config"
)

func (s *testServer) armNextLogin(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_mock/next-login", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	s.mux.ServeHTTP(recorder, request)
	return recorder
}

func (s *testServer) authorizeAfterPAR(t *testing.T, client testClient, change func(url.Values)) *url.URL {
	t.Helper()
	form := client.parForm(t)
	if change != nil {
		change(form)
	}
	requestURI, _ := decodeJSON(t, s.par(t, client, form))["request_uri"].(string)
	return redirectTarget(t, s.get(t, authorizeURL(client.app.ClientID, requestURI)))
}

func (s *testServer) grantedFor(t *testing.T, target *url.URL) authorization {
	t.Helper()
	granted, found := s.handler.codes.take(target.Query().Get("code"))
	if !found {
		t.Fatalf("redirect %s has no issued code", target)
	}
	return granted
}

func TestNextLoginSkipsTheLoginPage(t *testing.T) {
	server := newTestServer(t)
	if recorder := server.armNextLogin(t, `{"uinfin": "Y1234567P", "amr": ["swk", "face"]}`); recorder.Code != http.StatusNoContent {
		t.Fatalf("arm status = %d: %s", recorder.Code, recorder.Body)
	}

	target := server.authorizeAfterPAR(t, server.clients[loginClientID], func(form url.Values) { form.Set("acr_values", loa(3)) })

	granted := server.grantedFor(t, target)
	if granted.user.UINFIN != "Y1234567P" || strings.Join(granted.method.AMR, " ") != "swk face" || target.Query().Get("state") != "state-1" {
		t.Errorf("granted = %+v, redirect = %s", granted, target)
	}
}

func TestNextLoginIsUsedOnce(t *testing.T) {
	server := newTestServer(t)
	server.armNextLogin(t, `{"uinfin": "S1234567D", "amr": ["swk"]}`)
	server.grantedFor(t, server.authorizeAfterPAR(t, server.clients[loginClientID], nil))

	if target := server.authorizeAfterPAR(t, server.clients[loginClientID], nil); target.Path != loginPath {
		t.Errorf("second flow redirect = %s, want the login page", target)
	}
}

func TestNextLoginReplacesAnEarlierOne(t *testing.T) {
	server := newTestServer(t)
	server.armNextLogin(t, `{"uinfin": "S1234567D", "amr": ["swk"]}`)
	server.armNextLogin(t, `{"uinfin": " Y1234567P ", "amr": ["swk-passkey"]}`)

	granted := server.grantedFor(t, server.authorizeAfterPAR(t, server.clients[loginClientID], nil))

	if granted.user.UINFIN != "Y1234567P" || strings.Join(granted.method.AMR, " ") != "swk-passkey" {
		t.Errorf("granted = %+v", granted)
	}
}

func TestNextLoginThatCannotLogInStopsAtTheLoginPage(t *testing.T) {
	cases := map[string]struct {
		body   string
		reason string
	}{
		"method below the level": {`{"uinfin": "S1234567D", "amr": ["swk"]}`, "is not a login method this app allows"},
		"unknown user":           {`{"uinfin": "S0000000A", "amr": ["swk face"]}`, "is not in the users list"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			server.armNextLogin(t, tc.body)

			target := server.authorizeAfterPAR(t, server.clients[loginClientID], func(form url.Values) { form.Set("acr_values", loa(3)) })

			if target.Path != loginPath {
				t.Fatalf("redirect = %s, want the login page", target)
			}
			if body := server.get(t, target.String()).Body.String(); !strings.Contains(body, tc.reason) {
				t.Errorf("login page misses %q: %s", tc.reason, body)
			}
			if _, armed := server.handler.nextLogin.take(); armed {
				t.Error("next-login still armed after a failed login")
			}
		})
	}
}

func TestNextLoginRejectsAnInvalidBody(t *testing.T) {
	tooLarge := `{"uinfin": "S1234567D", "amr": ["swk"], "padding": "` + strings.Repeat("p", maxNextLoginBytes) + `"}`
	for _, body := range []string{`not json`, `{"uinfin": "S1234567D"}`, `{"amr": ["swk"]}`, tooLarge} {
		t.Run(body, func(t *testing.T) {
			assertAPIError(t, newTestServer(t).armNextLogin(t, body), http.StatusBadRequest, "bad_request")
		})
	}
}

func TestNextLoginNeedsAJSONContentType(t *testing.T) {
	server := newTestServer(t)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/_mock/next-login",
		strings.NewReader(`{"uinfin": "S1234567D", "amr": ["swk"]}`))
	request.Header.Set("Content-Type", "text/plain")
	recorder := httptest.NewRecorder()

	server.mux.ServeHTTP(recorder, request)

	assertAPIError(t, recorder, http.StatusBadRequest, "bad_request")
	if _, armed := server.handler.nextLogin.take(); armed {
		t.Error("next-login armed from a text/plain body")
	}
}

func TestAutoLoginPicksTheDefaultMethod(t *testing.T) {
	cases := map[string]struct {
		acrValues string
		methods   []string
		want      string
	}{
		"QR at level 2":                   {want: "swk"},
		"QR and face at level 3":          {acrValues: loa(3), want: "swk face"},
		"first allowed method without QR": {methods: []string{"username-password"}, want: "pwd otp-sms"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			server.handler.autoLogin = "s1234567d"
			client := server.clients[loginClientID]
			if tc.methods != nil {
				cfg, _ := server.handler.config.Current()
				cfg.Apps[0].AuthenticationMethods = nil
				for _, method := range tc.methods {
					cfg.Apps[0].AuthenticationMethods = append(cfg.Apps[0].AuthenticationMethods, config.AuthMethod(method))
				}
			}

			target := server.authorizeAfterPAR(t, client, func(form url.Values) {
				if tc.acrValues != "" {
					form.Set("acr_values", tc.acrValues)
				}
			})

			if granted := server.grantedFor(t, target); granted.user.UINFIN != "S1234567D" || strings.Join(granted.method.AMR, " ") != tc.want {
				t.Errorf("granted = %+v, want %s", granted, tc.want)
			}
		})
	}
}

func TestNextLoginTakesPriorityOverAutoLogin(t *testing.T) {
	server := newTestServer(t)
	server.handler.autoLogin = "S1234567D"
	server.armNextLogin(t, `{"uinfin": "Y1234567P", "amr": ["swk"]}`)

	if granted := server.grantedFor(t, server.authorizeAfterPAR(t, server.clients[loginClientID], nil)); granted.user.UINFIN != "Y1234567P" {
		t.Errorf("granted user = %s, want the next-login user", granted.user.UINFIN)
	}
}

func TestAutoLoginThatCannotLogInStopsAtTheLoginPage(t *testing.T) {
	cases := map[string]struct {
		uinfin    string
		noMethods bool
		reason    string
	}{
		"unknown user":       {uinfin: "S0000000A", reason: "MOCK_AUTO_LOGIN user S0000000A"},
		"no allowed methods": {uinfin: "S1234567D", noMethods: true, reason: "MOCK_AUTO_LOGIN found no login method"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			server.handler.autoLogin = tc.uinfin
			if tc.noMethods {
				cfg, _ := server.handler.config.Current()
				cfg.Apps[0].AuthenticationMethods = nil
			}

			target := server.authorizeAfterPAR(t, server.clients[loginClientID], nil)

			if body := server.get(t, target.String()).Body.String(); target.Path != loginPath || !strings.Contains(body, tc.reason) {
				t.Errorf("redirect = %s, body = %s", target, body)
			}
		})
	}
}
