package fapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	amrRadioPattern     = regexp.MustCompile(`<input type="radio" name="amr" value="([^"]+)"( checked)?>`)
	codePattern         = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	selectedUserPattern = regexp.MustCompile(`<option value="([^"]+)" selected>`)
)

func (s *testServer) startLogin(t *testing.T, client testClient, change func(url.Values)) string {
	t.Helper()
	form := client.parForm(t)
	if change != nil {
		change(form)
	}
	recorder := s.par(t, client, form)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("PAR status = %d: %s", recorder.Code, recorder.Body)
	}
	requestURI, _ := decodeJSON(t, recorder)["request_uri"].(string)
	return redirectTarget(t, s.get(t, authorizeURL(client.app.ClientID, requestURI))).Query().Get("session")
}

func (s *testServer) submitLogin(t *testing.T, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	return s.post(t, loginPath, form, "")
}

func offeredAMRs(t *testing.T, body string) (offered []string, checked []string) {
	t.Helper()
	for _, match := range amrRadioPattern.FindAllStringSubmatch(body, -1) {
		offered = append(offered, match[1])
		if match[2] != "" {
			checked = append(checked, match[1])
		}
	}
	return offered, checked
}

func TestLoginPageOffersMethodsForTheEffectiveLoA(t *testing.T) {
	cases := map[string]struct {
		change func(url.Values)
		want   []string
	}{
		"LoA 2 offers LoA 2 methods and their face combos": {
			want: []string{"swk", "swk-passkey", "pwd otp-sms", "swk face", "swk-passkey face", "pwd otp-sms face"},
		},
		"LoA 3 offers only face combos": {
			change: func(form url.Values) { form.Set("acr_values", loa(3)) },
			want:   []string{"swk face", "swk-passkey face", "pwd otp-sms face"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			session := server.startLogin(t, server.clients[loginClientID], tc.change)

			recorder := server.get(t, loginPath+"?session="+session)

			offered, checked := offeredAMRs(t, recorder.Body.String())
			if recorder.Code != http.StatusOK || !slices.Equal(offered, tc.want) || !slices.Equal(checked, tc.want[:1]) {
				t.Errorf("status = %d, offered = %v, checked = %v", recorder.Code, offered, checked)
			}
			if body := recorder.Body.String(); !strings.Contains(body, `value="S1234567D"`) || !strings.Contains(body, "TAN AH KOW") ||
				!strings.Contains(body, `name="session" value="`+session+`"`) {
				t.Errorf("body misses users or session: %s", body)
			}
		})
	}
}

func TestLoginRedirectsToTheAppWithACode(t *testing.T) {
	server := newTestServer(t)
	session := server.startLogin(t, server.clients[loginClientID], nil)

	target := redirectTarget(t, server.submitLogin(t, url.Values{
		"session": {session}, "uinfin": {"s1234567d"}, "amr": {"swk face"}, "action": {"login"},
	}))

	query := target.Query()
	if target.Scheme+"://"+target.Host+target.Path != testRedirectURI || query.Get("state") != "state-1" ||
		query.Get("iss") != testIssuer || !codePattern.MatchString(query.Get("code")) || query.Has("error") {
		t.Fatalf("redirect = %s", target)
	}
	granted, found := server.handler.codes.take(query.Get("code"))
	if !found || granted.user.UINFIN != "S1234567D" || strings.Join(granted.method.AMR, " ") != "swk face" ||
		granted.request.app.ClientID != loginClientID {
		t.Errorf("granted = %+v, %v", granted, found)
	}
	if _, found := server.handler.logins.get(session); found {
		t.Error("login session still usable after login")
	}
}

func TestLoginWithoutStateOmitsState(t *testing.T) {
	server := newTestServer(t)
	session := server.startLogin(t, server.clients[myinfoClientID], func(form url.Values) {
		form.Del("state")
		form.Set("scope", "openid")
	})

	target := redirectTarget(t, server.submitLogin(t, url.Values{"session": {session}, "uinfin": {"Y1234567P"}, "amr": {"swk"}}))

	if query := target.Query(); query.Has("state") || query.Get("code") == "" || query.Get("iss") != testIssuer {
		t.Errorf("redirect = %s", target)
	}
}

func TestLoginStaysOnThePageForInvalidChoices(t *testing.T) {
	cases := map[string]url.Values{
		"method not offered": {"uinfin": {"S1234567D"}, "amr": {"pwd"}},
		"unknown user":       {"uinfin": {"S0000000A"}, "amr": {"swk"}},
	}
	for name, form := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			session := server.startLogin(t, server.clients[loginClientID], nil)
			form.Set("session", session)

			recorder := server.submitLogin(t, form)

			if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `class="problem"`) {
				t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body)
			}
			if kept, found := server.handler.logins.get(session); !found || kept.problem == "" {
				t.Errorf("login session after an invalid choice = %+v, %v; want it kept with the problem", kept, found)
			}
		})
	}
}

func TestLoginSessionIsUsedOnce(t *testing.T) {
	server := newTestServer(t)
	form := url.Values{"session": {server.startLogin(t, server.clients[loginClientID], nil)}, "uinfin": {"S1234567D"}, "amr": {"swk"}}
	redirectTarget(t, server.submitLogin(t, form))

	assertErrorPage(t, server.submitLogin(t, form), errInvalidRequestURI)
}

func TestLoginWithUnknownSessionShowsTheErrorPage(t *testing.T) {
	server := newTestServer(t)

	assertErrorPage(t, server.get(t, loginPath+"?session=unknown"), errInvalidRequestURI)
	assertErrorPage(t, server.submitLogin(t, url.Values{"session": {"unknown"}}), errInvalidRequestURI)
}

func TestLoginPageSaysWhenConfigHasNoUsers(t *testing.T) {
	server := newTestServer(t)
	cfg, _ := server.handler.config.Current()
	cfg.Users = nil
	session := server.startLogin(t, server.clients[loginClientID], nil)

	if body := server.get(t, loginPath+"?session="+session).Body.String(); !strings.Contains(body, "has no users") {
		t.Errorf("body = %s", body)
	}
}

func (s *testServer) getWithLastLogin(t *testing.T, target, cookieValue string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	request.Header.Set("Cookie", lastLoginCookie+"="+cookieValue)
	recorder := httptest.NewRecorder()
	s.mux.ServeHTTP(recorder, request)
	return recorder
}

func selectedUsers(body string) []string {
	matches := selectedUserPattern.FindAllStringSubmatch(body, -1)
	selected := make([]string, 0, len(matches))
	for _, match := range matches {
		selected = append(selected, match[1])
	}
	return selected
}

func lastLoginCookieFrom(recorder *httptest.ResponseRecorder) *http.Cookie {
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == lastLoginCookie {
			return cookie
		}
	}
	return nil
}

func TestLoginPagePreselectsTheLastLogin(t *testing.T) {
	cases := map[string]struct {
		cookie      string
		wantUser    []string
		wantChecked []string
	}{
		"remembered user and method": {
			cookie: "uinfin=y1234567p&amr=pwd+otp-sms", wantUser: []string{"Y1234567P"}, wantChecked: []string{"pwd otp-sms"},
		},
		"nothing remembered":          {wantChecked: []string{"swk"}},
		"remembered user left config": {cookie: "uinfin=S0000000A&amr=swk-passkey", wantChecked: []string{"swk-passkey"}},
		"remembered method not offered at this LoA": {
			cookie: "uinfin=S1234567D&amr=pwd", wantUser: []string{"S1234567D"}, wantChecked: []string{"swk"},
		},
		"unreadable cookie": {cookie: "%zz", wantChecked: []string{"swk"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			session := server.startLogin(t, server.clients[loginClientID], nil)

			body := server.getWithLastLogin(t, loginPath+"?session="+session, tc.cookie).Body.String()

			_, checked := offeredAMRs(t, body)
			if users := selectedUsers(body); !slices.Equal(users, tc.wantUser) || !slices.Equal(checked, tc.wantChecked) {
				t.Errorf("selected users = %v, checked = %v", users, checked)
			}
		})
	}
}

func TestLoginRemembersTheChoice(t *testing.T) {
	server := newTestServer(t)
	session := server.startLogin(t, server.clients[loginClientID], nil)

	recorder := server.submitLogin(t, url.Values{"session": {session}, "uinfin": {"y1234567p"}, "amr": {"pwd otp-sms"}, "action": {"login"}})

	cookie := lastLoginCookieFrom(recorder)
	if cookie == nil || cookie.Value != "amr=pwd+otp-sms&uinfin=Y1234567P" || cookie.Path != loginPath || !cookie.HttpOnly || !cookie.Secure ||
		cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge <= 0 {
		t.Fatalf("cookie = %+v", cookie)
	}
}

func TestLoginWithInvalidChoiceKeepsWhatWasPosted(t *testing.T) {
	server := newTestServer(t)
	session := server.startLogin(t, server.clients[loginClientID], nil)

	recorder := server.submitLogin(t, url.Values{"session": {session}, "uinfin": {"Y1234567P"}, "amr": {"pwd"}})

	_, checked := offeredAMRs(t, recorder.Body.String())
	if cookie := lastLoginCookieFrom(recorder); cookie != nil {
		t.Errorf("invalid login remembered %+v", cookie)
	}
	if users := selectedUsers(recorder.Body.String()); !slices.Equal(users, []string{"Y1234567P"}) || !slices.Equal(checked, []string{"swk"}) {
		t.Errorf("selected users = %v, checked = %v", users, checked)
	}
}

func TestNextLoginIsNotRemembered(t *testing.T) {
	server := newTestServer(t)
	server.armNextLogin(t, `{"uinfin": "Y1234567P", "amr": ["swk"]}`)
	client := server.clients[loginClientID]
	requestURI, _ := decodeJSON(t, server.par(t, client, client.parForm(t)))["request_uri"].(string)

	recorder := server.get(t, authorizeURL(client.app.ClientID, requestURI))

	if recorder.Code != http.StatusSeeOther || lastLoginCookieFrom(recorder) != nil {
		t.Errorf("status = %d, cookie = %+v", recorder.Code, lastLoginCookieFrom(recorder))
	}
}
