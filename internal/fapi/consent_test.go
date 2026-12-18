package fapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func (s *testServer) loginToConsent(t *testing.T, change func(url.Values)) string {
	t.Helper()
	session := s.startLogin(t, s.clients[myinfoClientID], change)
	target := redirectTarget(t, s.submitLogin(t, url.Values{"session": {session}, "uinfin": {"S1234567D"}, "amr": {"swk"}}))
	if target.Path != consentPath {
		t.Fatalf("login redirect = %s, want the consent page", target)
	}
	return target.Query().Get("session")
}

func (s *testServer) submitConsent(t *testing.T, session, action string) *httptest.ResponseRecorder {
	t.Helper()
	return s.post(t, consentPath, url.Values{"session": {session}, "action": {action}}, "")
}

func TestConsentPageListsTheDataScopesAndPurpose(t *testing.T) {
	server := newTestServer(t)
	session := server.loginToConsent(t, func(form url.Values) { form.Set("scope", "openid uinfin name") })

	recorder := server.get(t, consentPath+"?session="+session)

	body := recorder.Body.String()
	if recorder.Code != http.StatusOK || !strings.Contains(body, testPurpose) || !strings.Contains(body, "<code>uinfin</code>") ||
		!strings.Contains(body, "<code>name</code>") || strings.Contains(body, "<code>openid</code>") ||
		!strings.Contains(body, `name="session" value="`+session+`"`) {
		t.Errorf("status = %d, body = %s", recorder.Code, body)
	}
}

func TestConsentApproveRedirectsWithACode(t *testing.T) {
	server := newTestServer(t)
	session := server.loginToConsent(t, nil)

	target := redirectTarget(t, server.submitConsent(t, session, "approve"))

	granted := server.grantedFor(t, target)
	if granted.user.UINFIN != "S1234567D" || target.Query().Get("state") != "state-1" || target.Query().Get("iss") != testIssuer {
		t.Errorf("granted = %+v, redirect = %s", granted, target)
	}
}

func TestConsentCancelRedirectsWithAccessDenied(t *testing.T) {
	server := newTestServer(t)
	session := server.loginToConsent(t, nil)

	target := redirectTarget(t, server.submitConsent(t, session, "cancel"))

	query := target.Query()
	if target.Scheme+"://"+target.Host+target.Path != testRedirectURI || query.Get("error") != "access_denied" ||
		query.Get("error_description") != "Resource owner did not authorise the request" || query.Get("state") != "state-1" ||
		query.Get("iss") != testIssuer || query.Has("code") || query.Has("error_code") || query.Has("request_id") {
		t.Errorf("redirect = %s", target)
	}
}

func TestConsentSessionIsUsedOnce(t *testing.T) {
	server := newTestServer(t)
	session := server.loginToConsent(t, nil)
	redirectTarget(t, server.submitConsent(t, session, "approve"))

	assertErrorPage(t, server.submitConsent(t, session, "approve"), errInvalidRequestURI)
	assertErrorPage(t, server.get(t, consentPath+"?session="+session), errInvalidRequestURI)
}

func TestConsentWithAnUnknownActionKeepsTheSession(t *testing.T) {
	server := newTestServer(t)
	session := server.loginToConsent(t, nil)

	assertErrorPage(t, server.submitConsent(t, session, "maybe"), errInvalidParams)
	server.grantedFor(t, redirectTarget(t, server.submitConsent(t, session, "approve")))
}

func TestMyinfoLoginWithoutDataScopesSkipsConsent(t *testing.T) {
	server := newTestServer(t)
	session := server.startLogin(t, server.clients[myinfoClientID], func(form url.Values) { form.Set("scope", "openid") })

	target := redirectTarget(t, server.submitLogin(t, url.Values{"session": {session}, "uinfin": {"S1234567D"}, "amr": {"swk"}}))

	server.grantedFor(t, target)
}

func TestMyinfoAppWithConsentHiddenSkipsConsent(t *testing.T) {
	server := newTestServer(t)
	session := server.startLogin(t, server.clients[noConsentID], func(form url.Values) { form.Set("scope", "openid uinfin name") })

	target := redirectTarget(t, server.submitLogin(t, url.Values{"session": {session}, "uinfin": {"S1234567D"}, "amr": {"swk"}}))

	server.grantedFor(t, target)
}

func TestAutoLoginSkipsConsent(t *testing.T) {
	server := newTestServer(t)
	server.handler.autoLogin = "S1234567D"

	target := server.authorizeAfterPAR(t, server.clients[myinfoClientID], nil)

	server.grantedFor(t, target)
}

func TestNextLoginSkipsConsent(t *testing.T) {
	server := newTestServer(t)
	server.armNextLogin(t, `{"uinfin": "S1234567D", "amr": ["swk"]}`)

	target := server.authorizeAfterPAR(t, server.clients[myinfoClientID], nil)

	server.grantedFor(t, target)
}
