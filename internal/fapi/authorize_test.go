package fapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func (s *testServer) get(t *testing.T, target string) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	s.mux.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody))
	return recorder
}

func (s *testServer) pushedRequestURI(t *testing.T, client testClient) string {
	t.Helper()
	recorder := s.par(t, client, client.parForm(t))
	if recorder.Code != http.StatusCreated {
		t.Fatalf("PAR status = %d: %s", recorder.Code, recorder.Body)
	}
	requestURI, _ := decodeJSON(t, recorder)["request_uri"].(string)
	return requestURI
}

func authorizeURL(clientID, requestURI string) string {
	return authorizePath + "?" + url.Values{"client_id": {clientID}, "request_uri": {requestURI}}.Encode()
}

func redirectTarget(t *testing.T, recorder *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", recorder.Code, recorder.Body)
	}
	target, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func assertErrorPage(t *testing.T, recorder *httptest.ResponseRecorder, failure authorizeError) {
	t.Helper()
	target := redirectTarget(t, recorder)
	query := target.Query()
	if target.Path != errorPagePath || query.Get("error") != failure.error || query.Get("error_code") != failure.errorCode ||
		query.Get("request_id") == "" || query.Has("state") || query.Has("iss") {
		t.Errorf("redirect = %s, want error page with %+v", target, failure)
	}
}

func TestAuthorizeStartsALoginSession(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]
	requestURI := server.pushedRequestURI(t, client)

	target := redirectTarget(t, server.get(t, authorizeURL(loginClientID, requestURI)))

	if target.Path != loginPath {
		t.Fatalf("redirect = %s, want %s", target, loginPath)
	}
	session, found := server.handler.logins.take(target.Query().Get("session"))
	if !found || session.request.app.ClientID != loginClientID {
		t.Errorf("session = %+v, %v", session, found)
	}
}

func TestAuthorizeRejects(t *testing.T) {
	unknown := requestURIPrefix + strings.Repeat("a", requestURIIDLength)
	cases := map[string]struct {
		query url.Values
		want  authorizeError
	}{
		"client_id missing":        {url.Values{"request_uri": {unknown}}, errInvalidParams},
		"request_uri wrong length": {url.Values{"client_id": {loginClientID}, "request_uri": {requestURIPrefix + "short"}}, errInvalidParams},
		"unknown request_uri":      {url.Values{"client_id": {loginClientID}, "request_uri": {unknown}}, errInvalidRequestURI},
		"request_uri without urn:…": {
			url.Values{"client_id": {loginClientID}, "request_uri": {strings.Repeat("a", requestURILength)}}, errInvalidRequestURI,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)

			assertErrorPage(t, server.get(t, authorizePath+"?"+tc.query.Encode()), tc.want)
		})
	}
}

func TestAuthorizeUsesRequestURIOnce(t *testing.T) {
	server := newTestServer(t)
	target := authorizeURL(loginClientID, server.pushedRequestURI(t, server.clients[loginClientID]))
	redirectTarget(t, server.get(t, target))

	assertErrorPage(t, server.get(t, target), errInvalidRequestURI)
}

func TestAuthorizeRejectsExpiredRequestURI(t *testing.T) {
	server := newTestServer(t)
	target := authorizeURL(loginClientID, server.pushedRequestURI(t, server.clients[loginClientID]))
	server.handler.requests.now = func() time.Time { return time.Now().Add(requestURILifetime) }

	assertErrorPage(t, server.get(t, target), errInvalidRequestURI)
}

func TestAuthorizeConsumesRequestURIOnClientMismatch(t *testing.T) {
	server := newTestServer(t)
	requestURI := server.pushedRequestURI(t, server.clients[loginClientID])

	assertErrorPage(t, server.get(t, authorizeURL(myinfoClientID, requestURI)), errInvalidParams)
	assertErrorPage(t, server.get(t, authorizeURL(loginClientID, requestURI)), errInvalidRequestURI)
}

func TestErrorPageShowsTheError(t *testing.T) {
	server := newTestServer(t)

	recorder := server.get(t, errorPagePath+"?error=invalid_request_uri&error_code=PX-E0013&request_id=req-1")

	body := recorder.Body.String()
	if recorder.Code != http.StatusOK || !strings.Contains(body, "PX-E0013") || !strings.Contains(body, "invalid_request_uri") ||
		!strings.Contains(body, "req-1") {
		t.Errorf("status = %d, body = %s", recorder.Code, body)
	}
}
