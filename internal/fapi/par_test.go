package fapi

import (
	"cmp"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/singpass/mockpass/internal/acr"
	"github.com/singpass/mockpass/internal/config"
)

var requestURIPattern = regexp.MustCompile(`^urn:ietf:params:oauth:request_uri:[A-Za-z0-9_-]{21}$`)

func loa(level int) string {
	return acr.LoA(level).ACR()
}

func pushedFor(t *testing.T, server *testServer, body map[string]any) pushedRequest {
	t.Helper()
	requestURI, _ := body["request_uri"].(string)
	pushed, ok := server.handler.requests.take(requestURI)
	if !ok {
		t.Fatalf("request_uri %q not stored", requestURI)
	}
	return pushed
}

func TestPARStoresTheRequest(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]

	recorder := server.par(t, client, client.parForm(t))

	body := decodeJSON(t, recorder)
	if recorder.Code != http.StatusCreated || body["expires_in"] != float64(60) || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("got %d %v, Cache-Control %q", recorder.Code, body, recorder.Header().Get("Cache-Control"))
	}
	if requestURI, _ := body["request_uri"].(string); !requestURIPattern.MatchString(requestURI) {
		t.Fatalf("request_uri = %q", requestURI)
	}
	pushed := pushedFor(t, server, body)
	if pushed.app.ClientID != loginClientID || pushed.config == nil || pushed.redirectURI != testRedirectURI ||
		pushed.state != "state-1" || pushed.nonce != "nonce-1" || pushed.codeChallenge != testCodeChallenge ||
		pushed.dpopJKT != client.thumbprint(t) || pushed.loa != acr.LoA2 || strings.Join(pushed.scopes, " ") != "openid name" {
		t.Errorf("pushed = %+v", pushed)
	}
}

func TestPARAccepts(t *testing.T) {
	cases := map[string]struct {
		clientID string
		change   func(t *testing.T, form url.Values, client testClient)
		noProof  bool
		wantLoA  acr.LoA
	}{
		"dpop_jkt instead of a DPoP header": {
			change:  func(t *testing.T, form url.Values, client testClient) { form.Set("dpop_jkt", client.thumbprint(t)) },
			noProof: true,
		},
		"DPoP header and a matching dpop_jkt": {
			change: func(t *testing.T, form url.Values, client testClient) { form.Set("dpop_jkt", client.thumbprint(t)) },
		},
		"assertion aud is the PAR endpoint": {
			change: func(t *testing.T, form url.Values, client testClient) {
				form.Set("client_assertion", client.assertion(t, map[string]any{"aud": testParEndpoint}))
			},
		},
		"assertion aud is the token endpoint": {
			change: func(t *testing.T, form url.Values, client testClient) {
				form.Set("client_assertion", client.assertion(t, map[string]any{"aud": testTokenEndpoint}))
			},
		},
		"JWKS from the app's endpoint": {clientID: endpointClientID},
		"acr_values with surrounding spaces": {
			change:  func(_ *testing.T, form url.Values, _ testClient) { form.Set("acr_values", " "+loa(3)+" ") },
			wantLoA: acr.LoA3,
		},
		"acr_values sent twice counts as absent": {
			change: func(_ *testing.T, form url.Values, _ testClient) { form["acr_values"] = []string{loa(4), loa(4)} },
		},
		"state and nonce omitted": {
			change: func(_ *testing.T, form url.Values, _ testClient) { form.Del("state"); form.Del("nonce") },
		},
		"Myinfo app without context type": {clientID: myinfoClientID},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			client := server.clients[cmp.Or(tc.clientID, loginClientID)]
			form := client.parForm(t)
			if tc.change != nil {
				tc.change(t, form, client)
			}
			proof := client.proof(t, http.MethodPost, testParEndpoint, nil)
			if tc.noProof {
				proof = ""
			}

			recorder := server.post(t, "/fapi/par", form, proof)

			if recorder.Code != http.StatusCreated {
				t.Fatalf("status = %d: %s", recorder.Code, recorder.Body)
			}
			if pushed := pushedFor(t, server, decodeJSON(t, recorder)); pushed.loa != cmp.Or(tc.wantLoA, acr.LoA2) {
				t.Errorf("loa = %d", pushed.loa)
			}
		})
	}
}

func TestPARRejects(t *testing.T) {
	set := func(name, value string) func(*testing.T, url.Values, testClient) {
		return func(_ *testing.T, form url.Values, _ testClient) { form.Set(name, value) }
	}
	remove := func(name string) func(*testing.T, url.Values, testClient) {
		return func(_ *testing.T, form url.Values, _ testClient) { form.Del(name) }
	}
	withAssertion := func(overrides map[string]any) func(*testing.T, url.Values, testClient) {
		return func(t *testing.T, form url.Values, client testClient) {
			form.Set("client_assertion", client.assertion(t, overrides))
		}
	}
	cases := map[string]struct {
		clientID string
		change   func(*testing.T, url.Values, testClient)
		proof    func(*testing.T, testClient) string
		status   int
		code     string
	}{
		"response_type missing":         {change: remove("response_type"), status: 400, code: "bad_request"},
		"response_type token":           {change: set("response_type", "token"), status: 400, code: "bad_request"},
		"code_challenge_method missing": {change: remove("code_challenge_method"), status: 400, code: "bad_request"},
		"code_challenge_method plain":   {change: set("code_challenge_method", "plain"), status: 400, code: "bad_request"},
		"code_challenge missing":        {change: remove("code_challenge"), status: 400, code: "bad_request"},
		"code_challenge 42 chars":       {change: set("code_challenge", strings.Repeat("a", 42)), status: 400, code: "bad_request"},
		"redirect_uri missing":          {change: remove("redirect_uri"), status: 400, code: "bad_request"},
		"state empty":                   {change: set("state", ""), status: 400, code: "bad_request"},
		"state 256 chars":               {change: set("state", strings.Repeat("s", 256)), status: 400, code: "bad_request"},
		"state with #":                  {change: set("state", "a#b"), status: 400, code: "bad_request"},
		"nonce empty":                   {change: set("nonce", ""), status: 400, code: "bad_request"},
		"nonce 256 chars":               {change: set("nonce", strings.Repeat("n", 256)), status: 400, code: "bad_request"},
		"client_assertion_type missing": {change: remove("client_assertion_type"), status: 400, code: "bad_request"},
		"client_assertion_type wrong":   {change: set("client_assertion_type", "jwt"), status: 400, code: "bad_request"},
		"client_assertion missing":      {change: remove("client_assertion"), status: 400, code: "bad_request"},
		"client_id 31 chars":            {change: set("client_id", loginClientID[1:]), status: 400, code: "bad_request"},
		"acr_values empty":              {change: set("acr_values", ""), status: 400, code: "bad_request"},
		"acr_values double space":       {change: set("acr_values", loa(2)+"  "+loa(3)), status: 400, code: "bad_request"},
		"acr_values 4 items":            {change: set("acr_values", strings.Repeat(loa(2)+" ", 3)+loa(3)), status: 400, code: "bad_request"},
		"acr_values loa:4":              {change: set("acr_values", loa(4)), status: 400, code: "bad_request"},
		"context message 101 chars": {
			change: set("authentication_context_message", strings.Repeat("m", 101)), status: 400, code: "bad_request",
		},
		"context message with <":            {change: set("authentication_context_message", "a<b"), status: 400, code: "bad_request"},
		"context message with a newline":    {change: set("authentication_context_message", "a\nb"), status: 400, code: "bad_request"},
		"context type empty":                {change: set("authentication_context_type", ""), status: 400, code: "bad_request"},
		"dpop_jkt not a thumbprint":         {change: set("dpop_jkt", "short"), status: 400, code: "bad_request"},
		"scope missing":                     {change: remove("scope"), status: 400, code: "invalid_scope"},
		"scope without openid":              {change: set("scope", "name"), status: 400, code: "invalid_scope"},
		"unknown scope":                     {change: set("scope", "openid unknown"), status: 400, code: "invalid_scope"},
		"Login app asks for a Myinfo scope": {change: set("scope", "openid uinfin"), status: 400, code: "invalid_scope"},
		"Myinfo scope not registered": {
			clientID: myinfoClientID, change: set("scope", "openid mobileno"), status: 400, code: "invalid_scope",
		},
		"unknown client_id":            {change: set("client_id", strings.Repeat("x", 32)), status: 401, code: "invalid_client"},
		"disabled app":                 {clientID: disabledClientID, status: 401, code: "invalid_client"},
		"redirect_uri not registered":  {change: set("redirect_uri", "http://localhost:3000/other"), status: 400, code: "invalid_request"},
		"redirect_uri with trailing /": {change: set("redirect_uri", testRedirectURI+"/"), status: 400, code: "invalid_request"},
		"acr_values below allowedAcr":  {change: set("acr_values", loa(1)), status: 400, code: "invalid_request"},
		"context type missing":         {change: remove("authentication_context_type"), status: 400, code: "invalid_request"},
		"context type not registered": {
			change: set("authentication_context_type", "BANK_CASA_OPENING"), status: 400, code: "invalid_request",
		},
		"Myinfo app sends a context type": {
			clientID: myinfoClientID, change: set("authentication_context_type", testContextType), status: 400, code: "invalid_request",
		},
		"Myinfo app sends a context message": {
			clientID: myinfoClientID, change: set("authentication_context_message", "hi"), status: 400, code: "invalid_request",
		},
		"no DPoP header and no dpop_jkt": {
			proof:  func(*testing.T, testClient) string { return "" },
			status: 400, code: "invalid_request",
		},
		"DPoP typ JWT": {
			proof: func(t *testing.T, client testClient) string {
				return signJWT(t, client.dpopKey, jose.ES256, (&jose.SignerOptions{EmbedJWK: true}).WithType("JWT"),
					map[string]any{"htm": "POST", "htu": testParEndpoint, "iat": time.Now().Unix(), "jti": "j"})
			},
			status: 401, code: "invalid_dpop_proof",
		},
		"DPoP iat 160s old": {
			proof: func(t *testing.T, client testClient) string {
				return client.proof(t, http.MethodPost, testParEndpoint, map[string]any{"iat": time.Now().Add(-160 * time.Second).Unix()})
			},
			status: 401, code: "invalid_dpop_proof",
		},
		"DPoP htm GET": {
			proof: func(t *testing.T, client testClient) string {
				return client.proof(t, http.MethodGet, testParEndpoint, nil)
			},
			status: 401, code: "invalid_dpop_proof",
		},
		"DPoP htu token endpoint": {
			proof: func(t *testing.T, client testClient) string {
				return client.proof(t, http.MethodPost, testTokenEndpoint, nil)
			},
			status: 401, code: "invalid_dpop_proof",
		},
		"DPoP htm PUT": {
			proof: func(t *testing.T, client testClient) string {
				return client.proof(t, http.MethodPut, testParEndpoint, nil)
			},
			status: 400, code: "invalid_dpop_proof",
		},
		"DPoP key differs from dpop_jkt": {
			change: set("dpop_jkt", strings.Repeat("a", 43)),
			status: 400, code: "invalid_dpop_proof",
		},
		"assertion with wrong aud": {
			change: withAssertion(map[string]any{"aud": "https://elsewhere.example"}), status: 400, code: "invalid_client",
		},
		"assertion iss is another client": {change: withAssertion(map[string]any{"iss": myinfoClientID}), status: 400, code: "invalid_client"},
		"assertion iat 160s old": {
			change: withAssertion(map[string]any{"iat": time.Now().Add(-160 * time.Second).Unix()}), status: 400, code: "invalid_client",
		},
		"assertion malformed":              {change: set("client_assertion", "not.a.jwt"), status: 400, code: "invalid_client"},
		"body client_id is another client": {change: set("client_id", myinfoClientID), status: 400, code: "invalid_client"},
		"JWKS without a sig key":           {clientID: noSigClientID, status: 400, code: "invalid_client"},
		"JWKS endpoint fails":              {clientID: brokenClientID, status: 502, code: "upstream_dependency_error"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			client := server.clients[cmp.Or(tc.clientID, loginClientID)]
			form := client.parForm(t)
			if tc.change != nil {
				tc.change(t, form, client)
			}
			proof := client.proof(t, http.MethodPost, testParEndpoint, nil)
			if tc.proof != nil {
				proof = tc.proof(t, client)
			}

			assertAPIError(t, server.post(t, "/fapi/par", form, proof), tc.status, tc.code)
		})
	}
}

func TestPARRejectsReusedAssertionJTI(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]
	form := client.parForm(t)
	if recorder := server.par(t, client, form); recorder.Code != http.StatusCreated {
		t.Fatalf("first PAR status = %d: %s", recorder.Code, recorder.Body)
	}

	assertAPIError(t, server.par(t, client, form), http.StatusBadRequest, "invalid_client")
}

func TestPARRejectsUnusableInlineJWKS(t *testing.T) {
	server := newTestServer(t)
	cfg, _ := server.handler.config.Current()
	cfg.Apps[0].JWKS = config.JWKS{Object: map[string]any{"keys": []any{map[string]any{"kty": "oct", "k": "AAAA"}}}}
	client := server.clients[loginClientID]

	assertAPIError(t, server.par(t, client, client.parForm(t)), http.StatusInternalServerError, "server_error")
}

func TestPARFailsWhenConfigIsInvalid(t *testing.T) {
	server := newTestServer(t)
	server.handler.config.Fail(errors.New("mockpass.yaml line 3: broken"))
	client := server.clients[loginClientID]

	assertAPIError(t, server.par(t, client, client.parForm(t)), http.StatusInternalServerError, "server_error")
}

func TestPARRejectsUnparseableBody(t *testing.T) {
	server := newTestServer(t)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/fapi/par", strings.NewReader("state=%zz"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()

	server.mux.ServeHTTP(recorder, request)

	assertAPIError(t, recorder, http.StatusBadRequest, "bad_request")
}

func TestPARErrorEchoesState(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]
	form := client.parForm(t)
	form.Set("redirect_uri", "http://localhost:3000/other")
	form.Set("state", "echo-me")

	if body := decodeJSON(t, server.par(t, client, form)); body["state"] != "echo-me" {
		t.Errorf("state = %v, want echo-me", body["state"])
	}
}

func TestRequestURIExpiresAfter60Seconds(t *testing.T) {
	requests := newStore[int](requestURILifetime)
	start := time.Now()
	requests.now = func() time.Time { return start }
	requests.put("kept", 1)
	requests.put("expired", 2)

	requests.now = func() time.Time { return start.Add(requestURILifetime - time.Second) }
	if _, ok := requests.take("kept"); !ok {
		t.Error("take before expiry: not found")
	}
	if _, ok := requests.take("kept"); ok {
		t.Error("second take: found, want single use")
	}
	requests.now = func() time.Time { return start.Add(requestURILifetime) }
	if _, ok := requests.take("expired"); ok {
		t.Error("take at expiry: found")
	}
}
