package fapi

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/keys"
)

func (s *testServer) authorizationCode(t *testing.T, client testClient, change func(url.Values)) string {
	t.Helper()
	return s.authorizationCodeFor(t, client, "S1234567D", change)
}

func (s *testServer) authorizationCodeFor(t *testing.T, client testClient, uinfin string, change func(url.Values)) string {
	t.Helper()
	session := s.startLogin(t, client, change)
	target := redirectTarget(t, s.submitLogin(t, url.Values{"session": {session}, "uinfin": {uinfin}, "amr": {"swk"}}))
	if target.Path == consentPath {
		target = redirectTarget(t, s.submitConsent(t, target.Query().Get("session"), consentApprove))
	}
	return target.Query().Get("code")
}

func (c testClient) tokenForm(t *testing.T, code string) url.Values {
	t.Helper()
	return url.Values{
		"grant_type":            {grantTypeAuthorizationCode},
		"code":                  {code},
		"redirect_uri":          {testRedirectURI},
		"code_verifier":         {testCodeVerifier},
		"client_id":             {c.app.ClientID},
		"client_assertion_type": {clientAssertionType},
		"client_assertion":      {c.assertion(t, map[string]any{"aud": testTokenEndpoint})},
	}
}

func (s *testServer) token(t *testing.T, client testClient, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	return s.post(t, "/fapi/token", form, client.proof(t, http.MethodPost, testTokenEndpoint, nil))
}

func verifiedClaims(t *testing.T, compact string) (map[string]any, jose.Header) {
	t.Helper()
	signed, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := signed.Verify(keys.JWKS().Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims, signed.Signatures[0].Protected
}

func (c testClient) decrypt(t *testing.T, compact string, enc jose.ContentEncryption) (map[string]any, jose.Header) {
	t.Helper()
	encrypted, err := jose.ParseEncryptedCompact(compact, []jose.KeyAlgorithm{jose.ECDH_ES_A256KW}, []jose.ContentEncryption{enc})
	if err != nil {
		t.Fatal(err)
	}
	inner, err := encrypted.Decrypt(c.encryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := verifiedClaims(t, string(inner))
	return claims, encrypted.Header
}

func TestTokenIssuesIDAndAccessTokens(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]
	form := client.tokenForm(t, server.authorizationCode(t, client, nil))

	recorder := server.token(t, client, form)

	body := decodeJSON(t, recorder)
	if recorder.Code != http.StatusOK || recorder.Header().Get("Cache-Control") != "no-store" || body["token_type"] != "DPoP" ||
		body["expires_in"] != float64(1800) || len(body) != 4 {
		t.Fatalf("status = %d, body = %v", recorder.Code, body)
	}
	idClaims, idHeader := client.decrypt(t, body["id_token"].(string), jose.A256CBC_HS512)
	if idHeader.KeyID != "enc-1" || idHeader.ExtraHeaders[jose.HeaderContentType] != "JWT" {
		t.Errorf("JWE header = %+v", idHeader)
	}
	if idClaims["iss"] != testIssuer || idClaims["aud"] != loginClientID || idClaims["sub"] != "0b8a4e0c-2d2b-8c1e-9a3f-1c2d3e4f5a6b" ||
		idClaims["sub_type"] != "user" || idClaims["nonce"] != "nonce-1" || idClaims["acr"] != loa(2) ||
		idClaims["exp"].(float64)-idClaims["iat"].(float64) != 600 || !slices.Equal(toStrings(idClaims["amr"]), []string{"swk"}) {
		t.Errorf("ID token claims = %v", idClaims)
	}
	if attributes := idClaims["sub_attributes"]; !maps.Equal(attributes.(map[string]any), map[string]any{"name": "TAN AH KOW"}) {
		t.Errorf("sub_attributes = %v", attributes)
	}
	accessClaims, accessHeader := verifiedClaims(t, body["access_token"].(string))
	if accessHeader.ExtraHeaders[jose.HeaderType] != "at+jwt" || accessClaims["aud"] != testIssuer+"/userinfo" ||
		accessClaims["client_id"] != loginClientID || accessClaims["scope"] != "openid name" ||
		accessClaims["cnf"].(map[string]any)["jkt"] != client.thumbprint(t) ||
		accessClaims["exp"].(float64)-accessClaims["iat"].(float64) != 1800 ||
		!strings.HasPrefix(accessClaims["jti"].(string), "at-") {
		t.Errorf("access token header = %+v, claims = %v", accessHeader, accessClaims)
	}
}

func toStrings(value any) []string {
	items := value.([]any)
	result := make([]string, 0, len(items))
	for _, item := range items {
		result = append(result, item.(string))
	}
	return result
}

func TestTokenSubjectAttributesFollowScopes(t *testing.T) {
	standard := config.User{UINFIN: "S1234567D", Name: "TAN AH KOW", Email: "tan@example.com", AccountType: config.AccountTypeStandard}
	foreign := config.User{UINFIN: "Y1234567P", AccountType: config.AccountTypeForeign, ForeignID: "G730Z-H5P96", ForeignIDCOI: "MY"}
	cases := map[string]struct {
		user   config.User
		scopes []string
		want   map[string]string
	}{
		"openid only": {standard, []string{"openid"}, nil},
		"user.identity for a citizen": {standard, []string{"openid", "user.identity"}, map[string]string{
			"identity_number": "S1234567D", "identity_coi": "SG", "account_type": "standard",
		}},
		"user.identity for a foreign account": {foreign, []string{"openid", "user.identity"}, map[string]string{
			"identity_number": "G730Z-H5P96", "identity_coi": "MY", "account_type": "foreign",
		}},
		"requested attributes only":   {standard, []string{"openid", "email"}, map[string]string{"email": "tan@example.com"}},
		"unset attribute is left out": {foreign, []string{"openid", "name", "mobileno"}, map[string]string{}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := subjectAttributes(tc.user, tc.scopes)
			if (got == nil) != (tc.want == nil) || !maps.Equal(got, tc.want) {
				t.Errorf("sub_attributes = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTokenOmitsNonceAndExpiresInWhenAbsent(t *testing.T) {
	server := newTestServer(t)
	cfg, _ := server.handler.config.Current()
	cfg.Profile = config.ProfilePRD
	client := server.clients[loginClientID]
	code := server.authorizationCode(t, client, func(form url.Values) { form.Del("nonce") })

	body := decodeJSON(t, server.token(t, client, client.tokenForm(t, code)))

	if _, found := body["expires_in"]; found {
		t.Errorf("expires_in sent on the prd profile: %v", body)
	}
	if claims, _ := client.decrypt(t, body["id_token"].(string), jose.A256CBC_HS512); claims["nonce"] != nil {
		t.Errorf("nonce = %v, want none", claims["nonce"])
	}
}

func TestTokenAcceptsIssuerAsAssertionAudience(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]
	form := client.tokenForm(t, server.authorizationCode(t, client, nil))
	form.Set("client_assertion", client.assertion(t, map[string]any{"aud": testIssuer}))

	if recorder := server.token(t, client, form); recorder.Code != http.StatusOK {
		t.Errorf("status = %d: %s", recorder.Code, recorder.Body)
	}
}

func TestTokenRejects(t *testing.T) {
	set := func(name, value string) func(*testing.T, url.Values, testClient) {
		return func(_ *testing.T, form url.Values, _ testClient) { form.Set(name, value) }
	}
	remove := func(name string) func(*testing.T, url.Values, testClient) {
		return func(_ *testing.T, form url.Values, _ testClient) { form.Del(name) }
	}
	proofWith := func(htu string, overrides map[string]any) func(*testing.T, testClient) string {
		return func(t *testing.T, client testClient) string { return client.proof(t, http.MethodPost, htu, overrides) }
	}
	cases := map[string]struct {
		clientID string
		change   func(*testing.T, url.Values, testClient)
		proof    func(*testing.T, testClient) string
		status   int
		code     string
	}{
		"grant_type missing":       {change: remove("grant_type"), status: 400, code: "unsupported_grant_type"},
		"grant_type refresh_token": {change: set("grant_type", "refresh_token"), status: 400, code: "unsupported_grant_type"},
		"no DPoP header":           {proof: func(*testing.T, testClient) string { return "" }, status: 400, code: "invalid_dpop_proof"},
		"DPoP not a JWT": {
			proof: func(*testing.T, testClient) string { return "not-a-jwt" }, status: 400, code: "invalid_dpop_proof",
		},
		"DPoP htu is the PAR URL": {proof: proofWith(testParEndpoint, nil), status: 401, code: "invalid_dpop_proof"},
		"DPoP iat 200s old": {
			proof:  proofWith(testTokenEndpoint, map[string]any{"iat": time.Now().Add(-200 * time.Second).Unix()}),
			status: 401, code: "invalid_dpop_proof",
		},
		"DPoP key differs from PAR":  {proof: otherKeyProof, status: 400, code: "invalid_dpop_proof"},
		"code_verifier missing":      {change: remove("code_verifier"), status: 400, code: "invalid_request"},
		"code_verifier 42 chars":     {change: set("code_verifier", strings.Repeat("v", 42)), status: 400, code: "invalid_request"},
		"code not 43 chars":          {change: set("code", strings.Repeat("c", 42)), status: 400, code: "invalid_request"},
		"redirect_uri missing":       {change: remove("redirect_uri"), status: 400, code: "invalid_request"},
		"client_id 31 chars":         {change: set("client_id", loginClientID[1:]), status: 400, code: "invalid_request"},
		"client_assertion_type":      {change: set("client_assertion_type", "jwt"), status: 400, code: "invalid_request"},
		"client_assertion not a JWT": {change: set("client_assertion", "not-a-jwt"), status: 400, code: "invalid_request"},
		"PKCE verifier mismatch":     {change: set("code_verifier", strings.Repeat("v", 43)), status: 400, code: "invalid_grant"},
		"unknown code":               {change: set("code", strings.Repeat("c", 43)), status: 400, code: "invalid_grant"},
		"redirect_uri differs":       {change: set("redirect_uri", "http://localhost:3000/other"), status: 400, code: "invalid_grant"},
		"body client_id is another client": {
			change: func(t *testing.T, form url.Values, _ testClient) {
				form.Set("client_id", myinfoClientID)
				form.Set("client_assertion", testClient{app: config.App{ClientID: myinfoClientID}, signingKey: newECKey(t, "sig-1", "sig", "ES256")}.
					assertion(t, map[string]any{"aud": testTokenEndpoint}))
			},
			status: 400, code: "invalid_grant",
		},
		"assertion aud is the PAR endpoint": {
			change: func(t *testing.T, form url.Values, client testClient) {
				form.Set("client_assertion", client.assertion(t, map[string]any{"aud": testParEndpoint}))
			},
			status: 400, code: "invalid_client",
		},
		"assertion of another client": {
			change: func(t *testing.T, form url.Values, client testClient) {
				other := client
				other.app.ClientID = myinfoClientID
				form.Set("client_assertion", other.assertion(t, map[string]any{"aud": testTokenEndpoint}))
			},
			status: 400, code: "invalid_client",
		},
		"no enc key in an inline JWKS": {clientID: noEncClientID, status: 500, code: "invalid_client"},
		"no enc key in a served JWKS":  {clientID: noEncServedID, status: 502, code: "invalid_client"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			client := server.clients[loginClientID]
			if tc.clientID != "" {
				client = server.clients[tc.clientID]
			}
			form := client.tokenForm(t, server.authorizationCode(t, client, nil))
			if tc.change != nil {
				tc.change(t, form, client)
			}
			proof := client.proof(t, http.MethodPost, testTokenEndpoint, nil)
			if tc.proof != nil {
				proof = tc.proof(t, client)
			}

			assertAPIError(t, server.post(t, "/fapi/token", form, proof), tc.status, tc.code)
		})
	}
}

func otherKeyProof(t *testing.T, client testClient) string {
	t.Helper()
	other := client
	other.dpopKey = newECKey(t, "", "", "")
	return other.proof(t, http.MethodPost, testTokenEndpoint, nil)
}

func TestTokenCodeIsSingleUseEvenAfterAFailedCheck(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]
	form := client.tokenForm(t, server.authorizationCode(t, client, nil))
	wrongVerifier := maps.Clone(form)
	wrongVerifier.Set("code_verifier", strings.Repeat("v", 43))
	assertAPIError(t, server.token(t, client, wrongVerifier), http.StatusBadRequest, "invalid_grant")

	assertAPIError(t, server.token(t, client, form), http.StatusBadRequest, "invalid_grant")
}

func TestTokenRejectsExpiredCode(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]
	form := client.tokenForm(t, server.authorizationCode(t, client, nil))
	server.handler.codes.now = func() time.Time { return time.Now().Add(codeLifetime) }

	assertAPIError(t, server.token(t, client, form), http.StatusBadRequest, "invalid_grant")
}

func TestTokenRejectsAssertionJTIUsedAtPAR(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]
	assertion := client.assertion(t, map[string]any{"jti": "shared-jti", "aud": testTokenEndpoint})
	code := server.authorizationCode(t, client, func(form url.Values) { form.Set("client_assertion", assertion) })
	form := client.tokenForm(t, code)
	form.Set("client_assertion", assertion)

	assertAPIError(t, server.token(t, client, form), http.StatusBadRequest, "invalid_client")
}
