package fapi

import (
	"crypto/sha256"
	"encoding/base64"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/scenario"
)

var challengePattern = regexp.MustCompile(`^DPoP error="([^"]+)", error_description="[^"]*", algs="ES256 ES384 ES512"$`)

func accessTokenHashOf(accessToken string) string {
	digest := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (s *testServer) accessToken(t *testing.T, client testClient) (accessToken, idToken string) {
	t.Helper()
	body := decodeJSON(t, s.token(t, client, client.tokenForm(t, s.authorizationCode(t, client, nil))))
	return body["access_token"].(string), body["id_token"].(string)
}

func (c testClient) userinfoProof(t *testing.T, accessToken string, overrides map[string]any) string {
	t.Helper()
	claims := map[string]any{"ath": accessTokenHashOf(accessToken)}
	maps.Copy(claims, overrides)
	return c.proof(t, http.MethodGet, testIssuer+"/userinfo", claims)
}

func (s *testServer) userinfo(t *testing.T, authorization, proof string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fapi/userinfo", http.NoBody)
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	if proof != "" {
		request.Header.Set("DPoP", proof)
	}
	recorder := httptest.NewRecorder()
	s.mux.ServeHTTP(recorder, request)
	return recorder
}

func assertUserinfoError(t *testing.T, recorder *httptest.ResponseRecorder, code string) {
	t.Helper()
	assertAPIError(t, recorder, http.StatusUnauthorized, code)
	match := challengePattern.FindStringSubmatch(recorder.Header().Get("WWW-Authenticate"))
	if match == nil || match[1] != code {
		t.Errorf("WWW-Authenticate = %q", recorder.Header().Get("WWW-Authenticate"))
	}
}

func TestUserinfoReturnsTheSubjectEncrypted(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]
	accessToken, idToken := server.accessToken(t, client)

	recorder := server.userinfo(t, dpopScheme+accessToken, client.userinfoProof(t, accessToken, nil))

	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "application/jwt" ||
		recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d, headers = %v: %s", recorder.Code, recorder.Header(), recorder.Body)
	}
	claims, header := client.decrypt(t, recorder.Body.String(), jose.A256GCM)
	idClaims, _ := client.decrypt(t, idToken, jose.A256CBC_HS512)
	if keys := slices.Sorted(maps.Keys(claims)); !slices.Equal(keys, []string{"aud", "iat", "iss", "sub"}) ||
		claims["sub"] != idClaims["sub"] || claims["aud"] != loginClientID || claims["iss"] != testIssuer {
		t.Errorf("claims = %v", claims)
	}
	if header.ExtraHeaders[jose.HeaderContentType] != "JWT" {
		t.Errorf("JWE header = %+v", header)
	}
}

func TestUserinfoRejectsBadProofs(t *testing.T) {
	cases := map[string]func(t *testing.T, client testClient, accessToken string) (authorization, proof string){
		"no Authorization": func(t *testing.T, client testClient, accessToken string) (string, string) {
			return "", client.userinfoProof(t, accessToken, nil)
		},
		"Bearer scheme": func(t *testing.T, client testClient, accessToken string) (string, string) {
			return "Bearer " + accessToken, client.userinfoProof(t, accessToken, nil)
		},
		"no DPoP header": func(_ *testing.T, _ testClient, accessToken string) (string, string) {
			return dpopScheme + accessToken, ""
		},
		"ath missing": func(t *testing.T, client testClient, accessToken string) (string, string) {
			return dpopScheme + accessToken, client.userinfoProof(t, accessToken, map[string]any{"ath": nil})
		},
		"ath wrong": func(t *testing.T, client testClient, accessToken string) (string, string) {
			return dpopScheme + accessToken, client.userinfoProof(t, accessToken, map[string]any{"ath": accessTokenHashOf("other")})
		},
		"htm POST": func(t *testing.T, client testClient, accessToken string) (string, string) {
			return dpopScheme + accessToken, client.userinfoProof(t, accessToken, map[string]any{"htm": http.MethodPost})
		},
		"htm PUT": func(t *testing.T, client testClient, accessToken string) (string, string) {
			return dpopScheme + accessToken, client.userinfoProof(t, accessToken, map[string]any{"htm": http.MethodPut})
		},
		"htu token endpoint": func(t *testing.T, client testClient, accessToken string) (string, string) {
			return dpopScheme + accessToken, client.userinfoProof(t, accessToken, map[string]any{"htu": testTokenEndpoint})
		},
		"key differs from cnf.jkt": func(t *testing.T, client testClient, accessToken string) (string, string) {
			client.dpopKey = newECKey(t, "", "", "")
			return dpopScheme + accessToken, client.userinfoProof(t, accessToken, nil)
		},
	}
	for name, request := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			client := server.clients[loginClientID]
			accessToken, _ := server.accessToken(t, client)
			authorization, proof := request(t, client, accessToken)

			assertUserinfoError(t, server.userinfo(t, authorization, proof), invalidDPoPCode)
		})
	}
}

func TestUserinfoRejectsAReplayedProof(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[loginClientID]
	accessToken, _ := server.accessToken(t, client)
	proof := client.userinfoProof(t, accessToken, nil)
	if recorder := server.userinfo(t, dpopScheme+accessToken, proof); recorder.Code != http.StatusOK {
		t.Fatalf("first status = %d: %s", recorder.Code, recorder.Body)
	}

	assertUserinfoError(t, server.userinfo(t, dpopScheme+accessToken, proof), invalidDPoPCode)
}

func TestUserinfoRejectsBadAccessTokens(t *testing.T) {
	now := time.Now()
	valid := func(client testClient) accessTokenClaims {
		return accessTokenClaims{
			Issuer: testIssuer, Subject: "sub", Audience: testIssuer + "/userinfo", ClientID: client.app.ClientID,
			IssuedAt: now.Unix(), Expiry: now.Add(time.Minute).Unix(),
		}
	}
	cases := map[string]func(t *testing.T, client testClient, accessToken string) string{
		"signature tampered": func(_ *testing.T, _ testClient, accessToken string) string {
			return accessToken[:len(accessToken)-4] + strings.Repeat("A", 4)
		},
		"expired": func(t *testing.T, client testClient, _ string) string {
			claims := valid(client)
			claims.Expiry = now.Add(-time.Second).Unix()
			return mustSignAccessToken(t, claims, client, accessTokenType)
		},
		"typ JWT": func(t *testing.T, client testClient, _ string) string {
			return mustSignAccessToken(t, valid(client), client, "JWT")
		},
		"aud is not userinfo": func(t *testing.T, client testClient, _ string) string {
			claims := valid(client)
			claims.Audience = testTokenEndpoint
			return mustSignAccessToken(t, claims, client, accessTokenType)
		},
		"client not in config": func(t *testing.T, client testClient, _ string) string {
			claims := valid(client)
			claims.ClientID = strings.Repeat("x", 32)
			return mustSignAccessToken(t, claims, client, accessTokenType)
		},
		"not a JWT": func(*testing.T, testClient, string) string { return "not-a-jwt" },
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			client := server.clients[loginClientID]
			issued, _ := server.accessToken(t, client)
			accessToken := build(t, client, issued)

			assertUserinfoError(t, server.userinfo(t, dpopScheme+accessToken, client.userinfoProof(t, accessToken, nil)), "invalid_token")
		})
	}
}

func mustSignAccessToken(t *testing.T, claims accessTokenClaims, client testClient, tokenType string) string {
	t.Helper()
	claims.Confirmation = confirmation{JKT: client.thumbprint(t)}
	token, err := signToken(claims, tokenType)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestUserinfoMapsClientKeyFailures(t *testing.T) {
	cases := map[string]struct {
		clientID string
		status   int
		code     string
	}{
		"JWKS endpoint fails":          {brokenClientID, http.StatusBadGateway, "upstream_dependency_error"},
		"no enc key in an inline JWKS": {noEncClientID, http.StatusInternalServerError, "invalid_client"},
		"no enc key in a served JWKS":  {noEncServedID, http.StatusBadGateway, "invalid_client"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			client := server.clients[tc.clientID]
			accessToken := mustSignAccessToken(t, accessTokenClaims{
				Issuer: testIssuer, Subject: "sub", Audience: testIssuer + "/userinfo", ClientID: tc.clientID,
				IssuedAt: time.Now().Unix(), Expiry: time.Now().Add(time.Minute).Unix(),
			}, client, accessTokenType)

			recorder := server.userinfo(t, dpopScheme+accessToken, client.userinfoProof(t, accessToken, nil))

			assertAPIError(t, recorder, tc.status, tc.code)
			if recorder.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("WWW-Authenticate on a %d: %q", tc.status, recorder.Header().Get("WWW-Authenticate"))
			}
		})
	}
}

func TestChallengeValueStaysQuotable(t *testing.T) {
	if got := challengeValue("htu is \"x\"\n\\"); got != "htu is 'x'?'" {
		t.Errorf("challengeValue = %q", got)
	}
}

func (s *testServer) userinfoAs(t *testing.T, client testClient, uinfin, scope string) *httptest.ResponseRecorder {
	t.Helper()
	code := s.authorizationCodeFor(t, client, uinfin, func(form url.Values) { form.Set("scope", scope) })
	accessToken, _ := decodeJSON(t, s.token(t, client, client.tokenForm(t, code)))["access_token"].(string)
	return s.userinfo(t, dpopScheme+accessToken, client.userinfoProof(t, accessToken, nil))
}

func TestMyinfoUserinfoReturnsPersonInfoForTheDataScopes(t *testing.T) {
	server := newTestServer(t)
	client := server.clients[myinfoClientID]

	recorder := server.userinfoAs(t, client, "S1234567D", "openid uinfin name")

	claims, _ := client.decrypt(t, recorder.Body.String(), jose.A256GCM)
	person, _ := claims["person_info"].(map[string]any)
	uinfin, _ := person["uinfin"].(map[string]any)
	name, _ := person["name"].(map[string]any)
	if keys := slices.Sorted(maps.Keys(person)); !slices.Equal(keys, []string{"name", "uinfin"}) ||
		uinfin["value"] != "S1234567D" || name["value"] != "TAN AH KOW" {
		t.Errorf("person_info = %v", person)
	}
}

func TestMyinfoUserinfoReturnsANullAttributeAsUnavailable(t *testing.T) {
	server := newTestServer(t)
	cfg, _ := server.handler.config.Current()
	cfg.Apps[1].Scopes = append(cfg.Apps[1].Scopes, "sex")
	client := server.clients[myinfoClientID]

	recorder := server.userinfoAs(t, client, "S1234567D", "openid sex")

	claims, _ := client.decrypt(t, recorder.Body.String(), jose.A256GCM)
	sex, _ := claims["person_info"].(map[string]any)["sex"].(map[string]any)
	if sex["unavailable"] != true || sex["code"] != nil {
		t.Errorf("sex = %v", sex)
	}
}

func TestUserinfoWithoutDataScopesHasNoPersonInfo(t *testing.T) {
	cases := map[string]struct{ clientID, scope string }{
		"Myinfo app with openid only": {myinfoClientID, "openid"},
		"Login app with name":         {loginClientID, "openid name"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			client := server.clients[tc.clientID]

			recorder := server.userinfoAs(t, client, "S1234567D", tc.scope)

			if claims, _ := client.decrypt(t, recorder.Body.String(), jose.A256GCM); recorder.Code != http.StatusOK || claims["person_info"] != nil {
				t.Errorf("status = %d, claims = %v", recorder.Code, claims)
			}
		})
	}
}

func TestMyinfoUserinfoRejectsUsersWithoutMyinfoData(t *testing.T) {
	cases := map[string]struct {
		uinfin string
		change func(*config.Config)
	}{
		"foreign account":          {uinfin: "Y1234567P"},
		"user removed from config": {uinfin: "S1234567D", change: func(cfg *config.Config) { cfg.Users = cfg.Users[1:] }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newTestServer(t)
			client := server.clients[myinfoClientID]
			code := server.authorizationCodeFor(t, client, tc.uinfin, nil)
			accessToken, _ := decodeJSON(t, server.token(t, client, client.tokenForm(t, code)))["access_token"].(string)
			if tc.change != nil {
				cfg, _ := server.handler.config.Current()
				tc.change(cfg)
			}

			recorder := server.userinfo(t, dpopScheme+accessToken, client.userinfoProof(t, accessToken, nil))

			assertAPIError(t, recorder, http.StatusBadRequest, "invalid_request")
		})
	}
}

func TestMyinfoUnavailableFailsOnlyMyinfoUserinfo(t *testing.T) {
	server := newTestServer(t)
	server.handler.scenarios.Set(scenario.MyinfoUnavailable, true)

	assertAPIError(t, server.userinfoAs(t, server.clients[myinfoClientID], "S1234567D", "openid uinfin name"),
		http.StatusBadGateway, "upstream_dependency_error")
	assertAPIError(t, server.userinfoAs(t, server.clients[myinfoClientID], "Y1234567P", "openid uinfin"),
		http.StatusBadRequest, "invalid_request")
	if recorder := server.userinfoAs(t, server.clients[myinfoClientID], "S1234567D", "openid"); recorder.Code != http.StatusOK {
		t.Errorf("openid only: status = %d, body = %s", recorder.Code, recorder.Body)
	}
	if recorder := server.userinfoAs(t, server.clients[loginClientID], "S1234567D", "openid name"); recorder.Code != http.StatusOK {
		t.Errorf("Login app: status = %d, body = %s", recorder.Code, recorder.Body)
	}

	server.handler.scenarios.Set(scenario.MyinfoUnavailable, false)

	if recorder := server.userinfoAs(t, server.clients[myinfoClientID], "S1234567D", "openid uinfin"); recorder.Code != http.StatusOK {
		t.Errorf("after switching off: status = %d, body = %s", recorder.Code, recorder.Body)
	}
}
