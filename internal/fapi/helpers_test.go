package fapi

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/discovery"
	"github.com/singpass/mockpass/internal/scenario"
)

const (
	testIssuer        = "http://localhost:5156/fapi"
	testParEndpoint   = testIssuer + "/par"
	testTokenEndpoint = testIssuer + "/token"
	testRedirectURI   = "http://localhost:3000/callback"
	testContextType   = "APP_AUTHENTICATION_DEFAULT"
	testCodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

const (
	loginClientID    = "test-login-app-00000000000000001"
	myinfoClientID   = "test-myinfo-app-0000000000000001"
	testPurpose      = "Testing the consent page"
	disabledClientID = "test-disabled-app-00000000000001"
	endpointClientID = "test-endpoint-app-00000000000001"
	brokenClientID   = "test-broken-jwks-app-00000000001"
	noSigClientID    = "test-no-sig-app-0000000000000001"
	noEncClientID    = "test-no-enc-app-0000000000000001"
	noEncServedID    = "test-no-enc-served-app-000000001"
	noConsentID      = "test-no-consent-app-000000000001"
	testCodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

type testClient struct {
	app           config.App
	signingKey    jose.JSONWebKey
	encryptionKey jose.JSONWebKey
	dpopKey       jose.JSONWebKey
}

type testServer struct {
	handler *Handler
	mux     *http.ServeMux
	clients map[string]testClient
}

func newECKey(t *testing.T, kid string, use string, alg string) jose.JSONWebKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: private, KeyID: kid, Use: use, Algorithm: alg}
}

func jwksObject(t *testing.T, keys ...jose.JSONWebKey) map[string]any {
	t.Helper()
	set := jose.JSONWebKeySet{}
	for _, key := range keys {
		set.Keys = append(set.Keys, key.Public())
	}
	raw, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	return object
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	signingKey := newECKey(t, "sig-1", "sig", string(jose.ES256))
	encryptionKey := newECKey(t, "enc-1", "enc", string(jose.ECDH_ES_A256KW))
	inline := config.JWKS{Object: jwksObject(t, signingKey, encryptionKey)}
	served := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jwksObject(t, signingKey, encryptionKey))
	}))
	t.Cleanup(served.Close)
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(broken.Close)
	signingOnly := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jwksObject(t, signingKey))
	}))
	t.Cleanup(signingOnly.Close)
	disabled := false
	login := config.App{
		ClientID:                   loginClientID,
		AppType:                    config.AppTypeLogin,
		RedirectURLs:               []string{testRedirectURI},
		JWKS:                       inline,
		Scopes:                     []string{"openid", "user.identity", "name", "email", "mobileno", "uinfin"},
		AuthenticationContextTypes: []string{testContextType},
		AssuranceLevel:             2,
		AllowedACR:                 []int{2, 3},
		AuthenticationMethods:      []config.AuthMethod{config.AuthMethodQRPasskey, config.AuthMethodUsernamePassword},
	}
	withChanges := func(clientID string, change func(*config.App)) config.App {
		app := login
		app.ClientID = clientID
		change(&app)
		return app
	}
	myinfo := withChanges(myinfoClientID, func(app *config.App) {
		app.AppType, app.Scopes, app.AuthenticationContextTypes = config.AppTypeMyinfo, []string{"openid", "uinfin", "name"}, nil
		app.Purpose = testPurpose
	})
	noConsent, hidden := myinfo, false
	noConsent.ClientID, noConsent.ShowConsent = noConsentID, &hidden
	apps := []config.App{
		login,
		myinfo,
		noConsent,
		withChanges(disabledClientID, func(app *config.App) { app.Enabled = &disabled }),
		withChanges(endpointClientID, func(app *config.App) { app.JWKS = config.JWKS{Endpoint: served.URL} }),
		withChanges(brokenClientID, func(app *config.App) { app.JWKS = config.JWKS{Endpoint: broken.URL} }),
		withChanges(noSigClientID, func(app *config.App) { app.JWKS = config.JWKS{Object: jwksObject(t, encryptionKey)} }),
		withChanges(noEncClientID, func(app *config.App) { app.JWKS = config.JWKS{Object: jwksObject(t, signingKey)} }),
		withChanges(noEncServedID, func(app *config.App) { app.JWKS = config.JWKS{Endpoint: signingOnly.URL} }),
	}
	issuer, err := discovery.ParseIssuer(testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	users := []config.User{
		{
			UINFIN: "S1234567D", UUID: "0b8a4e0c-2d2b-8c1e-9a3f-1c2d3e4f5a6b", Name: "TAN AH KOW", AccountType: config.AccountTypeStandard,
			Myinfo: map[string]any{"sex": nil},
		},
		{UINFIN: "Y1234567P", UUID: "1c9b5f1d-3e3c-8d2f-8b4a-2d3e4f5a6b7c", AccountType: config.AccountTypeForeign},
	}
	handler := New(Options{
		Config: config.NewStore(&config.Config{Users: users, Apps: apps}), Issuer: issuer, HTTPClient: served.Client(),
		Scenarios: scenario.New(nil),
	})
	mux := http.NewServeMux()
	handler.Register(mux)
	clients := map[string]testClient{}
	for _, app := range apps {
		clients[app.ClientID] = testClient{app: app, signingKey: signingKey, encryptionKey: encryptionKey, dpopKey: newECKey(t, "", "", "")}
	}
	return &testServer{handler: handler, mux: mux, clients: clients}
}

func signJWT(t *testing.T, key jose.JSONWebKey, alg jose.SignatureAlgorithm, options *jose.SignerOptions, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, options)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(withoutNil(claims)).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func withoutNil(claims map[string]any) map[string]any {
	kept := maps.Clone(claims)
	maps.DeleteFunc(kept, func(_ string, value any) bool { return value == nil })
	return kept
}

func (c testClient) assertion(t *testing.T, overrides map[string]any) string {
	t.Helper()
	claims := map[string]any{
		"iss": c.app.ClientID,
		"sub": c.app.ClientID,
		"aud": testIssuer,
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Minute).Unix(),
		"jti": rand.Text(),
	}
	maps.Copy(claims, overrides)
	options := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", c.signingKey.KeyID)
	return signJWT(t, c.signingKey, jose.ES256, options, claims)
}

func (c testClient) proof(t *testing.T, htm, htu string, overrides map[string]any) string {
	t.Helper()
	claims := map[string]any{"htm": htm, "htu": htu, "iat": time.Now().Unix(), "jti": rand.Text()}
	maps.Copy(claims, overrides)
	return signJWT(t, c.dpopKey, jose.ES256, (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"), claims)
}

func (c testClient) thumbprint(t *testing.T) string {
	t.Helper()
	public := c.dpopKey.Public()
	digest, err := public.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(digest)
}

func (c testClient) parForm(t *testing.T) url.Values {
	t.Helper()
	form := url.Values{
		"response_type":         {"code"},
		"scope":                 {"openid name"},
		"redirect_uri":          {testRedirectURI},
		"state":                 {"state-1"},
		"nonce":                 {"nonce-1"},
		"code_challenge":        {testCodeChallenge},
		"code_challenge_method": {"S256"},
		"client_id":             {c.app.ClientID},
		"client_assertion_type": {clientAssertionType},
		"client_assertion":      {c.assertion(t, nil)},
	}
	if c.app.AppType == config.AppTypeLogin {
		form.Set("authentication_context_type", testContextType)
	}
	return form
}

func (s *testServer) post(t *testing.T, target string, form url.Values, dpop string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if dpop != "" {
		request.Header.Set("DPoP", dpop)
	}
	recorder := httptest.NewRecorder()
	s.mux.ServeHTTP(recorder, request)
	return recorder
}

func (s *testServer) par(t *testing.T, client testClient, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	return s.post(t, "/fapi/par", form, client.proof(t, http.MethodPost, testParEndpoint, nil))
}

func decodeJSON(t *testing.T, recorder *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", recorder.Body, err)
	}
	return body
}

func assertAPIError(t *testing.T, recorder *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	body := decodeJSON(t, recorder)
	if recorder.Code != status || body["error"] != code {
		t.Fatalf("got %d %v, want %d %s: %s", recorder.Code, body["error"], status, code, body["error_description"])
	}
}
