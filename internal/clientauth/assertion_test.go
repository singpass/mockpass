package clientauth

import (
	"context"
	"crypto/elliptic"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	testClientID      = "abcdefghijklmnopqrstuvwxyz012345"
	testIssuer        = "http://localhost:5156/fapi"
	testParEndpoint   = testIssuer + "/par"
	testTokenEndpoint = testIssuer + "/token"
)

var testNow = time.Unix(1_800_000_000, 0)

func sign(t *testing.T, key jose.JSONWebKey, alg jose.SignatureAlgorithm, claims any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func validAssertionClaims() map[string]any {
	return map[string]any{
		"iss": testClientID,
		"sub": testClientID,
		"aud": testParEndpoint,
		"iat": testNow.Add(-10 * time.Second).Unix(),
		"exp": testNow.Add(time.Minute).Unix(),
		"jti": "jti-1",
	}
}

func newAssertionVerifier() *AssertionVerifier {
	verifier := NewAssertionVerifier(NewKeyFetcher(http.DefaultClient))
	verifier.now = func() time.Time { return testNow }
	return verifier
}

func assertionRequest(t *testing.T, assertion string, keys jose.JSONWebKeySet) AssertionRequest {
	t.Helper()
	return AssertionRequest{
		ClientID:  testClientID,
		Assertion: assertion,
		Keys:      KeySource{Object: keySetJSON(t, keys)},
		Audiences: []string{testIssuer, testTokenEndpoint, testParEndpoint},
	}
}

func TestAssertionAcceptsEachES(t *testing.T) {
	cases := map[jose.SignatureAlgorithm]elliptic.Curve{
		jose.ES256: elliptic.P256(),
		jose.ES384: elliptic.P384(),
		jose.ES512: elliptic.P521(),
	}
	for alg, curve := range cases {
		t.Run(string(alg), func(t *testing.T) {
			key := newCurveKey(t, "sig-1", curve)
			assertion := sign(t, key, alg, validAssertionClaims())

			if _, err := newAssertionVerifier().Verify(context.Background(), assertionRequest(t, assertion, publicSet(key))); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
}

func TestAssertionTriesEverySigningKeyWithoutKID(t *testing.T) {
	other, key := newSigningKey(t, "other"), newSigningKey(t, "")
	assertion := sign(t, key, jose.ES256, validAssertionClaims())

	keys, err := newAssertionVerifier().Verify(context.Background(), assertionRequest(t, assertion, publicSet(other, key)))
	if err != nil || len(keys.Keys) != 2 {
		t.Errorf("Verify = %d keys, %v; want the 2 fetched keys", len(keys.Keys), err)
	}
}

func TestAssertionRejectsBadToken(t *testing.T) {
	key := newSigningKey(t, "sig-1")
	encryptionKey := key.Public()
	encryptionKey.Use, encryptionKey.Algorithm = keyUseEncryption, string(jose.ECDH_ES_A256KW)
	noUseEncryptionKey := key.Public()
	noUseEncryptionKey.Use, noUseEncryptionKey.Algorithm = "", string(jose.ECDH_ES_A256KW)
	noAlgKey, noUseKey := key.Public(), key.Public()
	noAlgKey.Algorithm, noUseKey.Use = "", ""
	hmacSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hmacAssertion, err := jwt.Signed(hmacSigner).Claims(validAssertionClaims()).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		assertion string
		keys      jose.JSONWebKeySet
	}{
		"not a JWT":        {assertion: "not-a-jwt", keys: publicSet(key)},
		"HS256":            {assertion: hmacAssertion, keys: publicSet(key)},
		"unknown kid":      {assertion: sign(t, key, jose.ES256, validAssertionClaims()), keys: publicSet(newSigningKey(t, "sig-2"))},
		"wrong key":        {assertion: sign(t, newSigningKey(t, "sig-1"), jose.ES256, validAssertionClaims()), keys: publicSet(key)},
		"encryption key":   {assertion: sign(t, key, jose.ES256, validAssertionClaims()), keys: publicSet(encryptionKey)},
		"encryption alg":   {assertion: sign(t, key, jose.ES256, validAssertionClaims()), keys: publicSet(noUseEncryptionKey)},
		"key without alg":  {assertion: sign(t, key, jose.ES256, validAssertionClaims()), keys: publicSet(noAlgKey)},
		"key without use":  {assertion: sign(t, key, jose.ES256, validAssertionClaims()), keys: publicSet(noUseKey)},
		"malformed claims": {assertion: sign(t, key, jose.ES256, map[string]any{"aud": 1}), keys: publicSet(key)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := newAssertionVerifier().Verify(context.Background(), assertionRequest(t, tc.assertion, tc.keys))

			if !errors.Is(err, ErrInvalidAssertion) || errors.Is(err, ErrKeysUnavailable) {
				t.Errorf("err = %v, want only %v", err, ErrInvalidAssertion)
			}
		})
	}
}

func TestAssertionRejectsBadClaims(t *testing.T) {
	cases := map[string]func(claims map[string]any){
		"iss not client_id": func(claims map[string]any) { claims["iss"] = "someone-else" },
		"sub not client_id": func(claims map[string]any) { claims["sub"] = "someone-else" },
		"aud not allowed":   func(claims map[string]any) { claims["aud"] = "http://localhost:5156/fapi/userinfo" },
		"exp 30s past":      func(claims map[string]any) { claims["exp"] = testNow.Add(-30 * time.Second).Unix() },
		"exp 31s past":      func(claims map[string]any) { claims["exp"] = testNow.Add(-31 * time.Second).Unix() },
		"nbf 31s ahead":     func(claims map[string]any) { claims["nbf"] = testNow.Add(31 * time.Second).Unix() },
		"iat missing":       func(claims map[string]any) { delete(claims, "iat") },
		"iat 150s old":      func(claims map[string]any) { claims["iat"] = testNow.Add(-150 * time.Second).Unix() },
		"jti missing":       func(claims map[string]any) { delete(claims, "jti") },
	}
	key := newSigningKey(t, "sig-1")
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			claims := validAssertionClaims()
			mutate(claims)
			assertion := sign(t, key, jose.ES256, claims)

			_, err := newAssertionVerifier().Verify(context.Background(), assertionRequest(t, assertion, publicSet(key)))

			if !errors.Is(err, ErrInvalidAssertion) {
				t.Errorf("err = %v, want %v", err, ErrInvalidAssertion)
			}
		})
	}
}

func TestAssertionRejectsMissingExpectations(t *testing.T) {
	key := newSigningKey(t, "sig-1")
	cases := map[string]func(request *AssertionRequest){
		"no client_id": func(request *AssertionRequest) { request.ClientID = "" },
		"no audiences": func(request *AssertionRequest) { request.Audiences = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			request := assertionRequest(t, sign(t, key, jose.ES256, validAssertionClaims()), publicSet(key))
			mutate(&request)

			_, err := newAssertionVerifier().Verify(context.Background(), request)

			if !errors.Is(err, ErrInvalidAssertion) {
				t.Errorf("err = %v, want %v", err, ErrInvalidAssertion)
			}
		})
	}
}

func TestAssertionAcceptsWithinClockTolerance(t *testing.T) {
	cases := map[string]func(claims map[string]any){
		"exp 29s past":   func(claims map[string]any) { claims["exp"] = testNow.Add(-29 * time.Second).Unix() },
		"nbf 30s ahead":  func(claims map[string]any) { claims["nbf"] = testNow.Add(30 * time.Second).Unix() },
		"iat 149s old":   func(claims map[string]any) { claims["iat"] = testNow.Add(-149 * time.Second).Unix() },
		"iat in future":  func(claims map[string]any) { claims["iat"] = testNow.Add(time.Hour).Unix() },
		"no exp nor nbf": func(claims map[string]any) { delete(claims, "exp") },
		"fractional exp": func(claims map[string]any) { claims["exp"] = float64(testNow.Unix()) - 29.5 },
		"fractional iat": func(claims map[string]any) { claims["iat"] = float64(testNow.Unix()) - 149.5 },
	}
	key := newSigningKey(t, "sig-1")
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			claims := validAssertionClaims()
			mutate(claims)

			_, err := newAssertionVerifier().Verify(context.Background(), assertionRequest(t, sign(t, key, jose.ES256, claims), publicSet(key)))

			if err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
}

func TestAssertionFloorsNowToWholeSeconds(t *testing.T) {
	key := newSigningKey(t, "sig-1")
	verifier := newAssertionVerifier()
	verifier.now = func() time.Time { return testNow.Add(900 * time.Millisecond) }
	claims := validAssertionClaims()
	claims["exp"] = float64(testNow.Unix()) - 29.5

	if _, err := verifier.Verify(context.Background(), assertionRequest(t, sign(t, key, jose.ES256, claims), publicSet(key))); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

func TestAssertionJTIIsRememberedForFixedWindowAfterFirstUse(t *testing.T) {
	cases := map[string]map[string]any{
		"future iat": {"iat": testNow.Add(time.Hour).Unix()},
		"iat zero":   {"iat": 0},
	}
	key := newSigningKey(t, "sig-1")
	for name, overrides := range cases {
		t.Run(name, func(t *testing.T) {
			verifier := newAssertionVerifier()
			claims := validAssertionClaims()
			delete(claims, "exp")
			maps.Copy(claims, overrides)
			request := assertionRequest(t, sign(t, key, jose.ES256, claims), publicSet(key))
			if _, err := verifier.Verify(context.Background(), request); err != nil {
				t.Fatalf("first Verify: %v", err)
			}

			verifier.now = func() time.Time { return testNow.Add(assertionLifetime - time.Second) }
			if _, err := verifier.Verify(context.Background(), request); !errors.Is(err, ErrInvalidAssertion) {
				t.Errorf("replay inside window: err = %v, want %v", err, ErrInvalidAssertion)
			}
			verifier.now = func() time.Time { return testNow.Add(assertionLifetime) }
			if _, err := verifier.Verify(context.Background(), request); err != nil {
				t.Errorf("replay after window: %v", err)
			}
		})
	}
}

func TestAssertionJTIStaysUsedWhileAssertionIsValid(t *testing.T) {
	key := newSigningKey(t, "sig-1")
	verifier := newAssertionVerifier()
	claims := validAssertionClaims()
	claims["iat"] = testNow.Unix()
	delete(claims, "exp")
	request := assertionRequest(t, sign(t, key, jose.ES256, claims), publicSet(key))
	if _, err := verifier.Verify(context.Background(), request); err != nil {
		t.Fatalf("first Verify: %v", err)
	}

	verifier.now = func() time.Time { return testNow.Add(149 * time.Second) }
	_, err := verifier.Verify(context.Background(), request)

	if !errors.Is(err, ErrInvalidAssertion) || !strings.Contains(err.Error(), "already used") {
		t.Errorf("replayed err = %v, want jti reuse", err)
	}
}

func TestAssertionJTIIsSingleUsePerClient(t *testing.T) {
	key := newSigningKey(t, "sig-1")
	verifier := newAssertionVerifier()
	request := assertionRequest(t, sign(t, key, jose.ES256, validAssertionClaims()), publicSet(key))
	if _, err := verifier.Verify(context.Background(), request); err != nil {
		t.Fatalf("first Verify: %v", err)
	}

	if _, err := verifier.Verify(context.Background(), request); !errors.Is(err, ErrInvalidAssertion) {
		t.Errorf("replayed err = %v, want %v", err, ErrInvalidAssertion)
	}

	otherClientID := "zyxwvutsrqponmlkjihgfedcba543210"
	claims := validAssertionClaims()
	claims["iss"], claims["sub"] = otherClientID, otherClientID
	otherRequest := assertionRequest(t, sign(t, key, jose.ES256, claims), publicSet(key))
	otherRequest.ClientID = otherClientID
	if _, err := verifier.Verify(context.Background(), otherRequest); err != nil {
		t.Errorf("same jti from another client: %v", err)
	}
}

func TestAssertionJTIIsReusableAfterReplayWindow(t *testing.T) {
	key := newSigningKey(t, "sig-1")
	verifier := newAssertionVerifier()
	claims := validAssertionClaims()
	delete(claims, "exp")
	request := assertionRequest(t, sign(t, key, jose.ES256, claims), publicSet(key))
	if _, err := verifier.Verify(context.Background(), request); err != nil {
		t.Fatalf("first Verify: %v", err)
	}

	verifier.now = func() time.Time { return testNow.Add(assertionLifetime) }
	claims["iat"] = verifier.now().Unix()
	request.Assertion = sign(t, key, jose.ES256, claims)

	if _, err := verifier.Verify(context.Background(), request); err != nil {
		t.Errorf("Verify after window: %v", err)
	}
}

func TestAssertionPassesThroughUnavailableKeys(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	verifier := NewAssertionVerifier(NewKeyFetcher(server.Client()))
	request := assertionRequest(t, sign(t, newSigningKey(t, "sig-1"), jose.ES256, validAssertionClaims()), jose.JSONWebKeySet{})
	request.Keys = KeySource{Endpoint: server.URL}

	_, err := verifier.Verify(context.Background(), request)

	if !errors.Is(err, ErrKeysUnavailable) || errors.Is(err, ErrInvalidAssertion) {
		t.Errorf("err = %v, want only %v", err, ErrKeysUnavailable)
	}
}
