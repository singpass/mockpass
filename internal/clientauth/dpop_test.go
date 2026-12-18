package clientauth

import (
	"crypto"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	testAccessToken = "access-token"
	testUserinfoURL = testIssuer + "/userinfo"
)

func dpopOptions() *jose.SignerOptions {
	return (&jose.SignerOptions{EmbedJWK: true}).WithType(dpopType)
}

func signProof(t *testing.T, key jose.JSONWebKey, alg jose.SignatureAlgorithm, claims any, options *jose.SignerOptions) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, options)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func validDPoPClaims() map[string]any {
	return map[string]any{
		"jti": "dpop-jti-1",
		"htm": http.MethodGet,
		"htu": testUserinfoURL,
		"iat": testNow.Unix(),
		"ath": accessTokenHash(testAccessToken),
	}
}

func dpopRequest(proof string) DPoPRequest {
	return DPoPRequest{ClientID: testClientID, Proof: proof, Method: http.MethodGet, URL: testUserinfoURL, AccessToken: testAccessToken}
}

func newDPoPVerifier() *DPoPVerifier {
	verifier := NewDPoPVerifier()
	verifier.now = func() time.Time { return testNow }
	return verifier
}

func thumbprintOf(t *testing.T, key jose.JSONWebKey) string {
	t.Helper()
	public := key.Public()
	thumbprint, err := public.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(thumbprint)
}

func TestDPoPAcceptsEachESAndReturnsJKT(t *testing.T) {
	cases := map[jose.SignatureAlgorithm]elliptic.Curve{
		jose.ES256: elliptic.P256(),
		jose.ES384: elliptic.P384(),
		jose.ES512: elliptic.P521(),
	}
	for alg, curve := range cases {
		t.Run(string(alg), func(t *testing.T) {
			key := newCurveKey(t, "", curve)
			request := dpopRequest(signProof(t, key, alg, validDPoPClaims(), dpopOptions()))
			request.ExpectedJKT = thumbprintOf(t, key)

			jkt, err := newDPoPVerifier().Verify(request)

			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if jkt != request.ExpectedJKT {
				t.Errorf("jkt = %q, want %q", jkt, request.ExpectedJKT)
			}
		})
	}
}

func TestDPoPAcceptsIATAtWindowEdges(t *testing.T) {
	key := newSigningKey(t, "")
	for name, iat := range map[string]time.Time{
		"oldest": testNow.Add(-dpopMaxAge - dpopClockSkew),
		"newest": testNow.Add(dpopClockSkew),
	} {
		t.Run(name, func(t *testing.T) {
			claims := validDPoPClaims()
			claims["iat"] = iat.Unix()

			if _, err := newDPoPVerifier().Verify(dpopRequest(signProof(t, key, jose.ES256, claims, dpopOptions()))); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
}

func TestDPoPSkipsATHWithoutAccessToken(t *testing.T) {
	claims := validDPoPClaims()
	delete(claims, "ath")
	request := dpopRequest(signProof(t, newSigningKey(t, ""), jose.ES256, claims, dpopOptions()))
	request.AccessToken = ""

	if _, err := newDPoPVerifier().Verify(request); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

func TestDPoPRejectsMalformedProof(t *testing.T) {
	key := newSigningKey(t, "")
	privateJWK := (&jose.SignerOptions{}).WithType(dpopType).WithHeader("jwk", key)
	withClaim := func(name string, value any) string {
		claims := validDPoPClaims()
		claims[name] = value
		return signProof(t, key, jose.ES256, claims, dpopOptions())
	}
	cases := map[string]string{
		"not a JWT":           "not-a-jwt",
		"private jwk":         signProof(t, key, jose.ES256, validDPoPClaims(), privateJWK),
		"htm not GET or POST": withClaim("htm", http.MethodPut),
		"jti too long":        withClaim("jti", strings.Repeat("j", maxDPoPIDLength+1)),
		"htu not absolute":    withClaim("htu", "/fapi/userinfo"),
	}
	for name, proof := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := newDPoPVerifier().Verify(dpopRequest(proof))

			if !errors.Is(err, ErrMalformedDPoP) {
				t.Errorf("err = %v, want %v", err, ErrMalformedDPoP)
			}
		})
	}
}

func TestDPoPRejectsInvalidProof(t *testing.T) {
	key, otherKey := newSigningKey(t, ""), newSigningKey(t, "")
	hmacKey := jose.JSONWebKey{Key: []byte("0123456789abcdef0123456789abcdef")}
	withClaim := func(name string, value any) string {
		claims := validDPoPClaims()
		claims[name] = value
		return signProof(t, key, jose.ES256, claims, dpopOptions())
	}
	embedsOtherKey := (&jose.SignerOptions{}).WithType(dpopType).WithHeader("jwk", otherKey.Public())
	hmacWithJWK := (&jose.SignerOptions{}).WithType(dpopType).WithHeader("jwk", key.Public())
	cases := map[string]DPoPRequest{
		"HS256":            dpopRequest(signProof(t, hmacKey, jose.HS256, validDPoPClaims(), hmacWithJWK)),
		"no jwk header":    dpopRequest(signProof(t, key, jose.ES256, validDPoPClaims(), (&jose.SignerOptions{}).WithType(dpopType))),
		"malformed claims": dpopRequest(signProof(t, key, jose.ES256, map[string]any{"iat": "now"}, dpopOptions())),
		"wrong typ":        dpopRequest(signProof(t, key, jose.ES256, validDPoPClaims(), (&jose.SignerOptions{EmbedJWK: true}).WithType("JWT"))),
		"no typ":           dpopRequest(signProof(t, key, jose.ES256, validDPoPClaims(), &jose.SignerOptions{EmbedJWK: true})),
		"signed by other":  dpopRequest(signProof(t, key, jose.ES256, validDPoPClaims(), embedsOtherKey)),
		"iat too old":      dpopRequest(withClaim("iat", testNow.Add(-dpopMaxAge-dpopClockSkew-time.Second).Unix())),
		"iat too new":      dpopRequest(withClaim("iat", testNow.Add(dpopClockSkew+time.Second).Unix())),
		"htm mismatch":     dpopRequest(withClaim("htm", http.MethodPost)),
		"htu mismatch":     dpopRequest(withClaim("htu", testTokenEndpoint)),
		"ath mismatch":     dpopRequest(withClaim("ath", accessTokenHash("other-token"))),
		"ath missing":      dpopRequest(withClaim("ath", "")),
		"jkt mismatch": func() DPoPRequest {
			request := dpopRequest(signProof(t, key, jose.ES256, validDPoPClaims(), dpopOptions()))
			request.ExpectedJKT = thumbprintOf(t, otherKey)
			return request
		}(),
	}
	for _, claim := range []string{"jti", "htm", "htu", "iat"} {
		claims := validDPoPClaims()
		delete(claims, claim)
		cases[claim+" missing"] = dpopRequest(signProof(t, key, jose.ES256, claims, dpopOptions()))
	}
	for name, request := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := newDPoPVerifier().Verify(request)

			if !errors.Is(err, ErrInvalidDPoP) {
				t.Errorf("err = %v, want %v", err, ErrInvalidDPoP)
			}
		})
	}
}

func TestDPoPReplayCheckIsOptIn(t *testing.T) {
	verifier := newDPoPVerifier()
	request := dpopRequest(signProof(t, newSigningKey(t, ""), jose.ES256, validDPoPClaims(), dpopOptions()))
	for range 2 {
		if _, err := verifier.Verify(request); err != nil {
			t.Fatalf("Verify without replay check: %v", err)
		}
	}

	request.CheckReplay = true
	if _, err := verifier.Verify(request); err != nil {
		t.Fatalf("first replay-checked Verify: %v", err)
	}
	if _, err := verifier.Verify(request); !errors.Is(err, ErrInvalidDPoP) {
		t.Errorf("replayed err = %v, want %v", err, ErrInvalidDPoP)
	}
}

func TestDPoPReplayWindowIsFixedAfterFirstUse(t *testing.T) {
	verifier := newDPoPVerifier()
	claims := validDPoPClaims()
	claims["iat"] = testNow.Add(dpopClockSkew).Unix()
	request := dpopRequest(signProof(t, newSigningKey(t, ""), jose.ES256, claims, dpopOptions()))
	request.CheckReplay = true
	if _, err := verifier.Verify(request); err != nil {
		t.Fatalf("first Verify: %v", err)
	}

	verifier.now = func() time.Time { return testNow.Add(dpopReplayWindow - time.Second) }
	if _, err := verifier.Verify(request); !errors.Is(err, ErrInvalidDPoP) {
		t.Errorf("replay inside window: err = %v, want %v", err, ErrInvalidDPoP)
	}
	verifier.now = func() time.Time { return testNow.Add(dpopReplayWindow) }
	if _, err := verifier.Verify(request); err != nil {
		t.Errorf("replay after window: %v", err)
	}
}

func TestDPoPReplayIsKeyedByClientAndJTI(t *testing.T) {
	verifier := newDPoPVerifier()
	first := dpopRequest(signProof(t, newSigningKey(t, ""), jose.ES256, validDPoPClaims(), dpopOptions()))
	first.CheckReplay = true
	if _, err := verifier.Verify(first); err != nil {
		t.Fatalf("first Verify: %v", err)
	}

	otherKey := first
	otherKey.Proof = signProof(t, newSigningKey(t, ""), jose.ES256, validDPoPClaims(), dpopOptions())
	if _, err := verifier.Verify(otherKey); !errors.Is(err, ErrInvalidDPoP) {
		t.Errorf("same client and jti, other key: err = %v, want %v", err, ErrInvalidDPoP)
	}
	otherClient := first
	otherClient.ClientID = "zyxwvutsrqponmlkjihgfedcba543210"
	if _, err := verifier.Verify(otherClient); err != nil {
		t.Errorf("same jti, other client: %v", err)
	}
}

func TestDPoPReplayCheckNeedsClientID(t *testing.T) {
	request := dpopRequest(signProof(t, newSigningKey(t, ""), jose.ES256, validDPoPClaims(), dpopOptions()))
	request.CheckReplay = true
	request.ClientID = ""

	if _, err := newDPoPVerifier().Verify(request); !errors.Is(err, ErrInvalidDPoP) {
		t.Errorf("err = %v, want %v", err, ErrInvalidDPoP)
	}
}

func TestDPoPFloorsNowToWholeSeconds(t *testing.T) {
	verifier := newDPoPVerifier()
	verifier.now = func() time.Time { return testNow.Add(900 * time.Millisecond) }
	claims := validDPoPClaims()
	claims["iat"] = testNow.Add(-dpopMaxAge - dpopClockSkew).Unix()

	if _, err := verifier.Verify(dpopRequest(signProof(t, newSigningKey(t, ""), jose.ES256, claims, dpopOptions()))); err != nil {
		t.Errorf("Verify: %v", err)
	}
}
