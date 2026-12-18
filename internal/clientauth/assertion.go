package clientauth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	assertionMaxAge         = 120 * time.Second
	assertionClockTolerance = 30 * time.Second
	assertionLifetime       = assertionMaxAge + assertionClockTolerance
)

var (
	ErrInvalidAssertion = errors.New("invalid client assertion")

	signatureAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512}
)

type AssertionVerifier struct {
	keyFetcher *KeyFetcher
	jtis       *replayCache
	now        func() time.Time
}

type assertionClaims struct {
	Issuer    string       `json:"iss"`
	Subject   string       `json:"sub"`
	Audience  jwt.Audience `json:"aud"`
	ID        string       `json:"jti"`
	Expiry    *float64     `json:"exp"`
	NotBefore *float64     `json:"nbf"`
	IssuedAt  *float64     `json:"iat"`
}

type AssertionRequest struct {
	ClientID  string
	Assertion string
	Keys      KeySource
	Audiences []string
}

func NewAssertionVerifier(keyFetcher *KeyFetcher) *AssertionVerifier {
	return &AssertionVerifier{keyFetcher: keyFetcher, jtis: newReplayCache(assertionLifetime), now: time.Now}
}

func (v *AssertionVerifier) Verify(ctx context.Context, request AssertionRequest) (jose.JSONWebKeySet, error) {
	if request.ClientID == "" || len(request.Audiences) == 0 {
		return jose.JSONWebKeySet{}, invalidAssertion("client_id and allowed audiences are required")
	}
	token, err := jwt.ParseSigned(request.Assertion, signatureAlgorithms)
	if err != nil {
		return jose.JSONWebKeySet{}, invalidAssertion("not a signed JWT with ES256, ES384 or ES512: %v", err)
	}
	keys, err := v.keyFetcher.Fetch(ctx, request.Keys)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	signingKey, err := matchingSigningKey(token, keys)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	var claims assertionClaims
	if err := token.Claims(signingKey, &claims); err != nil {
		return jose.JSONWebKeySet{}, invalidAssertion("claims are malformed: %v", err)
	}
	if claims.Issuer != request.ClientID || claims.Subject != request.ClientID {
		return jose.JSONWebKeySet{}, invalidAssertion("iss and sub must both be the client_id")
	}
	if !slices.ContainsFunc(request.Audiences, claims.Audience.Contains) {
		return jose.JSONWebKeySet{}, invalidAssertion("aud must be one of %q", request.Audiences)
	}
	if claims.IssuedAt == nil {
		return jose.JSONWebKeySet{}, invalidAssertion("iat is required")
	}
	now := v.now()
	issuedAt := effectiveIssuedAt(*claims.IssuedAt, now)
	if err := checkAssertionTimes(claims, issuedAt, now); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	if claims.ID == "" {
		return jose.JSONWebKeySet{}, invalidAssertion("jti is required")
	}
	if !v.jtis.firstUse(request.ClientID+" "+claims.ID, now) {
		return jose.JSONWebKeySet{}, invalidAssertion("jti %q was already used", claims.ID)
	}
	return keys, nil
}

func effectiveIssuedAt(issuedAt float64, now time.Time) float64 {
	if issuedAt == 0 {
		return float64(now.Unix())
	}
	return issuedAt
}

func checkAssertionTimes(claims assertionClaims, issuedAt float64, now time.Time) error {
	tolerance := assertionClockTolerance.Seconds()
	nowSeconds := float64(now.Unix())
	if claims.Expiry != nil && nowSeconds >= *claims.Expiry+tolerance {
		return invalidAssertion("exp has passed")
	}
	if claims.NotBefore != nil && *claims.NotBefore > nowSeconds+tolerance {
		return invalidAssertion("nbf is in the future")
	}
	if nowSeconds >= issuedAt+assertionMaxAge.Seconds()+tolerance {
		return invalidAssertion("iat is %d seconds or more old", int(assertionLifetime.Seconds()))
	}
	return nil
}

func matchingSigningKey(token *jwt.JSONWebToken, keys jose.JSONWebKeySet) (jose.JSONWebKey, error) {
	header := token.Headers[0]
	candidates := keys.Keys
	if header.KeyID != "" {
		candidates = keys.Key(header.KeyID)
	}
	candidates = slices.DeleteFunc(slices.Clone(candidates), func(key jose.JSONWebKey) bool {
		return key.Use != keyUseSigning || key.Algorithm != header.Algorithm
	})
	if len(candidates) == 0 {
		return jose.JSONWebKey{}, invalidAssertion(
			"no EC signing key (use sig) in the client JWKS matches alg %q and kid %q", header.Algorithm, header.KeyID)
	}
	for _, key := range candidates {
		if token.Claims(key) == nil {
			return key, nil
		}
	}
	return jose.JSONWebKey{}, invalidAssertion("signature does not match any signing key in the client JWKS (kid %q)", header.KeyID)
}

func invalidAssertion(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidAssertion, fmt.Sprintf(format, args...))
}
