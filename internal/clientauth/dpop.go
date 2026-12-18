package clientauth

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	dpopType         = "dpop+jwt"
	dpopMaxAge       = 120 * time.Second
	dpopClockSkew    = 30 * time.Second
	dpopReplayWindow = dpopMaxAge + dpopClockSkew
	maxDPoPIDLength  = 255
)

var (
	ErrMalformedDPoP = errors.New("malformed DPoP proof")
	ErrInvalidDPoP   = errors.New("invalid DPoP proof")

	// parse any alg so a disallowed one fails verification (401) rather than parsing (400), as on live
	parseableAlgorithms = []jose.SignatureAlgorithm{
		jose.ES256, jose.ES384, jose.ES512, jose.HS256, jose.HS384, jose.HS512,
		jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.EdDSA,
	}
	dpopMethods = []string{http.MethodGet, http.MethodPost}
)

type DPoPVerifier struct {
	jtis *replayCache
	now  func() time.Time
}

type DPoPRequest struct {
	ClientID    string
	Proof       string
	Method      string
	URL         string
	AccessToken string
	ExpectedJKT string
	CheckReplay bool
}

type dpopProof struct {
	header jose.Header
	claims dpopClaims
}

type dpopClaims struct {
	ID              string   `json:"jti"`
	Method          string   `json:"htm"`
	URL             string   `json:"htu"`
	IssuedAt        *float64 `json:"iat"`
	AccessTokenHash string   `json:"ath"`
}

func NewDPoPVerifier() *DPoPVerifier {
	return &DPoPVerifier{jtis: newReplayCache(dpopReplayWindow), now: time.Now}
}

func (v *DPoPVerifier) Verify(request DPoPRequest) (string, error) {
	proof, err := parseDPoP(request.Proof)
	if err != nil {
		return "", err
	}
	if typ, _ := proof.header.ExtraHeaders[jose.HeaderType].(string); typ != dpopType {
		return "", invalidDPoP("typ is %q, want %q", typ, dpopType)
	}
	now := v.now()
	age := float64(now.Unix()) - *proof.claims.IssuedAt
	if age > (dpopMaxAge+dpopClockSkew).Seconds() || age < -dpopClockSkew.Seconds() {
		return "", invalidDPoP("iat is outside the allowed window")
	}
	if err := checkDPoPShape(proof.claims); err != nil {
		return "", err
	}
	if proof.claims.URL != request.URL {
		return "", invalidDPoP("htu is %q, want %q", proof.claims.URL, request.URL)
	}
	if proof.claims.Method != request.Method {
		return "", invalidDPoP("htm is %q, want %q", proof.claims.Method, request.Method)
	}
	if request.AccessToken != "" && proof.claims.AccessTokenHash != accessTokenHash(request.AccessToken) {
		return "", invalidDPoP("ath does not match the access token")
	}
	thumbprint, err := proof.header.JSONWebKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", invalidDPoP("jwk thumbprint: %v", err)
	}
	jkt := base64.RawURLEncoding.EncodeToString(thumbprint)
	if request.ExpectedJKT != "" && jkt != request.ExpectedJKT {
		return "", invalidDPoP("jwk thumbprint %q does not match %q", jkt, request.ExpectedJKT)
	}
	if request.CheckReplay && request.ClientID == "" {
		return "", invalidDPoP("client_id is required to check jti replay")
	}
	if request.CheckReplay && !v.jtis.firstUse(request.ClientID+" "+proof.claims.ID, now) {
		return "", invalidDPoP("jti %q was already used", proof.claims.ID)
	}
	return jkt, nil
}

func parseDPoP(raw string) (dpopProof, error) {
	signature, err := jose.ParseSignedCompact(raw, parseableAlgorithms)
	if err != nil {
		return dpopProof{}, malformedDPoP("not a compact JWS: %v", err)
	}
	header := signature.Signatures[0].Protected
	if !slices.Contains(signatureAlgorithms, jose.SignatureAlgorithm(header.Algorithm)) {
		return dpopProof{}, invalidDPoP("alg is %q, want ES256, ES384 or ES512", header.Algorithm)
	}
	if header.JSONWebKey == nil {
		return dpopProof{}, invalidDPoP("jwk header is required")
	}
	payload, err := signature.Verify(header.JSONWebKey)
	if err != nil {
		return dpopProof{}, invalidDPoP("signature does not match the jwk header")
	}
	var claims dpopClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return dpopProof{}, invalidDPoP("claims are malformed: %v", err)
	}
	if claims.ID == "" || claims.Method == "" || claims.URL == "" || claims.IssuedAt == nil {
		return dpopProof{}, invalidDPoP("jti, htm, htu and iat are required")
	}
	return dpopProof{header: header, claims: claims}, nil
}

func checkDPoPShape(claims dpopClaims) error {
	if !slices.Contains(dpopMethods, claims.Method) {
		return malformedDPoP("htm must be GET or POST")
	}
	if len(claims.ID) > maxDPoPIDLength {
		return malformedDPoP("jti must be at most %d characters", maxDPoPIDLength)
	}
	if target, err := url.Parse(claims.URL); err != nil || !target.IsAbs() || target.Host == "" {
		return malformedDPoP("htu must be an absolute URL")
	}
	return nil
}

func accessTokenHash(accessToken string) string {
	digest := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func malformedDPoP(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformedDPoP, fmt.Sprintf(format, args...))
}

func invalidDPoP(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidDPoP, fmt.Sprintf(format, args...))
}
