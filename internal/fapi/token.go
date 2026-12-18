package fapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/singpass/mockpass/internal/clientauth"
	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/keys"
	"github.com/singpass/mockpass/internal/tokencrypt"
)

const (
	grantTypeAuthorizationCode = "authorization_code"
	idTokenLifetime            = 600 * time.Second
	accessTokenLifetime        = 1800 * time.Second
	accessTokenIDPrefix        = "at-"
	accessTokenIDLength        = 43
	accessTokenType            = "at+jwt"
	subjectTypeUser            = "user"
	coiSingapore               = "SG"
)

var (
	codeVerifierPattern = regexp.MustCompile(`^[A-Za-z0-9\-._~]{43,128}$`)
	compactJWTPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`)
	identityScopes      = []string{scopeUserIdentity, "name", "email", "mobileno"}
)

type tokenResponse struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in,omitzero"`
}

type idTokenClaims struct {
	Issuer            string            `json:"iss"`
	Audience          string            `json:"aud"`
	Subject           string            `json:"sub"`
	SubjectType       string            `json:"sub_type"`
	IssuedAt          int64             `json:"iat"`
	Expiry            int64             `json:"exp"`
	Nonce             string            `json:"nonce,omitempty"`
	ACR               string            `json:"acr"`
	AMR               []string          `json:"amr"`
	SubjectAttributes map[string]string `json:"sub_attributes,omitzero"`
}

type accessTokenClaims struct {
	Issuer       string       `json:"iss"`
	Subject      string       `json:"sub"`
	Audience     string       `json:"aud"`
	ClientID     string       `json:"client_id"`
	Scope        string       `json:"scope"`
	ID           string       `json:"jti"`
	IssuedAt     int64        `json:"iat"`
	Expiry       int64        `json:"exp"`
	Confirmation confirmation `json:"cnf"`
}

type confirmation struct {
	JKT string `json:"jkt"`
}

func (h *Handler) exchangeCode(w http.ResponseWriter, r *http.Request) {
	response, err := h.issueTokens(r)
	if err != nil {
		writeFailure(w, err, "")
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (h *Handler) issueTokens(r *http.Request) (tokenResponse, error) {
	proofJKT, err := h.verifyProof(r, h.endpoints.TokenEndpoint)
	if err != nil {
		return tokenResponse{}, err
	}
	if err := r.ParseForm(); err != nil {
		return tokenResponse{}, apiError(http.StatusBadRequest, "invalid_request", fmt.Sprintf("Request parameters invalid: %v", err))
	}
	form := r.PostForm
	if form.Get("grant_type") != grantTypeAuthorizationCode {
		return tokenResponse{}, apiError(http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code.")
	}
	if err := checkTokenBody(form); err != nil {
		return tokenResponse{}, err
	}
	granted, found := h.codes.take(form.Get("code"))
	if !found {
		return tokenResponse{}, invalidGrant("The code is unknown, expired or already used.")
	}
	request := granted.request
	switch {
	case proofJKT != request.dpopJKT:
		return tokenResponse{}, apiError(http.StatusBadRequest, "invalid_dpop_proof", "The DPoP proof does not match the dpop_jkt sent at PAR.")
	case pkceChallenge(form.Get("code_verifier")) != request.codeChallenge:
		return tokenResponse{}, invalidGrant("PKCE validation failed: the code_verifier does not match the code_challenge sent at PAR.")
	case form.Has("client_id") && form.Get("client_id") != request.app.ClientID:
		return tokenResponse{}, invalidGrant("client_id does not match the client the code was issued to.")
	case form.Get("redirect_uri") != request.redirectURI:
		return tokenResponse{}, invalidGrant("redirect_uri does not match the one sent at PAR.")
	}
	partnerKeys, source, err := h.verifyAssertion(r, request.app, h.endpoints.Issuer, h.endpoints.TokenEndpoint)
	if err != nil {
		return tokenResponse{}, err
	}
	return h.mintTokens(granted, partnerKeys, source)
}

func checkTokenBody(form url.Values) error {
	switch {
	case !base64URL43.MatchString(form.Get("code")):
		return invalidTokenRequest("code must be 43 base64url characters.")
	case !hasLength(form.Get("redirect_uri"), maxParamLength):
		return invalidTokenRequest("redirect_uri is required, at most %d characters.", maxParamLength)
	case form.Has("client_id") && len(form.Get("client_id")) != clientIDLength:
		return invalidTokenRequest("client_id must be exactly %d characters.", clientIDLength)
	case form.Get("client_assertion_type") != clientAssertionType:
		return invalidTokenRequest("client_assertion_type must be %s.", clientAssertionType)
	case !compactJWTPattern.MatchString(form.Get("client_assertion")):
		return invalidTokenRequest("client_assertion must be a JWT.")
	case !codeVerifierPattern.MatchString(form.Get("code_verifier")):
		return invalidTokenRequest("code_verifier must be 43 to 128 characters of A-Z, a-z, 0-9 and -._~.")
	}
	return nil
}

func (h *Handler) mintTokens(granted authorization, partnerKeys jose.JSONWebKeySet, source clientauth.KeySource) (tokenResponse, error) {
	request, now := granted.request, time.Now()
	idClaims := idTokenClaims{
		Issuer:            h.endpoints.Issuer,
		Audience:          request.app.ClientID,
		Subject:           granted.user.UUID,
		SubjectType:       subjectTypeUser,
		IssuedAt:          now.Unix(),
		Expiry:            now.Add(idTokenLifetime).Unix(),
		Nonce:             request.nonce,
		ACR:               request.loa.ACR(),
		AMR:               granted.method.AMR,
		SubjectAttributes: subjectAttributes(granted.user, request.scopes),
	}
	idToken, err := encryptIDToken(idClaims, partnerKeys, source)
	if err != nil {
		return tokenResponse{}, err
	}
	accessToken, err := signToken(accessTokenClaims{
		Issuer:       h.endpoints.Issuer,
		Subject:      granted.user.UUID,
		Audience:     h.endpoints.UserinfoEndpoint,
		ClientID:     request.app.ClientID,
		Scope:        strings.Join(request.scopes, " "),
		ID:           accessTokenIDPrefix + randomID(accessTokenIDLength),
		IssuedAt:     now.Unix(),
		Expiry:       now.Add(accessTokenLifetime).Unix(),
		Confirmation: confirmation{JKT: request.dpopJKT},
	}, accessTokenType)
	if err != nil {
		return tokenResponse{}, err
	}
	response := tokenResponse{IDToken: idToken, AccessToken: accessToken, TokenType: "DPoP"}
	if request.config.Profile != config.ProfilePRD {
		response.ExpiresIn = int(accessTokenLifetime.Seconds())
	}
	return response, nil
}

func subjectAttributes(user config.User, scopes []string) map[string]string {
	if !slices.ContainsFunc(scopes, func(scope string) bool { return slices.Contains(identityScopes, scope) }) {
		return nil
	}
	attributes := map[string]string{}
	set := func(scope, name, value string) {
		if slices.Contains(scopes, scope) && value != "" {
			attributes[name] = value
		}
	}
	if user.AccountType == config.AccountTypeForeign {
		set("user.identity", "identity_number", user.ForeignID)
		set("user.identity", "identity_coi", user.ForeignIDCOI)
	} else {
		set("user.identity", "identity_number", user.UINFIN)
		set("user.identity", "identity_coi", coiSingapore)
	}
	set("user.identity", "account_type", string(user.AccountType))
	set("name", "name", user.Name)
	set("email", "email", user.Email)
	set("mobileno", "mobileno", user.Mobileno)
	return attributes
}

func encryptIDToken(claims idTokenClaims, partnerKeys jose.JSONWebKeySet, source clientauth.KeySource) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	token, err := tokencrypt.EncryptIDToken(payload, keys.SigningKey(), partnerKeys)
	if errors.Is(err, tokencrypt.ErrNoEncryptionKey) {
		return "", noEncryptionKey(err, source)
	}
	return token, err
}

func noEncryptionKey(err error, source clientauth.KeySource) error {
	description := "No suitable RP encryption public key found: " + err.Error()
	if source.Endpoint != "" {
		return apiError(http.StatusBadGateway, "invalid_client", description)
	}
	return apiError(http.StatusInternalServerError, "invalid_client", description)
}

func signToken(claims any, tokenType string) (string, error) {
	options := (&jose.SignerOptions{}).WithType(jose.ContentType(tokenType))
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: keys.SigningKey()}, options)
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

func pkceChallenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func invalidGrant(description string) error {
	return apiError(http.StatusBadRequest, "invalid_grant", description)
}

func invalidTokenRequest(format string, args ...any) error {
	return apiError(http.StatusBadRequest, "invalid_request", "Request parameters invalid: "+fmt.Sprintf(format, args...))
}
