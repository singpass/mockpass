package fapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/singpass/mockpass/internal/apierror"
	"github.com/singpass/mockpass/internal/clientauth"
	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/keys"
	"github.com/singpass/mockpass/internal/myinfo"
	"github.com/singpass/mockpass/internal/scenario"
	"github.com/singpass/mockpass/internal/tokencrypt"
)

const (
	dpopScheme      = "DPoP "
	challengeAlgs   = "ES256 ES384 ES512"
	invalidDPoPCode = "invalid_dpop_proof"
)

type userinfoClaims struct {
	Issuer     string         `json:"iss"`
	Subject    string         `json:"sub"`
	Audience   string         `json:"aud"`
	IssuedAt   int64          `json:"iat"`
	PersonInfo map[string]any `json:"person_info,omitempty"`
}

func (h *Handler) userinfo(w http.ResponseWriter, r *http.Request) {
	body, err := h.userinfoToken(r)
	if err != nil {
		writeUserinfoFailure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/jwt")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, body) //nolint:gosec // body is the mock's own JWE served as application/jwt, never HTML
}

func (h *Handler) userinfoToken(r *http.Request) (string, error) {
	accessToken, hasScheme := strings.CutPrefix(r.Header.Get("Authorization"), dpopScheme)
	proof := r.Header.Get("DPoP")
	if !hasScheme || accessToken == "" || proof == "" {
		return "", invalidUserinfoProof("Request parameters invalid: send Authorization: DPoP <access token> and a DPoP header.")
	}
	proofRequest := clientauth.DPoPRequest{Proof: proof, Method: http.MethodGet, URL: h.endpoints.UserinfoEndpoint, AccessToken: accessToken}
	proofJKT, err := h.proofs.Verify(proofRequest)
	if err != nil {
		return "", invalidUserinfoProof(err.Error())
	}
	claims, err := h.verifyAccessToken(accessToken)
	if err != nil {
		return "", apiError(http.StatusUnauthorized, "invalid_token", "Invalid JWT access token: "+err.Error())
	}
	if proofJKT != claims.Confirmation.JKT {
		return "", invalidUserinfoProof("Access token does not match the DPoP Proof JWT.")
	}
	cfg, err := h.config.Current()
	if err != nil {
		return "", err
	}
	app, found := findApp(cfg, claims.ClientID)
	if !found {
		return "", apiError(http.StatusUnauthorized, "invalid_token", "The access token's client is not in the mockpass config.")
	}
	personInfo, err := h.requestedPersonInfo(cfg, app, claims)
	if err != nil {
		return "", err
	}
	source, err := keySource(app.JWKS)
	if err != nil {
		return "", err
	}
	partnerKeys, err := h.keys.Fetch(r.Context(), source)
	switch {
	case errors.Is(err, clientauth.ErrKeysUnavailable) && source.Endpoint != "":
		return "", apiError(http.StatusBadGateway, "upstream_dependency_error", err.Error())
	case err != nil:
		return "", apiError(http.StatusInternalServerError, "server_error", err.Error())
	}
	token, err := encryptUserinfo(userinfoClaims{
		Issuer:     claims.Issuer,
		Subject:    claims.Subject,
		Audience:   claims.ClientID,
		IssuedAt:   time.Now().Unix(),
		PersonInfo: personInfo,
	}, partnerKeys, source)
	if err != nil {
		return "", err
	}
	proofRequest.ClientID, proofRequest.CheckReplay = claims.ClientID, true
	if _, err := h.proofs.Verify(proofRequest); err != nil {
		return "", invalidUserinfoProof(err.Error())
	}
	return token, nil
}

// order follows live: the foreign-account check runs before the Myinfo call, which can fail or not find the user
func (h *Handler) requestedPersonInfo(cfg *config.Config, app config.App, claims accessTokenClaims) (map[string]any, error) {
	scopes := dataScopes(strings.Fields(claims.Scope))
	if app.AppType != config.AppTypeMyinfo || len(scopes) == 0 {
		return nil, nil
	}
	index := slices.IndexFunc(cfg.Users, func(user config.User) bool { return user.UUID == claims.Subject })
	if index >= 0 && cfg.Users[index].AccountType == config.AccountTypeForeign {
		return nil, apiError(http.StatusBadRequest, "invalid_request",
			"User type is invalid for a userinfo call: foreign accounts have no Myinfo data.")
	}
	if h.scenarios.Fires(scenario.MyinfoUnavailable, userinfoPath) {
		return nil, apiError(http.StatusBadGateway, "upstream_dependency_error",
			"The Myinfo unavailable scenario is on. Turn it off at /_mock/scenarios.")
	}
	if index < 0 {
		return nil, apiError(http.StatusBadRequest, "invalid_request",
			"Myinfo profile has yet to be provisioned for the user: they are no longer in the users list of the mockpass config.")
	}
	user := cfg.Users[index]
	return myinfo.PersonInfo(myinfo.User{
		UINFIN:     user.UINFIN,
		Name:       user.Name,
		Email:      user.Email,
		Mobileno:   user.Mobileno,
		Attributes: user.Myinfo,
	}, scopes), nil
}

func (h *Handler) verifyAccessToken(raw string) (accessTokenClaims, error) {
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return accessTokenClaims{}, err
	}
	if typ, _ := token.Headers[0].ExtraHeaders[jose.HeaderType].(string); typ != accessTokenType {
		return accessTokenClaims{}, fmt.Errorf("typ is %q, want %q", typ, accessTokenType)
	}
	var claims accessTokenClaims
	if err := token.Claims(keys.JWKS().Keys[0], &claims); err != nil {
		return accessTokenClaims{}, err
	}
	switch {
	case claims.Issuer != h.endpoints.Issuer || claims.Audience != h.endpoints.UserinfoEndpoint:
		return accessTokenClaims{}, errors.New("iss or aud is not this mock's")
	case time.Now().Unix() >= claims.Expiry:
		return accessTokenClaims{}, errors.New("the access token has expired")
	}
	return claims, nil
}

func encryptUserinfo(claims userinfoClaims, partnerKeys jose.JSONWebKeySet, source clientauth.KeySource) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	token, err := tokencrypt.EncryptUserinfo(payload, keys.SigningKey(), partnerKeys)
	if errors.Is(err, tokencrypt.ErrNoEncryptionKey) {
		return "", noEncryptionKey(err, source)
	}
	return token, err
}

func invalidUserinfoProof(description string) error {
	return apiError(http.StatusUnauthorized, invalidDPoPCode, description)
}

func writeUserinfoFailure(w http.ResponseWriter, err error) {
	var failure apierror.Error
	if errors.As(err, &failure) && failure.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`DPoP error="%s", error_description="%s", algs="%s"`,
			failure.Code, challengeValue("[mock] "+failure.Description), challengeAlgs))
	}
	writeFailure(w, err, "")
}

func challengeValue(value string) string {
	return strings.Map(func(char rune) rune {
		switch {
		case char == '"' || char == '\\':
			return '\''
		case char < ' ' || char > '~':
			return '?'
		default:
			return char
		}
	}, value)
}
