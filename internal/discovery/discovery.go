package discovery

import (
	"fmt"
	"net/url"
	"strings"
)

const (
	DefaultIssuer = "http://localhost:5156/fapi"
	KeysPath      = "/.well-known/keys"
	es256         = "ES256"
	fapiPath      = "/fapi"
)

var (
	clientAuthAlgs = []string{es256, "ES384", "ES512"}
	keyWrapAlgs    = []string{"ECDH-ES+A256KW", "ECDH-ES+A192KW", "ECDH-ES+A128KW"}
	loginScopes    = []string{"openid", "user.identity", "name", "email", "mobileno"}
)

type Document struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	JWKSURI                                    string   `json:"jwks_uri"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	ScopesSupported                            []string `json:"scopes_supported"`
	SubjectTypesSupported                      []string `json:"subject_types_supported"`
	ClaimsSupported                            []string `json:"claims_supported"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	IDTokenSigningAlgValuesSupported           []string `json:"id_token_signing_alg_values_supported"`
	IDTokenEncryptionAlgValuesSupported        []string `json:"id_token_encryption_alg_values_supported"`
	IDTokenEncryptionEncValuesSupported        []string `json:"id_token_encryption_enc_values_supported"`
	UserinfoEndpoint                           string   `json:"userinfo_endpoint"`
	UserinfoSigningAlgValuesSupported          []string `json:"userinfo_signing_alg_values_supported"`
	UserinfoEncryptionAlgValuesSupported       []string `json:"userinfo_encryption_alg_values_supported"`
	UserinfoEncryptionEncValuesSupported       []string `json:"userinfo_encryption_enc_values_supported"`
	PushedAuthorizationRequestEndpoint         string   `json:"pushed_authorization_request_endpoint"`
	DPoPSigningAlgValuesSupported              []string `json:"dpop_signing_alg_values_supported"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
}

func ParseIssuer(raw string) (*url.URL, error) {
	if raw == "" {
		raw = DefaultIssuer
	}
	issuer, err := url.Parse(strings.TrimSuffix(raw, "/"))
	// routes are fixed at /fapi and keys at the origin, as on live Singpass
	if err != nil || (issuer.Scheme != "http" && issuer.Scheme != "https") || issuer.Host == "" || issuer.User != nil ||
		issuer.Path != fapiPath || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" {
		return nil, fmt.Errorf("MOCK_ISSUER %q must be an http or https origin followed by /fapi, e.g. http://mockpass:5156/fapi", raw)
	}
	return &url.URL{Scheme: issuer.Scheme, Host: issuer.Host, Path: fapiPath}, nil
}

func New(issuer *url.URL) Document {
	base := issuer.String()
	origin := (&url.URL{Scheme: issuer.Scheme, Host: issuer.Host}).String()
	return Document{
		Issuer:                            base,
		AuthorizationEndpoint:             base + "/auth",
		JWKSURI:                           origin + KeysPath,
		ResponseTypesSupported:            []string{"code"},
		ScopesSupported:                   loginScopes,
		SubjectTypesSupported:             []string{"public"},
		ClaimsSupported:                   []string{"nonce", "aud", "iss", "sub", "exp", "iat"},
		GrantTypesSupported:               []string{"authorization_code"},
		TokenEndpoint:                     base + "/token",
		TokenEndpointAuthMethodsSupported: []string{"private_key_jwt"},
		TokenEndpointAuthSigningAlgValuesSupported: clientAuthAlgs,
		IDTokenSigningAlgValuesSupported:           []string{es256},
		IDTokenEncryptionAlgValuesSupported:        keyWrapAlgs,
		IDTokenEncryptionEncValuesSupported:        []string{"A256CBC-HS512"},
		UserinfoEndpoint:                           base + "/userinfo",
		UserinfoSigningAlgValuesSupported:          []string{es256},
		UserinfoEncryptionAlgValuesSupported:       keyWrapAlgs,
		UserinfoEncryptionEncValuesSupported:       []string{"A256GCM"},
		PushedAuthorizationRequestEndpoint:         base + "/par",
		DPoPSigningAlgValuesSupported:              clientAuthAlgs,
		AuthorizationResponseIssParameterSupported: true,
	}
}
