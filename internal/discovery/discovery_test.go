package discovery_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/singpass/mockpass/internal/discovery"
)

func TestParseIssuer(t *testing.T) {
	tests := []struct{ raw, want string }{
		{"", "http://localhost:5156/fapi"},
		{"http://mockpass:5156/fapi/", "http://mockpass:5156/fapi"},
		{"https://mockpass.ci.example.com/fapi", "https://mockpass.ci.example.com/fapi"},
		{"http://mockpass/%66api", "http://mockpass/fapi"},
	}
	for _, test := range tests {
		if got, err := discovery.ParseIssuer(test.raw); err != nil || got.String() != test.want {
			t.Errorf("ParseIssuer(%q) = %v, %v; want %s", test.raw, got, err, test.want)
		}
	}
}

func TestParseIssuerRejectsInvalidURLs(t *testing.T) {
	invalid := []string{
		"mockpass:5156", "ftp://mockpass/fapi", "http://mockpass:5156", "https://ci.example.com/mock/fapi",
		"http:///fapi", "http://mockpass/fapi?x=1", "http://mockpass/fapi?", "http://mockpass/fapi#x", "http://[::1",
		"http://user:secret@mockpass/fapi",
	}
	for _, raw := range invalid {
		if _, err := discovery.ParseIssuer(raw); err == nil {
			t.Errorf("ParseIssuer(%q) returned no error", raw)
		}
	}
}

func TestDocumentEndpointsFollowIssuerAndKeysUseOrigin(t *testing.T) {
	issuer, err := discovery.ParseIssuer("https://mockpass.ci.example.com/fapi")
	if err != nil {
		t.Fatal(err)
	}

	document := discovery.New(issuer)

	tests := []struct{ name, got, want string }{
		{"authorization", document.AuthorizationEndpoint, "https://mockpass.ci.example.com/fapi/auth"},
		{"par", document.PushedAuthorizationRequestEndpoint, "https://mockpass.ci.example.com/fapi/par"},
		{"token", document.TokenEndpoint, "https://mockpass.ci.example.com/fapi/token"},
		{"userinfo", document.UserinfoEndpoint, "https://mockpass.ci.example.com/fapi/userinfo"},
		{"jwks", document.JWKSURI, "https://mockpass.ci.example.com/.well-known/keys"},
	}
	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("%s endpoint = %s, want %s", test.name, test.got, test.want)
		}
	}
}

func TestDocumentAdvertisesSingpassAlgorithms(t *testing.T) {
	issuer, _ := discovery.ParseIssuer("")
	data, err := json.Marshal(discovery.New(issuer))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}

	tests := []struct{ field, want string }{
		{"token_endpoint_auth_signing_alg_values_supported", "[ES256 ES384 ES512]"},
		{"dpop_signing_alg_values_supported", "[ES256 ES384 ES512]"},
		{"id_token_signing_alg_values_supported", "[ES256]"},
		{"id_token_encryption_alg_values_supported", "[ECDH-ES+A256KW ECDH-ES+A192KW ECDH-ES+A128KW]"},
		{"id_token_encryption_enc_values_supported", "[A256CBC-HS512]"},
		{"userinfo_encryption_enc_values_supported", "[A256GCM]"},
		{"token_endpoint_auth_methods_supported", "[private_key_jwt]"},
	}
	for _, test := range tests {
		if got := fmt.Sprint(document[test.field]); got != test.want {
			t.Errorf("%s = %s, want %s", test.field, got, test.want)
		}
	}
}
