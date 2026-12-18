package keys

import (
	_ "embed"
	"fmt"

	"github.com/go-jose/go-jose/v4"
)

//go:embed server-signing.private.jwk.json
var signingKeyJSON []byte

var signingKey = mustParseKey(signingKeyJSON)

func SigningKey() jose.JSONWebKey {
	return signingKey
}

func JWKS() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{signingKey.Public()}}
}

func mustParseKey(data []byte) jose.JSONWebKey {
	var key jose.JSONWebKey
	if err := key.UnmarshalJSON(data); err != nil {
		panic(fmt.Sprintf("parse embedded server signing key: %v", err))
	}
	return key
}
