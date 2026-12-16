package clientauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

type keyServer struct {
	*httptest.Server
	keys     atomic.Pointer[jose.JSONWebKeySet]
	requests atomic.Int32
}

func newKeyServer(t *testing.T, keys jose.JSONWebKeySet) *keyServer {
	t.Helper()
	server := &keyServer{}
	server.keys.Store(&keys)
	server.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		server.requests.Add(1)
		_ = json.NewEncoder(w).Encode(server.keys.Load())
	}))
	t.Cleanup(server.Close)
	return server
}

func newSigningKey(t *testing.T, kid string) jose.JSONWebKey {
	t.Helper()
	return newCurveKey(t, kid, elliptic.P256())
}

func newCurveKey(t *testing.T, kid string, curve elliptic.Curve) jose.JSONWebKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: private, KeyID: kid, Use: "sig", Algorithm: string(signatureAlgorithmByCurve[curve.Params().Name])}
}

func publicSet(keys ...jose.JSONWebKey) jose.JSONWebKeySet {
	set := jose.JSONWebKeySet{}
	for _, key := range keys {
		set.Keys = append(set.Keys, key.Public())
	}
	return set
}

const secp256k1Key = `{"kty":"EC","crv":"secp256k1","x":"AA","y":"AA"}`

func newBodyServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if accept := r.Header.Get("Accept"); accept != keySetAccept {
			t.Errorf("Accept = %q, want %q", accept, keySetAccept)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server
}

func publicKey(key jose.JSONWebKey) jose.JSONWebKey {
	return key.Public()
}

func keyJSON(t *testing.T, key jose.JSONWebKey) string {
	t.Helper()
	raw, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func keySetJSON(t *testing.T, keys jose.JSONWebKeySet) []byte {
	t.Helper()
	raw, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func jsonString(t *testing.T, value string) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func withMember(objectJSON, member string) string {
	return strings.TrimSuffix(objectJSON, "}") + "," + member + "}"
}

func keptKeys(t *testing.T, keys ...jose.JSONWebKey) []jose.JSONWebKey {
	t.Helper()
	source := KeySource{Object: keySetJSON(t, jose.JSONWebKeySet{Keys: keys})}
	kept, err := NewKeyFetcher(http.DefaultClient).Fetch(context.Background(), source)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	return kept.Keys
}

func requireKID(t *testing.T, keys jose.JSONWebKeySet, kid string) {
	t.Helper()
	if len(keys.Key(kid)) == 0 {
		t.Errorf("keys = %+v, want kid %q", keys.Keys, kid)
	}
}

func TestFetchUsesInlineObjectWithoutDownloading(t *testing.T) {
	server := newKeyServer(t, publicSet(newSigningKey(t, "endpoint")))
	source := KeySource{Object: keySetJSON(t, publicSet(newSigningKey(t, "inline")))}

	keys, err := NewKeyFetcher(server.Client()).Fetch(context.Background(), source)

	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	requireKID(t, keys, "inline")
	if got := server.requests.Load(); got != 0 {
		t.Errorf("requests = %d, want 0", got)
	}
}

func TestFetchDownloadsOnEveryCall(t *testing.T) {
	server := newKeyServer(t, publicSet(newSigningKey(t, "old")))
	fetcher := NewKeyFetcher(server.Client())
	source := KeySource{Endpoint: server.URL}
	keys, err := fetcher.Fetch(context.Background(), source)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	requireKID(t, keys, "old")
	rotated := publicSet(newSigningKey(t, "new"))
	server.keys.Store(&rotated)

	keys, err = fetcher.Fetch(context.Background(), source)

	if err != nil {
		t.Fatalf("Fetch after rotation: %v", err)
	}
	requireKID(t, keys, "new")
	if got := server.requests.Load(); got != 2 {
		t.Errorf("requests = %d, want 2", got)
	}
}

func TestFetchRejectsRedirect(t *testing.T) {
	target := newKeyServer(t, publicSet(newSigningKey(t, "good")))
	redirect := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	t.Cleanup(redirect.Close)

	_, err := NewKeyFetcher(redirect.Client()).Fetch(context.Background(), KeySource{Endpoint: redirect.URL})

	if !errors.Is(err, ErrKeysUnavailable) {
		t.Errorf("err = %v, want %v", err, ErrKeysUnavailable)
	}
	if got := target.requests.Load(); got != 0 {
		t.Errorf("redirect target requests = %d, want 0", got)
	}
}

func TestFetchReportsUnreachableEndpoint(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()

	_, err := NewKeyFetcher(server.Client()).Fetch(context.Background(), KeySource{Endpoint: server.URL})

	if !errors.Is(err, ErrKeysUnavailable) {
		t.Errorf("err = %v, want %v", err, ErrKeysUnavailable)
	}
}

func TestFetchAcceptsTolerableKeySetBodies(t *testing.T) {
	keySet := `{"keys":[` + keyJSON(t, publicKey(newSigningKey(t, "good"))) + `]}`
	cases := map[string]string{
		"plain":            keySet,
		"UTF-8 BOM":        utf8BOM + keySet,
		"JSON string":      jsonString(t, keySet),
		"secp256k1 key":    `{"keys":[` + secp256k1Key + `,` + keyJSON(t, publicKey(newSigningKey(t, "good"))) + `]}`,
		"unknown members":  `{"keys":[` + withMember(keyJSON(t, publicKey(newSigningKey(t, "good"))), `"x5u":"https://x"`) + `],"extra":1}`,
		"surrounding text": " \n" + keySet + "\n",
		"exactly max size": keySet + strings.Repeat(" ", maxKeySetBytes-len(keySet)),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			server := newBodyServer(t, http.StatusOK, body)

			keys, err := NewKeyFetcher(server.Client()).Fetch(context.Background(), KeySource{Endpoint: server.URL})

			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			requireKID(t, keys, "good")
		})
	}
}

func TestFetchReportsMalformedKeySet(t *testing.T) {
	good := keyJSON(t, publicKey(newSigningKey(t, "good")))
	keySet := `{"keys":[` + good + `]}`
	cases := map[string]struct {
		status int
		body   string
	}{
		"non-200 status":          {status: http.StatusInternalServerError, body: keySet},
		"not JSON":                {status: http.StatusOK, body: "<html>"},
		"no keys array":           {status: http.StatusOK, body: `{}`},
		"keys null":               {status: http.StatusOK, body: `{"keys":null}`},
		"keys not an array":       {status: http.StatusOK, body: `{"keys":"x"}`},
		"empty keys":              {status: http.StatusOK, body: `{"keys":[]}`},
		"only secp256k1 key":      {status: http.StatusOK, body: `{"keys":[` + secp256k1Key + `]}`},
		"duplicate keys member":   {status: http.StatusOK, body: `{"keys":[],"keys":[` + good + `]}`},
		"duplicate key member":    {status: http.StatusOK, body: `{"keys":[` + withMember(good, `"kty":"EC"`) + `]}`},
		"key not an object":       {status: http.StatusOK, body: `{"keys":[1,` + good + `]}`},
		"unknown key type":        {status: http.StatusOK, body: `{"keys":[{"kty":"unknown"},` + good + `]}`},
		"invalid key":             {status: http.StatusOK, body: `{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"},` + good + `]}`},
		"private key":             {status: http.StatusOK, body: `{"keys":[` + keyJSON(t, newSigningKey(t, "private")) + `,` + good + `]}`},
		"private member any case": {status: http.StatusOK, body: `{"keys":[` + withMember(good, `"D":"AA"`) + `]}`},
		"multi-prime member":      {status: http.StatusOK, body: `{"keys":[` + withMember(good, `"oth":[]`) + `]}`},
		"private secp256k1 key":   {status: http.StatusOK, body: `{"keys":[` + withMember(secp256k1Key, `"d":"AA"`) + `,` + good + `]}`},
		"JSON string twice":       {status: http.StatusOK, body: jsonString(t, jsonString(t, keySet))},
		"too large":               {status: http.StatusOK, body: keySet + strings.Repeat(" ", maxKeySetBytes)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := newBodyServer(t, tc.status, tc.body)

			_, err := NewKeyFetcher(server.Client()).Fetch(context.Background(), KeySource{Endpoint: server.URL})

			if !errors.Is(err, ErrKeysUnavailable) {
				t.Errorf("err = %v, want %v", err, ErrKeysUnavailable)
			}
		})
	}
}

func TestFetchKeepsSupportedKeys(t *testing.T) {
	withUseAndAlg := func(key jose.JSONWebKey, use string, alg jose.KeyAlgorithm) jose.JSONWebKey {
		key.Use, key.Algorithm = use, string(alg)
		return key
	}
	p256 := publicKey(newSigningKey(t, "kept"))
	p384, p521 := publicKey(newCurveKey(t, "kept", elliptic.P384())), publicKey(newCurveKey(t, "kept", elliptic.P521()))
	cases := map[string]struct {
		key     jose.JSONWebKey
		wantAlg string
	}{
		"sig without alg":            {key: withUseAndAlg(p256, keyUseSigning, ""), wantAlg: ""},
		"no use or alg":              {key: withUseAndAlg(p256, "", ""), wantAlg: ""},
		"P-384 with alg":             {key: p384, wantAlg: string(jose.ES384)},
		"P-521 with alg":             {key: withUseAndAlg(p521, "", "ES512"), wantAlg: string(jose.ES512)},
		"enc with encryption alg":    {key: withUseAndAlg(p256, keyUseEncryption, jose.ECDH_ES_A128KW), wantAlg: string(jose.ECDH_ES_A128KW)},
		"no use with encryption alg": {key: withUseAndAlg(p256, "", jose.ECDH_ES_A256KW), wantAlg: string(jose.ECDH_ES_A256KW)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			kept := keptKeys(t, tc.key)

			if len(kept) != 1 || kept[0].Algorithm != tc.wantAlg {
				t.Errorf("kept = %+v, want one key with alg %q", kept, tc.wantAlg)
			}
		})
	}
}

func TestFetchDropsUnsupportedKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ed25519Key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	withUseAndAlg := func(use string, alg jose.KeyAlgorithm) jose.JSONWebKey {
		key := publicKey(newSigningKey(t, "dropped"))
		key.Use, key.Algorithm = use, string(alg)
		return key
	}
	cases := map[string]jose.JSONWebKey{
		"RSA":                     {Key: &rsaKey.PublicKey, KeyID: "dropped"},
		"Ed25519":                 {Key: ed25519Key, KeyID: "dropped"},
		"unknown use":             withUseAndAlg("other", ""),
		"enc without alg":         withUseAndAlg(keyUseEncryption, ""),
		"enc with signing alg":    withUseAndAlg(keyUseEncryption, "ES256"),
		"sig with encryption alg": withUseAndAlg(keyUseSigning, jose.ECDH_ES_A256KW),
		"unsupported alg":         withUseAndAlg("", "RS256"),
		"alg for another curve":   withUseAndAlg(keyUseSigning, "ES384"),
	}
	for name, dropped := range cases {
		t.Run(name, func(t *testing.T) {
			kept := keptKeys(t, dropped, publicKey(newSigningKey(t, "kept")))

			if len(kept) != 1 || kept[0].KeyID != "kept" {
				t.Errorf("kept = %+v, want only the supported key", kept)
			}
		})
	}
}

func TestFetchRejectsUnusableInlineKeySet(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]jose.JSONWebKeySet{
		"no keys":            {},
		"empty keys":         {Keys: []jose.JSONWebKey{}},
		"no supported keys":  {Keys: []jose.JSONWebKey{{Key: &rsaKey.PublicKey}}},
		"private key":        {Keys: []jose.JSONWebKey{newSigningKey(t, "private")}},
		"private key at end": {Keys: []jose.JSONWebKey{publicKey(newSigningKey(t, "good")), newSigningKey(t, "private")}},
	}
	for name, keys := range cases {
		t.Run(name, func(t *testing.T) {
			source := KeySource{Object: keySetJSON(t, keys)}

			_, err := NewKeyFetcher(http.DefaultClient).Fetch(context.Background(), source)

			if !errors.Is(err, ErrKeysUnavailable) {
				t.Errorf("err = %v, want %v", err, ErrKeysUnavailable)
			}
		})
	}
}
