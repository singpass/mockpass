package clientauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	// v2 rejects duplicate members, which v1 resolves last-value-wins
	jsonv2 "encoding/json/v2"

	"github.com/go-jose/go-jose/v4"
)

const (
	maxKeySetBytes   = 10 << 20
	keySetAccept     = "application/json, application/jwk-set+json"
	utf8BOM          = "\xef\xbb\xbf"
	keyTypeEC        = "EC"
	keyUseSigning    = "sig"
	keyUseEncryption = "enc"
)

var (
	ErrKeysUnavailable = errors.New("client JWKS unreachable, malformed or without supported keys")

	errPrivateKeyPublished = errors.New("publishes private key material")
	errUnparseableCurve    = errors.New("valid curve go-jose cannot parse")

	privateKeyMembers         = []string{"d", "k", "p", "q", "dp", "dq", "qi", "oth"}
	signatureAlgorithmByCurve = map[string]jose.SignatureAlgorithm{"P-256": jose.ES256, "P-384": jose.ES384, "P-521": jose.ES512}
	keyEncryptionAlgorithms   = []jose.KeyAlgorithm{jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW}
)

type KeySource struct {
	Endpoint string
	Object   []byte
}

type KeyFetcher struct {
	httpClient *http.Client
}

func NewKeyFetcher(httpClient *http.Client) *KeyFetcher {
	noRedirects := *httpClient
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &KeyFetcher{httpClient: &noRedirects}
}

func (f *KeyFetcher) Fetch(ctx context.Context, source KeySource) (jose.JSONWebKeySet, error) {
	keys, err := f.load(ctx, source)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("%w: %s: %w", ErrKeysUnavailable, source.name(), err)
	}
	return keys, nil
}

func (s KeySource) name() string {
	if s.Endpoint == "" {
		return "inline JWKS"
	}
	return s.Endpoint
}

func (f *KeyFetcher) load(ctx context.Context, source KeySource) (jose.JSONWebKeySet, error) {
	body, err := f.body(ctx, source)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	keys, err := parseKeySet(body)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	return supportedKeys(keys)
}

func (f *KeyFetcher) body(ctx context.Context, source KeySource) ([]byte, error) {
	if source.Endpoint == "" {
		return source.Object, nil
	}
	return f.download(ctx, source.Endpoint)
}

func (f *KeyFetcher) download(ctx context.Context, endpoint string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", keySetAccept)
	response, err := f.httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxKeySetBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxKeySetBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxKeySetBytes)
	}
	return body, nil
}

func parseKeySet(body []byte) (jose.JSONWebKeySet, error) {
	body = unwrapJSONString(bytes.TrimPrefix(body, []byte(utf8BOM)))
	var envelope struct {
		Keys *[]jsontext.Value `json:"keys"`
	}
	if err := jsonv2.Unmarshal(body, &envelope); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	if envelope.Keys == nil {
		return jose.JSONWebKeySet{}, errors.New(`missing "keys" array`)
	}
	set := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(*envelope.Keys))}
	for i, raw := range *envelope.Keys {
		key, err := parseKey(raw)
		if errors.Is(err, errUnparseableCurve) {
			continue
		}
		if err != nil {
			return jose.JSONWebKeySet{}, fmt.Errorf("key %d: %w", i, err)
		}
		set.Keys = append(set.Keys, key)
	}
	return set, nil
}

// ASP.NET partners JSON-encode the JWKS again when Accept lacks */*; unwrap once only
func unwrapJSONString(body []byte) []byte {
	var inner string
	if jsontext.Value(body).Kind() != '"' || jsonv2.Unmarshal(body, &inner) != nil {
		return body
	}
	return []byte(inner)
}

func parseKey(raw jsontext.Value) (jose.JSONWebKey, error) {
	var members map[string]jsontext.Value
	if raw.Kind() != '{' || jsonv2.Unmarshal(raw, &members) != nil {
		return jose.JSONWebKey{}, errors.New("not a JSON object")
	}
	for name := range members {
		if slices.Contains(privateKeyMembers, strings.ToLower(name)) {
			return jose.JSONWebKey{}, errPrivateKeyPublished
		}
	}
	var curve struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
	}
	if jsonv2.Unmarshal(raw, &curve) == nil && curve.Kty == keyTypeEC && curve.Crv == "secp256k1" {
		return jose.JSONWebKey{}, errUnparseableCurve
	}
	var key jose.JSONWebKey
	if err := key.UnmarshalJSON(raw); err != nil {
		return jose.JSONWebKey{}, err
	}
	if !key.Valid() {
		return jose.JSONWebKey{}, errors.New("not a valid JWK")
	}
	return key, nil
}

func supportedKeys(set jose.JSONWebKeySet) (jose.JSONWebKeySet, error) {
	if len(set.Keys) == 0 {
		return jose.JSONWebKeySet{}, errors.New("no keys")
	}
	supported := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(set.Keys))}
	for _, key := range set.Keys {
		if key, ok := supportedKey(key); ok {
			supported.Keys = append(supported.Keys, key)
		}
	}
	if len(supported.Keys) == 0 {
		return jose.JSONWebKeySet{}, errors.New("no Singpass-supported keys")
	}
	return supported, nil
}

func supportedKey(key jose.JSONWebKey) (jose.JSONWebKey, bool) {
	public, ok := key.Key.(*ecdsa.PublicKey)
	if !ok {
		return key, false
	}
	curveAlgorithm, ok := signatureAlgorithmByCurve[public.Curve.Params().Name]
	if !ok {
		return key, false
	}
	isKeyEncryption := slices.Contains(keyEncryptionAlgorithms, jose.KeyAlgorithm(key.Algorithm))
	switch key.Use {
	case keyUseEncryption:
		return key, isKeyEncryption
	case "", keyUseSigning:
		if key.Algorithm == "" || key.Algorithm == string(curveAlgorithm) {
			return key, true
		}
		return key, key.Use == "" && isKeyEncryption
	default:
		return key, false
	}
}
