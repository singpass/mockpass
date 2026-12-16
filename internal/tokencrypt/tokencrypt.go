package tokencrypt

import (
	"cmp"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"slices"

	"github.com/go-jose/go-jose/v4"
)

var ErrNoEncryptionKey = errors.New("partner JWKS has no EC encryption key with alg ECDH-ES+A128KW, ECDH-ES+A192KW or ECDH-ES+A256KW")

var keyWrapsByStrength = []jose.KeyAlgorithm{jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW}

func EncryptIDToken(claims []byte, signingKey jose.JSONWebKey, partnerKeys jose.JSONWebKeySet) (string, error) {
	return signAndEncrypt(claims, signingKey, partnerKeys, jose.A256CBC_HS512)
}

func EncryptUserinfo(claims []byte, signingKey jose.JSONWebKey, partnerKeys jose.JSONWebKeySet) (string, error) {
	return signAndEncrypt(claims, signingKey, partnerKeys, jose.A256GCM)
}

func signAndEncrypt(claims []byte, signingKey jose.JSONWebKey, partnerKeys jose.JSONWebKeySet, enc jose.ContentEncryption) (string, error) {
	partnerKey, err := selectEncryptionKey(partnerKeys)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signingKey}, nil)
	if err != nil {
		return "", fmt.Errorf("create signer: %w", err)
	}
	signed, err := signer.Sign(claims)
	if err != nil {
		return "", fmt.Errorf("sign token: %w", err)
	}
	compactJWS, err := signed.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("serialize JWS: %w", err)
	}
	encrypter, err := jose.NewEncrypter(
		enc,
		jose.Recipient{Algorithm: jose.KeyAlgorithm(partnerKey.Algorithm), Key: &partnerKey},
		(&jose.EncrypterOptions{}).WithContentType("JWT"),
	)
	if err != nil {
		return "", fmt.Errorf("create encrypter: %w", err)
	}
	encrypted, err := encrypter.Encrypt([]byte(compactJWS))
	if err != nil {
		return "", fmt.Errorf("encrypt token: %w", err)
	}
	return encrypted.CompactSerialize()
}

func selectEncryptionKey(keySet jose.JSONWebKeySet) (jose.JSONWebKey, error) {
	var candidates []jose.JSONWebKey
	for _, key := range keySet.Keys {
		publicKey := key.Public()
		_, isEC := publicKey.Key.(*ecdsa.PublicKey)
		if isEC && keyWrapStrength(key) >= 0 && (key.Use == "" || key.Use == "enc") {
			candidates = append(candidates, publicKey)
		}
	}
	if len(candidates) == 0 {
		return jose.JSONWebKey{}, ErrNoEncryptionKey
	}
	return slices.MaxFunc(candidates, compareKeyStrength), nil
}

func compareKeyStrength(a, b jose.JSONWebKey) int {
	return cmp.Or(
		cmp.Compare(curveBits(a), curveBits(b)),
		cmp.Compare(keyWrapStrength(a), keyWrapStrength(b)),
	)
}

func curveBits(key jose.JSONWebKey) int {
	return key.Key.(*ecdsa.PublicKey).Curve.Params().BitSize
}

func keyWrapStrength(key jose.JSONWebKey) int {
	return slices.Index(keyWrapsByStrength, jose.KeyAlgorithm(key.Algorithm))
}
