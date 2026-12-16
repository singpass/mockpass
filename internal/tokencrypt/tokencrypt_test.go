package tokencrypt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

const testClaims = `{"sub":"user-uuid","acr":"urn:singpass:authentication:loa:2"}`

func TestEncryptRoundTrip(t *testing.T) {
	signingKey := newECKey(t, elliptic.P256(), "server-sig", "sig", "ES256")
	encryptions := []struct {
		name    string
		encrypt func([]byte, jose.JSONWebKey, jose.JSONWebKeySet) (string, error)
		enc     jose.ContentEncryption
	}{
		{"id token", EncryptIDToken, jose.A256CBC_HS512},
		{"userinfo", EncryptUserinfo, jose.A256GCM},
	}
	partnerKeys := []struct {
		curve elliptic.Curve
		alg   jose.KeyAlgorithm
	}{
		{elliptic.P256(), jose.ECDH_ES_A128KW},
		{elliptic.P384(), jose.ECDH_ES_A192KW},
		{elliptic.P521(), jose.ECDH_ES_A256KW},
	}
	for _, encryption := range encryptions {
		for _, partner := range partnerKeys {
			t.Run(encryption.name+" "+string(partner.alg), func(t *testing.T) {
				partnerKey := newECKey(t, partner.curve, "partner-enc", "enc", string(partner.alg))

				token, err := encryption.encrypt([]byte(testClaims), signingKey, publicKeySet(partnerKey))
				if err != nil {
					t.Fatalf("encrypt: %v", err)
				}

				encrypted, err := jose.ParseEncryptedCompact(token, []jose.KeyAlgorithm{partner.alg}, []jose.ContentEncryption{encryption.enc})
				if err != nil {
					t.Fatalf("parse JWE: %v", err)
				}
				header := encrypted.Header
				if header.KeyID != "partner-enc" || header.ExtraHeaders["cty"] != "JWT" {
					t.Errorf("JWE header kid = %q, cty = %v", header.KeyID, header.ExtraHeaders["cty"])
				}
				nested, err := encrypted.Decrypt(partnerKey)
				if err != nil {
					t.Fatalf("decrypt: %v", err)
				}
				signed, err := jose.ParseSignedCompact(string(nested), []jose.SignatureAlgorithm{jose.ES256})
				if err != nil {
					t.Fatalf("parse JWS: %v", err)
				}
				if kid := signed.Signatures[0].Header.KeyID; kid != "server-sig" {
					t.Errorf("JWS kid = %q, want server-sig", kid)
				}
				payload, err := signed.Verify(signingKey.Public())
				if err != nil {
					t.Fatalf("verify: %v", err)
				}
				if string(payload) != testClaims {
					t.Errorf("payload = %s, want %s", payload, testClaims)
				}
			})
		}
	}
}

func TestSelectEncryptionKeyPrefersStrongestCurveThenKeyWrap(t *testing.T) {
	keySet := publicKeySet(
		newECKey(t, elliptic.P521(), "p521-sig", "sig", "ES512"),
		newECKey(t, elliptic.P256(), "p256-a256", "enc", "ECDH-ES+A256KW"),
		newECKey(t, elliptic.P384(), "p384-a128", "enc", "ECDH-ES+A128KW"),
		newECKey(t, elliptic.P384(), "p384-a256", "enc", "ECDH-ES+A256KW"),
		newECKey(t, elliptic.P384(), "p384-a192", "enc", "ECDH-ES+A192KW"),
	)

	key, err := selectEncryptionKey(keySet)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if key.KeyID != "p384-a256" {
		t.Errorf("kid = %q, want p384-a256", key.KeyID)
	}
	if !key.IsPublic() {
		t.Error("selected key is not public")
	}
}

func TestSelectEncryptionKeyAcceptsKeyWithoutUse(t *testing.T) {
	keySet := publicKeySet(
		newECKey(t, elliptic.P521(), "p521-sig", "sig", "ECDH-ES+A256KW"),
		newECKey(t, elliptic.P384(), "p384-no-use", "", "ECDH-ES+A256KW"),
		newECKey(t, elliptic.P256(), "p256-enc", "enc", "ECDH-ES+A256KW"),
	)

	key, err := selectEncryptionKey(keySet)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if key.KeyID != "p384-no-use" {
		t.Errorf("kid = %q, want p384-no-use", key.KeyID)
	}
}

func TestEncryptFailsWithoutUsableEncryptionKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keySet := publicKeySet(
		newECKey(t, elliptic.P256(), "sig-key", "sig", "ECDH-ES+A256KW"),
		newECKey(t, elliptic.P256(), "no-alg", "enc", ""),
		newECKey(t, elliptic.P256(), "direct", "enc", "ECDH-ES"),
		jose.JSONWebKey{Key: rsaKey, KeyID: "rsa", Use: "enc", Algorithm: "RSA-OAEP-256"},
	)
	signingKey := newECKey(t, elliptic.P256(), "server-sig", "sig", "ES256")

	if _, err := EncryptIDToken([]byte(testClaims), signingKey, keySet); !errors.Is(err, ErrNoEncryptionKey) {
		t.Errorf("err = %v, want ErrNoEncryptionKey", err)
	}
}

func TestEncryptFailsWithNonECSigningKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	partnerKeys := publicKeySet(newECKey(t, elliptic.P256(), "partner-enc", "enc", "ECDH-ES+A256KW"))

	if _, err := EncryptIDToken([]byte(testClaims), jose.JSONWebKey{Key: rsaKey}, partnerKeys); err == nil {
		t.Error("err = nil, want signer error")
	}
}

func newECKey(t *testing.T, curve elliptic.Curve, kid, use, alg string) jose.JSONWebKey {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: privateKey, KeyID: kid, Use: use, Algorithm: alg}
}

func publicKeySet(keys ...jose.JSONWebKey) jose.JSONWebKeySet {
	keySet := jose.JSONWebKeySet{}
	for _, key := range keys {
		keySet.Keys = append(keySet.Keys, key.Public())
	}
	return keySet
}
