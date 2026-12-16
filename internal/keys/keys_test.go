package keys_test

import (
	"encoding/json"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/singpass/mockpass/internal/keys"
)

func TestJWKSPublishesFixedPublicSigningKey(t *testing.T) {
	data, err := json.Marshal(keys.JWKS())
	if err != nil {
		t.Fatal(err)
	}

	want := `{"keys":[{"use":"sig","kty":"EC","kid":"mockpass-server-signing-key","crv":"P-256",` +
		`"x":"iYKAXHA9_UzhC43BgxURyzUyuWxGMaiI7AIRdbDp9Tk","y":"LfIQgKzJ6IZXKatId96hM5kHYX5cREzSESTELOsZjDk"}]}`
	if string(data) != want {
		t.Fatalf("JWKS = %s\nwant %s", data, want)
	}
}

func TestSigningKeyVerifiesWithPublishedKey(t *testing.T) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: keys.SigningKey()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Signatures[0].Header.KeyID != "mockpass-server-signing-key" {
		t.Errorf("kid = %q", parsed.Signatures[0].Header.KeyID)
	}
	if _, err := parsed.Verify(keys.JWKS().Keys[0]); err != nil {
		t.Fatalf("verify with published key: %v", err)
	}
}
