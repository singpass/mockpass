package acr

import (
	"errors"
	"slices"
	"testing"
)

func TestACR(t *testing.T) {
	if got := LoA3.ACR(); got != "urn:singpass:authentication:loa:3" {
		t.Errorf("ACR = %q", got)
	}
}

func TestEffectiveLoA(t *testing.T) {
	policy := Policy{AssuranceLevel: LoA2, AllowedACR: []LoA{LoA2, LoA3}}
	tests := []struct {
		name      string
		acrValues string
		want      LoA
	}{
		{"absent uses assurance level", "", LoA2},
		{"single value", "urn:singpass:authentication:loa:3", LoA3},
		{"first value wins", "urn:singpass:authentication:loa:3 urn:singpass:authentication:loa:2", LoA3},
		{"repeated value", "urn:singpass:authentication:loa:2 urn:singpass:authentication:loa:2", LoA2},
		{"leading and trailing spaces trimmed", "  urn:singpass:authentication:loa:3 ", LoA3},
		{"leading tab and trailing newline trimmed", "\turn:singpass:authentication:loa:3\n", LoA3},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := EffectiveLoA(policy, test.acrValues)
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if got != test.want {
				t.Errorf("LoA = %d, want %d", got, test.want)
			}
		})
	}
}

func TestEffectiveLoARejectsInvalidACRValues(t *testing.T) {
	policy := Policy{AssuranceLevel: LoA2, AllowedACR: []LoA{LoA2, LoA3}}
	tests := []struct {
		name      string
		acrValues string
	}{
		{"unknown level", "urn:singpass:authentication:loa:4"},
		{"unknown level after a disallowed one", "urn:singpass:authentication:loa:1 urn:singpass:authentication:loa:4"},
		{"bare number", "2"},
		{"double space", "urn:singpass:authentication:loa:2  urn:singpass:authentication:loa:3"},
		{"tab separator", "urn:singpass:authentication:loa:2\turn:singpass:authentication:loa:3"},
		{"only spaces", "  "},
		{
			"more than three values",
			"urn:singpass:authentication:loa:2 urn:singpass:authentication:loa:2 " +
				"urn:singpass:authentication:loa:3 urn:singpass:authentication:loa:3",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := EffectiveLoA(policy, test.acrValues); !errors.Is(err, ErrInvalidACRValues) {
				t.Errorf("err = %v, want ErrInvalidACRValues", err)
			}
		})
	}
}

func TestParseACRValuesRejectsEmpty(t *testing.T) {
	if _, err := ParseACRValues(""); !errors.Is(err, ErrInvalidACRValues) {
		t.Errorf("err = %v, want ErrInvalidACRValues", err)
	}
}

func TestEffectiveLoARejectsDisallowedACR(t *testing.T) {
	policy := Policy{AssuranceLevel: LoA2, AllowedACR: []LoA{LoA2, LoA3}}
	for _, acrValues := range []string{
		"urn:singpass:authentication:loa:1",
		"urn:singpass:authentication:loa:2 urn:singpass:authentication:loa:1",
	} {
		t.Run(acrValues, func(t *testing.T) {
			_, err := EffectiveLoA(policy, acrValues)
			if !errors.Is(err, ErrACRNotAllowed) || errors.Is(err, ErrInvalidACRValues) {
				t.Errorf("err = %v, want only ErrACRNotAllowed", err)
			}
		})
	}
}

func TestOfferedAndDefaultMethods(t *testing.T) {
	both := []AuthenticationMethod{QRPasskey, UsernamePassword}
	tests := []struct {
		name        string
		allowed     []AuthenticationMethod
		loa         LoA
		wantOffered []string
	}{
		{"qr-passkey LoA 1", []AuthenticationMethod{QRPasskey}, LoA1, []string{
			"Singpass app QR", "Passkey", "Singpass app QR + Face verification", "Passkey + Face verification",
		}},
		{"qr-passkey LoA 2", []AuthenticationMethod{QRPasskey}, LoA2, []string{
			"Singpass app QR", "Passkey", "Singpass app QR + Face verification", "Passkey + Face verification",
		}},
		{"qr-passkey LoA 3", []AuthenticationMethod{QRPasskey}, LoA3, []string{
			"Singpass app QR + Face verification", "Passkey + Face verification",
		}},
		{"username-password LoA 1", []AuthenticationMethod{UsernamePassword}, LoA1, []string{
			"Password", "Password + SMS OTP", "Password + SMS OTP + Face verification",
		}},
		{"username-password LoA 2", []AuthenticationMethod{UsernamePassword}, LoA2, []string{
			"Password + SMS OTP", "Password + SMS OTP + Face verification",
		}},
		{"username-password LoA 3", []AuthenticationMethod{UsernamePassword}, LoA3, []string{
			"Password + SMS OTP + Face verification",
		}},
		{"both LoA 1", both, LoA1, []string{
			"Singpass app QR", "Passkey", "Password", "Password + SMS OTP",
			"Singpass app QR + Face verification", "Passkey + Face verification", "Password + SMS OTP + Face verification",
		}},
		{"both LoA 2", both, LoA2, []string{
			"Singpass app QR", "Passkey", "Password + SMS OTP",
			"Singpass app QR + Face verification", "Passkey + Face verification", "Password + SMS OTP + Face verification",
		}},
		{"both LoA 3", both, LoA3, []string{
			"Singpass app QR + Face verification", "Passkey + Face verification", "Password + SMS OTP + Face verification",
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy := Policy{AuthenticationMethods: test.allowed}

			offered := OfferedMethods(policy, test.loa)
			if got := labels(offered); !slices.Equal(got, test.wantOffered) {
				t.Errorf("offered = %v, want %v", got, test.wantOffered)
			}
			defaultMethod, ok := DefaultMethod(policy, test.loa)
			if !ok || defaultMethod.Label != test.wantOffered[0] {
				t.Errorf("default = %q, %v, want %q", defaultMethod.Label, ok, test.wantOffered[0])
			}
		})
	}
}

func TestMethodAMRAndLoA(t *testing.T) {
	policy := Policy{AuthenticationMethods: []AuthenticationMethod{QRPasskey, UsernamePassword}}
	want := map[string]struct {
		amr []string
		loa LoA
	}{
		"Singpass app QR":                        {[]string{"swk"}, LoA2},
		"Passkey":                                {[]string{"swk-passkey"}, LoA2},
		"Password":                               {[]string{"pwd"}, LoA1},
		"Password + SMS OTP":                     {[]string{"pwd", "otp-sms"}, LoA2},
		"Singpass app QR + Face verification":    {[]string{"swk", "face"}, LoA3},
		"Passkey + Face verification":            {[]string{"swk-passkey", "face"}, LoA3},
		"Password + SMS OTP + Face verification": {[]string{"pwd", "otp-sms", "face"}, LoA3},
	}

	offered := OfferedMethods(policy, LoA1)
	if len(offered) != len(want) {
		t.Fatalf("offered %d methods, want %d", len(offered), len(want))
	}
	for _, method := range offered {
		if expected := want[method.Label]; !slices.Equal(method.AMR, expected.amr) || method.LoA != expected.loa {
			t.Errorf("%s: amr = %v, LoA = %d, want %v, %d", method.Label, method.AMR, method.LoA, expected.amr, expected.loa)
		}
	}
}

func TestOfferedMethodsDoNotShareAMR(t *testing.T) {
	policy := Policy{AuthenticationMethods: []AuthenticationMethod{QRPasskey}}

	OfferedMethods(policy, LoA2)[0].AMR[0] = "changed"

	if got := OfferedMethods(policy, LoA2)[0].AMR; !slices.Equal(got, []string{"swk"}) {
		t.Errorf("AMR = %v, want [swk]", got)
	}
}

func TestNoMethodsWithoutAuthenticationMethods(t *testing.T) {
	if offered := OfferedMethods(Policy{}, LoA2); len(offered) != 0 {
		t.Errorf("offered = %v, want none", labels(offered))
	}
	if _, ok := DefaultMethod(Policy{}, LoA2); ok {
		t.Error("DefaultMethod ok = true, want false")
	}
}

func labels(methods []Method) []string {
	result := make([]string, 0, len(methods))
	for _, method := range methods {
		result = append(result, method.Label)
	}
	return result
}
