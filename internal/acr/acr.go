package acr

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

type LoA int

const (
	LoA1 LoA = iota + 1
	LoA2
	LoA3
)

const maxACRValues = 3

var (
	ErrInvalidACRValues = errors.New("invalid acr_values")
	ErrACRNotAllowed    = errors.New("acr_values not allowed for this app")
)

func (loa LoA) ACR() string {
	return fmt.Sprintf("urn:singpass:authentication:loa:%d", loa)
}

type AuthenticationMethod string

const (
	QRPasskey        AuthenticationMethod = "qr-passkey"
	UsernamePassword AuthenticationMethod = "username-password"
)

type Policy struct {
	AssuranceLevel        LoA
	AllowedACR            []LoA
	AuthenticationMethods []AuthenticationMethod
}

type Method struct {
	Label     string
	AMR       []string
	LoA       LoA
	allowedBy AuthenticationMethod
}

const (
	amrQR       = "swk"
	amrPasskey  = "swk-passkey"
	amrPassword = "pwd"
	amrSMSOTP   = "otp-sms"
	amrFace     = "face"
)

var methods = []Method{
	{Label: "Singpass app QR", AMR: []string{amrQR}, LoA: LoA2, allowedBy: QRPasskey},
	{Label: "Passkey", AMR: []string{amrPasskey}, LoA: LoA2, allowedBy: QRPasskey},
	{Label: "Password", AMR: []string{amrPassword}, LoA: LoA1, allowedBy: UsernamePassword},
	{Label: "Password + SMS OTP", AMR: []string{amrPassword, amrSMSOTP}, LoA: LoA2, allowedBy: UsernamePassword},
	{Label: "Singpass app QR + Face verification", AMR: []string{amrQR, amrFace}, LoA: LoA3, allowedBy: QRPasskey},
	{Label: "Passkey + Face verification", AMR: []string{amrPasskey, amrFace}, LoA: LoA3, allowedBy: QRPasskey},
	{Label: "Password + SMS OTP + Face verification", AMR: []string{amrPassword, amrSMSOTP, amrFace}, LoA: LoA3, allowedBy: UsernamePassword},
}

func EffectiveLoA(policy Policy, acrValues string) (LoA, error) {
	if acrValues == "" {
		return policy.AssuranceLevel, nil
	}
	levels, err := ParseACRValues(acrValues)
	if err != nil {
		return 0, err
	}
	for _, loa := range levels {
		if !slices.Contains(policy.AllowedACR, loa) {
			return 0, fmt.Errorf("%w: %s", ErrACRNotAllowed, loa.ACR())
		}
	}
	return levels[0], nil
}

func ParseACRValues(acrValues string) ([]LoA, error) {
	requested := strings.Split(strings.TrimSpace(acrValues), " ")
	if len(requested) > maxACRValues {
		return nil, fmt.Errorf("%w: at most %d values allowed, got %d", ErrInvalidACRValues, maxACRValues, len(requested))
	}
	levels := make([]LoA, 0, len(requested))
	for _, value := range requested {
		loa, err := parseACR(value)
		if err != nil {
			return nil, err
		}
		levels = append(levels, loa)
	}
	return levels, nil
}

func OfferedMethods(policy Policy, loa LoA) []Method {
	var offered []Method
	for _, method := range methods {
		if method.LoA >= loa && slices.Contains(policy.AuthenticationMethods, method.allowedBy) {
			method.AMR = slices.Clone(method.AMR)
			offered = append(offered, method)
		}
	}
	return offered
}

func DefaultMethod(policy Policy, loa LoA) (Method, bool) {
	offered := OfferedMethods(policy, loa)
	if len(offered) == 0 {
		return Method{}, false
	}
	return offered[0], true
}

func parseACR(value string) (LoA, error) {
	for _, loa := range []LoA{LoA1, LoA2, LoA3} {
		if loa.ACR() == value {
			return loa, nil
		}
	}
	return 0, fmt.Errorf("%w: unknown value %q", ErrInvalidACRValues, value)
}
