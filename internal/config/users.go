package config

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"uuid"

	"github.com/singpass/mockpass/internal/myinfo"
)

const (
	AccountTypeStandard AccountType = "standard"
	AccountTypeForeign  AccountType = "foreign"
)

const (
	fieldUINFIN       = "uinfin"
	fieldUUID         = "uuid"
	fieldAccountType  = "accountType"
	fieldForeignID    = "foreignId"
	fieldForeignIDCOI = "foreignIdCoi"
	fieldMyinfo       = "myinfo"
)

const (
	uuidVersionMask = 0x0f
	uuidVersion8    = 0x80
	uuidVariantMask = 0x3f
	uuidVariantRFC  = 0x80
)

var AccountTypes = []AccountType{AccountTypeStandard, AccountTypeForeign}

var derivedAttributes = []string{fieldUINFIN, "partialuinfin"}

var userUUIDNamespace = uuid.MustParse("3f6b8f0e-5c1a-4f7e-9d2b-8a4c6e1f0b37")

func applyUserDefaults(users []User) {
	for i := range users {
		users[i].UINFIN = strings.TrimSpace(users[i].UINFIN)
		if users[i].UUID == "" {
			users[i].UUID = derivedUUID(users[i].UINFIN)
		} else if parsed, err := uuid.Parse(users[i].UUID); err == nil {
			users[i].UUID = parsed.String()
		}
		if users[i].AccountType == "" {
			users[i].AccountType = AccountTypeStandard
		}
	}
}

// UUIDv8 (RFC 9562 custom) over SHA-256, so a user keeps one uuid across restarts without a stored value
func derivedUUID(uinfin string) string {
	sum := sha256.Sum256(append(userUUIDNamespace[:], strings.ToUpper(uinfin)...))
	var derived uuid.UUID
	copy(derived[:], sum[:len(derived)])
	derived[6] = derived[6]&uuidVersionMask | uuidVersion8
	derived[8] = derived[8]&uuidVariantMask | uuidVariantRFC
	return derived.String()
}

func userIssues(users []User) []Issue {
	var issues []Issue
	seenUINFINs := make(map[string]bool, len(users))
	seenUUIDs := make(map[uuid.UUID]bool, len(users))
	for index, user := range users {
		add := func(field, message string) {
			issues = append(issues, Issue{Section: "users", Index: index, Field: field, Message: message})
		}
		uinfin := strings.ToUpper(strings.TrimSpace(user.UINFIN))
		switch {
		case uinfin == "":
			add(fieldUINFIN, "uinfin is required.")
			continue
		case seenUINFINs[uinfin]:
			add(fieldUINFIN, "uinfin must be unique.")
			continue
		}
		seenUINFINs[uinfin] = true
		switch parsed, err := uuid.Parse(user.UUID); {
		case user.UUID == "":
		case err != nil:
			add(fieldUUID, "uuid must be a valid UUID.")
		case seenUUIDs[parsed]:
			add(fieldUUID, "uuid must be unique.")
		default:
			seenUUIDs[parsed] = true
		}
		if user.AccountType != "" && !slices.Contains(AccountTypes, user.AccountType) {
			add(fieldAccountType, "accountType must be standard or foreign.")
		}
		// live auth-server fails an SFA login when either is missing; it ignores them on standard accounts
		if user.AccountType == AccountTypeForeign {
			if strings.TrimSpace(user.ForeignID) == "" {
				add(fieldForeignID, "foreignId is required for foreign accounts.")
			}
			if strings.TrimSpace(user.ForeignIDCOI) == "" {
				add(fieldForeignIDCOI, "foreignIdCoi is required for foreign accounts.")
			}
		}
		for _, name := range derivedAttributes {
			if _, set := user.Myinfo[name]; set {
				add(fieldMyinfo+"."+name, fmt.Sprintf("myinfo.%s comes from the user's uinfin; set uinfin instead.", name))
			}
		}
		for _, path := range myinfo.UnknownKeys(user.Myinfo) {
			add(fieldMyinfo+"."+path, fmt.Sprintf("myinfo.%s is not a Myinfo v5 key; check its spelling.", path))
		}
	}
	return issues
}
