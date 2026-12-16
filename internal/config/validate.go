package config

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	ProfileSTG Profile = "stg"
	ProfilePRD Profile = "prd"

	AppTypeLogin  AppType = "login"
	AppTypeMyinfo AppType = "myinfo"

	AuthMethodQRPasskey        AuthMethod = "qr-passkey"
	AuthMethodUsernamePassword AuthMethod = "username-password"
)

const (
	clientIDLength    = 32
	maxRedirectURLs   = 300
	maxPurposeLength  = 350
	minAssuranceLevel = 1
	schemeHTTP        = "http"
	schemeHTTPS       = "https"
	maxAssuranceLevel = 3
)

const (
	fieldClientID       = "clientId"
	fieldAppType        = "appType"
	fieldContextTypes   = "authenticationContextTypes"
	fieldPurpose        = "purpose"
	fieldAssuranceLevel = "assuranceLevel"
	fieldAllowedACR     = "allowedAcr"
	fieldAuthMethods    = "authenticationMethods"
	fieldRedirectURLs   = "redirectUrls"
	fieldJWKS           = "jwks"
	fieldProfile        = "profile"
)

var (
	Profiles    = []Profile{ProfileSTG, ProfilePRD}
	AppTypes    = []AppType{AppTypeLogin, AppTypeMyinfo}
	AuthMethods = []AuthMethod{AuthMethodQRPasskey, AuthMethodUsernamePassword}
)

var ContextTypes = []string{
	"CPF_CHANGE_PAYMENT_MODE",
	"CPF_CHANGE_DAILY_WITHDRAWAL_LIMIT",
	"CPF_PROFILE_UPDATE",
	"CPF_LINK_BANK_ACCOUNT",
	"CPF_FUNDS_TRANSFER",
	"BANK_CASA_OPENING",
	"BANK_CASA_INITIAL_USAGE",
	"BANK_CARD_APPLICATION",
	"BANK_CARD_INITIAL_USAGE",
	"BANK_LOAN_APPLICATION",
	"BANK_ADD_LOCAL_RECIPIENT",
	"BANK_ADD_OVERSEAS_RECIPIENT",
	"BANK_INCREASE_TRANSFER_LIMIT",
	"BANK_REPORT_FRAUD_SUSPICIOUS_ACTIVITY",
	"BANK_FUNDS_TRANSFER_LOCAL",
	"BANK_REMIT_MONEY_OVERSEAS",
	"BANK_REPORT_LOST_CARD",
	"BANK_CHANGE_NOTIFICATION_METHOD",
	"BANK_INCREASE_CREDIT_CARD_LIMIT",
	"BANK_REQUEST_CASH_ADVANCE",
	"BANK_INCREASE_INFLOW_OUTFLOW",
	"BANK_ACTIVATE_DORMANT_ACCOUNT",
	"BANK_LOGIN_NEW_DEVICE",
	"BANK_LOGIN_UNFAMILIAR_IP",
	"BANK_UPDATE_USER_INFORMATION",
	"BANK_NEW_DEVICE_REGISTRATION",
	"BANK_UNLOCK_MONEY_LOCK",
	"BANK_GOOGLE_PAY_APPLE_PAY_CARD_ONBOARDING",
	"TELCO_SIM_CARD_APPLICATION",
	"TELCO_SIM_CARD_ACTIVATION",
	"TELCO_CHANGE_ACCOUNT_DETAILS",
	"TELCO_ACTIVATE_ROAMING",
	"TELCO_CHANGE_NOTIFICATION_METHOD",
	"FI_ACCOUNT_OPENING",
	"FI_LINK_BANK_ACCOUNT",
	"FI_INCREASE_TRANSFER_LIMIT",
	"FI_INCREASE_WITHDRAWAL_LIMIT",
	"FI_INITIATE_DEPOSIT",
	"APP_PAYMENT_DEFAULT",
	"APP_ACCOUNT_PASSWORD_CHANGE_DEFAULT",
	"APP_ACCOUNT_PASSWORD_RESET_DEFAULT",
	"APP_ACCOUNT_DETAILS_CHANGE_DEFAULT",
	"APP_ONBOARDING_DEFAULT",
	"APP_AUTHENTICATION_DEFAULT",
}

var (
	clientIDPattern         = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	forbiddenHostSubstrings = []string{"singpass", "corppass", "myinfo"}
)

type Issue struct {
	Section string
	Index   int
	Field   string
	Message string
}

func (issue Issue) Location() string {
	if issue.Section == "" {
		return issue.Field
	}
	return fmt.Sprintf("%s[%d].%s", issue.Section, issue.Index, issue.Field)
}

type fieldIssue struct {
	field   string
	message string
}

func (app App) IsEnabled() bool {
	return app.Enabled == nil || *app.Enabled
}

func (app App) ConsentShown() bool {
	return app.ShowConsent == nil || *app.ShowConsent
}

func Validate(config *Config) []Issue {
	var issues []Issue
	if !slices.Contains(Profiles, config.Profile) {
		issues = append(issues, Issue{Field: fieldProfile, Message: "profile must be stg or prd."})
	}
	issues = append(issues, userIssues(config.Users)...)
	seenClientIDs := make(map[string]bool, len(config.Apps))
	for index, app := range config.Apps {
		for _, found := range appIssues(app, config.Profile) {
			issues = append(issues, Issue{Section: "apps", Index: index, Field: found.field, Message: found.message})
		}
		if seenClientIDs[app.ClientID] {
			issues = append(issues, Issue{Section: "apps", Index: index, Field: fieldClientID, Message: "clientId must be unique."})
		}
		seenClientIDs[app.ClientID] = true
	}
	return issues
}

func appIssues(app App, profile Profile) []fieldIssue {
	return slices.Concat(
		clientIDIssues(app.ClientID),
		appTypeIssues(app),
		assuranceIssues(app.AssuranceLevel, app.AllowedACR),
		methodIssues(app.AuthenticationMethods),
		redirectIssues(app.RedirectURLs, profile),
		jwksIssues(app.JWKS),
	)
}

func clientIDIssues(clientID string) []fieldIssue {
	switch {
	case len(clientID) != clientIDLength:
		return []fieldIssue{{fieldClientID, "clientId must contain exactly 32 characters."}}
	case !clientIDPattern.MatchString(clientID):
		return []fieldIssue{{fieldClientID, "Client ID should contain only alphanumeric characters, underscores, or hyphens."}}
	default:
		return nil
	}
}

func appTypeIssues(app App) []fieldIssue {
	var issues []fieldIssue
	switch app.AppType {
	case AppTypeLogin:
		for _, contextType := range app.AuthenticationContextTypes {
			if !slices.Contains(ContextTypes, contextType) {
				issues = append(issues, fieldIssue{fieldContextTypes,
					fmt.Sprintf("authenticationContextTypes has an unknown value %q.", contextType)})
			}
		}
		if app.Purpose != "" {
			issues = append(issues, fieldIssue{fieldPurpose, "purpose must be empty for Login apps."})
		}
	case AppTypeMyinfo:
		if len(app.AuthenticationContextTypes) > 0 {
			issues = append(issues, fieldIssue{fieldContextTypes, "authenticationContextTypes must be empty for Myinfo apps."})
		}
		if strings.TrimSpace(app.Purpose) == "" {
			issues = append(issues, fieldIssue{fieldPurpose, "Myinfo apps must have exactly 1 purpose."})
		} else if utf8.RuneCountInString(app.Purpose) > maxPurposeLength {
			issues = append(issues, fieldIssue{fieldPurpose, "purpose must contain at most 350 characters."})
		}
	default:
		issues = append(issues, fieldIssue{fieldAppType, "appType must be login or myinfo."})
	}
	return issues
}

func assuranceIssues(assuranceLevel int, allowedACR []int) []fieldIssue {
	var issues []fieldIssue
	if !isAssuranceLevel(assuranceLevel) {
		issues = append(issues, fieldIssue{fieldAssuranceLevel, "assuranceLevel must be 1, 2 or 3."})
	}
	switch {
	case len(allowedACR) == 0:
		issues = append(issues, fieldIssue{fieldAllowedACR, "allowedAcr must have at least one entry."})
	case slices.ContainsFunc(allowedACR, func(acr int) bool { return !isAssuranceLevel(acr) }):
		issues = append(issues, fieldIssue{fieldAllowedACR, "allowedAcr values must be 1, 2 or 3."})
	case slices.ContainsFunc(allowedACR, func(acr int) bool { return acr < assuranceLevel }):
		issues = append(issues, fieldIssue{fieldAllowedACR, "allowedAcr must not be lower than assuranceLevel."})
	}
	return issues
}

func isAssuranceLevel(level int) bool {
	return level >= minAssuranceLevel && level <= maxAssuranceLevel
}

func methodIssues(methods []AuthMethod) []fieldIssue {
	if len(methods) == 0 {
		return []fieldIssue{{fieldAuthMethods, "Cannot exclude every login method."}}
	}
	var issues []fieldIssue
	for _, method := range methods {
		if !slices.Contains(AuthMethods, method) {
			issues = append(issues, fieldIssue{fieldAuthMethods,
				fmt.Sprintf("authenticationMethods has an unknown value %q; use qr-passkey or username-password.", method)})
		}
	}
	return issues
}

func redirectIssues(redirectURLs []string, profile Profile) []fieldIssue {
	switch {
	case len(redirectURLs) == 0:
		return []fieldIssue{{fieldRedirectURLs, "redirectUrls must have at least one entry."}}
	case len(redirectURLs) > maxRedirectURLs:
		return []fieldIssue{{fieldRedirectURLs, "redirectUrls must contain at most 300 entries."}}
	}
	var issues []fieldIssue
	for _, redirectURL := range redirectURLs {
		if message := redirectURLIssue(redirectURL, profile); message != "" {
			issues = append(issues, fieldIssue{fieldRedirectURLs, fmt.Sprintf("%s (%s)", message, redirectURL)})
		}
	}
	return issues
}

func redirectURLIssue(redirectURL string, profile Profile) string {
	parsed, err := url.Parse(redirectURL)
	switch {
	case err != nil || parsed.Scheme == "":
		return "Invalid redirect URL. String value could not be parsed as a URL."
	case profile == ProfilePRD && parsed.Scheme != schemeHTTPS:
		return "Invalid redirect URL. Only HTTPS URLs are allowed."
	case !isHTTPScheme(parsed.Scheme):
		return "Invalid redirect URL. Only HTTP and HTTPS URLs are allowed."
	case parsed.Hostname() == "":
		return "Invalid redirect URL. String value could not be parsed as a URL."
	case slices.ContainsFunc(forbiddenHostSubstrings, func(forbidden string) bool {
		return strings.Contains(strings.ToLower(parsed.Hostname()), forbidden)
	}):
		return `Invalid redirect URL. Please do not include the substrings "singpass", "corppass", or "myinfo" (case-insensitive).`
	default:
		return ""
	}
}

func jwksIssues(jwks JWKS) []fieldIssue {
	if (jwks.Endpoint == "") == (jwks.Object == nil) {
		return []fieldIssue{{fieldJWKS, "jwks must have either endpoint or object."}}
	}
	if jwks.Endpoint != "" && !isHTTPURL(jwks.Endpoint) {
		return []fieldIssue{{fieldJWKS, "Invalid JWKS endpoint. String value could not be parsed as a URL."}}
	}
	if keys, isList := jwks.Object["keys"].([]any); jwks.Object != nil && (!isList || len(keys) == 0) {
		return []fieldIssue{{fieldJWKS, "jwks.object must have a non-empty keys list."}}
	}
	return nil
}

func isHTTPURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && isHTTPScheme(parsed.Scheme) && parsed.Hostname() != ""
}

func isHTTPScheme(scheme string) bool {
	return scheme == schemeHTTP || scheme == schemeHTTPS
}
