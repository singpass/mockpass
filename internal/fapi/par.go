package fapi

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v4"

	"github.com/singpass/mockpass/internal/acr"
	"github.com/singpass/mockpass/internal/apierror"
	"github.com/singpass/mockpass/internal/clientauth"
	"github.com/singpass/mockpass/internal/config"
)

const (
	requestURIPrefix    = "urn:ietf:params:oauth:request_uri:"
	requestURIIDLength  = 21
	requestURILifetime  = 60 * time.Second
	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	clientIDLength      = 32
	maxParamLength      = 255
	maxContextMessage   = 100
	scopeOpenID         = "openid"
	scopeUserIdentity   = "user.identity"
)

var (
	statePattern     = regexp.MustCompile(`^[A-Za-z0-9/+_\-=.]+$`)
	base64URL43      = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	loginScopes      = []string{scopeOpenID, scopeUserIdentity, "name", "email", "mobileno"}
	forbiddenMessage = "<>`\\"
)

type pushedRequest struct {
	config        *config.Config
	app           config.App
	redirectURI   string
	scopes        []string
	state         string
	nonce         string
	codeChallenge string
	dpopJKT       string
	loa           acr.LoA
}

type pushedResponse struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int    `json:"expires_in"`
}

func (h *Handler) pushAuthorizationRequest(w http.ResponseWriter, r *http.Request) {
	pushed, err := h.validatePushedRequest(r)
	if err != nil {
		writeFailure(w, err, r.PostForm.Get("state"))
		return
	}
	requestURI := requestURIPrefix + randomID(requestURIIDLength)
	h.requests.put(requestURI, pushed)
	writeJSON(w, http.StatusCreated, pushedResponse{RequestURI: requestURI, ExpiresIn: int(requestURILifetime.Seconds())})
}

func (h *Handler) validatePushedRequest(r *http.Request) (pushedRequest, error) {
	if err := r.ParseForm(); err != nil {
		return pushedRequest{}, badRequest("the body must be application/x-www-form-urlencoded: %v", err)
	}
	form := r.PostForm
	if err := checkPushedBody(form); err != nil {
		return pushedRequest{}, err
	}
	scopes := strings.Split(form.Get("scope"), " ")
	if !slices.Contains(scopes, scopeOpenID) {
		return pushedRequest{}, apiError(http.StatusBadRequest, "invalid_scope", "scope must include openid.")
	}
	cfg, err := h.config.Current()
	if err != nil {
		return pushedRequest{}, err
	}
	app, found := findApp(cfg, form.Get("client_id"))
	if !found || !app.IsEnabled() {
		return pushedRequest{}, apiError(http.StatusUnauthorized, "invalid_client",
			fmt.Sprintf("No enabled app with client_id %q in the mockpass config.", form.Get("client_id")))
	}
	audiences := []string{h.endpoints.Issuer, h.endpoints.PushedAuthorizationRequestEndpoint, h.endpoints.TokenEndpoint}
	if _, _, err := h.verifyAssertion(r, app, audiences...); err != nil {
		return pushedRequest{}, err
	}
	if err := checkScopes(app, scopes); err != nil {
		return pushedRequest{}, err
	}
	if !slices.Contains(app.RedirectURLs, form.Get("redirect_uri")) {
		return pushedRequest{}, apiError(http.StatusBadRequest, "invalid_request",
			fmt.Sprintf("redirect_uri %q is not registered for this app; it must match one of redirectUrls exactly.", form.Get("redirect_uri")))
	}
	dpopJKT, err := h.boundDPoPKey(r)
	if err != nil {
		return pushedRequest{}, err
	}
	loa, err := acr.EffectiveLoA(policyFor(app), singleValue(form, "acr_values"))
	if err != nil {
		return pushedRequest{}, apiError(http.StatusBadRequest, "invalid_request", fmt.Sprintf("%v; see allowedAcr.", err))
	}
	if err := checkContextType(app, form); err != nil {
		return pushedRequest{}, err
	}
	return pushedRequest{
		config:        cfg,
		app:           app,
		redirectURI:   form.Get("redirect_uri"),
		scopes:        scopes,
		state:         form.Get("state"),
		nonce:         form.Get("nonce"),
		codeChallenge: form.Get("code_challenge"),
		dpopJKT:       dpopJKT,
		loa:           loa,
	}, nil
}

func checkPushedBody(form url.Values) error {
	switch {
	case len(form.Get("client_id")) != clientIDLength:
		return badRequest("client_id must be exactly %d characters.", clientIDLength)
	case form.Get("response_type") != "code":
		return badRequest("response_type must be code.")
	case !hasLength(form.Get("redirect_uri"), maxParamLength):
		return badRequest("redirect_uri is required, at most %d characters.", maxParamLength)
	case form.Get("scope") == "":
		return apiError(http.StatusBadRequest, "invalid_scope", "scope is required.")
	case form.Has("state") && (!hasLength(form.Get("state"), maxParamLength) || !statePattern.MatchString(form.Get("state"))):
		return badRequest("state must be 1 to %d characters of A-Z, a-z, 0-9 and /+_-=.", maxParamLength)
	case form.Has("nonce") && !hasLength(form.Get("nonce"), maxParamLength):
		return badRequest("nonce must be 1 to %d characters.", maxParamLength)
	case !base64URL43.MatchString(form.Get("code_challenge")):
		return badRequest("code_challenge must be 43 base64url characters (S256 of the code_verifier).")
	case form.Get("code_challenge_method") != "S256":
		return badRequest("code_challenge_method must be S256.")
	case form.Get("client_assertion_type") != clientAssertionType:
		return badRequest("client_assertion_type must be %s.", clientAssertionType)
	case form.Get("client_assertion") == "":
		return badRequest("client_assertion is required.")
	case form.Has("dpop_jkt") && !base64URL43.MatchString(form.Get("dpop_jkt")):
		return badRequest("dpop_jkt must be the 43-character base64url SHA-256 JWK thumbprint.")
	case form.Has("authentication_context_type") && form.Get("authentication_context_type") == "":
		return badRequest("authentication_context_type must not be empty.")
	case form.Has("authentication_context_message") && !isContextMessage(form.Get("authentication_context_message")):
		return badRequest("authentication_context_message must be 1 to %d printable ASCII characters without < > ` or \\.", maxContextMessage)
	}
	if acrValues, present := form["acr_values"]; present && len(acrValues) == 1 {
		if _, err := acr.ParseACRValues(acrValues[0]); err != nil {
			return badRequest("%v; send 1 to 3 space-separated urn:singpass:authentication:loa:N values.", err)
		}
	}
	return nil
}

func (h *Handler) verifyAssertion(r *http.Request, app config.App, audiences ...string) (jose.JSONWebKeySet, clientauth.KeySource, error) {
	source, err := keySource(app.JWKS)
	if err != nil {
		return jose.JSONWebKeySet{}, source, err
	}
	keys, err := h.assertions.Verify(r.Context(), clientauth.AssertionRequest{
		ClientID:  app.ClientID,
		Assertion: r.PostForm.Get("client_assertion"),
		Keys:      source,
		Audiences: audiences,
	})
	switch {
	case err == nil:
		return keys, source, nil
	case errors.Is(err, clientauth.ErrKeysUnavailable) && source.Endpoint != "":
		return keys, source, apiError(http.StatusBadGateway, "upstream_dependency_error", err.Error())
	case errors.Is(err, clientauth.ErrKeysUnavailable):
		return keys, source, apiError(http.StatusInternalServerError, "server_error", err.Error())
	default:
		return keys, source, apiError(http.StatusBadRequest, "invalid_client", err.Error())
	}
}

func checkScopes(app config.App, scopes []string) error {
	if unregistered := slices.DeleteFunc(slices.Clone(scopes), func(scope string) bool {
		return slices.Contains(app.Scopes, scope)
	}); len(unregistered) > 0 {
		return apiError(http.StatusBadRequest, "invalid_scope",
			fmt.Sprintf("The scopes %q are not registered for your app; add them to scopes in the mockpass config.", unregistered))
	}
	if app.AppType == config.AppTypeLogin && slices.ContainsFunc(scopes, func(scope string) bool {
		return !slices.Contains(loginScopes, scope)
	}) {
		return apiError(http.StatusBadRequest, "invalid_scope", "Scopes requested are required to be Login scopes.")
	}
	return nil
}

func (h *Handler) boundDPoPKey(r *http.Request) (string, error) {
	bodyJKT := r.PostForm.Get("dpop_jkt")
	if r.Header.Get("DPoP") == "" {
		if bodyJKT == "" {
			return "", apiError(http.StatusBadRequest, "invalid_request", "Send a DPoP header or a dpop_jkt body field.")
		}
		return bodyJKT, nil
	}
	proofJKT, err := h.verifyProof(r, h.endpoints.PushedAuthorizationRequestEndpoint)
	switch {
	case err != nil:
		return "", err
	case bodyJKT != "" && bodyJKT != proofJKT:
		return "", apiError(http.StatusBadRequest, "invalid_dpop_proof", "dpop_jkt does not match the DPoP header key.")
	}
	return proofJKT, nil
}

func checkContextType(app config.App, form url.Values) error {
	contextType := form.Get("authentication_context_type")
	switch app.AppType {
	case config.AppTypeLogin:
		if !slices.Contains(app.AuthenticationContextTypes, contextType) {
			return apiError(http.StatusBadRequest, "invalid_request",
				fmt.Sprintf("Requested authentication context type %q is not registered; see authenticationContextTypes.", contextType))
		}
	case config.AppTypeMyinfo:
		if form.Has("authentication_context_type") || form.Has("authentication_context_message") {
			return apiError(http.StatusBadRequest, "invalid_request",
				"Myinfo apps must not send authentication_context_type or authentication_context_message.")
		}
	}
	return nil
}

func singleValue(form url.Values, name string) string {
	if values := form[name]; len(values) == 1 {
		return values[0]
	}
	return ""
}

func hasLength(value string, maximum int) bool {
	length := utf8.RuneCountInString(value)
	return length >= 1 && length <= maximum
}

func isContextMessage(message string) bool {
	if !hasLength(message, maxContextMessage) {
		return false
	}
	for _, char := range message {
		if char < ' ' || char > '~' || strings.ContainsRune(forbiddenMessage, char) {
			return false
		}
	}
	return true
}

func badRequest(format string, args ...any) apierror.Error {
	return apiError(http.StatusBadRequest, "bad_request", fmt.Sprintf(format, args...))
}
