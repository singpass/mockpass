package fapi

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/singpass/mockpass/internal/acr"
	"github.com/singpass/mockpass/internal/apierror"
	"github.com/singpass/mockpass/internal/clientauth"
	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/discovery"
	"github.com/singpass/mockpass/internal/scenario"
)

type Handler struct {
	config     *config.Store
	endpoints  discovery.Document
	keys       *clientauth.KeyFetcher
	assertions *clientauth.AssertionVerifier
	proofs     *clientauth.DPoPVerifier
	requests   *store[pushedRequest]
	logins     *store[loginSession]
	consents   *store[authorization]
	codes      *store[authorization]
	autoLogin  string
	nextLogin  nextLoginSlot
	scenarios  *scenario.Switches
}

type Options struct {
	Config     *config.Store
	Issuer     *url.URL
	HTTPClient *http.Client
	AutoLogin  string
	Scenarios  *scenario.Switches
}

func New(options Options) *Handler {
	keyFetcher := clientauth.NewKeyFetcher(options.HTTPClient)
	return &Handler{
		config:     options.Config,
		endpoints:  discovery.New(options.Issuer),
		keys:       keyFetcher,
		assertions: clientauth.NewAssertionVerifier(keyFetcher),
		proofs:     clientauth.NewDPoPVerifier(),
		requests:   newStore[pushedRequest](requestURILifetime),
		logins:     newStore[loginSession](loginSessionLifetime),
		consents:   newStore[authorization](loginSessionLifetime),
		codes:      newStore[authorization](codeLifetime),
		autoLogin:  options.AutoLogin,
		scenarios:  options.Scenarios,
	}
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /fapi/par", h.pushAuthorizationRequest)
	mux.HandleFunc("POST /fapi/token", h.exchangeCode)
	mux.HandleFunc("GET "+userinfoPath, h.userinfo)
	mux.HandleFunc("POST /_mock/next-login", h.armNextLogin)
	mux.HandleFunc("GET "+authorizePath, h.authorize)
	mux.HandleFunc("GET "+loginPath, h.showLogin)
	mux.HandleFunc("POST "+loginPath, h.submitLogin)
	mux.HandleFunc("GET "+consentPath, h.showConsent)
	mux.HandleFunc("POST "+consentPath, h.submitConsent)
	mux.HandleFunc("GET "+errorPagePath, showErrorPage)
}

func findApp(cfg *config.Config, clientID string) (config.App, bool) {
	for _, app := range cfg.Apps {
		if app.ClientID == clientID {
			return app, true
		}
	}
	return config.App{}, false
}

func keySource(jwks config.JWKS) (clientauth.KeySource, error) {
	if jwks.Endpoint != "" {
		return clientauth.KeySource{Endpoint: jwks.Endpoint}, nil
	}
	object, err := json.Marshal(jwks.Object)
	return clientauth.KeySource{Object: object}, err
}

func policyFor(app config.App) acr.Policy {
	policy := acr.Policy{AssuranceLevel: acr.LoA(app.AssuranceLevel)}
	for _, level := range app.AllowedACR {
		policy.AllowedACR = append(policy.AllowedACR, acr.LoA(level))
	}
	for _, method := range app.AuthenticationMethods {
		policy.AuthenticationMethods = append(policy.AuthenticationMethods, acr.AuthenticationMethod(method))
	}
	return policy
}

func randomID(length int) string {
	random := make([]byte, base64.RawURLEncoding.DecodedLen(length)+1)
	_, _ = rand.Read(random)
	return base64.RawURLEncoding.EncodeToString(random)[:length]
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (h *Handler) verifyProof(r *http.Request, target string) (string, error) {
	proof := r.Header.Get("DPoP")
	if proof == "" {
		return "", apiError(http.StatusBadRequest, "invalid_dpop_proof", "Send a DPoP header.")
	}
	jkt, err := h.proofs.Verify(clientauth.DPoPRequest{Proof: proof, Method: http.MethodPost, URL: target})
	switch {
	case errors.Is(err, clientauth.ErrMalformedDPoP):
		return "", apiError(http.StatusBadRequest, "invalid_dpop_proof", err.Error())
	case err != nil:
		return "", apiError(http.StatusUnauthorized, "invalid_dpop_proof", err.Error())
	}
	return jkt, nil
}

func writeFailure(w http.ResponseWriter, err error, state string) {
	var failure apierror.Error
	if !errors.As(err, &failure) {
		failure = apiError(http.StatusInternalServerError, "server_error", err.Error())
	}
	failure.State = state
	apierror.Write(w, failure)
}

func apiError(status int, code, description string) apierror.Error {
	return apierror.Error{Status: status, Code: code, Description: description}
}
