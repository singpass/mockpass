package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/singpass/mockpass/internal/apierror"
	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/discovery"
	"github.com/singpass/mockpass/internal/fapi"
	"github.com/singpass/mockpass/internal/keys"
	"github.com/singpass/mockpass/internal/mockui"
	"github.com/singpass/mockpass/internal/page"
	"github.com/singpass/mockpass/internal/requestlog"
	"github.com/singpass/mockpass/internal/scenario"
	"github.com/singpass/mockpass/internal/startup"
)

const (
	wellKnownCacheControl = "max-age=21600, must-revalidate, no-transform, public"
	clientJWKSTimeout     = 10 * time.Second
	serverError           = "server_error"
	mockPrefix            = "/_mock/"
	fapiPrefix            = "/fapi/"
	outageRetryAfter      = "1"
)

type Options struct {
	Store      *config.Store
	Issuer     *url.URL
	AutoLogin  string
	ConfigPath string
	Release    *startup.ReleaseCheck
	Logger     *slog.Logger
}

func New(options Options) http.Handler {
	store, issuer := options.Store, options.Issuer
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_mock/schema.json", serveConfigSchema)
	mux.Handle("GET /fapi/.well-known/openid-configuration", wellKnownJSON(discovery.New(issuer)))
	mux.Handle("GET "+discovery.KeysPath, wellKnownJSON(keys.JWKS()))
	httpClient := &http.Client{Timeout: clientJWKSTimeout}
	scenarios := scenario.New(options.Logger)
	fapi.New(fapi.Options{
		Config: store, Issuer: issuer, HTTPClient: httpClient, AutoLogin: options.AutoLogin, Scenarios: scenarios,
	}).Register(mux)
	requests := requestlog.New()
	mockui.New(mockui.Options{
		ConfigPath: options.ConfigPath, Store: store, Release: options.Release, Requests: requests, Scenarios: scenarios,
	}).Register(mux)
	return requests.Middleware(singpassOutage(scenarios, failLoud(store, mux)))
}

func serveConfigSchema(w http.ResponseWriter, _ *http.Request) {
	schema, err := config.Schema()
	if err != nil {
		apierror.Write(w, apierror.Error{Status: http.StatusInternalServerError, Code: serverError, Description: err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/schema+json")
	_, _ = w.Write(schema)
}

func failLoud(store *config.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := store.Current()
		switch {
		case err == nil, strings.HasPrefix(r.URL.Path, mockPrefix):
			next.ServeHTTP(w, r)
		case slices.Contains(fapi.PagePaths, r.URL.Path):
			page.Render(w, http.StatusInternalServerError, "error", page.ErrorPage{
				Error:  serverError,
				Detail: "[mock] The mockpass config file is invalid. Fix it and retry:\n" + err.Error(),
			})
		default:
			apierror.Write(w, apierror.Error{Status: http.StatusInternalServerError, Code: serverError, Description: err.Error()})
		}
	})
}

// live has no outage switch; status, error and Retry-After copy its only 503, a session-lock failure
func singpassOutage(scenarios *scenario.Switches, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		singpassPath := strings.HasPrefix(r.URL.Path, fapiPrefix) || r.URL.Path == discovery.KeysPath
		if !singpassPath || !scenarios.Fires(scenario.SingpassUnavailable, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Retry-After", outageRetryAfter)
		apierror.Write(w, apierror.Error{
			Status:      http.StatusServiceUnavailable,
			Code:        "internal_server_error",
			Description: "The Singpass unavailable scenario is on. Turn it off at /_mock/scenarios.",
		})
	})
}

func wellKnownJSON(document any) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", wellKnownCacheControl)
		_ = json.NewEncoder(w).Encode(document)
	})
}
