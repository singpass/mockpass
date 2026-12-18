package fapi

import (
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/singpass/mockpass/internal/page"
)

const (
	requestURILength     = len(requestURIPrefix) + requestURIIDLength
	loginSessionLifetime = 10 * time.Minute
	loginSessionIDLength = 32
	authorizePath        = "/fapi/auth"
	loginPath            = "/fapi/login"
	consentPath          = "/fapi/consent"
	userinfoPath         = "/fapi/userinfo"
	errorPagePath        = "/fapi/error"
)

var PagePaths = []string{authorizePath, loginPath, consentPath, errorPagePath}

type authorizeError struct {
	error     string
	errorCode string
}

var (
	errInvalidRequestURI = authorizeError{error: "invalid_request_uri", errorCode: "PX-E0013"}
	errInvalidParams     = authorizeError{error: "invalid_request", errorCode: "PX-E1000"}
)

type loginSession struct {
	request pushedRequest
	problem string
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	clientID, requestURI := query.Get("client_id"), query.Get("request_uri")
	if len(clientID) != clientIDLength || len(requestURI) != requestURILength {
		redirectToErrorPage(w, r, errInvalidParams)
		return
	}
	if !strings.HasPrefix(requestURI, requestURIPrefix) {
		redirectToErrorPage(w, r, errInvalidRequestURI)
		return
	}
	pushed, found := h.requests.take(requestURI)
	if !found {
		redirectToErrorPage(w, r, errInvalidRequestURI)
		return
	}
	if pushed.app.ClientID != clientID {
		redirectToErrorPage(w, r, errInvalidParams)
		return
	}
	granted, problem, loggedIn := h.automaticLogin(pushed)
	if loggedIn {
		h.issueCode(w, r, granted)
		return
	}
	sessionID := randomID(loginSessionIDLength)
	h.logins.put(sessionID, loginSession{request: pushed, problem: problem})
	http.Redirect(w, r, loginPath+"?"+url.Values{"session": {sessionID}}.Encode(), http.StatusSeeOther)
}

func redirectToErrorPage(w http.ResponseWriter, r *http.Request, failure authorizeError) {
	query := url.Values{"error": {failure.error}, "error_code": {failure.errorCode}, "request_id": {uuid.NewV4().String()}}
	http.Redirect(w, r, errorPagePath+"?"+query.Encode(), http.StatusSeeOther)
}

func showErrorPage(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	page.Render(w, http.StatusOK, "error", page.ErrorPage{
		Error:     query.Get("error"),
		ErrorCode: query.Get("error_code"),
		RequestID: query.Get("request_id"),
	})
}
