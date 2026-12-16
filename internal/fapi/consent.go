package fapi

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/page"
)

const (
	consentSessionIDLength = 32
	consentApprove         = "approve"
	consentCancel          = "cancel"
)

var (
	nonDataScopes = []string{scopeOpenID, scopeUserIdentity}
	consentDenied = url.Values{"error": {"access_denied"}, "error_description": {"Resource owner did not authorise the request"}}
)

func dataScopes(scopes []string) []string {
	return slices.DeleteFunc(slices.Clone(scopes), func(scope string) bool { return slices.Contains(nonDataScopes, scope) })
}

func (h *Handler) askConsent(w http.ResponseWriter, r *http.Request, granted authorization) {
	app := granted.request.app
	if app.AppType != config.AppTypeMyinfo || !app.ConsentShown() || len(dataScopes(granted.request.scopes)) == 0 {
		h.issueCode(w, r, granted)
		return
	}
	sessionID := randomID(consentSessionIDLength)
	h.consents.put(sessionID, granted)
	http.Redirect(w, r, consentPath+"?"+url.Values{"session": {sessionID}}.Encode(), http.StatusSeeOther)
}

func (h *Handler) showConsent(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session")
	granted, found := h.consents.get(sessionID)
	if !found {
		redirectToErrorPage(w, r, errInvalidRequestURI)
		return
	}
	request := granted.request
	page.Render(w, http.StatusOK, "consent", page.ConsentPage{
		Action:  consentPath,
		Session: sessionID,
		AppName: cmp.Or(request.app.Name, request.app.ClientID),
		Purpose: request.app.Purpose,
		Scopes:  dataScopes(request.scopes),
	})
}

func (h *Handler) submitConsent(w http.ResponseWriter, r *http.Request) {
	action := r.PostFormValue("action")
	if action != consentApprove && action != consentCancel {
		redirectToErrorPage(w, r, errInvalidParams)
		return
	}
	granted, found := h.consents.take(r.PostFormValue("session"))
	switch {
	case !found:
		redirectToErrorPage(w, r, errInvalidRequestURI)
	case action == consentApprove:
		h.issueCode(w, r, granted)
	default:
		h.redirectToApp(w, r, granted.request, consentDenied)
	}
}
