package fapi

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/singpass/mockpass/internal/acr"
	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/page"
)

const (
	codeLength   = 43
	codeLifetime = 60 * time.Second
)

type authorization struct {
	request pushedRequest
	user    config.User
	method  acr.Method
}

func (h *Handler) showLogin(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session")
	session, found := h.logins.get(sessionID)
	if !found {
		redirectToErrorPage(w, r, errInvalidRequestURI)
		return
	}
	renderLogin(w, sessionID, session.request, readLastLogin(r), session.problem)
}

func (h *Handler) submitLogin(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PostFormValue("session")
	session, found := h.logins.take(sessionID)
	if !found {
		redirectToErrorPage(w, r, errInvalidRequestURI)
		return
	}
	request := session.request
	posted := lastLogin{uinfin: r.PostFormValue("uinfin"), amr: r.PostFormValue("amr")}
	user, userFound := findUser(request.config, posted.uinfin)
	method, methodFound := offeredMethod(request, posted.amr)
	switch {
	case !userFound:
		h.retryLogin(w, sessionID, session, posted, "Pick a user from the list.")
	case !methodFound:
		h.retryLogin(w, sessionID, session, posted, "Pick one of the offered login methods.")
	default:
		granted := authorization{request: request, user: user, method: method}
		rememberLogin(w, granted)
		h.askConsent(w, r, granted)
	}
}

func (h *Handler) retryLogin(w http.ResponseWriter, sessionID string, session loginSession, selected lastLogin, problem string) {
	session.problem = problem
	h.logins.put(sessionID, session)
	renderLogin(w, sessionID, session.request, selected, problem)
}

func (h *Handler) issueCode(w http.ResponseWriter, r *http.Request, granted authorization) {
	code := randomID(codeLength)
	h.codes.put(code, granted)
	h.redirectToApp(w, r, granted.request, url.Values{"code": {code}})
}

func (h *Handler) redirectToApp(w http.ResponseWriter, r *http.Request, request pushedRequest, params url.Values) {
	target, err := url.Parse(request.redirectURI)
	if err != nil {
		redirectToErrorPage(w, r, errInvalidParams)
		return
	}
	query := target.Query()
	for name, values := range params {
		query[name] = values
	}
	if request.state != "" {
		query.Set("state", request.state)
	}
	query.Set("iss", h.endpoints.Issuer)
	target.RawQuery = query.Encode()
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

func renderLogin(w http.ResponseWriter, sessionID string, request pushedRequest, selected lastLogin, problem string) {
	view := page.LoginPage{
		Action:  loginPath,
		Session: sessionID,
		AppName: cmp.Or(request.app.Name, request.app.ClientID),
		Problem: problem,
	}
	if user, found := findUser(request.config, selected.uinfin); found {
		view.SelectedUser = user.UINFIN
	}
	for _, user := range request.config.Users {
		view.Users = append(view.Users, page.LoginUser{UINFIN: user.UINFIN, Name: user.Name})
	}
	offered := acr.OfferedMethods(policyFor(request.app), request.loa)
	checked := max(0, slices.IndexFunc(offered, func(method acr.Method) bool { return strings.Join(method.AMR, " ") == selected.amr }))
	for i, method := range offered {
		view.Methods = append(view.Methods, page.LoginMethod{Label: method.Label, AMR: strings.Join(method.AMR, " "), Checked: i == checked})
	}
	page.Render(w, http.StatusOK, "login", view)
}

func findUser(cfg *config.Config, uinfin string) (config.User, bool) {
	index := slices.IndexFunc(cfg.Users, func(user config.User) bool { return strings.EqualFold(user.UINFIN, uinfin) })
	if index < 0 {
		return config.User{}, false
	}
	return cfg.Users[index], true
}

func offeredMethod(request pushedRequest, amr string) (acr.Method, bool) {
	offered := acr.OfferedMethods(policyFor(request.app), request.loa)
	index := slices.IndexFunc(offered, func(method acr.Method) bool { return strings.Join(method.AMR, " ") == amr })
	if index < 0 {
		return acr.Method{}, false
	}
	return offered[index], true
}
