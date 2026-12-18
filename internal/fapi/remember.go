package fapi

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	lastLoginCookie = "mockpass_last_login"
	lastLoginMaxAge = 365 * 24 * time.Hour
)

type lastLogin struct {
	uinfin string
	amr    string
}

func rememberLogin(w http.ResponseWriter, granted authorization) {
	value := url.Values{"uinfin": {granted.user.UINFIN}, "amr": {strings.Join(granted.method.AMR, " ")}}
	http.SetCookie(w, &http.Cookie{
		Name:   lastLoginCookie,
		Value:  value.Encode(),
		Path:   loginPath,
		MaxAge: int(lastLoginMaxAge.Seconds()),
		// browsers keep Secure cookies on http://localhost; other plain-http hosts lose it, page falls back to first choice
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func readLastLogin(r *http.Request) lastLogin {
	cookie, err := r.Cookie(lastLoginCookie)
	if err != nil {
		return lastLogin{}
	}
	value, err := url.ParseQuery(cookie.Value)
	if err != nil {
		return lastLogin{}
	}
	return lastLogin{uinfin: value.Get("uinfin"), amr: value.Get("amr")}
}
