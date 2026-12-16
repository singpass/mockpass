package fapi

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"sync"

	"github.com/singpass/mockpass/internal/acr"
)

const maxNextLoginBytes = 64 << 10

type nextLogin struct {
	UINFIN string   `json:"uinfin"`
	AMR    []string `json:"amr"`
}

type nextLoginSlot struct {
	mu    sync.Mutex
	login *nextLogin
}

func (slot *nextLoginSlot) arm(login nextLogin) {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	slot.login = &login
}

func (slot *nextLoginSlot) take() (nextLogin, bool) {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	login := slot.login
	slot.login = nil
	if login == nil {
		return nextLogin{}, false
	}
	return *login, true
}

func (h *Handler) armNextLogin(w http.ResponseWriter, r *http.Request) {
	var login nextLogin
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxNextLoginBytes)).Decode(&login)
	if mediaType != "application/json" || err != nil || strings.TrimSpace(login.UINFIN) == "" || len(login.AMR) == 0 {
		writeFailure(w, badRequest(`Send JSON {"uinfin": "S1234567D", "amr": ["swk"]}.`), "")
		return
	}
	login.UINFIN = strings.TrimSpace(login.UINFIN)
	h.nextLogin.arm(login)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) automaticLogin(request pushedRequest) (authorization, string, bool) {
	if login, armed := h.nextLogin.take(); armed {
		return chosenLogin(request, login)
	}
	if h.autoLogin == "" {
		return authorization{}, "", false
	}
	user, found := findUser(request.config, h.autoLogin)
	if !found {
		return authorization{}, fmt.Sprintf("MOCK_AUTO_LOGIN user %s is not in the users list of the mockpass config.", h.autoLogin), false
	}
	method, found := acr.DefaultMethod(policyFor(request.app), request.loa)
	if !found {
		return authorization{}, "MOCK_AUTO_LOGIN found no login method this app allows at the requested level.", false
	}
	return authorization{request: request, user: user, method: method}, "", true
}

func chosenLogin(request pushedRequest, login nextLogin) (authorization, string, bool) {
	user, found := findUser(request.config, login.UINFIN)
	if !found {
		return authorization{}, fmt.Sprintf("next-login user %s is not in the users list of the mockpass config.", login.UINFIN), false
	}
	amr := strings.Join(login.AMR, " ")
	method, found := offeredMethod(request, amr)
	if !found {
		return authorization{}, fmt.Sprintf("next-login amr [%s] is not a login method this app allows at %s.", amr, request.loa.ACR()), false
	}
	return authorization{request: request, user: user, method: method}, "", true
}
