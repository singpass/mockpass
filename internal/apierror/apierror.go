package apierror

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
	"uuid"
)

const (
	mockMarker          = "[mock]"
	fallbackDescription = "An error has occurred."
	traceIDRandomBytes  = 12
)

type Error struct {
	Status      int
	Code        string
	Description string
	State       string
}

type body struct {
	ID               string `json:"id"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	TraceID          string `json:"trace_id"`
	State            string `json:"state,omitempty"`
}

func (apiError Error) Error() string {
	return apiError.Code + ": " + apiError.Description
}

func Write(w http.ResponseWriter, apiError Error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(apiError.Status)
	_ = json.NewEncoder(w).Encode(body{
		ID:               uuid.NewV4().String(),
		Error:            apiError.Code,
		ErrorDescription: markedDescription(apiError.Description),
		TraceID:          newTraceID(time.Now()),
		State:            apiError.State,
	})
}

func markedDescription(description string) string {
	if description == "" {
		return mockMarker + " " + fallbackDescription
	}
	return mockMarker + " " + description
}

func newTraceID(now time.Time) string {
	random := make([]byte, traceIDRandomBytes)
	rand.Read(random)
	return fmt.Sprintf("1-%08x-%s", now.Unix(), hex.EncodeToString(random))
}
