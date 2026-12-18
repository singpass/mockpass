package apierror

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"
)

var traceIDPattern = regexp.MustCompile(`^1-[0-9a-f]{8}-[0-9a-f]{24}$`)

func TestWriteSendsAuthServerBody(t *testing.T) {
	recorder := httptest.NewRecorder()

	Write(recorder, Error{Status: http.StatusBadRequest, Code: "invalid_request", Description: "redirect_uri not allowed"})

	if recorder.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	fields := decodeFields(t, recorder)
	if keys, want := slices.Sorted(maps.Keys(fields)), []string{"error", "error_description", "id", "trace_id"}; !slices.Equal(keys, want) {
		t.Errorf("keys = %v, want %v", keys, want)
	}
	if fields["error"] != "invalid_request" {
		t.Errorf("error = %q", fields["error"])
	}
	if fields["error_description"] != "[mock] redirect_uri not allowed" {
		t.Errorf("error_description = %q", fields["error_description"])
	}
	if _, err := uuid.Parse(fields["id"]); err != nil {
		t.Errorf("id %q is not a UUID: %v", fields["id"], err)
	}
	if !traceIDPattern.MatchString(fields["trace_id"]) {
		t.Errorf("trace_id %q does not match %s", fields["trace_id"], traceIDPattern)
	}
}

func TestWriteFallsBackToGenericDescription(t *testing.T) {
	recorder := httptest.NewRecorder()

	Write(recorder, Error{Status: http.StatusInternalServerError, Code: "server_error"})

	if got := decodeFields(t, recorder)["error_description"]; got != "[mock] An error has occurred." {
		t.Errorf("error_description = %q", got)
	}
}

func TestWriteIncludesStateWhenSet(t *testing.T) {
	recorder := httptest.NewRecorder()

	Write(recorder, Error{Status: http.StatusBadRequest, Code: "invalid_scope", State: "xyz"})

	if got := decodeFields(t, recorder)["state"]; got != "xyz" {
		t.Errorf("state = %q, want %q", got, "xyz")
	}
}

func TestWriteGivesEachResponseNewIDs(t *testing.T) {
	first, second := httptest.NewRecorder(), httptest.NewRecorder()

	Write(first, Error{Status: http.StatusBadRequest, Code: "invalid_request"})
	Write(second, Error{Status: http.StatusBadRequest, Code: "invalid_request"})

	firstFields, secondFields := decodeFields(t, first), decodeFields(t, second)
	for _, key := range []string{"id", "trace_id"} {
		if firstFields[key] == secondFields[key] {
			t.Errorf("%s repeated across responses: %q", key, firstFields[key])
		}
	}
}

func TestErrorNamesCodeAndDescription(t *testing.T) {
	if got := (Error{Code: "invalid_client", Description: "unknown client"}).Error(); got != "invalid_client: unknown client" {
		t.Errorf("Error() = %q", got)
	}
}

func TestTraceIDEncodesTimestamp(t *testing.T) {
	traceID := newTraceID(time.Unix(0x67891233, 0))

	if want := "1-67891233-"; !strings.HasPrefix(traceID, want) {
		t.Errorf("trace_id = %q, want prefix %q", traceID, want)
	}
}

func decodeFields(t *testing.T, recorder *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	var fields map[string]string
	if err := json.Unmarshal(recorder.Body.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}
