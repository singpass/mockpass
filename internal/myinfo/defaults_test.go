package myinfo

import (
	"maps"
	"reflect"
	"testing"
	"time"
)

var wantMeta = map[string]any{"classification": "C", "source": "1", "lastupdated": "2019-03-26"}

func TestDefaultsKeepExampleValuesOrMarkUnavailable(t *testing.T) {
	defaults := Defaults("S1234567D")

	if got := defaults["sex"].(map[string]any)["code"]; got != "F" {
		t.Errorf("sex.code = %v", got)
	}
	unavailableField := withMeta(map[string]any{"unavailable": true})
	if !reflect.DeepEqual(defaults["email"], unavailableField) {
		t.Errorf("email = %v", defaults["email"])
	}
	if got := defaults["cpfbalances"].(map[string]any)["oa"]; !reflect.DeepEqual(got, unavailableField) {
		t.Errorf("cpfbalances.oa = %v", got)
	}
	if got := defaults["vehicles"]; !reflect.DeepEqual(got, []any{}) {
		t.Errorf("vehicles = %v", got)
	}
}

func TestDefaultsDeriveUINFINFieldsPerUser(t *testing.T) {
	citizen := Defaults(" s1234567d ")
	other := Defaults("T7654321Z")

	if got := citizen["uinfin"].(map[string]any)["value"]; got != "S1234567D" {
		t.Errorf("uinfin = %v", got)
	}
	if got := citizen["partialuinfin"].(map[string]any)["value"]; got != "*****567D" {
		t.Errorf("partialuinfin = %v", got)
	}
	if got := other["partialuinfin"].(map[string]any)["value"]; got != "*****321Z" {
		t.Errorf("other partialuinfin = %v", got)
	}
	for _, derived := range []string{"uinfin", "partialuinfin"} {
		delete(citizen, derived)
		delete(other, derived)
	}
	if !reflect.DeepEqual(citizen, other) {
		t.Error("defaults other than uinfin and partialuinfin differ between users")
	}
}

func TestDefaultsAreIndependentCopies(t *testing.T) {
	first := Defaults("S1234567D")
	first["regadd"].(map[string]any)["block"].(map[string]any)["value"] = "1"

	if got := Defaults("S1234567D")["regadd"].(map[string]any)["block"].(map[string]any)["value"]; got == "1" {
		t.Error("edit leaked into later defaults")
	}
}

func TestMaskedKeepsLastFourCharacters(t *testing.T) {
	for uinfin, want := range map[string]string{"S1234567D": "*****567D", "567D": "567D", "7D": "7D", "": ""} {
		if got := masked(uinfin); got != want {
			t.Errorf("masked(%q) = %q, want %q", uinfin, got, want)
		}
	}
}

func TestNormalizedTurnsYAMLTimestampsIntoStrings(t *testing.T) {
	got := normalized(map[string]any{
		"date":     time.Date(2020, 6, 15, 0, 0, 0, 0, time.UTC),
		"datetime": time.Date(2020, 6, 15, 9, 30, 0, 0, time.UTC),
	})

	want := map[string]any{"date": "2020-06-15", "datetime": "2020-06-15T09:30:00Z"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("normalized = %v, want %v", got, want)
	}
}

func withMeta(fields map[string]any) map[string]any {
	result := maps.Clone(wantMeta)
	maps.Copy(result, fields)
	return result
}
