package myinfo

import (
	"slices"
	"testing"
)

func TestUnknownKeysFindsMisspeltKeysAtEveryDepth(t *testing.T) {
	attributes := map[string]any{
		"sexx":   map[string]any{"code": "F"},
		"source": "1",
		"sex":    map[string]any{"cod": "F", "desc": "FEMALE"},
		"hdbownership": []any{
			map[string]any{"address": map[string]any{"block": map[string]any{"value": "10"}, "blok": map[string]any{"value": "10"}}},
			map[string]any{"noofowners": map[string]any{"value": 2}, "owners": map[string]any{"value": 2}},
		},
	}

	want := []string{"hdbownership[0].address.blok", "hdbownership[1].owners", "sex.cod", "sexx", "source"}
	if got := UnknownKeys(attributes); !slices.Equal(got, want) {
		t.Errorf("UnknownKeys = %v, want %v", got, want)
	}
}

func TestUnknownKeysAllowsMetaReplaceAndNull(t *testing.T) {
	attributes := map[string]any{
		"name":        map[string]any{"value": "TAN", "classification": "C", "source": "1", "lastupdated": "2019-03-26"},
		"email":       map[string]any{"unavailable": true},
		"regadd":      map[string]any{"$replace": true, "type": "UNFORMATTED", "line1": map[string]any{"value": "1 ROAD"}},
		"sex":         nil,
		"cpfbalances": map[string]any{"oa": nil},
		"vehicles":    []any{},
	}

	if got := UnknownKeys(attributes); len(got) > 0 {
		t.Errorf("UnknownKeys = %v, want none", got)
	}
}

func TestDefaultsUseOnlyKnownKeys(t *testing.T) {
	if got := UnknownKeys(Defaults("S1234567D")); len(got) > 0 {
		t.Errorf("defaults.yaml has keys missing from keys.yaml: %v", got)
	}
}
