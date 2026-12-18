package myinfo

import (
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestPersonInfoKeepsOnlyRequestedDataScopes(t *testing.T) {
	info := PersonInfo(User{UINFIN: "S1234567D"}, []string{"openid", "user.identity", "uinfin", "name", "not-an-attribute"})

	if got := slices.Sorted(maps.Keys(info)); !slices.Equal(got, []string{"name", "uinfin"}) {
		t.Errorf("attributes = %v", got)
	}
	if !reflect.DeepEqual(info["uinfin"], Defaults("S1234567D")["uinfin"]) {
		t.Errorf("uinfin = %v", info["uinfin"])
	}
}

func TestPersonInfoWithoutDataScopesIsEmpty(t *testing.T) {
	if info := PersonInfo(User{UINFIN: "S1234567D"}, []string{"openid"}); len(info) != 0 {
		t.Errorf("person_info = %v", info)
	}
}

func TestPersonInfoSelectsDottedScopesWithMeta(t *testing.T) {
	info := PersonInfo(
		User{UINFIN: "S1234567D", Attributes: map[string]any{
			"drivinglicence": map[string]any{"pdl": map[string]any{
				"validity":   map[string]any{"code": "V"},
				"expirydate": map[string]any{"value": "2030-01-01"},
			}},
			"vehicles": []any{withMeta(map[string]any{"make": map[string]any{"value": "HONDA"}, "model": map[string]any{"value": "CIVIC"}})},
		}},
		[]string{"cpfbalances.oa", "cpfbalances.ma", "drivinglicence.pdl.validity", "vehicles.make", "vehicles.model"},
	)

	if got := slices.Sorted(maps.Keys(info["cpfbalances"].(map[string]any))); !slices.Equal(got, []string{"ma", "oa"}) {
		t.Errorf("cpfbalances keys = %v", got)
	}
	licence := info["drivinglicence"].(map[string]any)
	if got := slices.Sorted(maps.Keys(licence)); !slices.Equal(got, []string{"classification", "lastupdated", "pdl", "source"}) {
		t.Errorf("drivinglicence keys = %v", got)
	}
	if got := slices.Collect(maps.Keys(licence["pdl"].(map[string]any))); !slices.Equal(got, []string{"validity"}) {
		t.Errorf("drivinglicence.pdl keys = %v", got)
	}
	vehicles := info["vehicles"].([]any)
	if len(vehicles) != 1 {
		t.Fatalf("vehicles = %v", vehicles)
	}
	vehicleKeys := slices.Sorted(maps.Keys(vehicles[0].(map[string]any)))
	if !slices.Equal(vehicleKeys, []string{"classification", "lastupdated", "make", "model", "source"}) {
		t.Errorf("vehicle keys = %v", vehicleKeys)
	}
}

func TestPersonInfoWholeScopeAfterDottedScopeReturnsWholeAttribute(t *testing.T) {
	info := PersonInfo(User{UINFIN: "S1234567D"}, []string{"cpfbalances.oa", "cpfbalances"})

	if !reflect.DeepEqual(info["cpfbalances"], Defaults("S1234567D")["cpfbalances"]) {
		t.Errorf("cpfbalances = %v", info["cpfbalances"])
	}
}

func TestPersonInfoUsesTopLevelUserFields(t *testing.T) {
	info := PersonInfo(
		User{UINFIN: "S1234567D", Name: "TAN AH KOW", Email: "tan@example.com", Mobileno: "+65-9123 4567"},
		[]string{"name", "email", "mobileno"},
	)

	want := map[string]any{
		"name":  withMeta(map[string]any{"value": "TAN AH KOW"}),
		"email": withMeta(map[string]any{"value": "tan@example.com"}),
		"mobileno": withMeta(map[string]any{
			"prefix":   map[string]any{"value": "+"},
			"areacode": map[string]any{"value": "65"},
			"nbr":      map[string]any{"value": "91234567"},
		}),
	}
	if !reflect.DeepEqual(info, want) {
		t.Errorf("person_info = %v, want %v", info, want)
	}
}

func TestMobileNumberWithoutCountryCodeUsesSingaporeAreaCode(t *testing.T) {
	info := PersonInfo(User{UINFIN: "S1234567D", Mobileno: "８1234567"}, []string{"mobileno"})

	mobile := info["mobileno"].(map[string]any)
	want := map[string]any{"prefix": "+", "areacode": "65", "nbr": "1234567"}
	for field, value := range want {
		if got := mobile[field].(map[string]any)["value"]; got != value {
			t.Errorf("mobileno.%s = %v, want %v", field, got, value)
		}
	}
}

func TestPersonInfoUnsetTopLevelFieldsAreUnavailable(t *testing.T) {
	info := PersonInfo(User{UINFIN: "S1234567D"}, []string{"name", "email", "mobileno"})

	unavailableField := withMeta(map[string]any{"unavailable": true})
	for _, name := range []string{"name", "email", "mobileno"} {
		if !reflect.DeepEqual(info[name], unavailableField) {
			t.Errorf("%s = %v, want %v", name, info[name], unavailableField)
		}
	}
}

func TestPersonInfoOverlayWithoutDataIsUnavailable(t *testing.T) {
	info := PersonInfo(
		User{UINFIN: "S1234567D", Attributes: map[string]any{
			"email":          map[string]any{"source": "2"},
			"cpfbalances":    map[string]any{"oa": map[string]any{}},
			"sex":            map[string]any{replaceKey: true},
			"drivinglicence": map[string]any{"pdl": nil},
		}},
		[]string{"email", "cpfbalances.oa", "sex", "drivinglicence"},
	)

	for _, name := range []string{"sex", "drivinglicence"} {
		if want := withMeta(map[string]any{"unavailable": true}); !reflect.DeepEqual(info[name], want) {
			t.Errorf("%s = %v, want %v", name, info[name], want)
		}
	}

	if want := withMeta(map[string]any{"unavailable": true, "source": "2"}); !reflect.DeepEqual(info["email"], want) {
		t.Errorf("email = %v, want %v", info["email"], want)
	}
	if want := withMeta(map[string]any{"unavailable": true}); !reflect.DeepEqual(info["cpfbalances"].(map[string]any)["oa"], want) {
		t.Errorf("cpfbalances.oa = %v, want %v", info["cpfbalances"].(map[string]any)["oa"], want)
	}
}

func TestPersonInfoNullAttributeIsUnavailable(t *testing.T) {
	info := PersonInfo(
		User{UINFIN: "S1234567D", Attributes: map[string]any{"email": nil, "cpfbalances": nil, "vehicles": nil, "drivinglicence": nil}},
		[]string{"email", "cpfbalances.oa", "vehicles", "drivinglicence.pdl.validity"},
	)

	unavailableField := withMeta(map[string]any{"unavailable": true})
	if !reflect.DeepEqual(info["email"], unavailableField) {
		t.Errorf("email = %v", info["email"])
	}
	if got := info["cpfbalances"].(map[string]any)["oa"]; !reflect.DeepEqual(got, unavailableField) {
		t.Errorf("cpfbalances.oa = %v", got)
	}
	if got := info["vehicles"]; !reflect.DeepEqual(got, []any{}) {
		t.Errorf("vehicles = %v", got)
	}
	if got := info["drivinglicence"]; !reflect.DeepEqual(got, unavailableField) {
		t.Errorf("drivinglicence = %v", got)
	}
}

func TestPersonInfoDeepMergesAttributes(t *testing.T) {
	info := PersonInfo(
		User{UINFIN: "S1234567D", Attributes: map[string]any{
			"cpfbalances": map[string]any{"oa": map[string]any{"value": 50000}},
			"dob":         map[string]any{"value": time.Date(1990, 1, 2, 0, 0, 0, 0, time.UTC)},
			"vehicles":    []any{map[string]any{"make": map[string]any{"value": "HONDA"}}},
		}},
		[]string{"cpfbalances", "dob", "vehicles"},
	)

	balances := info["cpfbalances"].(map[string]any)
	if want := withMeta(map[string]any{"value": 50000}); !reflect.DeepEqual(balances["oa"], want) {
		t.Errorf("cpfbalances.oa = %v, want %v", balances["oa"], want)
	}
	if want := withMeta(map[string]any{"unavailable": true}); !reflect.DeepEqual(balances["ma"], want) {
		t.Errorf("cpfbalances.ma = %v, want %v", balances["ma"], want)
	}
	if got := info["dob"].(map[string]any)["value"]; got != "1990-01-02" {
		t.Errorf("dob = %v", got)
	}
	if want := []any{map[string]any{"make": map[string]any{"value": "HONDA"}}}; !reflect.DeepEqual(info["vehicles"], want) {
		t.Errorf("vehicles = %v, want arrays replaced", info["vehicles"])
	}
}

func TestPersonInfoReplaceKeyReplacesWholeAttribute(t *testing.T) {
	override := map[string]any{replaceKey: true, "amount": map[string]any{"value": 1}, "source": "2"}
	info := PersonInfo(User{UINFIN: "S1234567D", Attributes: map[string]any{"noa-basic": override}}, []string{"noa-basic"})

	want := map[string]any{"amount": map[string]any{"value": 1}, "classification": "C", "source": "2", "lastupdated": "2019-03-26"}
	if !reflect.DeepEqual(info["noa-basic"], want) {
		t.Errorf("noa-basic = %v, want %v", info["noa-basic"], want)
	}
	if _, ok := override[replaceKey]; !ok {
		t.Error("caller's attributes were modified")
	}
}

func TestReplaceKeyOnAttributeWithoutMeta(t *testing.T) {
	override := map[string]any{replaceKey: true, "oa": map[string]any{"value": 1}}
	info := PersonInfo(User{UINFIN: "S1234567D", Attributes: map[string]any{"cpfbalances": override}}, []string{"cpfbalances"})

	if want := map[string]any{"oa": map[string]any{"value": 1}}; !reflect.DeepEqual(info["cpfbalances"], want) {
		t.Errorf("cpfbalances = %v, want %v", info["cpfbalances"], want)
	}
}

func TestPersonInfoNestedNullIsUnavailable(t *testing.T) {
	info := PersonInfo(
		User{UINFIN: "S1234567D", Attributes: map[string]any{"cpfbalances": map[string]any{"oa": nil, "ma": map[string]any{"value": 1}}}},
		[]string{"cpfbalances"},
	)

	balances := info["cpfbalances"].(map[string]any)
	if want := withMeta(map[string]any{"unavailable": true}); !reflect.DeepEqual(balances["oa"], want) {
		t.Errorf("cpfbalances.oa = %v, want %v", balances["oa"], want)
	}
	if want := withMeta(map[string]any{"value": 1}); !reflect.DeepEqual(balances["ma"], want) {
		t.Errorf("cpfbalances.ma = %v, want %v", balances["ma"], want)
	}
}

func TestPersonInfoValueOnUnavailableDefaultClearsMarker(t *testing.T) {
	info := PersonInfo(
		User{UINFIN: "S1234567D", Attributes: map[string]any{"noa-basic": map[string]any{"amount": map[string]any{"value": 1}}}},
		[]string{"noa-basic", "sex"},
	)

	if want := withMeta(map[string]any{"amount": map[string]any{"value": 1}}); !reflect.DeepEqual(info["noa-basic"], want) {
		t.Errorf("noa-basic = %v, want %v", info["noa-basic"], want)
	}
	if got := info["sex"].(map[string]any)["code"]; got != "F" {
		t.Errorf("sex.code = %v, want spec example", got)
	}
}

func TestReplaceKeyWorksBelowAttributeLevel(t *testing.T) {
	info := PersonInfo(
		User{UINFIN: "S1234567D", Attributes: map[string]any{
			"cpfbalances": map[string]any{"oa": map[string]any{replaceKey: true, "value": 1}},
			"regadd":      map[string]any{replaceKey: false, "block": map[string]any{"value": "2"}},
		}},
		[]string{"cpfbalances.oa", "regadd"},
	)

	if want := withMeta(map[string]any{"value": 1}); !reflect.DeepEqual(info["cpfbalances"].(map[string]any)["oa"], want) {
		t.Errorf("cpfbalances.oa = %v, want %v", info["cpfbalances"].(map[string]any)["oa"], want)
	}
	regadd := info["regadd"].(map[string]any)
	if _, leaked := regadd[replaceKey]; leaked {
		t.Errorf("regadd = %v, want no %s key", regadd, replaceKey)
	}
	if regadd["postal"] == nil {
		t.Errorf("regadd = %v, want merged with default", regadd)
	}
}

func TestReplaceKeyInsideArrayItemAndNullUnderReplace(t *testing.T) {
	info := PersonInfo(
		User{UINFIN: "S1234567D", Attributes: map[string]any{
			"vehicles":    []any{map[string]any{replaceKey: true, "make": map[string]any{"value": "HONDA"}}, nil},
			"cpfbalances": map[string]any{replaceKey: true, "oa": nil},
		}},
		[]string{"vehicles", "cpfbalances"},
	)

	if want := []any{map[string]any{"make": map[string]any{"value": "HONDA"}}, nil}; !reflect.DeepEqual(info["vehicles"], want) {
		t.Errorf("vehicles = %v, want %v", info["vehicles"], want)
	}
	if want := map[string]any{"oa": withMeta(map[string]any{"unavailable": true})}; !reflect.DeepEqual(info["cpfbalances"], want) {
		t.Errorf("cpfbalances = %v, want %v", info["cpfbalances"], want)
	}
}
