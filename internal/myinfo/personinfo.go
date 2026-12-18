package myinfo

import (
	"cmp"
	"maps"
	"slices"
	"strings"
)

const (
	valueKey          = "value"
	replaceKey        = "$replace"
	localNumberLen    = 8
	singaporeAreaCode = "65"
	unavailableKey    = "unavailable"
)

var (
	metaKeys      = []string{"classification", "source", "lastupdated"}
	scopeKeptKeys = []string{"classification", "source", "lastupdated", unavailableKey}
)

type User struct {
	UINFIN     string
	Name       string
	Email      string
	Mobileno   string
	Attributes map[string]any
}

func PersonInfo(user User, scopes []string) map[string]any {
	person := Defaults(user.UINFIN)
	for name, value := range topLevelAttributes(user) {
		person[name] = merged(person[name], value)
	}
	for name, value := range user.Attributes {
		person[name] = merged(person[name], value)
	}
	info := map[string]any{}
	for _, scope := range scopes {
		path := strings.Split(scope, ".")
		if value, ok := person[path[0]]; ok {
			info[path[0]] = picked(info[path[0]], value, path[1:])
		}
	}
	return info
}

func topLevelAttributes(user User) map[string]any {
	attributes := map[string]any{}
	if user.Name != "" {
		attributes["name"] = valued(user.Name)
	}
	if user.Email != "" {
		attributes["email"] = valued(user.Email)
	}
	if user.Mobileno != "" {
		attributes["mobileno"] = mobileNumber(user.Mobileno)
	}
	return attributes
}

// shortcut: assumes Singapore (8-digit local number, +65 when no country code given); parse per country if foreign numbers matter
func mobileNumber(mobileno string) map[string]any {
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, mobileno)
	split := max(len(digits)-localNumberLen, 0)
	return map[string]any{
		"prefix":   valued("+"),
		"areacode": valued(cmp.Or(digits[:split], singaporeAreaCode)),
		"nbr":      valued(digits[split:]),
	}
}

func valued(value any) map[string]any {
	return map[string]any{valueKey: value}
}

func merged(base, overlay any) any {
	if overlay == nil {
		return unavailable(base)
	}
	if items, ok := overlay.([]any); ok {
		replaced := make([]any, len(items))
		for i, item := range items {
			replaced[i] = merged(nil, item)
		}
		return replaced
	}
	overlayMap, ok := overlay.(map[string]any)
	if !ok {
		return normalized(overlay)
	}
	baseMap, _ := base.(map[string]any)
	replace := overlayMap[replaceKey] == true
	if replace && !setsData(overlayMap) {
		return unavailable(base)
	}
	result := map[string]any{}
	if replace {
		copyKeys(result, baseMap, metaKeys)
	} else {
		maps.Copy(result, baseMap)
	}
	for key, value := range overlayMap {
		switch {
		case key == replaceKey, value == nil && baseMap[key] == nil:
		case replace && value != nil:
			result[key] = merged(nil, value)
		default:
			result[key] = merged(baseMap[key], value)
		}
	}
	if !replace && setsData(result) {
		delete(result, unavailableKey)
	}
	return result
}

func copyKeys(into, from map[string]any, keys []string) {
	for _, key := range keys {
		if value, ok := from[key]; ok {
			into[key] = value
		}
	}
}

// v5 marks missing data per field that carries meta; arrays just come back empty
func unavailable(base any) any {
	switch typed := base.(type) {
	case []any:
		return []any{}
	case map[string]any:
		if _, hasMeta := typed["classification"]; hasMeta {
			marker := map[string]any{unavailableKey: true}
			copyKeys(marker, typed, metaKeys)
			return marker
		}
		marked := make(map[string]any, len(typed))
		for key, value := range typed {
			marked[key] = unavailable(value)
		}
		return marked
	default:
		return nil
	}
}

func setsData(fields map[string]any) bool {
	for key := range fields {
		if key != replaceKey && !slices.Contains(scopeKeptKeys, key) {
			return true
		}
	}
	return false
}

func picked(into, value any, path []string) any {
	if len(path) == 0 {
		return value
	}
	switch typed := value.(type) {
	case map[string]any:
		result := pickedMap(into, typed)
		if child, ok := typed[path[0]]; ok {
			result[path[0]] = picked(result[path[0]], child, path[1:])
		}
		return result
	case []any:
		previous, _ := into.([]any)
		result := make([]any, len(typed))
		for i, item := range typed {
			result[i] = picked(itemAt(previous, i), item, path)
		}
		return result
	default:
		return into
	}
}

func pickedMap(into any, value map[string]any) map[string]any {
	if existing, ok := into.(map[string]any); ok {
		return existing
	}
	result := map[string]any{}
	copyKeys(result, value, scopeKeptKeys)
	return result
}

func itemAt(items []any, i int) any {
	if i < len(items) {
		return items[i]
	}
	return nil
}
