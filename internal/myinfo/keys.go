package myinfo

import (
	_ "embed"
	"fmt"
	"maps"
	"slices"
	"sync"

	"go.yaml.in/yaml/v3"
)

//go:embed keys.yaml
var keysYAML []byte

var loadKeys = sync.OnceValue(func() map[string]any {
	var keys map[string]any
	if err := yaml.Unmarshal(keysYAML, &keys); err != nil {
		panic(fmt.Sprintf("parse keys.yaml: %v", err))
	}
	return keys
})

var keysAllowedInAttributes = append(slices.Clone(scopeKeptKeys), replaceKey)

func UnknownKeys(attributes map[string]any) []string {
	return unknownKeys(loadKeys(), attributes, "")
}

func unknownKeys(known, value any, path string) []string {
	switch typed := value.(type) {
	case map[string]any:
		knownKeys, isMap := known.(map[string]any)
		if !isMap {
			return nil
		}
		var unknown []string
		for _, key := range slices.Sorted(maps.Keys(typed)) {
			knownValue, found := knownKeys[key]
			switch {
			case path != "" && slices.Contains(keysAllowedInAttributes, key):
			case !found:
				unknown = append(unknown, childPath(path, key))
			default:
				unknown = append(unknown, unknownKeys(knownValue, typed[key], childPath(path, key))...)
			}
		}
		return unknown
	case []any:
		knownItems, isList := known.([]any)
		if !isList || len(knownItems) == 0 {
			return nil
		}
		var unknown []string
		for i, item := range typed {
			unknown = append(unknown, unknownKeys(knownItems[0], item, fmt.Sprintf("%s[%d]", path, i))...)
		}
		return unknown
	default:
		return nil
	}
}

func childPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}
