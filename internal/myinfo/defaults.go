package myinfo

import (
	_ "embed"
	"fmt"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	clearSuffixLen = 4
	day            = 24 * time.Hour
)

//go:embed defaults.yaml
var defaultsYAML []byte

var loadDefaults = sync.OnceValue(func() map[string]any {
	var defaults map[string]any
	if err := yaml.Unmarshal(defaultsYAML, &defaults); err != nil {
		panic(fmt.Sprintf("parse defaults.yaml: %v", err))
	}
	return defaults
})

func Defaults(uinfin string) map[string]any {
	defaults := normalized(loadDefaults()).(map[string]any)
	uinfin = strings.ToUpper(strings.TrimSpace(uinfin))
	defaults["uinfin"].(map[string]any)["value"] = uinfin
	defaults["partialuinfin"].(map[string]any)["value"] = masked(uinfin)
	return defaults
}

func masked(uinfin string) string {
	hidden := max(len(uinfin)-clearSuffixLen, 0)
	return strings.Repeat("*", hidden) + uinfin[hidden:]
}

// copies so callers can't mutate cached defaults; yaml.v3 decodes unquoted dates as time.Time, Myinfo sends date strings
func normalized(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		copied := make(map[string]any, len(typed))
		for key, item := range typed {
			copied[key] = normalized(item)
		}
		return copied
	case []any:
		copied := make([]any, len(typed))
		for i, item := range typed {
			copied[i] = normalized(item)
		}
		return copied
	case time.Time:
		if typed.Equal(typed.Truncate(day)) {
			return typed.Format(time.DateOnly)
		}
		return typed.Format(time.RFC3339Nano)
	default:
		return value
	}
}
