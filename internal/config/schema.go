package config

import (
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/google/jsonschema-go/jsonschema"
)

const schemaDraft = "https://json-schema.org/draft/2020-12/schema"

func Schema() ([]byte, error) {
	schema, err := jsonschema.For[Config](&jsonschema.ForOptions{TypeSchemas: map[reflect.Type]*jsonschema.Schema{
		reflect.TypeFor[Profile]():     enumSchema(Profiles),
		reflect.TypeFor[AppType]():     enumSchema(AppTypes),
		reflect.TypeFor[AuthMethod]():  enumSchema(AuthMethods),
		reflect.TypeFor[AccountType](): enumSchema(AccountTypes),
	}})
	if err != nil {
		return nil, fmt.Errorf("build config schema: %w", err)
	}
	schema.Schema = schemaDraft
	schema.Title = "mockpass config"
	app := schema.Properties["apps"].Items
	app.Properties[fieldContextTypes].Items.Enum = anySlice(ContextTypes)
	var levels []any
	for level := minAssuranceLevel; level <= maxAssuranceLevel; level++ {
		levels = append(levels, level)
	}
	app.Properties[fieldAssuranceLevel].Enum = levels
	app.Properties[fieldAllowedACR].Items.Enum = levels
	data, err := json.MarshalIndent(schema, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode config schema: %w", err)
	}
	return append(data, '\n'), nil
}

func enumSchema[T ~string](values []T) *jsonschema.Schema {
	return &jsonschema.Schema{Type: "string", Enum: anySlice(values)}
}

func anySlice[T any](values []T) []any {
	result := make([]any, len(values))
	for i, value := range values {
		result[i] = value
	}
	return result
}
