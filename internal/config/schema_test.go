package config_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
	"go.yaml.in/yaml/v3"

	"github.com/singpass/mockpass/internal/config"
)

func TestCommittedSchemaIsUpToDate(t *testing.T) {
	committed, err := os.ReadFile("../../schema/mockpass.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	generated, err := config.Schema()
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(committed, generated) {
		t.Fatal("schema/mockpass.schema.json is stale; run go generate ./...")
	}
}

func TestStarterFileValidatesAgainstSchema(t *testing.T) {
	if err := resolvedSchema(t).Validate(starterDocument(t)); err != nil {
		t.Fatalf("starter file fails schema: %v", err)
	}
}

func TestSchemaRejectsUnknownEnumValues(t *testing.T) {
	tests := map[string]func(document, app map[string]any){
		"profile":       func(document, _ map[string]any) { document["profile"] = "dev" },
		"appType":       func(_, app map[string]any) { app["appType"] = "sign" },
		"context type":  func(_, app map[string]any) { app["authenticationContextTypes"] = []any{"APP_UNKNOWN"} },
		"allowedAcr":    func(_, app map[string]any) { app["allowedAcr"] = []any{4} },
		"method":        func(_, app map[string]any) { app["authenticationMethods"] = []any{"face"} },
		"unknown field": func(_, app map[string]any) { app["colour"] = "red" },
	}
	schema := resolvedSchema(t)
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			document := starterDocument(t)
			if err := schema.Validate(document); err != nil {
				t.Fatalf("unchanged starter fails schema: %v", err)
			}
			app := document["apps"].([]any)[0].(map[string]any)

			change(document, app)

			if err := schema.Validate(document); err == nil {
				t.Fatal("schema accepted the changed starter")
			}
		})
	}
}

func starterDocument(t *testing.T) map[string]any {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mockpass.yaml")
	if _, err := config.Load(slog.New(slog.DiscardHandler), path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	return document
}

func resolvedSchema(t *testing.T) *jsonschema.Resolved {
	t.Helper()
	data, err := config.Schema()
	if err != nil {
		t.Fatal(err)
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}
