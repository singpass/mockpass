package main

import (
	"log"
	"os"

	"github.com/singpass/mockpass/internal/config"
)

//go:generate go run .

const (
	schemaPath     = "../../schema/mockpass.schema.json"
	schemaFileMode = 0o600
)

func main() {
	schema, err := config.Schema()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(schemaPath, schema, schemaFileMode); err != nil {
		log.Fatal(err)
	}
}
