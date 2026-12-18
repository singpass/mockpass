package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	containerDir    = "/config"
	defaultFileName = "mockpass.yaml"
)

type Profile string

type AppType string

type AuthMethod string

type AccountType string

type Config struct {
	Profile Profile `json:"profile,omitempty" yaml:"profile,omitempty"`
	Users   []User  `json:"users,omitempty" yaml:"users,omitempty"`
	Apps    []App   `json:"apps" yaml:"apps"`
}

type User struct {
	UINFIN       string         `json:"uinfin" yaml:"uinfin"`
	UUID         string         `json:"uuid,omitempty" yaml:"uuid,omitempty"`
	Name         string         `json:"name,omitempty" yaml:"name,omitempty"`
	Email        string         `json:"email,omitempty" yaml:"email,omitempty"`
	Mobileno     string         `json:"mobileno,omitempty" yaml:"mobileno,omitempty"`
	AccountType  AccountType    `json:"accountType,omitempty" yaml:"accountType,omitempty"`
	ForeignID    string         `json:"foreignId,omitempty" yaml:"foreignId,omitempty"`
	ForeignIDCOI string         `json:"foreignIdCoi,omitempty" yaml:"foreignIdCoi,omitempty"`
	Myinfo       map[string]any `json:"myinfo,omitempty" yaml:"myinfo,omitempty"`
}

type App struct {
	ClientID                   string       `json:"clientId" yaml:"clientId"`
	AppType                    AppType      `json:"appType" yaml:"appType"`
	Name                       string       `json:"name,omitempty" yaml:"name,omitempty"`
	RedirectURLs               []string     `json:"redirectUrls" yaml:"redirectUrls"`
	AppLaunchURLs              []string     `json:"appLaunchUrls,omitempty" yaml:"appLaunchUrls,omitempty"`
	JWKS                       JWKS         `json:"jwks" yaml:"jwks"`
	Scopes                     []string     `json:"scopes" yaml:"scopes"`
	AuthenticationContextTypes []string     `json:"authenticationContextTypes,omitempty" yaml:"authenticationContextTypes,omitempty"`
	AssuranceLevel             int          `json:"assuranceLevel" yaml:"assuranceLevel"`
	AllowedACR                 []int        `json:"allowedAcr" yaml:"allowedAcr"`
	AuthenticationMethods      []AuthMethod `json:"authenticationMethods" yaml:"authenticationMethods"`
	Purpose                    string       `json:"purpose,omitempty" yaml:"purpose,omitempty"`
	Enabled                    *bool        `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	ShowConsent                *bool        `json:"showConsent,omitempty" yaml:"showConsent,omitempty"`
}

type JWKS struct {
	Endpoint string         `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	Object   map[string]any `json:"object,omitempty" yaml:"object,omitempty"`
}

func Path(fileName string) (string, error) {
	if fileName == "" {
		return filepath.Join(containerDir, defaultFileName), nil
	}
	if filepath.Base(fileName) != fileName {
		return "", fmt.Errorf("MOCK_CONFIG_FILE %q must be a file name inside the config folder, not a path", fileName)
	}
	switch strings.ToLower(filepath.Ext(fileName)) {
	case ".yaml", ".yml":
		return filepath.Join(containerDir, fileName), nil
	default:
		return "", fmt.Errorf("MOCK_CONFIG_FILE %q must be a YAML file ending in .yaml or .yml", fileName)
	}
}

func Load(logger *slog.Logger, path string) (*Config, error) {
	config, err := readConfig(path)
	if errors.Is(err, fs.ErrNotExist) {
		return loadStarter(logger, path)
	}
	return config, err
}

func readConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return parse(path, data)
}

func parse(path string, data []byte) (*Config, error) {
	config, err := decode(path, data)
	if err != nil {
		return nil, err
	}
	applyDefaults(config)
	if issues := Validate(config); len(issues) > 0 {
		return nil, issuesError(path, data, issues)
	}
	return config, nil
}

func applyDefaults(config *Config) {
	if config.Profile == "" {
		config.Profile = ProfileSTG
	}
	applyUserDefaults(config.Users)
}

func decode(path string, data []byte) (*Config, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var config Config
	if err := decoder.Decode(&config); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: file is empty", path)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := ensureNoMoreDocuments(decoder); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &config, nil
}

func ensureNoMoreDocuments(decoder *yaml.Decoder) error {
	for {
		var document any
		err := decoder.Decode(&document)
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		case document != nil:
			return errors.New("only one YAML document is supported")
		}
	}
}

func issuesError(path string, data []byte, issues []Issue) error {
	var document yaml.Node
	_ = yaml.Unmarshal(data, &document)
	errs := make([]error, 0, len(issues))
	for _, issue := range issues {
		errs = append(errs, fmt.Errorf("%s line %d: %s: %s", path, issueLine(&document, issue), issue.Location(), issue.Message))
	}
	return errors.Join(errs...)
}

func issueLine(document *yaml.Node, issue Issue) int {
	if len(document.Content) == 0 {
		return 0
	}
	node := document.Content[0]
	if issue.Section != "" {
		_, section := mappingEntry(node, issue.Section)
		if section == nil || section.Kind != yaml.SequenceNode || issue.Index >= len(section.Content) {
			return node.Line
		}
		node = section.Content[issue.Index]
	}
	line := node.Line
	for rest := issue.Field; rest != ""; {
		if key, _ := mappingEntry(node, rest); key != nil {
			return key.Line
		}
		var segment string
		segment, rest, _ = strings.Cut(rest, ".")
		name, index, indexed := strings.Cut(segment, "[")
		key, value := mappingEntry(node, name)
		if key == nil {
			return line
		}
		line, node = key.Line, value
		if indexed {
			item, found := sequenceItem(value, strings.TrimSuffix(index, "]"))
			if !found {
				return line
			}
			line, node = item.Line, item
		}
	}
	return line
}

func sequenceItem(sequence *yaml.Node, index string) (*yaml.Node, bool) {
	position, err := strconv.Atoi(index)
	if err != nil || sequence.Kind != yaml.SequenceNode || position < 0 || position >= len(sequence.Content) {
		return nil, false
	}
	return sequence.Content[position], true
}

func mappingEntry(mapping *yaml.Node, key string) (keyNode, valueNode *yaml.Node) {
	if mapping.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i], mapping.Content[i+1]
		}
	}
	return nil, nil
}
