package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"

	"go.yaml.in/yaml/v3"
)

const defaultIndent = 2

var (
	ErrConflict       = errors.New("the config file changed since this form was opened; reload the form and make the change again")
	ErrNotWritable    = errors.New("cannot save: the config file or its folder is not writable; mount it read-write to save from the UI")
	errEditNotApplied = errors.New("cannot save: the change could not be applied to this file's YAML; edit the file by hand")
)

var saveLock sync.Mutex

func Version(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func ReadForEdit(path string) (*Config, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read config: %w", err)
	}
	config, err := decode(path, data)
	if err != nil {
		return nil, "", err
	}
	return config, Version(data), nil
}

func EditIssues(edited *Config) []Issue {
	checked := *edited
	checked.Users = slices.Clone(edited.Users)
	applyDefaults(&checked)
	return Validate(&checked)
}

func Save(path, version string, edited *Config) (string, error) {
	saveLock.Lock()
	defer saveLock.Unlock()
	original, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read config: %w", err)
	}
	if Version(original) != version {
		return "", ErrConflict
	}
	updated, err := applyEdit(original, edited)
	if err != nil {
		return "", err
	}
	if _, err := parse(path, updated); err != nil {
		return "", err
	}
	if bytes.Equal(updated, original) {
		return version, nil
	}
	if err := replaceFile(path, updated); errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS) {
		return "", fmt.Errorf("%w: %s: %w", ErrNotWritable, path, err)
	} else if err != nil {
		return "", fmt.Errorf("save %s: %w", path, err)
	}
	return Version(updated), nil
}

func applyEdit(original []byte, edited *Config) ([]byte, error) {
	if bytes.Contains(original, []byte("\r\n")) {
		updated, err := applyEdit(bytes.ReplaceAll(original, []byte("\r\n"), []byte("\n")), edited)
		return bytes.ReplaceAll(updated, []byte("\n"), []byte("\r\n")), err
	}
	var document, replacement yaml.Node
	if err := yaml.Unmarshal(original, &document); err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := replacement.Encode(edited); err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}
	if len(document.Content) == 0 {
		return encodeNode(&replacement, defaultIndent)
	}
	indent := detectIndent(original)
	before, err := encodeNode(&document, indent)
	if err != nil {
		return nil, err
	}
	mergeNode(document.Content[0], &replacement)
	if !sameConfig(document.Content[0], &replacement) {
		return nil, errEditNotApplied
	}
	after, err := encodeNode(&document, indent)
	if err != nil {
		return nil, err
	}
	// patching keeps the partner's blank lines and quoting; fall back to the re-emitted file if the patch drifts
	patched := patchLines(original, before, after)
	var patchedDocument yaml.Node
	if yaml.Unmarshal(patched, &patchedDocument) == nil && sameConfig(&patchedDocument, &replacement) {
		return patched, nil
	}
	return after, nil
}

func mergeNode(target, source *yaml.Node) {
	if sameValue(target, source) {
		return
	}
	switch {
	case target.Kind == yaml.MappingNode && source.Kind == yaml.MappingNode:
		mergeMapping(target, source)
	case target.Kind == yaml.SequenceNode && source.Kind == yaml.SequenceNode:
		common := min(len(target.Content), len(source.Content))
		for i := range common {
			mergeNode(target.Content[i], source.Content[i])
		}
		target.Content = append(target.Content[:common], source.Content[common:]...)
	case target.Kind == yaml.ScalarNode && source.Kind == yaml.ScalarNode && target.Value == source.Value:
	default:
		anchor, head, line, foot := target.Anchor, target.HeadComment, target.LineComment, target.FootComment
		*target = *source
		target.Anchor, target.HeadComment, target.LineComment, target.FootComment = anchor, head, line, foot
	}
}

func mergeMapping(target, source *yaml.Node) {
	merged := make([]*yaml.Node, 0, len(source.Content))
	for i := 0; i+1 < len(target.Content); i += 2 {
		if _, value := mappingEntry(source, target.Content[i].Value); value != nil {
			mergeNode(target.Content[i+1], value)
			merged = append(merged, target.Content[i], target.Content[i+1])
		}
	}
	for i := 0; i+1 < len(source.Content); i += 2 {
		if key, _ := mappingEntry(target, source.Content[i].Value); key == nil {
			merged = append(merged, source.Content[i], source.Content[i+1])
		}
	}
	target.Content = merged
}

// compare through Config so a file scalar typed differently from its field, like mobileno: 6591234567, still matches
func sameConfig(node, replacement *yaml.Node) bool {
	var config Config
	var normalized yaml.Node
	return node.Decode(&config) == nil && normalized.Encode(&config) == nil && sameValue(&normalized, replacement)
}

func sameValue(target, source *yaml.Node) bool {
	var targetValue, sourceValue any
	return target.Decode(&targetValue) == nil && source.Decode(&sourceValue) == nil && reflect.DeepEqual(targetValue, sourceValue)
}

func detectIndent(data []byte) int {
	for line := range strings.Lines(string(data)) {
		content := strings.TrimLeft(line, " ")
		if indent := len(line) - len(content); indent >= defaultIndent && strings.TrimSpace(content) != "" && content[0] != '#' {
			return indent
		}
	}
	return defaultIndent
}

func encodeNode(node *yaml.Node, indent int) ([]byte, error) {
	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(indent)
	if err := errors.Join(encoder.Encode(node), encoder.Close()); err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}
	return out.Bytes(), nil
}

func replaceFile(path string, data []byte) error {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	// rename ignores the file's own mode, so probe it to keep a read-only file read-only
	probe, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if err := probe.Close(); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	if owner, ok := info.Sys().(*syscall.Stat_t); ok {
		// best effort: keep the host user's ownership when the container user may chown
		_ = temp.Chown(int(owner.Uid), int(owner.Gid))
	}
	_, writeErr := temp.Write(data)
	if err := errors.Join(writeErr, temp.Chmod(info.Mode().Perm()), temp.Close()); err != nil {
		return errors.Join(err, os.Remove(temp.Name()))
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return errors.Join(err, os.Remove(temp.Name()))
	}
	return nil
}
