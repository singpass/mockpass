package config

import (
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

// world-readable so the host user can open a file the container user wrote
const starterFileMode = 0o644

//go:embed starter.yaml
var starterYAML []byte

func loadStarter(logger *slog.Logger, path string) (*Config, error) {
	if err := writeNewFile(path, starterYAML); err != nil {
		logger.Warn("could not write the starter config file; running on an unsaved copy of it",
			"path", path,
			"error", err,
			"fix", fmt.Sprintf("make the host folder mounted at %s (MOCK_CONFIG_DIR, default ./config) writable by uid %d, "+
				"for example: sudo chown %d ./config, then restart", filepath.Dir(path), os.Getuid(), os.Getuid()))
	} else {
		logger.Info("wrote starter config file", "path", path)
	}
	return parse(path, starterYAML)
}

func writeNewFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, starterFileMode)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		// a partial starter would fail to parse on the next start
		return errors.Join(err, os.Remove(path))
	}
	return nil
}
