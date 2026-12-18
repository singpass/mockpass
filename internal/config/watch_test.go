package config_test

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/singpass/mockpass/internal/config"
)

const watchTimeout = 5 * time.Second

func TestWatchReloadsRenameSave(t *testing.T) {
	store, path := watchedStore(t)
	renameOver(t, path, strings.Replace(loginAppYAML, "TAN AH KOW", "LIM AH SENG", 1))
	waitForStore(t, store, func(cfg *config.Config, err error) bool { return err == nil && cfg.Users[0].Name == "LIM AH SENG" })
}

func TestWatchReloadsInPlaceWrite(t *testing.T) {
	store, path := watchedStore(t)
	if err := os.WriteFile(path, []byte(strings.Replace(loginAppYAML, "profile: prd", "profile: stg", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForStore(t, store, func(cfg *config.Config, err error) bool { return err == nil && cfg.Profile == config.ProfileSTG })
}

func TestWatchFailsOnInvalidEditAndRecovers(t *testing.T) {
	store, path := watchedStore(t)
	renameOver(t, path, strings.Replace(loginAppYAML, "assuranceLevel: 2", "assuranceLevel: 5", 1))
	waitForStore(t, store, func(_ *config.Config, err error) bool {
		return err != nil && strings.Contains(err.Error(), "assuranceLevel must be 1, 2 or 3.")
	})

	renameOver(t, path, loginAppYAML)
	waitForStore(t, store, func(cfg *config.Config, err error) bool { return err == nil && cfg.Profile == config.ProfilePRD })
}

func TestWatchFailsWhenFileDeleted(t *testing.T) {
	store, path := watchedStore(t)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	waitForStore(t, store, func(_ *config.Config, err error) bool { return err != nil })
	if _, err := os.Stat(path); err == nil {
		t.Error("watch wrote a new file after the config file was deleted")
	}
}

func TestWatchReloadsSymlinkTargetEdit(t *testing.T) {
	target := writeFile(t, "real.yaml", loginAppYAML)
	link := filepath.Join(filepath.Dir(target), "mockpass.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	store := config.NewStore(loadFile(t, "start.yaml", loginAppYAML))
	if err := config.Watch(t.Context(), slog.New(slog.DiscardHandler), store, link); err != nil {
		t.Fatal(err)
	}
	renameOver(t, target, strings.Replace(loginAppYAML, "TAN AH KOW", "LIM AH SENG", 1))
	waitForStore(t, store, func(cfg *config.Config, err error) bool { return err == nil && cfg.Users[0].Name == "LIM AH SENG" })
}

func TestWatchReloadsSymlinkTargetInAnotherFolder(t *testing.T) {
	target := writeFile(t, "real.yaml", loginAppYAML)
	link := filepath.Join(t.TempDir(), "mockpass.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	store := config.NewStore(loadFile(t, "start.yaml", loginAppYAML))
	if err := config.Watch(t.Context(), slog.New(slog.DiscardHandler), store, link); err != nil {
		t.Fatal(err)
	}
	renameOver(t, target, strings.Replace(loginAppYAML, "TAN AH KOW", "LIM AH SENG", 1))
	waitForStore(t, store, func(cfg *config.Config, err error) bool { return err == nil && cfg.Users[0].Name == "LIM AH SENG" })
}

func TestWatchReportsMissingFolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "mockpass.yaml")
	if err := config.Watch(t.Context(), slog.New(slog.DiscardHandler), config.NewStore(nil), path); err == nil {
		t.Error("Watch on a missing folder returned no error")
	}
}

func watchedStore(t *testing.T) (store *config.Store, path string) {
	t.Helper()
	path = writeFile(t, "mockpass.yaml", loginAppYAML)
	store = config.NewStore(loadFile(t, "start.yaml", loginAppYAML))
	if err := config.Watch(t.Context(), slog.New(slog.DiscardHandler), store, path); err != nil {
		t.Fatal(err)
	}
	return store, path
}

func renameOver(t *testing.T, path, content string) {
	t.Helper()
	temp := filepath.Join(filepath.Dir(path), ".mockpass.yaml.tmp")
	if err := os.WriteFile(temp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(temp, path); err != nil {
		t.Fatal(err)
	}
}

func waitForStore(t *testing.T, store *config.Store, done func(*config.Config, error) bool) {
	t.Helper()
	deadline := time.Now().Add(watchTimeout)
	for time.Now().Before(deadline) {
		if done(store.Current()) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	cfg, err := store.Current()
	t.Fatalf("store did not reach the expected state: %+v, %v", cfg, err)
}
