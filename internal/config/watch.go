package config

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"time"

	"github.com/fsnotify/fsnotify"
)

// editors and UI saves land as several events in a row; reload once they settle
const reloadDelay = 100 * time.Millisecond

func Watch(ctx context.Context, logger *slog.Logger, store *Store, path string) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("watch config: %w", err)
	}
	// watch the folder: rename saves replace the file, which a watch on the file itself would lose
	if err := watcher.Add(filepath.Dir(path)); err != nil {
		_ = watcher.Close()
		return fmt.Errorf("watch config folder: %w", err)
	}
	names := []string{filepath.Base(path)}
	if target, err := filepath.EvalSymlinks(path); err == nil {
		names = append(names, filepath.Base(target))
		if err := watcher.Add(filepath.Dir(target)); err != nil {
			_ = watcher.Close()
			return fmt.Errorf("watch config target folder: %w", err)
		}
	}
	go watch(ctx, logger, watcher, store, path, names)
	return nil
}

func watch(ctx context.Context, logger *slog.Logger, watcher *fsnotify.Watcher, store *Store, path string, names []string) {
	defer watcher.Close()
	var reloadDue <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case event, open := <-watcher.Events:
			if !open {
				return
			}
			if slices.Contains(names, filepath.Base(event.Name)) && event.Op != fsnotify.Chmod {
				reloadDue = time.After(reloadDelay)
			}
		case err, open := <-watcher.Errors:
			if !open {
				return
			}
			logger.Warn("config watch error; reloading the config file in case an event was lost", "error", err)
			reloadDue = time.After(reloadDelay)
		case <-reloadDue:
			reloadDue = nil
			reload(logger, store, path)
		}
	}
}

func reload(logger *slog.Logger, store *Store, path string) {
	config, err := readConfig(path)
	if err != nil {
		store.Fail(err)
		logger.Error("config file is invalid; every flow fails until it is fixed", "error", err)
		return
	}
	store.Replace(config)
	logger.Info("reloaded config file", "path", path)
}
