package config_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/singpass/mockpass/internal/config"
)

func TestStoreReportsErrorStateUntilReplaced(t *testing.T) {
	first, second := &config.Config{Profile: config.ProfileSTG}, &config.Config{Profile: config.ProfilePRD}
	store := config.NewStore(first)
	if got, err := store.Current(); got != first || err != nil {
		t.Fatalf("Current() = %v, %v", got, err)
	}

	loadErr := errors.New("mockpass.yaml line 3: bad")
	store.Fail(loadErr)
	if got, err := store.Current(); got != nil || !errors.Is(err, loadErr) {
		t.Fatalf("after Fail, Current() = %v, %v", got, err)
	}

	store.Replace(second)
	if got, err := store.Current(); got != second || err != nil {
		t.Fatalf("after Replace, Current() = %v, %v", got, err)
	}
}

func TestZeroStoreReportsNotLoaded(t *testing.T) {
	var store config.Store

	if cfg, err := store.Current(); cfg != nil || err == nil {
		t.Fatalf("Current() = %v, %v; want not loaded error", cfg, err)
	}
}

func TestStoreSwapsConcurrently(t *testing.T) {
	store := config.NewStore(&config.Config{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { store.Replace(&config.Config{}) })
		wg.Go(func() { store.Fail(errors.New("bad")) })
		wg.Go(func() {
			if cfg, err := store.Current(); (cfg == nil) == (err == nil) {
				t.Errorf("Current() = %v, %v; want exactly one set", cfg, err)
			}
		})
	}
	wg.Wait()
}
