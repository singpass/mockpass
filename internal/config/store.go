package config

import (
	"errors"
	"sync/atomic"
)

var errNotLoaded = errors.New("config not loaded")

type Store struct {
	current atomic.Pointer[snapshot]
}

type snapshot struct {
	config *Config
	err    error
}

func NewStore(config *Config) *Store {
	store := &Store{}
	store.Replace(config)
	return store
}

func (store *Store) Replace(config *Config) {
	store.current.Store(&snapshot{config: config})
}

func (store *Store) Fail(err error) {
	store.current.Store(&snapshot{err: err})
}

func (store *Store) Current() (*Config, error) {
	current := store.current.Load()
	if current == nil {
		return nil, errNotLoaded
	}
	return current.config, current.err
}
