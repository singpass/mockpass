package fapi

import (
	"sync"
	"time"
)

type store[T any] struct {
	lifetime time.Duration
	now      func() time.Time

	mu      sync.Mutex
	entries map[string]storeEntry[T]
}

type storeEntry[T any] struct {
	value     T
	expiresAt time.Time
}

func newStore[T any](lifetime time.Duration) *store[T] {
	return &store[T]{lifetime: lifetime, now: time.Now, entries: map[string]storeEntry[T]{}}
}

func (s *store[T]) put(key string, value T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for existing, entry := range s.entries {
		if !now.Before(entry.expiresAt) {
			delete(s.entries, existing)
		}
	}
	s.entries[key] = storeEntry[T]{value: value, expiresAt: now.Add(s.lifetime)}
}

func (s *store[T]) get(key string) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok || !s.now().Before(entry.expiresAt) {
		var zero T
		return zero, false
	}
	return entry.value, true
}

func (s *store[T]) take(key string) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	delete(s.entries, key)
	if !ok || !s.now().Before(entry.expiresAt) {
		var zero T
		return zero, false
	}
	return entry.value, true
}
