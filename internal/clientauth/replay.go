package clientauth

import (
	"sync"
	"time"
)

type replayCache struct {
	window time.Duration

	mu        sync.Mutex
	seenUntil map[string]time.Time
}

func newReplayCache(window time.Duration) *replayCache {
	return &replayCache{window: window, seenUntil: map[string]time.Time{}}
}

func (r *replayCache) firstUse(key string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for seen, expiry := range r.seenUntil {
		if !now.Before(expiry) {
			delete(r.seenUntil, seen)
		}
	}
	if _, ok := r.seenUntil[key]; ok {
		return false
	}
	r.seenUntil[key] = now.Add(r.window)
	return true
}
