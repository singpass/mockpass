package scenario

import (
	"log/slog"
	"sync"
)

type Name string

const (
	SingpassUnavailable Name = "singpass-unavailable"
	MyinfoUnavailable   Name = "myinfo-unavailable"
)

var Names = []Name{SingpassUnavailable, MyinfoUnavailable}

type Switches struct {
	logger *slog.Logger
	mu     sync.Mutex
	on     map[Name]bool
}

func New(logger *slog.Logger) *Switches {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Switches{logger: logger, on: map[Name]bool{}}
}

func (switches *Switches) Set(name Name, on bool) {
	switches.mu.Lock()
	defer switches.mu.Unlock()
	if switches.on[name] != on {
		switches.on[name] = on
		switches.logger.Info("outage scenario switched", "scenario", name, "on", on)
	}
}

func (switches *Switches) On(name Name) bool {
	switches.mu.Lock()
	defer switches.mu.Unlock()
	return switches.on[name]
}

func (switches *Switches) Fires(name Name, path string) bool {
	on := switches.On(name)
	if on {
		switches.logger.Warn("outage scenario active", "scenario", name, "path", path)
	}
	return on
}
