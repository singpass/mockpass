package config_test

import (
	"regexp"
	"testing"

	"github.com/singpass/mockpass/internal/config"
)

var sdpClientIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)

func TestNewClientIDMatchesSDPFormat(t *testing.T) {
	first, second := config.NewClientID(), config.NewClientID()
	if !sdpClientIDPattern.MatchString(first) || first == second {
		t.Fatalf("ids = %q, %q", first, second)
	}
	cfg := &config.Config{Profile: config.ProfileSTG, Apps: []config.App{validLoginApp()}}
	cfg.Apps[0].ClientID = first
	if issues := config.Validate(cfg); len(issues) != 0 {
		t.Fatalf("issues = %+v", issues)
	}
}
