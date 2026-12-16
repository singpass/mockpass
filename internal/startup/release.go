package startup

import (
	"context"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const callTimeout = 2 * time.Second

type Release struct {
	Latest   string
	NotesURL string
}

type ReleaseCheck struct {
	newer atomic.Pointer[Release]
}

func (check *ReleaseCheck) Newer() *Release {
	if check == nil {
		return nil
	}
	return check.newer.Load()
}

func CheckRelease(ctx context.Context, logger *slog.Logger, releasesURL, running string) *ReleaseCheck {
	check := &ReleaseCheck{}
	go func() {
		if newer := checkRelease(ctx, logger, newClient(), releasesURL, running); newer != nil {
			check.newer.Store(newer)
		}
	}()
	return check
}

func newClient() *http.Client {
	return &http.Client{
		Timeout:       callTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func checkRelease(ctx context.Context, logger *slog.Logger, client *http.Client, releasesURL, running string) *Release {
	runningVersion, ok := parseVersion(running)
	if !ok || releasesURL == "" {
		return nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, releasesURL, http.NoBody)
	if err != nil {
		return nil
	}
	response, err := client.Do(request)
	if err != nil {
		return nil
	}
	response.Body.Close()
	if response.StatusCode < http.StatusMultipleChoices || response.StatusCode >= http.StatusBadRequest {
		return nil
	}
	releaseNotes, err := response.Location()
	if err != nil {
		return nil
	}
	latest := path.Base(releaseNotes.Path)
	latestVersion, ok := parseVersion(latest)
	if !ok || slices.Compare(runningVersion[:], latestVersion[:]) >= 0 {
		return nil
	}
	logger.Warn("a newer mockpass release is available", "running", running, "latest", latest, "release_notes", releaseNotes.String())
	return &Release{Latest: latest, NotesURL: releaseNotes.String()}
}

func parseVersion(tag string) ([3]uint64, bool) {
	var version [3]uint64
	parts := strings.Split(strings.TrimPrefix(tag, "v"), ".")
	if len(parts) != len(version) {
		return version, false
	}
	for i, part := range parts {
		number, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return version, false
		}
		version[i] = number
	}
	return version, true
}
