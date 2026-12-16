package startup

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"runtime"
	"slices"
	"strings"
)

const pingNotice = "sending adoption ping with only these fields; set MOCK_TELEMETRY=off to turn it off"

type Ping struct {
	URL       string
	Telemetry string
	Version   string
	CI        bool
}

type pingBody struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	CI      bool   `json:"ci"`
}

func SendPing(ctx context.Context, logger *slog.Logger, ping Ping) {
	if ping.URL == "" || telemetryDisabled(ping.Telemetry) {
		return
	}
	body := pingBody{Version: ping.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, CI: ping.CI}
	logger.Info(pingNotice, "version", body.Version, "os", body.OS, "arch", body.Arch, "ci", body.CI)
	go sendPing(ctx, newClient(), ping.URL, body)
}

func telemetryDisabled(value string) bool {
	return slices.Contains([]string{"off", "false", "0", "no"}, strings.ToLower(strings.TrimSpace(value)))
}

func sendPing(ctx context.Context, client *http.Client, pingURL string, body pingBody) {
	payload, err := json.Marshal(body)
	if err != nil {
		return
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, pingURL, bytes.NewReader(payload))
	if err != nil {
		return
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return
	}
	response.Body.Close()
}
