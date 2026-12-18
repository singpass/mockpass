package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/singpass/mockpass/internal/config"
	"github.com/singpass/mockpass/internal/discovery"
	"github.com/singpass/mockpass/internal/server"
	"github.com/singpass/mockpass/internal/startup"
)

var (
	version     = "dev"
	releasesURL = "https://github.com/singpass/mockpass/releases/latest"
	pingURL     = ""
)

const (
	listenAddr        = ":5156"
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 5 * time.Second
	testUseNotice     = "Test use only: the mock's signing key is public, so anyone can forge its tokens. " +
		"Never trust the mock issuer outside development."
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	settings, err := settingsFromEnv()
	if err == nil {
		err = serve(logger, listenAddr, settings)
	}
	if err != nil {
		logger.Error("mockpass stopped", "error", err)
		os.Exit(1)
	}
}

type settings struct {
	configPath string
	issuer     *url.URL
	autoLogin  string
}

func settingsFromEnv() (settings, error) {
	configPath, err := config.Path(os.Getenv("MOCK_CONFIG_FILE"))
	if err != nil {
		return settings{}, err
	}
	issuer, err := discovery.ParseIssuer(os.Getenv("MOCK_ISSUER"))
	if err != nil {
		return settings{}, err
	}
	return settings{configPath: configPath, issuer: issuer, autoLogin: strings.TrimSpace(os.Getenv("MOCK_AUTO_LOGIN"))}, nil
}

func serve(logger *slog.Logger, addr string, settings settings) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// restore default handling once shutdown starts, so a second signal force-kills
	context.AfterFunc(ctx, stop)

	listener, err := new(net.ListenConfig).Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	return run(ctx, logger, listener, settings)
}

func run(ctx context.Context, logger *slog.Logger, listener net.Listener, settings settings) error {
	logger.Info("mockpass starting", "version", version, "addr", listener.Addr().String())
	logger.Warn(testUseNotice)
	release := startup.CheckRelease(ctx, logger, releasesURL, version)
	startup.SendPing(ctx, logger, startup.Ping{
		URL: pingURL, Telemetry: os.Getenv("MOCK_TELEMETRY"), Version: version, CI: os.Getenv("CI") != "",
	})

	loaded, err := config.Load(logger, settings.configPath)
	if err != nil {
		listener.Close()
		return fmt.Errorf("load config: %w", err)
	}

	store := config.NewStore(loaded)
	if err := config.Watch(ctx, logger, store, settings.configPath); err != nil {
		logger.Warn("config file edits need a restart to take effect", "error", err)
	}
	handler := server.New(server.Options{
		Store: store, Issuer: settings.issuer, AutoLogin: settings.autoLogin, ConfigPath: settings.configPath, Release: release, Logger: logger,
	})
	httpServer := &http.Server{Handler: handler, ReadHeaderTimeout: readHeaderTimeout}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.Serve(listener) }()

	select {
	case err := <-serveErr:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}

	logger.Info("mockpass shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}
