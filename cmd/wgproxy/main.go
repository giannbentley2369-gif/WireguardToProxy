package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/giannbentley2369-gif/WireguardToProxy/internal/config"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/db"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/settings"
	"github.com/giannbentley2369-gif/WireguardToProxy/internal/web"
)

func main() {
	// Keep Go's heap lean by default while allowing bursts during concurrent handshakes.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(35)
	}
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cmd := "serve"
	if len(args) > 0 {
		switch args[0] {
		case "--version", "-v", "version":
			fmt.Printf("wgproxy %s\n", web.Version)
			return 0
		case "--help", "-h", "help":
			fmt.Println("Usage: wgproxy [serve|healthcheck|reset-ui-password]")
			return 0
		default:
			cmd = args[0]
		}
	}

	cfg, err := config.FromEnv(nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wgproxy: configuration error: %v\n", err)
		return 2
	}

	switch cmd {
	case "serve":
		return cmdServe(cfg)
	case "healthcheck":
		return cmdHealthcheck(cfg)
	case "reset-ui-password":
		return cmdResetUIPassword(cfg)
	default:
		fmt.Fprintf(os.Stderr, "wgproxy: unknown command %q\n", cmd)
		return 2
	}
}

func cmdServe(cfg config.AppConfig) int {
	_ = os.Unsetenv("WGPROXY_WEBUI_PASSWORD")

	svc, err := web.BuildServices(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wgproxy: startup error: %v\n", err)
		return 1
	}

	if !config.IsLoopback(cfg.ListenHost) && !svc.Auth.Enabled() {
		svc.Hub.Warnf("the WebUI listens on %s without a password: set WGPROXY_WEBUI_PASSWORD", cfg.ListenHost)
	}

	srvHandler, err := web.NewServer(svc)
	if err != nil {
		svc.Shutdown()
		fmt.Fprintf(os.Stderr, "wgproxy: template error: %v\n", err)
		return 1
	}

	addr := net.JoinHostPort(cfg.ListenHost, fmt.Sprintf("%d", cfg.WebUIPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		svc.Shutdown()
		fmt.Fprintf(os.Stderr, "wgproxy: cannot bind WebUI on %s: %v\n", addr, err)
		return 1
	}

	svc.Hub.Infof("starting wgproxy %s on %s (data directory %s)", web.Version, addr, cfg.DataDir)
	svc.StartBackground()

	httpSrv := &http.Server{
		Handler:           srvHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	select {
	case sig := <-sigCh:
		svc.Hub.Infof("received %v, shutting down", sig)
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "wgproxy: HTTP server error: %v\n", err)
			svc.Shutdown()
			return 1
		}
	}

	shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = httpSrv.Shutdown(shCtx)
	cancel()
	svc.Shutdown()
	return 0
}

func cmdHealthcheck(cfg config.AppConfig) int {
	url := fmt.Sprintf("http://%s:%d/healthz", config.URLHost(cfg.ConnectHost()), cfg.WebUIPort)
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return 0
	}
	return 1
}

func cmdResetUIPassword(cfg config.AppConfig) int {
	database, err := db.Open(cfg.DBPath())
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot open database: %v\n", err)
		return 1
	}
	defer database.Close()
	if err := settings.NewStore(database).SetUIPasswordHash(""); err != nil {
		fmt.Fprintf(os.Stderr, "cannot reset password: %v\n", err)
		return 1
	}
	if cfg.WebUIPassword != "" {
		fmt.Println("Settings-page password removed. WGPROXY_WEBUI_PASSWORD is set, so the WebUI still asks for that login.")
	} else {
		fmt.Println("WebUI password removed; the WebUI no longer asks for a password.")
	}
	return 0
}
