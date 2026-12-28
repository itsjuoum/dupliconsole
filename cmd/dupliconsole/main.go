package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dupliconsole/internal/console"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("dupliconsole stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := console.LoadConfig()
	if err != nil {
		return err
	}
	store, err := console.OpenStore(cfg.DataDir)
	if err != nil {
		return err
	}
	defer store.Close()

	app, err := console.NewServer(context.Background(), cfg, store, log)
	if err != nil {
		return err
	}
	defer app.Close()

	base := cfg.BaseURL
	if base == "" {
		base = "(derived from request; set BASE_URL for reverse proxies)"
		log.Warn("BASE_URL is not set; public links and callback URLs are derived from requests and trusted proxy headers")
	}
	tlsCfg, certMgr, err := console.BuildServerTLSConfig(cfg)
	if err != nil {
		return err
	}
	if certMgr != nil {
		log.Info("self-signed TLS certificate ready", "cert", certMgr.CertPath(), "key", certMgr.KeyPath(), "renew_before_days", 30)
	}
	log.Info("starting DupliConsole", "addr", cfg.Addr, "data_dir", cfg.DataDir, "base_url", base, "tls", tlsCfg != nil, "version", console.AppVersion)
	if setupURL, token := app.SetupURL(); setupURL != "" {
		// Printed once per first-run boot. Only the hash is stored.
		log.Info("first-run setup required", "setup_url", setupURL, "setup_token", token)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if certMgr != nil {
		go certMgr.Maintain(ctx, log)
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           app,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	serveErr := make(chan error, 1)
	go func() {
		if tlsCfg != nil {
			srv.TLSConfig = tlsCfg
			log.Info("listening with TLS", "addr", cfg.Addr)
			serveErr <- srv.ListenAndServeTLS("", "")
			return
		}
		log.Info("listening without TLS", "addr", cfg.Addr)
		serveErr <- srv.ListenAndServe()
	}()

	// Maintenance starts after the listener is launched so slow network work
	// cannot delay startup.
	go app.Maintain(ctx, time.Now().UTC())
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				app.Maintain(ctx, now.UTC())
			}
		}
	}()

	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}

	app.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	return nil
}
