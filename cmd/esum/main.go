package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/p-jungjitdamrong/es-user-manager/internal/config"
	"github.com/p-jungjitdamrong/es-user-manager/internal/es"
	"github.com/p-jungjitdamrong/es-user-manager/internal/server"
	"github.com/p-jungjitdamrong/es-user-manager/internal/service"
	"github.com/p-jungjitdamrong/es-user-manager/internal/version"
)

func main() {
	cfgPath := flag.String("config", envOr("ESUM_CONFIG", "config.yaml"), "path to config file")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("esum", version.Get(), runtime.Version())
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("load config", "err", err)
		os.Exit(1)
	}
	var clients []*es.Client
	for _, c := range cfg.Clusters {
		if c.InsecureSkipVerify {
			log.Warn("insecure_skip_verify: TLS certificate of this cluster is NOT verified (credentials can be intercepted) — use ca_file instead",
				"cluster", c.Name)
		}
		cl, err := es.New(c)
		if err != nil {
			log.Error("init cluster", "err", err)
			os.Exit(1)
		}
		clients = append(clients, cl)
	}
	if cfg.Auth.Cluster == "" && len(cfg.Auth.Users) == 0 {
		log.Warn("no auth.cluster and no auth.users: web UI is OPEN without login — do not run like this outside local testing")
	} else if cfg.Auth.Cluster != "" {
		log.Info("login via elasticsearch", "cluster", cfg.Auth.Cluster, "admin_roles", cfg.Auth.AdminRoles, "viewer_roles", cfg.Auth.ViewerRoles)
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           server.New(cfg, service.New(clients), log),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      90 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		log.Info("listening", "version", version.Get(), "go", runtime.Version(), "addr", cfg.Listen, "clusters", len(clients))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server", "err", err)
			os.Exit(1)
		}
	}()
	<-ctx.Done()
	shCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(shCtx)
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
