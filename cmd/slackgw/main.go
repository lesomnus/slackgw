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
	"strings"
	"syscall"
	"time"

	"github.com/lesomnus/slackgw/internal/gateway"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	path := flag.String("config", "config.yaml", "policy file")
	check := flag.Bool("check", false, "validate configuration and exit")
	addr := flag.String("listen", ":8080", "HTTP listen address")
	flag.Parse()
	f, err := os.Open(*path)
	if err != nil {
		return err
	}
	defer f.Close()
	c, err := gateway.Load(f)
	if err != nil || *check {
		return err
	}
	token := strings.TrimSpace(os.Getenv("SLACK_BOT_TOKEN"))
	if !strings.HasPrefix(token, "xoxb-") || len(token) <= 5 {
		return errors.New("set SLACK_BOT_TOKEN to a bot token")
	}
	auth, err := gateway.NewAuth(c)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv := &http.Server{Addr: *addr, Handler: gateway.New(c, auth, token, log), ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		timeout, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return srv.Shutdown(timeout)
	}
}
