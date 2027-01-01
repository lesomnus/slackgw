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
	check := flag.Bool("check", false, "validate configuration and run inline policy tests")
	addr := flag.String("listen", ":8080", "HTTP listen address")
	dir := flag.String("grants", "", "directory of YAML grant lists, reloaded every 5s")
	audience := flag.String("audience", "", "expected token audience for -grants")
	tests := flag.String("tests", "", "additional test YAML file or full-coverage directory (implies -check)")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	var c *gateway.Config
	var err error
	if *dir != "" {
		c, err = gateway.Directory(*dir, *audience)
	} else {
		var f *os.File
		f, err = os.Open(*path)
		if err != nil {
			return err
		}
		defer f.Close()
		c, err = gateway.Load(f)
	}
	if err != nil {
		return err
	}
	if *check || *tests != "" {
		return gateway.CheckCases(c, *tests)
	}
	token := strings.TrimSpace(os.Getenv("SLACK_BOT_TOKEN"))
	if !strings.HasPrefix(token, "xoxb-") || len(token) <= 5 {
		return errors.New("set SLACK_BOT_TOKEN to a bot token")
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	var handler http.Handler
	if *dir != "" {
		w, err := gateway.Watch(*dir, *audience, token, log)
		if err != nil {
			return err
		}
		go w.Run(ctx)
		handler = w
	} else {
		auth, err := gateway.NewAuth(c)
		if err != nil {
			return err
		}
		handler = gateway.New(c, auth, token, log)
	}
	srv := &http.Server{Addr: *addr, Handler: handler, ReadTimeout: 10 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}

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
