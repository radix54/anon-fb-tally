// Command anon-fb-tally opens rounds (creating k_eph) and closes them: threshold, shuffle, publish or shred, retention.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/radix54/anon-fb-tally/internal/config"
	"github.com/radix54/anon-fb-tally/internal/tally"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	cfg, err := config.Load()
	if err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if err := tally.RunOnce(ctx, cfg); err != nil {
			slog.Error("tally run failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
