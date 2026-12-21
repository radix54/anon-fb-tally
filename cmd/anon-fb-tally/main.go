// Command anon-fb-tally opens rounds, creating their k_eph (D11), and closes
// them: it counts distinct signers, then publishes a crypto/rand shuffle or
// shreds the round (FR5, SR9). Once a day it purges published items past
// retention (NFR2). It migrates the submissions schema and serves no HTTP.
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/radix54/anon-fb-service/db"
	"github.com/radix54/anon-fb-service/logx"
	"github.com/radix54/anon-fb-service/migrate"
	"github.com/radix54/anon-fb-service/secret"
	"github.com/radix54/anon-fb-tally/internal/config"
	"github.com/radix54/anon-fb-tally/internal/store"
	"github.com/radix54/anon-fb-tally/internal/tally"
	"github.com/radix54/anon-fb-tally/migrations"
	"github.com/radix54/crypto-envelope/wrap"
)

func main() {
	slog.SetDefault(logx.New(os.Stdout, "migrations", "step", "err", "rid", "state", "dropped", "items"))
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// run starts the worker and returns when it stops.
func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	kM, err := secret.ReadKey(cfg.KMFile, wrap.KeySize)
	if err != nil {
		return err
	}
	defer clear(kM)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := db.Open(ctx, cfg.DB)
	if err != nil {
		return err
	}
	defer pool.Close()
	n, err := migrate.Up(ctx, pool, "submissions", migrations.Files)
	if err != nil {
		return err
	}
	slog.Info("schema migrated", "migrations", n)

	st := store.New(pool, cfg.RetentionDays)
	// round-service creates rounds.rounds; wait for it rather than fail
	// every step until it does.
	if err := tally.WaitFor(ctx, time.Second, st.RoundsReady); err != nil {
		if errors.Is(err, context.Canceled) {
			return nil // stopped while waiting
		}
		return err
	}
	slog.Info("rounds schema ready")
	go tally.Loop(ctx, tally.PurgeEvery, "purge", func(ctx context.Context) error {
		items, err := st.Purge(ctx)
		if err == nil {
			slog.Info("retention purge done", "items", items)
		}
		return err
	})
	tally.Loop(ctx, tally.TickEvery, "tick", tally.NewWorker(st, kM, cfg.Threshold).RunOnce)
	return nil
}
