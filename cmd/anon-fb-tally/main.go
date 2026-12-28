// Command anon-fb-tally opens rounds, fixing their ring and drawing their k_eph,
// and closes them: it counts distinct signers, then publishes a crypto/rand
// shuffle or shreds the round (FR5, SR9). Once an hour it purges published
// items past retention (NFR2). It migrates the submissions schema and serves no HTTP.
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
	"github.com/radix54/anon-fb-service/poll"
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
	// Wait for the tables of the other services rather than fail every step
	// until they are there.
	if err := poll.WaitFor(ctx, time.Second, st.Ready); err != nil {
		if errors.Is(err, context.Canceled) {
			return nil // stopped while waiting
		}
		return err
	}
	slog.Info("other schemas ready")
	go poll.Loop(ctx, tally.PurgeEvery, "retention purge", st.Purge)
	poll.Loop(ctx, tally.TickEvery, "tick", tally.NewWorker(st, kM).RunOnce)
	return nil
}
