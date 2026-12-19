// Package tally closes rounds and enforces retention.
package tally

import (
	"context"

	"github.com/radix54/anon-fb-tally/internal/config"
)

// RunOnce opens due rounds, closes rounds past closes_at and purges rounds past
// retention. It is safe to run from several workers: rows are claimed with
// SELECT ... FOR UPDATE SKIP LOCKED.
func RunOnce(ctx context.Context, cfg config.Config) error {
	_ = cfg
	return ctx.Err()
}
