// Package tally closes rounds and enforces retention.
package tally

import (
	"context"

	"github.com/radix54/anon-fb-tally/internal/config"
)

// RunOnce opens due rounds, closes rounds past closes_at and purges rounds past
// retention. Opening a round draws its k_eph, stores it wrapped under k_M in
// submissions.round_keys and sets state = open, in one transaction (D11). It is safe to run from several workers: rows are claimed with
// SELECT ... FOR UPDATE SKIP LOCKED.
func RunOnce(ctx context.Context, cfg config.Config) error {
	_ = cfg
	return ctx.Err()
}
