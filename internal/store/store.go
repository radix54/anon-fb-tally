// Package store is tally-worker's PostgreSQL side. As tally_svc it owns the
// submissions schema; on rounds.rounds it may read every column and change
// only state and retention_until. Every open and every close is one
// transaction. anon-fb's integration tests run it against a real database.
package store

import (
	"context"
	"errors"
	"iter"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/anon-fb-tally/internal/tally"
)

// The state changes that end a close. Both keep the round until closes_at
// plus RETENTION_DAYS ($2), when the purges remove what is left of it.
const (
	setPublished = `UPDATE rounds.rounds SET state = 'published',
		retention_until = closes_at + make_interval(days => $2) WHERE rid = $1`
	setDiscarded = `UPDATE rounds.rounds SET state = 'discarded',
		retention_until = closes_at + make_interval(days => $2) WHERE rid = $1`
)

// Store implements tally.Store on a connection pool.
type Store struct {
	pool          *pgxpool.Pool
	retentionDays int
}

var _ tally.Store = (*Store)(nil)

// New returns a Store that uses pool and keeps closed rounds for
// retentionDays (D16).
func New(pool *pgxpool.Pool, retentionDays int) *Store {
	return &Store{pool: pool, retentionDays: retentionDays}
}

// RoundsReady reports whether round-service has created rounds.rounds,
// which every other method reads. to_regclass gives NULL, not an error, for
// a table that does not exist yet.
func (s *Store) RoundsReady(ctx context.Context) (bool, error) {
	var ready bool
	err := s.pool.QueryRow(ctx, "SELECT to_regclass('rounds.rounds') IS NOT NULL").Scan(&ready)
	return ready, err
}

// OpenNext implements tally.Store. FOR UPDATE SKIP LOCKED lets several
// workers run at once: each takes a different round, or none.
func (s *Store) OpenNext(ctx context.Context, wrapKey func(uuid.UUID) (tally.RoundKey, error)) (uuid.UUID, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return uuid.UUID{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // does nothing after Commit
	var rid uuid.UUID
	err = tx.QueryRow(ctx,
		`SELECT rid FROM rounds.rounds WHERE state = 'scheduled' AND opens_at <= now()
		 ORDER BY opens_at LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&rid)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.UUID{}, false, nil
	}
	if err != nil {
		return uuid.UUID{}, false, err
	}
	key, err := wrapKey(rid)
	if err != nil {
		return uuid.UUID{}, false, err
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO submissions.round_keys (rid, nonce, k_eph_wrapped) VALUES ($1, $2, $3)",
		rid, key.Nonce, key.Wrapped); err != nil {
		return uuid.UUID{}, false, err
	}
	if _, err := tx.Exec(ctx, "UPDATE rounds.rounds SET state = 'open' WHERE rid = $1", rid); err != nil {
		return uuid.UUID{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.UUID{}, false, err
	}
	return rid, true, nil
}

// CloseNext implements tally.Store (close steps 2 to 6). The round is marked
// closing as it is taken, as the spec says; the whole close commits at once,
// so a crash leaves the round open and the next run closes it.
func (s *Store) CloseNext(ctx context.Context, decide func(tally.Closing) (tally.Outcome, error)) (tally.Closed, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return tally.Closed{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // does nothing after Commit
	var c tally.Closing
	err = tx.QueryRow(ctx,
		`SELECT rid, ring, pk_e_hash FROM rounds.rounds WHERE state = 'open' AND closes_at <= now()
		 ORDER BY closes_at LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&c.ID, &c.Ring, &c.EvaluatorKeyHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return tally.Closed{}, false, nil
	}
	if err != nil {
		return tally.Closed{}, false, err
	}
	if _, err := tx.Exec(ctx, "UPDATE rounds.rounds SET state = 'closing' WHERE rid = $1", c.ID); err != nil {
		return tally.Closed{}, false, err
	}
	// An insert in flight holds a lock on this row through its foreign key
	// check, so FOR UPDATE waits for it to commit; after the delete below,
	// every insert fails. A missing row is an error to look into, never a
	// silent discard.
	if err := tx.QueryRow(ctx,
		"SELECT nonce, k_eph_wrapped FROM submissions.round_keys WHERE rid = $1 FOR UPDATE", c.ID).
		Scan(&c.Key.Nonce, &c.Key.Wrapped); err != nil {
		return tally.Closed{}, false, err
	}
	c.Records = records(ctx, tx, c.ID)
	out, err := decide(c)
	if err != nil {
		return tally.Closed{}, false, err
	}
	setState := setDiscarded
	if out.Publish {
		if err := insertItems(ctx, tx, c.ID, out.Items); err != nil {
			return tally.Closed{}, false, err
		}
		setState = setPublished
	}
	for _, q := range []string{
		"DELETE FROM submissions.staging WHERE rid = $1",
		"DELETE FROM submissions.round_keys WHERE rid = $1", // crypto-shredding (D11)
	} {
		if _, err := tx.Exec(ctx, q, c.ID); err != nil {
			return tally.Closed{}, false, err
		}
	}
	if _, err := tx.Exec(ctx, setState, c.ID, s.retentionDays); err != nil {
		return tally.Closed{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return tally.Closed{}, false, err
	}
	return tally.Closed{ID: c.ID, Published: out.Publish}, true, nil
}

// records yields the staged records of round rid as they arrive from the
// database, one in memory at a time. The query runs when the loop over them
// starts, and ends with it, so tx is free again afterwards.
func records(ctx context.Context, tx pgx.Tx, rid uuid.UUID) iter.Seq2[tally.Record, error] {
	return func(yield func(tally.Record, error) bool) {
		rows, err := tx.Query(ctx, "SELECT rec_id, nonce, blob FROM submissions.staging WHERE rid = $1", rid)
		if err != nil {
			yield(tally.Record{}, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var r tally.Record
			err := rows.Scan(&r.ID, &r.Nonce, &r.Blob)
			if !yield(r, err) || err != nil {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(tally.Record{}, err)
		}
	}
}

// Vacuum implements tally.Store.
func (s *Store) Vacuum(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, "VACUUM submissions.staging, submissions.round_keys")
	return err
}

// Purge deletes the published items of every round past retention_until,
// then VACUUMs the submissions tables so the deleted rows leave the table
// files (NFR2). round-service empties the round's ring and pk_E itself. The
// VACUUM runs even when nothing was deleted, so a run that failed between
// the two statements is finished by the next one. Purge returns how many
// items it deleted.
func (s *Store) Purge(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM submissions.published_feedback AS f USING rounds.rounds AS r
		 WHERE f.rid = r.rid AND r.retention_until <= now()`)
	if err != nil {
		return 0, err
	}
	if _, err := s.pool.Exec(ctx,
		"VACUUM submissions.published_feedback, submissions.staging, submissions.round_keys"); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// insertItems writes the items at positions 0, 1, ... in their order, so the
// rows also lie in the table in shuffled order (SR9).
func insertItems(ctx context.Context, tx pgx.Tx, rid uuid.UUID, items []protocol.Item) error {
	rows := make([][]any, len(items))
	for i, it := range items {
		rows[i] = []any{rid, i, it.Envelope, it.Signature, it.Receipt}
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"submissions", "published_feedback"},
		[]string{"rid", "pos", "c", "sigma", "receipt"}, pgx.CopyFromRows(rows))
	return err
}
