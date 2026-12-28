// Package store is tally-worker's PostgreSQL side. As tally_svc it owns the
// submissions schema; on rounds.rounds it may read every column and change
// only ring, state and retention_until; of the enrollment schema it sees only
// the public keys. Every open and every close is one transaction. anon-fb's
// integration tests run it against a real database.
package store

import (
	"context"
	"errors"
	"iter"
	"log/slog"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/anon-fb-service/db"
	"github.com/radix54/anon-fb-tally/internal/tally"
)

// endRound sets a round's last state ($2), published or discarded. The round is
// kept until closes_at plus RETENTION_DAYS ($3), when the purges delete it.
const endRound = `UPDATE rounds.rounds SET state = $2::text::rounds.round_state,
	retention_until = closes_at + make_interval(days => $3) WHERE rid = $1`

// Store implements tally.Store on a connection pool.
type Store struct {
	pool          *pgxpool.Pool
	retentionDays int
}

var _ tally.Store = (*Store)(nil)

// New returns a Store that uses pool and keeps closed rounds for
// retentionDays.
func New(pool *pgxpool.Pool, retentionDays int) *Store {
	return &Store{pool: pool, retentionDays: retentionDays}
}

// Ready reports whether enrollment-service and round-service have created what
// the other methods use: it looks for the two grants their migrations give this
// role. to_regclass gives NULL, not an error, for a missing table.
func (s *Store) Ready(ctx context.Context) (bool, error) {
	var ready bool
	err := s.pool.QueryRow(ctx,
		`SELECT coalesce(has_table_privilege(to_regclass('enrollment.public_keys'), 'SELECT'), false)
		    AND coalesce(has_column_privilege(to_regclass('rounds.rounds'), 'ring', 'UPDATE'), false)`).Scan(&ready)
	return ready, err
}

// OpenNext implements tally.Store. FOR UPDATE SKIP LOCKED lets several
// workers run at once: each takes a different round, or none.
func (s *Store) OpenNext(ctx context.Context, start func(tally.Opening) (tally.Start, error)) (tally.Moved, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return tally.Moved{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // does nothing after Commit
	var o tally.Opening
	err = tx.QueryRow(ctx,
		`SELECT rid, r_min, r_max FROM rounds.rounds WHERE state = 'scheduled' AND opens_at <= now()
		 ORDER BY opens_at LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&o.ID, &o.RMin, &o.RMax)
	if errors.Is(err, pgx.ErrNoRows) {
		return tally.Moved{}, false, nil
	}
	if err != nil {
		return tally.Moved{}, false, err
	}
	// From here until the commit nobody can enroll or leave.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", db.RosterLock); err != nil {
		return tally.Moved{}, false, err
	}
	rows, err := tx.Query(ctx, "SELECT pk FROM enrollment.public_keys")
	if err != nil {
		return tally.Moved{}, false, err
	}
	if o.Keys, err = pgx.CollectRows(rows, pgx.RowTo[[]byte]); err != nil {
		return tally.Moved{}, false, err
	}
	st, err := start(o)
	if err != nil {
		return tally.Moved{}, false, err
	}
	state := tally.StateDiscarded
	if len(st.Ring) == 0 {
		_, err = tx.Exec(ctx, endRound, o.ID, state, s.retentionDays)
	} else {
		state = tally.StateOpen
		err = openRound(ctx, tx, o.ID, st)
	}
	if err != nil {
		return tally.Moved{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return tally.Moved{}, false, err
	}
	return tally.Moved{ID: o.ID, State: state}, true, nil
}

// openRound stores the round's key and ring and marks it open.
func openRound(ctx context.Context, tx pgx.Tx, rid uuid.UUID, st tally.Start) error {
	if _, err := tx.Exec(ctx,
		"INSERT INTO submissions.round_keys (rid, nonce, k_eph_wrapped) VALUES ($1, $2, $3)",
		rid, st.Key.Nonce, st.Key.Wrapped); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "UPDATE rounds.rounds SET state = 'open', ring = $2 WHERE rid = $1", rid, st.Ring)
	return err
}

// CloseNext implements tally.Store. The whole close commits at once, so a
// crash leaves the round open and the next run closes it. Until then readers
// see the round as closing, because its closes_at has passed.
func (s *Store) CloseNext(ctx context.Context, decide func(tally.Closing) (tally.Outcome, error)) (tally.Moved, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return tally.Moved{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // does nothing after Commit
	var c tally.Closing
	err = tx.QueryRow(ctx,
		`SELECT rid, ring, t, pk_e_hash FROM rounds.rounds WHERE state = 'open' AND closes_at <= now()
		 ORDER BY closes_at LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&c.ID, &c.Ring, &c.Threshold, &c.EvaluatorKeyHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return tally.Moved{}, false, nil
	}
	if err != nil {
		return tally.Moved{}, false, err
	}
	// An insert in flight holds a lock on this row through its foreign key
	// check, so FOR UPDATE waits for it to commit; after the delete below,
	// every insert fails. A missing row is an error to look into, never a
	// silent discard.
	if err := tx.QueryRow(ctx,
		"SELECT nonce, k_eph_wrapped FROM submissions.round_keys WHERE rid = $1 FOR UPDATE", c.ID).
		Scan(&c.Key.Nonce, &c.Key.Wrapped); err != nil {
		return tally.Moved{}, false, err
	}
	c.Records = records(ctx, tx, c.ID)
	out, err := decide(c)
	if err != nil {
		return tally.Moved{}, false, err
	}
	state := tally.StateDiscarded
	if out.Publish {
		if err := insertItems(ctx, tx, c.ID, out.Items); err != nil {
			return tally.Moved{}, false, err
		}
		state = tally.StatePublished
	}
	for _, q := range []string{
		"DELETE FROM submissions.staging WHERE rid = $1",
		"DELETE FROM submissions.round_keys WHERE rid = $1", // crypto-shredding
	} {
		if _, err := tx.Exec(ctx, q, c.ID); err != nil {
			return tally.Moved{}, false, err
		}
	}
	if _, err := tx.Exec(ctx, endRound, c.ID, state, s.retentionDays); err != nil {
		return tally.Moved{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return tally.Moved{}, false, err
	}
	return tally.Moved{ID: c.ID, State: state}, true, nil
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
// files (NFR2). round-service then deletes the round itself. The VACUUM runs
// even when nothing was deleted, so a run that failed between the two
// statements is finished by the next one.
func (s *Store) Purge(ctx context.Context) error {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM submissions.published_feedback AS f USING rounds.rounds AS r
		 WHERE f.rid = r.rid AND r.retention_until <= now()`)
	if err != nil {
		return err
	}
	if n := tag.RowsAffected(); n > 0 {
		slog.Info("expired items deleted", "items", n)
	}
	_, err = s.pool.Exec(ctx,
		"VACUUM submissions.published_feedback, submissions.staging, submissions.round_keys")
	return err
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
