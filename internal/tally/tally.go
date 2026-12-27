// Package tally opens and closes rounds (D11, D15). It draws each round's
// k_eph when the round opens. At closes_at it verifies every staged record,
// drops the invalid ones, counts distinct signers, and either publishes the
// valid records in a random order or shreds the round (FR5, SR9). No service
// checks a signature before that (NFR4), so this package alone keeps forged
// feedback out of a result (SR2). It has no HTTP route.
package tally

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"iter"
	"log/slog"
	"time"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/wrap"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// How often the worker runs: rounds are opened and closed once a minute, and
// published items past retention are purged once a day.
const (
	TickEvery  = time.Minute
	PurgeEvery = 24 * time.Hour
)

// errBadRecord means a staged record has the wrong size or header.
var errBadRecord = errors.New("tally: staged record fails a check")

// RoundKey is a round's k_eph sealed under k_M with the AAD
// protocol.RoundKeyAAD(rid), its nonce kept apart.
type RoundKey struct {
	Nonce   []byte
	Wrapped []byte
}

// Record is one staged row: c || sigma sealed under k_eph with the AAD
// protocol.StagingAAD(rid, ID), its nonce kept apart.
type Record struct {
	ID    uuid.UUID
	Nonce []byte
	Blob  []byte
}

// Closing is a round being closed, with everything decide reads. Records yields
// the staged records one at a time: anyone can stage junk, so they are never
// all held in memory. It ends after the first error.
type Closing struct {
	ID               uuid.UUID
	Ring             []byte // R in its lrs encoding
	EvaluatorKeyHash []byte // H(pk_E)
	Key              RoundKey
	Records          iter.Seq2[Record, error]
}

// Outcome is the choice for a closing round. Items, in their published
// order, are set only when Publish is.
type Outcome struct {
	Publish bool
	Items   []protocol.Item
}

// Closed reports a round that CloseNext closed.
type Closed struct {
	ID        uuid.UUID
	Published bool
}

// Store is the database side of the worker.
type Store interface {
	// OpenNext opens one round that is due, if any. In one transaction it
	// takes a scheduled round with opens_at <= now, stores the key that
	// wrapKey returns for it and sets state = open (D11). ok is false when no
	// round is due.
	OpenNext(ctx context.Context, wrapKey func(rid uuid.UUID) (RoundKey, error)) (rid uuid.UUID, ok bool, err error)
	// CloseNext closes one round that is due, if any. In one transaction it
	// takes an open round with closes_at <= now, reads its round key and
	// staged records, and applies the Outcome that decide returns: it writes
	// the items in their order, deletes the staged rows and the round key, and
	// sets the state and retention_until. An error from decide leaves the
	// round open, to be tried again. ok is false when no round is due.
	CloseNext(ctx context.Context, decide func(Closing) (Outcome, error)) (closed Closed, ok bool, err error)
	// Vacuum runs VACUUM on the staging and round key tables, so the rows a
	// close deleted leave the table files.
	Vacuum(ctx context.Context) error
}

// Worker opens and closes rounds.
type Worker struct {
	store     Store
	kM        []byte
	threshold int
}

// NewWorker returns a Worker. kM is k_M, wrap.KeySize bytes, and threshold is
// t, the same for every round (D23).
func NewWorker(store Store, kM []byte, threshold int) *Worker {
	return &Worker{store: store, kM: kM, threshold: threshold}
}

// RunOnce opens every round that is due, then closes every round that is
// due, then vacuums if it closed one. It stops at the first error; the next
// run tries again.
func (w *Worker) RunOnce(ctx context.Context) error {
	for {
		rid, ok, err := w.store.OpenNext(ctx, w.wrapRoundKey)
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		slog.Info("round opened", "rid", rid.String())
	}
	closed := false
	for {
		c, ok, err := w.store.CloseNext(ctx, w.decide)
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		closed = true
		state := "discarded"
		if c.Published {
			state = "published"
		}
		slog.Info("round closed", "rid", c.ID.String(), "state", state)
	}
	if closed {
		return w.store.Vacuum(ctx)
	}
	return nil
}

// wrapRoundKey draws a fresh k_eph for round rid and seals it under k_M with
// the AAD protocol.RoundKeyAAD(rid) (open step 1).
func (w *Worker) wrapRoundKey(rid uuid.UUID) (RoundKey, error) {
	kEph := make([]byte, protocol.RoundKeySize)
	defer clear(kEph)
	if _, err := rand.Read(kEph); err != nil {
		return RoundKey{}, err
	}
	sealed, err := wrap.Seal(w.kM, kEph, protocol.RoundKeyAAD(rid))
	if err != nil {
		return RoundKey{}, err
	}
	return RoundKey{Nonce: sealed[:wrap.NonceSize], Wrapped: sealed[wrap.NonceSize:]}, nil
}

// decide verifies a closing round's records and chooses its outcome (close
// steps 3 to 6). A record that does not open, parse or verify is dropped and
// counts for nothing: submission-service stores every well-formed item. With
// fewer than t distinct signers the round is discarded, and neither their
// number nor the number of records is kept. Otherwise every valid record is
// published, in a uniformly random order. A k_eph that does not unwrap is an
// error, never a discard, so a wrong k_M cannot shred a round.
func (w *Worker) decide(c Closing) (Outcome, error) {
	kEph, err := wrap.Open(w.kM, bytes.Join([][]byte{c.Key.Nonce, c.Key.Wrapped}, nil), protocol.RoundKeyAAD(c.ID))
	if err != nil {
		return Outcome{}, err
	}
	defer clear(kEph)
	ring, err := lrs.DecodeRing(c.Ring, lsag.PublicKeySize)
	if err != nil {
		return Outcome{}, err
	}
	signers := map[string]bool{} // link tags, only ever in memory
	var items []protocol.Item
	dropped := 0
	for rec, err := range c.Records {
		if err != nil {
			return Outcome{}, err
		}
		item, tag, err := openRecord(kEph, c, ring, rec)
		if err != nil {
			dropped++
			continue
		}
		items = append(items, item)
		signers[string(tag)] = true
	}
	if dropped > 0 {
		slog.Info("invalid records dropped", "rid", c.ID.String(), "dropped", dropped)
	}
	if len(signers) < w.threshold {
		return Outcome{}, nil
	}
	if err := shuffle(items); err != nil {
		return Outcome{}, err
	}
	return Outcome{Publish: true, Items: items}, nil
}

// openRecord opens one staged record, repeats submission-service's checks of
// its size and header, and verifies its signature over the ring. It returns
// the item to publish and its link tag.
func openRecord(kEph []byte, c Closing, ring lrs.Ring, rec Record) (protocol.Item, lrs.Tag, error) {
	pt, err := wrap.Open(kEph, bytes.Join([][]byte{rec.Nonce, rec.Blob}, nil), protocol.StagingAAD(c.ID, rec.ID))
	if err != nil {
		return protocol.Item{}, nil, err
	}
	if len(pt) != protocol.EnvelopeSize+(lsag.Scheme{}).SignatureSize(ring.Len()) {
		return protocol.Item{}, nil, errBadRecord
	}
	env, sigma := pt[:protocol.EnvelopeSize], pt[protocol.EnvelopeSize:]
	parsed, err := protocol.ParseEnvelope(env)
	if err != nil || parsed.Header.RoundID != c.ID || !bytes.Equal(parsed.Header.PKEHash[:], c.EvaluatorKeyHash) {
		return protocol.Item{}, nil, errBadRecord
	}
	tag, err := (lsag.Scheme{}).Verify(protocol.SignedMessage(env), ring, lrs.Scope(protocol.TagLink, c.ID[:]), sigma)
	if err != nil {
		return protocol.Item{}, nil, err
	}
	d := protocol.Receipt(env, sigma)
	return protocol.Item{Envelope: env, Signature: sigma, Receipt: d[:]}, tag, nil
}

// WaitFor calls ready at once and then every interval until it reports true,
// and returns nil. It returns ready's error, or ctx's error if ctx ends
// first. The worker uses it at start: round-service creates rounds.rounds,
// and the two services start in no fixed order.
func WaitFor(ctx context.Context, every time.Duration, ready func(context.Context) (bool, error)) error {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		ok, err := ready(ctx)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// Loop calls step at once and then every interval until ctx ends. A failed
// step is logged under name and tried again at the next tick, so a database
// outage delays the work but never stops the worker.
func Loop(ctx context.Context, every time.Duration, name string, step func(context.Context) error) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if err := step(ctx); err != nil && ctx.Err() == nil {
			slog.Error("run failed", "step", name, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
