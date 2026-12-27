package tally

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"testing"
	"time"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/wrap"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// fakeRound is one round in fakeStore.
type fakeRound struct {
	id        uuid.UUID
	state     string
	ring      []byte
	pkEHash   []byte
	key       *RoundKey // nil before the round opens and after it closes
	staged    []Record
	readErr   error // fails the read of the staged records after the last one
	published []protocol.Item
}

// records yields the staged records, then readErr if it is set.
func (r *fakeRound) records(yield func(Record, error) bool) {
	for _, rec := range r.staged {
		if !yield(rec, nil) {
			return
		}
	}
	if r.readErr != nil {
		yield(Record{}, r.readErr)
	}
}

// fakeStore treats every round as due. Like the real store, it opens a round
// together with its key, and applies a close only if decide succeeds.
type fakeStore struct {
	rounds  []*fakeRound
	err     error
	vacuums int
}

func (s *fakeStore) OpenNext(_ context.Context, wrapKey func(uuid.UUID) (RoundKey, error)) (uuid.UUID, bool, error) {
	if s.err != nil {
		return uuid.UUID{}, false, s.err
	}
	for _, r := range s.rounds {
		if r.state == "scheduled" {
			key, err := wrapKey(r.id)
			if err != nil {
				return uuid.UUID{}, false, err
			}
			r.key, r.state = &key, "open"
			return r.id, true, nil
		}
	}
	return uuid.UUID{}, false, nil
}

func (s *fakeStore) CloseNext(_ context.Context, decide func(Closing) (Outcome, error)) (Closed, bool, error) {
	if s.err != nil {
		return Closed{}, false, s.err
	}
	for _, r := range s.rounds {
		if r.state != "open" {
			continue
		}
		out, err := decide(Closing{ID: r.id, Ring: r.ring, EvaluatorKeyHash: r.pkEHash, Key: *r.key, Records: r.records})
		if err != nil {
			return Closed{}, false, err
		}
		r.state, r.published = "discarded", nil
		if out.Publish {
			r.state, r.published = "published", out.Items
		}
		r.staged, r.key = nil, nil
		return Closed{ID: r.id, Published: out.Publish}, true, nil
	}
	return Closed{}, false, nil
}

func (s *fakeStore) Vacuum(context.Context) error {
	s.vacuums++
	return s.err
}

// testRound is a round with its members' secret keys, in ring order.
type testRound struct {
	*fakeRound
	ringR lrs.Ring
	sks   [][]byte
	pkE   []byte
}

// newRound adds a scheduled round of n members to s.
func (s *fakeStore) newRound(t testing.TB, n int) *testRound {
	t.Helper()
	bySK := map[string][]byte{}
	keys := make([][]byte, n)
	for i := range keys {
		pk, sk, err := lsag.Scheme{}.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i], bySK[string(pk)] = pk, sk
	}
	ring, err := lrs.NewRing(keys, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	pkE := dk.EncapsulationKey().Bytes()
	hash := protocol.PKEHash(pkE)
	rd := &testRound{
		fakeRound: &fakeRound{id: uuid.NewV4(), state: "scheduled", ring: ring.Encode(), pkEHash: hash[:]},
		ringR:     ring,
		pkE:       pkE,
	}
	for i := range ring.Len() {
		rd.sks = append(rd.sks, bySK[string(ring.Key(i))])
	}
	s.rounds = append(s.rounds, rd.fakeRound)
	return rd
}

// randomBytes returns n bytes from crypto/rand.
func randomBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// kEph unwraps the round's key under kM.
func (rd *testRound) kEph(t *testing.T, kM []byte) []byte {
	t.Helper()
	k, err := wrap.Open(kM, bytes.Join([][]byte{rd.key.Nonce, rd.key.Wrapped}, nil), protocol.RoundKeyAAD(rd.id))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// item returns a valid (c, sigma) from member i, as a Participant makes it.
func (rd *testRound) item(t testing.TB, i int) (c, sigma []byte) {
	t.Helper()
	h := protocol.Header{Version: protocol.Version, Suite: protocol.SuiteV1, RoundID: rd.id, PKEHash: protocol.PKEHash(rd.pkE)}
	hdr, err := h.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	c = bytes.Join([][]byte{hdr, randomBytes(t, protocol.KEMCiphertextSize), randomBytes(t, protocol.CiphertextSize)}, nil)
	sigma, err = lsag.Scheme{}.Sign(protocol.SignedMessage(c), rd.ringR, lrs.Scope(protocol.TagLink, rd.id[:]), i, rd.sks[i])
	if err != nil {
		t.Fatal(err)
	}
	return c, sigma
}

// sealRecord seals plaintext as submission-service does.
func sealRecord(t testing.TB, kEph []byte, rid uuid.UUID, plaintext []byte) Record {
	t.Helper()
	id := uuid.NewV4()
	sealed, err := wrap.Seal(kEph, plaintext, protocol.StagingAAD(rid, id))
	if err != nil {
		t.Fatal(err)
	}
	return Record{ID: id, Nonce: sealed[:wrap.NonceSize], Blob: sealed[wrap.NonceSize:]}
}

// stage seals plaintext as submission-service does and stages it.
func (rd *testRound) stage(t *testing.T, kEph, plaintext []byte) Record {
	t.Helper()
	rec := sealRecord(t, kEph, rd.id, plaintext)
	rd.staged = append(rd.staged, rec)
	return rec
}

// submit stages a valid item from member i and returns its receipt.
func (rd *testRound) submit(t *testing.T, kEph []byte, i int) []byte {
	t.Helper()
	c, sigma := rd.item(t, i)
	rd.stage(t, kEph, bytes.Join([][]byte{c, sigma}, nil))
	d := protocol.Receipt(c, sigma)
	return d[:]
}

// newWorker returns a worker with a fresh k_M and t = 3.
func newWorker(t *testing.T) (*Worker, *fakeStore, []byte) {
	t.Helper()
	s := &fakeStore{}
	kM := randomBytes(t, wrap.KeySize)
	return NewWorker(s, kM, 3), s, kM
}

// openRound adds a round of n members and opens it, keeping it open.
func openRound(t *testing.T, w *Worker, s *fakeStore, kM []byte, n int) (*testRound, []byte) {
	t.Helper()
	rd := s.newRound(t, n)
	key, err := w.wrapRoundKey(rd.id)
	if err != nil {
		t.Fatal(err)
	}
	rd.key, rd.state = &key, "open"
	return rd, rd.kEph(t, kM)
}

// receipts returns the receipts of items.
func receipts(items []protocol.Item) [][]byte {
	out := make([][]byte, len(items))
	for i, it := range items {
		out[i] = it.Receipt
	}
	return out
}

// sameSet reports whether a and b hold the same byte strings, in any order.
func sameSet(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	count := map[string]int{}
	for _, x := range a {
		count[string(x)]++
	}
	for _, x := range b {
		count[string(x)]--
	}
	for _, n := range count {
		if n != 0 {
			return false
		}
	}
	return true
}

func TestOpenDrawsAWrappedRoundKey(t *testing.T) {
	w, s, kM := newWorker(t)
	a, b := s.newRound(t, 3), s.newRound(t, 3)
	for range 2 {
		if _, ok, err := s.OpenNext(context.Background(), w.wrapRoundKey); !ok || err != nil {
			t.Fatalf("open: %v, %v", ok, err)
		}
	}
	if a.state != "open" || b.state != "open" || a.key == nil || b.key == nil {
		t.Fatalf("states %q, %q: every due round opens with a key (D11)", a.state, b.state)
	}
	ka, kb := a.kEph(t, kM), b.kEph(t, kM)
	if len(ka) != protocol.RoundKeySize || bytes.Equal(ka, kb) {
		t.Fatal("each round needs its own 32-byte k_eph")
	}
	if len(a.key.Nonce) != wrap.NonceSize {
		t.Fatalf("nonce of %d bytes", len(a.key.Nonce))
	}
	// The AAD binds the key to its round: b's key does not open as a's.
	if _, err := wrap.Open(kM, bytes.Join([][]byte{b.key.Nonce, b.key.Wrapped}, nil), protocol.RoundKeyAAD(a.id)); err == nil {
		t.Fatal("a round key opens under another round's AAD")
	}
}

func TestRunOnceOpensThenCloses(t *testing.T) {
	// A round whose whole interval passed while the worker was down opens
	// and, with nobody able to submit, is discarded in the same run.
	w, s, _ := newWorker(t)
	rd := s.newRound(t, 5)
	if err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rd.state != "discarded" || rd.key != nil || s.vacuums != 1 {
		t.Fatalf("state %q, %d vacuums", rd.state, s.vacuums)
	}
}

func TestClosePublishesAtTheThreshold(t *testing.T) {
	w, s, kM := newWorker(t)
	rd, kEph := openRound(t, w, s, kM, 5)
	var want [][]byte
	for i := range 3 {
		want = append(want, rd.submit(t, kEph, i))
	}
	if err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rd.state != "published" || rd.key != nil || rd.staged != nil {
		t.Fatalf("state %q: want published with the key and staged rows gone", rd.state)
	}
	if !sameSet(receipts(rd.published), want) {
		t.Fatal("the published receipts are not the submitted ones")
	}
	for _, it := range rd.published {
		d := protocol.Receipt(it.Envelope, it.Signature)
		if !bytes.Equal(it.Receipt, d[:]) {
			t.Fatal("an item's receipt is not d of its (c, sigma)")
		}
	}
	if s.vacuums != 1 {
		t.Fatalf("%d vacuums after a close, want 1", s.vacuums)
	}
}

func TestCloseDiscardsBelowTheThreshold(t *testing.T) {
	// d = t - 1 = 2 distinct signers, with four records.
	w, s, kM := newWorker(t)
	rd, kEph := openRound(t, w, s, kM, 5)
	rd.submit(t, kEph, 0)
	rd.submit(t, kEph, 0)
	rd.submit(t, kEph, 0)
	rd.submit(t, kEph, 1)
	if err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rd.state != "discarded" || rd.published != nil || rd.key != nil || rd.staged != nil {
		t.Fatalf("state %q: want discarded, nothing published, k_eph gone (FR5)", rd.state)
	}
}

func TestCloseCountsSignersNotRecords(t *testing.T) {
	w, s, kM := newWorker(t)
	rd, kEph := openRound(t, w, s, kM, 5)
	for range 2 {
		rd.submit(t, kEph, 0)
		rd.submit(t, kEph, 1)
	}
	rd.submit(t, kEph, 2)
	if err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rd.state != "published" || len(rd.published) != 5 {
		t.Fatalf("state %q with %d items: three signers publish all five records", rd.state, len(rd.published))
	}
}

func TestCloseOfAnEmptyRound(t *testing.T) {
	w, s, kM := newWorker(t)
	rd, _ := openRound(t, w, s, kM, 5)
	if err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rd.state != "discarded" {
		t.Fatalf("state %q", rd.state)
	}
}

func TestCloseDropsInvalidRecords(t *testing.T) {
	w, s, kM := newWorker(t)
	rd, kEph := openRound(t, w, s, kM, 5)
	good := [][]byte{rd.submit(t, kEph, 0), rd.submit(t, kEph, 1), rd.submit(t, kEph, 2)}

	// Each of these comes from member 3 or 4, so if any were counted the
	// round would have more signers; none may be published.
	c, sigma := rd.item(t, 3)
	flipped := rd.stage(t, kEph, bytes.Join([][]byte{c, sigma}, nil))
	flipped.Blob[0] ^= 1
	rd.staged[len(rd.staged)-1] = flipped

	moved := rd.stage(t, kEph, bytes.Join([][]byte{c, sigma}, nil))
	moved.ID = uuid.NewV4() // the AAD names the record id
	rd.staged[len(rd.staged)-1] = moved

	rd.stage(t, kEph, bytes.Join([][]byte{c, sigma[:len(sigma)-1]}, nil)) // wrong size
	rd.stage(t, randomBytes(t, 32), bytes.Join([][]byte{c, sigma}, nil))  // sealed under another key

	badSig := bytes.Clone(sigma)
	badSig[40] ^= 1
	rd.stage(t, kEph, bytes.Join([][]byte{c, badSig}, nil))

	other := s.newRound(t, 5)
	s.rounds = s.rounds[:len(s.rounds)-1] // only its header and scope are needed
	oc, osigma := other.item(t, 0)
	rd.stage(t, kEph, bytes.Join([][]byte{oc, osigma}, nil)) // header and scope of another round

	// A header naming another pk_E, signed correctly for this round.
	h := protocol.Header{Version: protocol.Version, Suite: protocol.SuiteV1, RoundID: rd.id, PKEHash: protocol.PKEHash(other.pkE)}
	hdr, err := h.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	hc := bytes.Join([][]byte{hdr, c[protocol.HeaderSize:]}, nil)
	hsigma, err := lsag.Scheme{}.Sign(protocol.SignedMessage(hc), rd.ringR, lrs.Scope(protocol.TagLink, rd.id[:]), 4, rd.sks[4])
	if err != nil {
		t.Fatal(err)
	}
	rd.stage(t, kEph, bytes.Join([][]byte{hc, hsigma}, nil))

	if err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rd.state != "published" || !sameSet(receipts(rd.published), good) {
		t.Fatalf("state %q, %d items: only the three good records may be published", rd.state, len(rd.published))
	}
}

// TestForgedRecordsNeverReachTheThreshold checks SR2 where it is enforced: an
// outsider fills the round with items signed over a ring of their own, and two
// members write. The forgeries must not make up the missing third signer.
func TestForgedRecordsNeverReachTheThreshold(t *testing.T) {
	w, s, kM := newWorker(t)
	rd, kEph := openRound(t, w, s, kM, 5)
	rd.submit(t, kEph, 0)
	rd.submit(t, kEph, 1)
	for range 5 {
		pk, sk, err := lsag.Scheme{}.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys := [][]byte{pk}
		for i := 1; i < rd.ringR.Len(); i++ {
			keys = append(keys, rd.ringR.Key(i))
		}
		ring, err := lrs.NewRing(keys, lsag.PublicKeySize)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := rd.item(t, 0)
		sigma, err := lsag.Scheme{}.Sign(protocol.SignedMessage(c), ring, lrs.Scope(protocol.TagLink, rd.id[:]), ring.Index(pk), sk)
		if err != nil {
			t.Fatal(err)
		}
		rd.stage(t, kEph, bytes.Join([][]byte{c, sigma}, nil))
	}
	if err := w.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rd.state != "discarded" || rd.published != nil {
		t.Fatalf("state %q: forged items counted as signers", rd.state)
	}
}

// TestCloseWithAReadErrorKeepsTheRound checks that a database failure halfway
// through the staged records never publishes or discards what was read so far.
func TestCloseWithAReadErrorKeepsTheRound(t *testing.T) {
	w, s, kM := newWorker(t)
	rd, kEph := openRound(t, w, s, kM, 5)
	for i := range 3 {
		rd.submit(t, kEph, i)
	}
	rd.readErr = errors.New("connection lost")
	if err := w.RunOnce(context.Background()); !errors.Is(err, rd.readErr) {
		t.Fatalf("err = %v", err)
	}
	if rd.state != "open" || rd.key == nil || rd.published != nil {
		t.Fatalf("state %q: the round was changed", rd.state)
	}
}

func TestCloseWithTheWrongKMKeepsTheRound(t *testing.T) {
	// A k_M that does not open k_eph is a fault to fix, not a reason to
	// shred: the round stays open and the next run tries again.
	w, s, kM := newWorker(t)
	rd, kEph := openRound(t, w, s, kM, 5)
	for i := range 3 {
		rd.submit(t, kEph, i)
	}
	wrong := NewWorker(s, randomBytes(t, wrap.KeySize), 3)
	if err := wrong.RunOnce(context.Background()); err == nil {
		t.Fatal("a k_eph that does not unwrap was not an error")
	}
	if rd.state != "open" || rd.key == nil || len(rd.staged) != 3 {
		t.Fatalf("state %q: the round was changed", rd.state)
	}
	if err := w.RunOnce(context.Background()); err != nil || rd.state != "published" {
		t.Fatalf("retry with the right k_M: %v, state %q", err, rd.state)
	}
}

func TestCloseWithACorruptRingKeepsTheRound(t *testing.T) {
	w, s, kM := newWorker(t)
	rd, _ := openRound(t, w, s, kM, 5)
	rd.ring = []byte{0, 0, 0, 1}
	if err := w.RunOnce(context.Background()); err == nil || rd.state != "open" {
		t.Fatalf("err %v, state %q", err, rd.state)
	}
}

func TestRunOnceStopsAtAStoreError(t *testing.T) {
	w, s, _ := newWorker(t)
	s.err = errors.New("database down")
	if err := w.RunOnce(context.Background()); !errors.Is(err, s.err) {
		t.Fatalf("err = %v", err)
	}
}

func TestRunOnceWithNothingDue(t *testing.T) {
	w, s, _ := newWorker(t)
	if err := w.RunOnce(context.Background()); err != nil || s.vacuums != 0 {
		t.Fatalf("err %v, %d vacuums", err, s.vacuums)
	}
}

// notify records a call on ch without ever blocking the loop under test.
func notify(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func TestLoopRunsAtStartAndOnEveryTick(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := make(chan struct{}, 10)
	done := make(chan struct{})
	go func() {
		Loop(ctx, time.Millisecond, "test", func(context.Context) error {
			notify(calls)
			return errors.New("fails, and the loop goes on")
		})
		close(done)
	}()
	for range 3 {
		select {
		case <-calls:
		case <-time.After(5 * time.Second):
			t.Fatal("step was not called")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Loop did not return after cancel")
	}
}

func TestLoopStartsWithAStep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	called := make(chan struct{}, 1)
	go Loop(ctx, time.Hour, "test", func(context.Context) error {
		notify(called)
		return nil
	})
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("no step at start: the first one waited for a tick")
	}
}

func TestWaitForReturnsOnceReady(t *testing.T) {
	calls := 0
	err := WaitFor(context.Background(), time.Millisecond, func(context.Context) (bool, error) {
		calls++
		return calls == 3, nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("WaitFor: %v after %d calls, want nil after 3", err, calls)
	}
}

func TestWaitForChecksAtStart(t *testing.T) {
	calls := 0
	err := WaitFor(context.Background(), time.Hour, func(context.Context) (bool, error) {
		calls++
		return true, nil
	})
	if err != nil || calls != 1 {
		t.Fatalf("WaitFor: %v after %d calls; the first check waited for a tick", err, calls)
	}
}

func TestWaitForStopsAtAnError(t *testing.T) {
	failure := errors.New("the database refused")
	calls := 0
	err := WaitFor(context.Background(), time.Millisecond, func(context.Context) (bool, error) {
		calls++
		return false, failure
	})
	if !errors.Is(err, failure) || calls != 1 {
		t.Fatalf("WaitFor: %v after %d calls, want the check's error after 1", err, calls)
	}
}

func TestWaitForStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	err := WaitFor(ctx, time.Millisecond, func(context.Context) (bool, error) {
		calls++
		if calls == 2 {
			cancel()
		}
		return false, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitFor: %v, want context.Canceled", err)
	}
}

// FuzzOpenRecord seals arbitrary plaintext as a staged record, as a tampered
// database could hold it. openRecord must never panic, and must accept only
// a c || sigma that verifies for the round.
func FuzzOpenRecord(f *testing.F) {
	s := &fakeStore{}
	rd := s.newRound(f, 3)
	kEph := randomBytes(f, protocol.RoundKeySize)
	c, sigma := rd.item(f, 0)
	f.Add(bytes.Join([][]byte{c, sigma}, nil))
	f.Add(c)
	f.Add([]byte{})
	closing := Closing{ID: rd.id, Ring: rd.ring, EvaluatorKeyHash: rd.pkEHash}
	scope := lrs.Scope(protocol.TagLink, rd.id[:])
	f.Fuzz(func(t *testing.T, pt []byte) {
		item, tag, err := openRecord(kEph, closing, rd.ringR, sealRecord(t, kEph, rd.id, pt))
		if err != nil {
			return
		}
		if !bytes.Equal(bytes.Join([][]byte{item.Envelope, item.Signature}, nil), pt) || len(tag) == 0 {
			t.Fatal("the accepted item is not the staged c || sigma")
		}
		if _, err := (lsag.Scheme{}).Verify(protocol.SignedMessage(item.Envelope), rd.ringR, scope, item.Signature); err != nil {
			t.Fatal("accepted a record that does not verify")
		}
	})
}
