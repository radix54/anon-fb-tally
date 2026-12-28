package tally

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"uuid"

	protocol "github.com/radix54/anon-fb-protocol"
	"github.com/radix54/crypto-envelope/wrap"
	lrs "github.com/radix54/crypto-lrs"
	"github.com/radix54/crypto-lrs/lsag"
)

// golden is the part this package needs of testdata/golden-v1.json, a copy of
// anon-fb-protocol's known-answer test: one feedback item with every value
// derived from it. Fields are hex, except Signer.
type golden struct {
	RoundID, KEph, PKEHash, Envelope, Signature, Tag, Receipt string
	Ring                                                      []string
}

// TestGoldenItem closes a round that holds the golden item. The worker must
// rebuild the golden ring from its keys in any order, and publish exactly the
// golden envelope, signature and receipt, with the golden link tag.
func TestGoldenItem(t *testing.T) {
	raw, err := os.ReadFile("testdata/golden-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v golden
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var rid uuid.UUID
	copy(rid[:], unhex(v.RoundID))
	var keys [][]byte
	for _, k := range slices.Backward(v.Ring) {
		keys = append(keys, unhex(k))
	}
	kM, kEph := randomBytes(t, wrap.KeySize), unhex(v.KEph)
	w := NewWorker(nil, kM)
	st, err := w.start(Opening{ID: rid, RMin: 10, RMax: 1000, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if want := append([]byte{0, 0, 0, 10}, unhex(strings.Join(v.Ring, ""))...); !bytes.Equal(st.Ring, want) {
		t.Fatalf("ring = %x, want %x", st.Ring, want)
	}
	sealed, err := wrap.Seal(kM, kEph, protocol.RoundKeyAAD(rid))
	if err != nil {
		t.Fatal(err)
	}
	record := sealRecord(t, kEph, rid, unhex(v.Envelope+v.Signature))
	out, err := w.decide(Closing{
		ID: rid, Ring: st.Ring, Threshold: 1, EvaluatorKeyHash: unhex(v.PKEHash),
		Key:     RoundKey{Nonce: sealed[:wrap.NonceSize], Wrapped: sealed[wrap.NonceSize:]},
		Records: (&fakeRound{staged: []Record{record}}).records,
	})
	if err != nil || !out.Publish || len(out.Items) != 1 {
		t.Fatalf("outcome = %+v, %v", out, err)
	}
	it := out.Items[0]
	if !bytes.Equal(it.Envelope, unhex(v.Envelope)) || !bytes.Equal(it.Signature, unhex(v.Signature)) ||
		!bytes.Equal(it.Receipt, unhex(v.Receipt)) {
		t.Error("the published item is not the golden one")
	}
	ring, err := lrs.DecodeRing(st.Ring, lsag.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
	_, tag, err := openRecord(kEph, Closing{ID: rid, EvaluatorKeyHash: unhex(v.PKEHash)}, ring, record)
	if err != nil || !bytes.Equal(tag, unhex(v.Tag)) {
		t.Errorf("tag = %x, %v; want %s", tag, err, v.Tag)
	}
}
