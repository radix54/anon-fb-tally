package tally

import (
	"crypto/rand"
	"math/big"
)

// shuffle puts s in a uniformly random order with Fisher-Yates (close step
// 6). Going down from the last place, it swaps place i with a place j drawn
// from 0..i, so each place is filled once from the items not yet placed.
// rand.Int draws j from crypto/rand by rejection, without modulo bias, so
// all orders are equally likely and the published order carries nothing of
// the arrival order (SR9).
func shuffle[T any](s []T) error {
	for i := len(s) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i)+1))
		if err != nil {
			return err
		}
		k := j.Int64()
		s[i], s[k] = s[k], s[i]
	}
	return nil
}
