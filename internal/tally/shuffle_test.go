package tally

import (
	"crypto/rand"
	"math/big"
	"slices"
	"testing"
)

// The statistical tests shuffle five items many times. Each threshold fails
// a correct shuffle about once in two million runs (chi-square survival
// 5.2e-7 at 60 on 16 degrees of freedom, and 5.3e-7 at 210 on 119).
const (
	statItems    = 5
	statTrials   = 60000
	posThreshold = 60.0  // arrival x position table: (5-1)(5-1) = 16 degrees of freedom
	ordThreshold = 210.0 // the 5! = 120 orders: 119 degrees of freedom
)

func TestShuffleIsAPermutation(t *testing.T) {
	for _, n := range []int{0, 1, 2, 7, 100} {
		s := make([]int, n)
		for i := range s {
			s[i] = i
		}
		if err := shuffle(s); err != nil {
			t.Fatal(err)
		}
		got := slices.Sorted(slices.Values(s))
		for i, v := range got {
			if v != i {
				t.Fatalf("n=%d: shuffle lost or repeated an item: %v", n, s)
			}
		}
	}
}

// TestShuffleIsUniform checks that the published order is independent of the
// arrival order (PLAN 24, SR9): every item lands in every position equally
// often, and every one of the 120 orders comes out equally often.
func TestShuffleIsUniform(t *testing.T) {
	pos, ord := chiSquares(t, shuffle[int])
	if pos > posThreshold {
		t.Errorf("positions: chi-square %.1f > %v, the position depends on the arrival", pos, posThreshold)
	}
	if ord > ordThreshold {
		t.Errorf("orders: chi-square %.1f > %v, some orders are favored", ord, ordThreshold)
	}
}

// TestStatisticsCatchBiasedShuffles shows that the test above has power. The
// classic broken Fisher-Yates, which draws j from the whole slice, fails the
// position test. A random rotation puts each item in each position equally
// often, so it passes that test, but keeps the arrival order up to a shift:
// the order test catches it.
func TestStatisticsCatchBiasedShuffles(t *testing.T) {
	if pos, _ := chiSquares(t, naiveShuffle); pos <= posThreshold {
		t.Errorf("the naive shuffle scores %.1f on positions: the test cannot see it", pos)
	}
	pos, ord := chiSquares(t, rotate)
	if pos > posThreshold || ord <= ordThreshold {
		t.Errorf("rotation scores %.1f on positions, %.1f on orders", pos, ord)
	}
}

// chiSquares shuffles 0..statItems-1 statTrials times with shuffleFn. It
// returns Pearson's chi-square statistic of the arrival x position table and
// of the counts of each order, both against the uniform distribution.
func chiSquares(t *testing.T, shuffleFn func([]int) error) (positions, orders float64) {
	t.Helper()
	var table [statItems][statItems]int
	seen := map[[statItems]int]int{}
	s := make([]int, statItems)
	for range statTrials {
		for i := range s {
			s[i] = i
		}
		if err := shuffleFn(s); err != nil {
			t.Fatal(err)
		}
		for p, item := range s {
			table[item][p]++
		}
		seen[[statItems]int(s)]++
	}
	want := float64(statTrials) / statItems
	for _, row := range table {
		for _, n := range row {
			positions += (float64(n) - want) * (float64(n) - want) / want
		}
	}
	want = float64(statTrials) / 120 // 5! orders
	for _, n := range seen {
		orders += (float64(n) - want) * (float64(n) - want) / want
	}
	orders += float64(120-len(seen)) * want // orders that never came out
	return positions, orders
}

// naiveShuffle is the classic wrong Fisher-Yates: j comes from the whole
// slice, which makes some orders likelier than others.
func naiveShuffle(s []int) error {
	for i := range s {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(len(s))))
		if err != nil {
			return err
		}
		s[i], s[j.Int64()] = s[j.Int64()], s[i]
	}
	return nil
}

// rotate shifts s by a random amount: uniform positions, but only len(s) of
// the possible orders.
func rotate(s []int) error {
	k, err := rand.Int(rand.Reader, big.NewInt(int64(len(s))))
	if err != nil {
		return err
	}
	r := append(slices.Clone(s[k.Int64():]), s[:k.Int64()]...)
	copy(s, r)
	return nil
}
