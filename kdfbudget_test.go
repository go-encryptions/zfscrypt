package zfscrypt

import (
	"errors"
	"hash"
	"strconv"
	"testing"

	"github.com/go-encryptions/kdfbudget"
)

// pow2 returns 1<<shift as an int. The shift is a run-time value so that the
// tests compile where int is 32 bits (an untyped constant 1<<62 is a compile
// error on 386 and arm); every caller guards on strconv.IntSize first.
func pow2(shift uint) int { return int(uint64(1) << shift) }

// A dataset header is untrusted: pbkdf2iters = 1<<62 must be refused before
// any hashing (it used to loop for centuries).
func TestDeriveWrappingKeyRefusesHugeIters(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("1<<62 does not fit an int")
	}
	orig := pbkdf2Key
	pbkdf2Key = func(func() hash.Hash, string, []byte, int, int) ([]byte, error) {
		t.Fatal("a refused derivation reached PBKDF2")
		return nil, nil
	}
	t.Cleanup(func() { pbkdf2Key = orig })
	b := kdfbudget.Default()
	_, err := DeriveWrappingKeyBudget([]byte("p"), make([]byte, 8), pow2(62), b)
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("got %v, want ErrLimit", err)
	}
	if b.Spent() != 0 {
		t.Errorf("a refusal spent %d units", b.Spent())
	}
	if _, err := DeriveWrappingKey([]byte("p"), make([]byte, 8), pow2(62)); !errors.Is(err, ErrLimit) {
		t.Fatalf("DeriveWrappingKey: got %v, want ErrLimit", err)
	}
}

// OpenZFS's minimum (100000) and the largest count the default budget
// accepts (2^30, since both of the two SHA-1 output blocks are charged) are
// within the budget; 2^30 is charged, not run. 2^31 is refused.
func TestChargeItersAccepts(t *testing.T) {
	n := []int{100000}
	if strconv.IntSize == 64 {
		n = append(n, pow2(30))
	}
	for _, iters := range n {
		if err := chargeIters(kdfbudget.Default(), iters); err != nil {
			t.Errorf("iters %d refused: %v", iters, err)
		}
	}
	if strconv.IntSize == 64 {
		if err := chargeIters(kdfbudget.Default(), pow2(31)); !errors.Is(err, ErrLimit) {
			t.Errorf("2^31 iterations: got %v, want ErrLimit", err)
		}
	}
	if _, err := DeriveWrappingKey([]byte("p"), make([]byte, 8), 100000); err != nil {
		t.Errorf("100000 iterations refused: %v", err)
	}
}

// A non-positive count is refused as such, not charged: a negative int would
// wrap to a huge uint64 and be reported as a budget overrun.
func TestChargeItersNonPositive(t *testing.T) {
	for _, iters := range []int{0, -1} {
		b := kdfbudget.Default()
		err := chargeIters(b, iters)
		if err == nil || errors.Is(err, ErrLimit) {
			t.Errorf("iters %d: got %v, want the positive-iters error", iters, err)
		}
		if b.Spent() != 0 {
			t.Errorf("iters %d spent %d units", iters, b.Spent())
		}
	}
}

// The derivation computes ceil(32/20) = 2 SHA-1 output blocks, each of iters
// iterations, so the work charged is twice one block's (audit L2). The
// oracle is an independent count of the compressions the SHA-1 PBKDF2 run
// performs: iters per block, blocks = ceil(keyLen / hashLen).
func TestChargeItersChargesEveryOutputBlock(t *testing.T) {
	const iters = 1000
	one := kdfbudget.Unlimited()
	if err := one.ChargePBKDF2(kdfbudget.CostSHA1, iters); err != nil {
		t.Fatal(err)
	}
	b := kdfbudget.Unlimited()
	if err := chargeIters(b, iters); err != nil {
		t.Fatal(err)
	}
	blocks := (WrappingKeyLen + 19) / 20
	if blocks != 2 {
		t.Fatalf("the oracle expects 2 blocks, computed %d", blocks)
	}
	if b.Spent() != uint64(blocks)*one.Spent() {
		t.Errorf("charged %d units, want %d blocks of %d", b.Spent(), blocks, one.Spent())
	}
}

// A refused charge spends nothing, even when the first block alone would fit
// the default budget (2^31 iterations: one block fits, two do not).
func TestChargeItersRefusalSpendsNothing(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("needs a 64-bit int")
	}
	b := kdfbudget.Default()
	if err := chargeIters(b, pow2(31)); !errors.Is(err, ErrLimit) {
		t.Fatalf("1<<31 iterations: got %v, want ErrLimit", err)
	}
	if b.Spent() != 0 {
		t.Errorf("a refused charge spent %d units", b.Spent())
	}
	if err := chargeIters(kdfbudget.Unlimited(), int(^uint(0)>>1)); !errors.Is(err, ErrLimit) {
		t.Errorf("MaxInt iterations: got %v, want ErrLimit", err)
	}
}

func TestDeriveWrappingKeyBudgetNilRefuses(t *testing.T) {
	if _, err := DeriveWrappingKeyBudget([]byte("p"), make([]byte, 8), 1000, nil); err == nil {
		t.Fatal("a nil budget must refuse")
	}
}
