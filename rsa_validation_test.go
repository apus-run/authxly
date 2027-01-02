package authxly_test

import (
	"crypto/rsa"
	"math/big"
	"strconv"
	"testing"

	ax "github.com/apus-run/authxly"
)

func TestRSAPublicKeyInput(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), 2047)
	exponents := []int{-1, 0, 1, 2, 3, 4, 65537, 1<<31 - 1}
	if strconv.IntSize > 32 {
		bigE := int64(1)<<31 + 1
		exponents = append(exponents, int(bigE))
	}
	for _, e := range exponents {
		pub := &rsa.PublicKey{N: n, E: e}
		key := ax.PublicKey{ID: "test", Algorithm: ax.AlgRS256, Public: pub}
		want := e == 3 || e == 65537 || e == 1<<31-1
		_, err := ax.DPoPThumbprint(pub)
		if (err == nil) != want || (key.Validate() == nil) != want {
			t.Errorf("exponent %d: validation=%v thumbprint=%v", e, key.Validate(), err)
		}
	}
}
