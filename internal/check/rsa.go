package check

import "math/big"

// RSA validates public components before conversion to the platform's int.
func RSA(n *big.Int, exponent int64) bool {
	return n != nil && n.Sign() > 0 && n.BitLen() >= 2048 && exponent >= 3 && exponent <= 1<<31-1 && exponent%2 != 0
}
