package ledger

import (
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/apus-run/authxly/model"
)

func TestEmbeddedRSAExponent(t *testing.T) {
	encode := func(n *big.Int) json.RawMessage {
		data, err := json.Marshal(base64.RawURLEncoding.EncodeToString(n.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	jwk := map[string]json.RawMessage{"kty": json.RawMessage(`"RSA"`), "n": encode(new(big.Int).Lsh(big.NewInt(1), 2047))}
	for _, e := range []uint64{1, 2, 3, 4, 65537, 1<<31 - 1, 1<<31 + 1, 1<<32 + 3, 1<<63 + 3} {
		jwk["e"] = encode(new(big.Int).SetUint64(e))
		_, err := parseDPoPPublicJWK(model.AlgRS256, jwk)
		want := e == 3 || e == 65537 || e == 1<<31-1
		if (err == nil) != want {
			t.Errorf("exponent %d err=%v", e, err)
		}
	}
}
