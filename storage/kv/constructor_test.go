package kv_test

import (
	"errors"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
)

type nilBackend struct{ kv.Backend }

func TestNewRejectsNil(t *testing.T) {
	for _, backend := range []kv.Backend{nil, (*nilBackend)(nil)} {
		if s, err := kv.New(backend); s != nil || !errors.Is(err, ax.ErrInvalid) {
			t.Fatalf("invalid backend: %v %v", s, err)
		}
	}
}
