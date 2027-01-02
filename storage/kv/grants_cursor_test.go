package kv

import (
	"context"
	"errors"
	"math"
	"testing"

	ax "github.com/apus-run/authxly"
	port "github.com/apus-run/authxly/store"
)

type highPositionReader struct{ Reader }

func (highPositionReader) Select(_ context.Context, f Filter) ([]port.Job, error) {
	for i, pos := range []uint64{math.MaxInt64, 1 << 63, math.MaxUint64} {
		if pos > f.After {
			id := ax.GrantID(string(rune('a' + i)))
			return []port.Job{{Queue: f.Queue, ID: clientJobID("", f.Queue, id), Item: []byte(id), Position: pos}}, nil
		}
	}
	return nil, nil
}

func (highPositionReader) Get(_ context.Context, key string) ([]byte, error) {
	switch key {
	case "grant/a", "grant/b", "grant/c":
		return []byte(`{"ID":"` + key[6:] + `","ClientID":"web"}`), nil
	}
	return nil, ax.ErrNotFound
}

func TestGrantCursorUint64(t *testing.T) {
	r := records{raw: highPositionReader{}}
	q := ax.GrantQuery{ClientID: "web", Limit: 1}
	for _, id := range []ax.GrantID{"a", "b", "c"} {
		page, err := r.Grants(t.Context(), q)
		if err != nil || len(page.Grants) != 1 || page.Grants[0].ID != id || page.Next == "" {
			t.Fatal(q, page, err)
		}
		q.Cursor = page.Next
	}
	page, err := r.Grants(t.Context(), q)
	if err != nil || len(page.Grants) != 0 || page.Next != "" {
		t.Fatal(q, page, err)
	}
	for _, bad := range []string{"18446744073709551616", "01", "+1", "-1", "0"} {
		if _, err := parseGrantCursor("v1.scope.q."+bad, "scope", true); !errors.Is(err, ax.ErrInvalid) {
			t.Fatal(bad, err)
		}
	}
}
