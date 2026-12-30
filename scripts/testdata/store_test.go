package consumer

import (
	"testing"

	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/storetest"
)

func TestStore(t *testing.T) {
	storetest.Run(t, memory.New())
}
