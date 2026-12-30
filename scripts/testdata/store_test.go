package consumer

import (
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/storetest"
)

func TestStore(t *testing.T) {
	storetest.Run(t, func() ax.Store { return memory.New() })
}
