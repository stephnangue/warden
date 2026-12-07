package physical

import (
	"fmt"

	log "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/physical"
	"github.com/openbao/openbao/sdk/v2/physical/inmem"
)

var (
	_ physical.TransactionalBackend = (*inmemHA)(nil)
	_ physical.HABackend            = (*inmemHA)(nil)
)

// inmemHA is in-memory storage with transactions and HA locks. It leaves out
// the SDK backend's invalidation hooks: a write in a transaction never reaches
// them.
type inmemHA struct {
	physical.TransactionalBackend
	physical.HABackend
}

// NewInmemHA constructs an in-memory HA backend, for tests. The SDK's holds its
// storage as a plain physical.Backend, which hides BeginTx, and the core can't
// load its mounts without transactions.
func NewInmemHA(conf map[string]string, logger log.Logger) (physical.Backend, error) {
	backend, err := inmem.NewInmemHA(conf, logger)
	if err != nil {
		return nil, err
	}

	ha, ok := backend.(*inmem.InmemHABackend)
	if !ok {
		return nil, fmt.Errorf("unexpected in-memory HA backend %T", backend)
	}
	storage, ok := ha.Backend.(physical.TransactionalBackend)
	if !ok {
		return nil, fmt.Errorf("in-memory storage %T has no transactions", ha.Backend)
	}

	return &inmemHA{TransactionalBackend: storage, HABackend: ha}, nil
}
