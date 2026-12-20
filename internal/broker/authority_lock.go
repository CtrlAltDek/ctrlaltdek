package broker

import (
	"crypto/sha256"
	"encoding/json"
	"sync"

	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
)

var liveAuthorityLocks [64]sync.RWMutex

// All live brokers for one immutable store profile serialize revocation,
// configuration invalidation and dispatch. Hash collisions only over-serialize.
func brokerAuthorityLock(cfg Config) *sync.RWMutex {
	if cfg.Simulated {
		return new(sync.RWMutex)
	}
	if store, ok := cfg.Persist.(interface{ BrokerAuthorityLock() *sync.RWMutex }); ok {
		if lock := store.BrokerAuthorityLock(); lock != nil {
			return lock
		}
	}
	var binding any
	if store, ok := cfg.Persist.(interface{ Profile() profile.Identity }); ok {
		id := store.Profile()
		binding = []string{string(id.Installation), string(id.Profile), string(id.Mode)}
	} else if cfg.LiveTransfer != nil {
		binding = []string{cfg.LiveTransfer.Installation, cfg.LiveTransfer.ProfileID}
	} else {
		binding = []string{cfg.Identity.Installation}
	}
	raw, _ := json.Marshal(binding)
	sum := sha256.Sum256(raw)
	return &liveAuthorityLocks[int(sum[0])%len(liveAuthorityLocks)]
}
