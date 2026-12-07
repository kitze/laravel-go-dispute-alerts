package disputealerts

import (
	"context"
	"strings"
	"sync"
	"time"
)

// DefaultDedupeTTL is the default deduplication window (24 hours).
const DefaultDedupeTTL = 24 * time.Hour

// DedupStore atomically claims alert deduplication keys so duplicate webhook
// deliveries do not spam operators across channels.
type DedupStore interface {
	// Claim atomically claims key for ttl. Returns true if newly claimed,
	// or false if key is already active.
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
	// Release frees key so a completely failed dispatch can be retried.
	Release(ctx context.Context, key string) error
}

// MemoryDedupStore is a thread-safe in-memory DedupStore with TTL expiry and
// periodic lazy cleanup.
type MemoryDedupStore struct {
	mu        sync.Mutex
	entries   map[string]time.Time
	lastSweep time.Time
	now       func() time.Time
}

// NewMemoryDedupStore creates an in-memory atomic deduplication store.
func NewMemoryDedupStore() *MemoryDedupStore {
	return &MemoryDedupStore{
		entries: make(map[string]time.Time),
	}
}

func (s *MemoryDedupStore) currentTime() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// Claim atomically claims key for ttl. Empty keys are always allowed.
func (s *MemoryDedupStore) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return true, nil
	}
	if ttl <= 0 {
		ttl = DefaultDedupeTTL
	}
	now := s.currentTime()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.entries == nil {
		s.entries = make(map[string]time.Time)
	}
	if len(s.entries) > 0 && (s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= time.Minute) {
		for k, exp := range s.entries {
			if !exp.After(now) {
				delete(s.entries, k)
			}
		}
		s.lastSweep = now
	}
	if exp, exists := s.entries[key]; exists && exp.After(now) {
		return false, nil
	}
	s.entries[key] = now.Add(ttl)
	return true, nil
}

// Release removes key from the store so a later dispatch attempt can run.
func (s *MemoryDedupStore) Release(_ context.Context, key string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}
	s.mu.Lock()
	delete(s.entries, key)
	s.mu.Unlock()
	return nil
}
