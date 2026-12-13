package disputealerts

import (
	"context"
	"strconv"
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

// TokenDedupStore is an optional extension of DedupStore that binds each claim
// to an opaque ownership token so an expired claim owner cannot delete a newer
// active claim.
type TokenDedupStore interface {
	// ClaimWithToken atomically claims key for ttl, returning an opaque token
	// identifying this claim ownership alongside whether the claim succeeded.
	ClaimWithToken(ctx context.Context, key string, ttl time.Duration) (token string, claimed bool, err error)
	// ReleaseWithToken releases key only if the current active entry matches token.
	ReleaseWithToken(ctx context.Context, key, token string) error
}

type dedupEntry struct {
	expiresAt time.Time
	token     string
}

// MemoryDedupStore is a thread-safe in-memory DedupStore and TokenDedupStore
// with TTL expiry and periodic lazy cleanup.
type MemoryDedupStore struct {
	mu        sync.Mutex
	entries   map[string]dedupEntry
	nextToken uint64
	lastSweep time.Time
	now       func() time.Time
}

// NewMemoryDedupStore creates an in-memory atomic deduplication store.
func NewMemoryDedupStore() *MemoryDedupStore {
	return &MemoryDedupStore{
		entries: make(map[string]dedupEntry),
	}
}

func (s *MemoryDedupStore) currentTime() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// Claim atomically claims key for ttl. Empty keys are always allowed.
func (s *MemoryDedupStore) Claim(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	_, ok, err := s.ClaimWithToken(ctx, key, ttl)
	return ok, err
}

// ClaimWithToken atomically claims key for ttl and returns an ownership token.
// Empty keys are always allowed and return an empty token.
func (s *MemoryDedupStore) ClaimWithToken(_ context.Context, key string, ttl time.Duration) (string, bool, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return "", true, nil
	}
	if ttl <= 0 {
		ttl = DefaultDedupeTTL
	}
	now := s.currentTime()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.entries == nil {
		s.entries = make(map[string]dedupEntry)
	}
	if len(s.entries) > 0 && (s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= time.Minute) {
		for k, entry := range s.entries {
			if !entry.expiresAt.After(now) {
				delete(s.entries, k)
			}
		}
		s.lastSweep = now
	}
	if entry, exists := s.entries[key]; exists && entry.expiresAt.After(now) {
		return "", false, nil
	}
	s.nextToken++
	token := strconv.FormatUint(s.nextToken, 36)
	s.entries[key] = dedupEntry{
		expiresAt: now.Add(ttl),
		token:     token,
	}
	return token, true, nil
}

// Release removes key from the store so a later dispatch attempt can run.
// Callers needing ownership protection against expired claims should use
// ReleaseWithToken.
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

// ReleaseWithToken atomically removes key only if its stored ownership token
// matches token.
func (s *MemoryDedupStore) ReleaseWithToken(_ context.Context, key, token string) error {
	key = strings.TrimSpace(key)
	token = strings.TrimSpace(token)
	if key == "" || token == "" {
		return nil
	}
	s.mu.Lock()
	if entry, exists := s.entries[key]; exists && entry.token == token {
		delete(s.entries, key)
	}
	s.mu.Unlock()
	return nil
}
