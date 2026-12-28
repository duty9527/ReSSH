package cred

import (
	"errors"
	"sync"

	"ssh-continue/internal/core"
)

var _ core.CredStore = (*MemoryStore)(nil)

// MemoryStore is a thread-safe in-memory implementation of core.CredStore.
type MemoryStore struct {
	mu    sync.RWMutex
	items map[string]map[core.CredKind]string
}

// NewMemoryStore creates an empty in-memory credential store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		items: make(map[string]map[core.CredKind]string),
	}
}

func (s *MemoryStore) Get(alias string, kind core.CredKind) (string, bool, error) {
	if alias == "" || kind == "" {
		return "", false, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	byKind, ok := s.items[alias]
	if !ok {
		return "", false, nil
	}
	val, exists := byKind[kind]
	return val, exists, nil
}

func (s *MemoryStore) Set(alias string, kind core.CredKind, value string) error {
	if alias == "" {
		return errors.New("credential alias must not be empty")
	}
	if kind == "" {
		return errors.New("credential kind must not be empty")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	byKind, ok := s.items[alias]
	if !ok {
		byKind = make(map[core.CredKind]string)
		s.items[alias] = byKind
	}
	byKind[kind] = value
	return nil
}

func (s *MemoryStore) Delete(alias string, kind core.CredKind) error {
	if alias == "" || kind == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if byKind, ok := s.items[alias]; ok {
		delete(byKind, kind)
		if len(byKind) == 0 {
			delete(s.items, alias)
		}
	}
	return nil
}

func (s *MemoryStore) DeleteAll(alias string) error {
	if alias == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, alias)
	return nil
}

func (s *MemoryStore) Has(alias string, kind core.CredKind) bool {
	if alias == "" || kind == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	byKind, ok := s.items[alias]
	if !ok {
		return false
	}
	_, exists := byKind[kind]
	return exists
}
