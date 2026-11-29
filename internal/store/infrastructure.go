package store

import "vulman/internal/infrastructure"

// OpenInfrastructureDatabase shares the workspace AEAD without exposing keys to
// the desktop bridge. Infrastructure records use their own authenticated domain.
func (s *Store) OpenInfrastructureDatabase() (*infrastructure.Store, error) {
	return infrastructure.Open(s.root.Name(), s.aead, s.indexKey)
}
