package store

import "vulman/internal/epssdb"

func (s *Store) OpenEPSSDatabase() (*epssdb.Store, error) {
	return epssdb.Open(s.root.Name(), s.aead, s.indexKey)
}
