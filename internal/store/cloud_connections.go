package store

import (
	"encoding/json"
	"vulman/internal/apperror"
	"vulman/internal/cloudconnection"

	bolt "go.etcd.io/bbolt"
)

// Discard obsolete workspace-wide discovery settings without consulting or
// modifying credential files outside Vulman. Explicit connections remain for
// the existing per-project migration/recovery path.
func (s *Store) removeDetectedCloudConnection(tx *bolt.Tx) error {
	b := tx.Bucket([]byte("cloud-connections-v1"))
	key := s.projectKey("cloud-connection/gcp")
	if b == nil || b.Get(key) == nil {
		return nil
	}

	var record cloudconnection.Record
	if err := s.readRecord(b, key, "cloud-connection/gcp", &record); err != nil {
		return err
	}
	if record.Mode == "adc" {
		return b.Delete(key)
	}
	// Clean the retired source setting in the same startup transaction as
	// workspace initialization. Preserve credential bytes and connection revision
	// so an interrupted cross-database project copy can safely be retried.
	var fields map[string]json.RawMessage
	if err := s.readRecord(b, key, "cloud-connection/gcp", &fields); err != nil {
		return err
	}
	if _, exists := fields["scc_location"]; exists {
		delete(fields, "scc_location")
		return s.writeRecord(b, key, "cloud-connection/gcp", fields)
	}
	return nil
}

// Legacy workspace credentials remain readable only for migration/recovery.
// Current connections belong to infrastructure projects in vulman-infra.db.
func (s *Store) CloudConnection(provider string) (record cloudconnection.Record, resultErr error) {
	record = cloudconnection.Default(provider)
	if provider != "gcp" {
		return record, cloudconnection.Validate(record)
	}
	resultErr = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("cloud-connections-v1"))
		key := s.projectKey("cloud-connection/" + provider)
		if b == nil || b.Get(key) == nil {
			return nil
		}
		return s.readRecord(b, key, "cloud-connection/"+provider, &record)
	})
	return record, resultErr
}

func (s *Store) SaveCloudConnection(record cloudconnection.Record, expected uint64) (cloudconnection.Record, error) {
	if err := cloudconnection.Validate(record); err != nil {
		return record, err
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("cloud-connections-v1"))
		if err != nil {
			return err
		}
		key := s.projectKey("cloud-connection/" + record.Provider)
		var old cloudconnection.Record
		if b.Get(key) != nil {
			if err := s.readRecord(b, key, "cloud-connection/"+record.Provider, &old); err != nil {
				return err
			}
		}
		if old.Revision != expected || old.Revision == ^uint64(0) {
			return apperror.New("cloud_connection_changed", "Cloud connection settings changed. Reload before trying again.")
		}
		record.Revision = old.Revision + 1
		return s.writeRecord(b, key, "cloud-connection/"+record.Provider, record)
	})
	return record, err
}

// Retire the old workspace-wide connection only after project copies commit.
// If a workspace has no projects yet, retain it for explicit draft recovery.
func (s *Store) RetireLegacyCloudConnection(provider string, expected uint64) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("cloud-connections-v1"))
		key := s.projectKey("cloud-connection/" + provider)
		if b == nil || b.Get(key) == nil {
			return nil
		}
		var record cloudconnection.Record
		if err := s.readRecord(b, key, "cloud-connection/"+provider, &record); err != nil {
			return err
		}
		if record.Revision != expected {
			return apperror.New("cloud_connection_changed", "Cloud connection settings changed. Reload before trying again.")
		}
		return b.Delete(key)
	})
}
