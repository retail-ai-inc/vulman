package infrastructure

import (
	"vulman/internal/apperror"
	"vulman/internal/cloudconnection"

	bolt "go.etcd.io/bbolt"
)

// Connections have their own encrypted records in the project's bucket. Run
// checkpoints do not rewrite credentials, and deleting a project removes both.
func (s *Store) CloudConnection(id string) (connection cloudconnection.Record, project Project, resultErr error) {
	resultErr = s.db.View(func(tx *bolt.Tx) error {
		p, record, err := s.project(tx.Bucket([]byte("infrastructure-v1")), id)
		if err != nil {
			return err
		}
		project = record.Project
		connection = cloudconnection.Default(project.Provider)
		key := s.fingerprint("cloud-connection", id)
		if p.Get([]byte(key)) != nil {
			if err := s.get(p, key, &connection); err != nil {
				return err
			}
			if err := cloudconnection.Validate(connection); err != nil {
				return err
			}
			if connection.Owner != id || connection.Project != project.CloudProject || connection.Provider != project.Provider {
				return apperror.New("cloud_connection_invalid", "Choose a supported cloud connection and authentication method.")
			}
		}
		connection.Owner, connection.Project = id, project.CloudProject
		return nil
	})
	return connection, project, resultErr
}

// Copy the former workspace connection into existing projects atomically. The
// source can be retired only after this transaction succeeds; reruns skip every
// initialized project, preserving later project-specific changes after a crash.
func (s *Store) MigrateCloudConnections(legacy cloudconnection.Record) (int, error) {
	count := 0
	err := s.update(func(b *bolt.Bucket) error {
		return b.ForEach(func(key, value []byte) error {
			if value != nil {
				return nil
			}
			p := b.Bucket(key)
			var record projectRecord
			if err := s.get(p, string(key), &record); err != nil {
				return err
			}
			count++
			identity := s.fingerprint("cloud-connection", record.ID)
			if p.Get([]byte(identity)) != nil {
				return nil
			}
			connection := legacy
			if connection.Provider == "" {
				connection = cloudconnection.Default(record.Provider)
			}
			connection.Owner, connection.Project = record.ID, record.CloudProject
			connection.Revision = 1
			if err := cloudconnection.Validate(connection); err != nil {
				return err
			}
			return s.put(p, identity, connection)
		})
	})
	return count, err
}
