package prioritypreview

import (
	"bytes"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/apperror"
)

// Trim bounds each project's encrypted preview cache. Entries contain one
// assessment and at most one previous summary; no raw logs or event bodies.
func Trim(bucket *bolt.Bucket, keep []byte) error {
	count, size := 0, 0
	if err := bucket.ForEach(func(_, value []byte) error { count++; size += len(value); return nil }); err != nil {
		return err
	}
	cursor := bucket.Cursor()
	for count > 64 || size > 1<<20 {
		key, value := cursor.First()
		if bytes.Equal(key, keep) {
			key, value = cursor.Next()
		}
		if key == nil || value == nil {
			return apperror.New("priority_preview_storage", "Could not save the priority preview safely.")
		}
		size -= len(value)
		count--
		if err := cursor.Delete(); err != nil {
			return err
		}
	}
	return nil
}
