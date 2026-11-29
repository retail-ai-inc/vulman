package prioritypreview

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func TestPreviewCacheIsBoundedAndAnOversizedCommitRollsBack(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "cache.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.Update(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucket([]byte(Bucket))
		if err != nil {
			return err
		}
		for index := 0; index < 70; index++ {
			key := []byte(fmt.Sprintf("key-%03d", index))
			if err := bucket.Put(key, bytes.Repeat([]byte("encrypted-fixture"), 100)); err != nil {
				return err
			}
			if err := Trim(bucket, key); err != nil {
				return err
			}
		}
		count := 0
		if err := bucket.ForEach(func(_, _ []byte) error { count++; return nil }); err != nil {
			return err
		}
		if count != 64 {
			t.Fatalf("preview count exceeded its bound: %d", count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(Bucket))
		if err := bucket.Put([]byte("oversized"), bytes.Repeat([]byte("x"), 2<<20)); err != nil {
			return err
		}
		return Trim(bucket, []byte("oversized"))
	}); err == nil {
		t.Fatal("oversized preview committed")
	}
	if err := db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(Bucket))
		if bucket.Stats().KeyN != 64 || bucket.Get([]byte("oversized")) != nil {
			t.Fatal("failed cache eviction partially deleted earlier records")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
