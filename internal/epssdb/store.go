// Package epssdb stores source-reported EPSS data independently of findings and
// priority scores. Only complete, validated generations become visible.
package epssdb

import (
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"time"

	bolt "go.etcd.io/bbolt"
	"vulman/internal/apperror"
)

const Filename = "vulman-epss.db"

var cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

type Row struct {
	CVE         string  `json:"cve"`
	Probability float64 `json:"probability"`
	Percentile  float64 `json:"percentile"`
}

type Prediction struct {
	Row
	ScoreDate string `json:"score_date"`
	Model     string `json:"model"`
	Source    string `json:"source"`
}

type View struct {
	Version     string       `json:"version"`
	Initialized bool         `json:"initialized"`
	ScoreDate   string       `json:"score_date,omitempty"`
	Records     []Prediction `json:"records"`
}

type pending struct {
	Target string `json:"target"`
	Date   string `json:"date"`
	Model  string `json:"model"`
	Offset int    `json:"offset"`
	Digest string `json:"digest"`
}

type metadata struct {
	Schema    int       `json:"schema"`
	Active    string    `json:"active"`
	Date      string    `json:"date"`
	Model     string    `json:"model"`
	Count     int       `json:"count"`
	CheckedAt time.Time `json:"checked_at"`
	Revision  uint64    `json:"revision"`
	Pending   *pending  `json:"pending,omitempty"`
}

type Store struct {
	db       *bolt.DB
	root     *os.Root
	aead     cipher.AEAD
	indexKey [32]byte
}

func failure(code string) error { return apperror.New("epss_"+code, "EPSS catalogue operation failed") }

func Open(dir string, aead cipher.AEAD, indexKey [32]byte) (*Store, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(root.Name(), Filename)
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second, OpenFile: func(name string, flags int, mode os.FileMode) (*os.File, error) {
		if name != path {
			return nil, failure("path")
		}
		return root.OpenFile(Filename, flags, mode)
	}})
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	s := &Store{db: db, root: root, aead: aead, indexKey: indexKey}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range []string{"meta", "generation-a", "generation-b"} {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		if tx.Bucket([]byte("meta")).Get([]byte("state")) == nil {
			return s.put(tx.Bucket([]byte("meta")), "metadata", "state", metadata{Schema: 1, Active: "generation-a"})
		}
		_, err := s.readMeta(tx)
		return err
	})
	if err != nil {
		return nil, errors.Join(err, db.Close(), root.Close())
	}
	return s, nil
}

func (s *Store) Close() error { return errors.Join(s.db.Close(), s.root.Close()) }

func (s *Store) key(cve string) string {
	mac := hmac.New(sha256.New, s.indexKey[:])
	_, _ = mac.Write([]byte("epss-cve:" + cve))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Store) put(b *bolt.Bucket, identity, key string, value any) error {
	plain, err := json.Marshal(value)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	return b.Put([]byte(key), s.aead.Seal(nonce, nonce, plain, []byte("vulman-epss-v1:"+identity)))
}

func (s *Store) get(b *bolt.Bucket, identity, key string, out any) error {
	raw := b.Get([]byte(key))
	n := s.aead.NonceSize()
	if len(raw) < n+s.aead.Overhead() {
		return failure("metadata")
	}
	plain, err := s.aead.Open(nil, raw[:n], raw[n:], []byte("vulman-epss-v1:"+identity))
	if err != nil {
		return failure("metadata")
	}
	return json.Unmarshal(plain, out)
}

func (s *Store) readMeta(tx *bolt.Tx) (metadata, error) {
	var m metadata
	if err := s.get(tx.Bucket([]byte("meta")), "metadata", "state", &m); err != nil {
		return m, err
	}
	validSlot := func(name string) bool { return name == "generation-a" || name == "generation-b" }
	if m.Schema != 1 || !validSlot(m.Active) || m.Count < 0 || m.Pending != nil && (!validSlot(m.Pending.Target) || m.Pending.Target == m.Active || m.Pending.Offset < 0) {
		return m, failure("metadata")
	}
	return m, nil
}

func (s *Store) meta() (metadata, error) {
	var m metadata
	err := s.db.View(func(tx *bolt.Tx) error { var err error; m, err = s.readMeta(tx); return err })
	return m, err
}

func (s *Store) Lookup(ids []string) (View, error) {
	result := View{Records: []Prediction{}}
	if len(ids) > 64 {
		return result, failure("identifiers")
	}
	for _, id := range ids {
		if !cvePattern.MatchString(id) {
			return result, failure("identifiers")
		}
	}
	err := s.db.View(func(tx *bolt.Tx) error {
		m, err := s.readMeta(tx)
		if err != nil {
			return err
		}
		result.Version = m.Date + ":" + m.Model
		result.Initialized = m.Count > 0
		result.ScoreDate = m.Date
		seen := map[string]bool{}
		b := tx.Bucket([]byte(m.Active))
		for _, id := range ids {
			if seen[id] {
				continue
			}
			seen[id] = true
			key := s.key(id)
			if b.Get([]byte(key)) == nil {
				continue
			}
			var row Row
			if err := s.get(b, m.Active+":"+key, key, &row); err != nil {
				return err
			}
			if row.CVE != id {
				return failure("metadata")
			}
			result.Records = append(result.Records, Prediction{Row: row, ScoreDate: m.Date, Model: m.Model, Source: "FIRST EPSS"})
		}
		return nil
	})
	return result, err
}

func (s *Store) begin(date, model string, rebuild bool) (pending, error) {
	var job pending
	err := s.db.Update(func(tx *bolt.Tx) error {
		m, err := s.readMeta(tx)
		if err != nil {
			return err
		}
		if m.Date != "" && date < m.Date {
			return failure("older_feed")
		}
		if !rebuild && m.Pending != nil && m.Pending.Date == date && m.Pending.Model == model {
			job = *m.Pending
			return nil
		}
		target := "generation-b"
		if m.Active == target {
			target = "generation-a"
		}
		if err := tx.DeleteBucket([]byte(target)); err != nil {
			return err
		}
		if _, err := tx.CreateBucket([]byte(target)); err != nil {
			return err
		}
		job = pending{Target: target, Date: date, Model: model}
		m.Pending = &job
		return s.put(tx.Bucket([]byte("meta")), "metadata", "state", m)
	})
	return job, err
}

func (s *Store) batch(ctx context.Context, job *pending, rows []Row, digest string) error {
	next := *job
	next.Offset += len(rows)
	next.Digest = digest
	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		m, err := s.readMeta(tx)
		if err != nil {
			return err
		}
		if m.Pending == nil || *m.Pending != *job {
			return failure("conflict")
		}
		b := tx.Bucket([]byte(job.Target))
		for _, row := range rows {
			key := s.key(row.CVE)
			if b.Get([]byte(key)) != nil {
				return failure("invalid_feed")
			}
			if err := s.put(b, job.Target+":"+key, key, row); err != nil {
				return err
			}
		}
		m.Pending = &next
		return s.put(tx.Bucket([]byte("meta")), "metadata", "state", m)
	})
	if err == nil {
		*job = next
	}
	return err
}

func (s *Store) discard() error {
	return s.db.Update(func(tx *bolt.Tx) error {
		m, err := s.readMeta(tx)
		if err != nil {
			return err
		}
		m.Pending = nil
		return s.put(tx.Bucket([]byte("meta")), "metadata", "state", m)
	})
}

func (s *Store) activate(ctx context.Context, job pending, total int) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		m, err := s.readMeta(tx)
		if err != nil {
			return err
		}
		if m.Pending == nil || *m.Pending != job || total != job.Offset || total == 0 || tx.Bucket([]byte(job.Target)).Stats().KeyN != total {
			return failure("conflict")
		}
		if m.Count > 0 && total < m.Count*8/10 {
			return failure("invalid_feed")
		}
		m.Active, m.Date, m.Model, m.Count = job.Target, job.Date, job.Model, total
		m.CheckedAt = time.Now().UTC()
		m.Revision++
		m.Pending = nil
		return s.put(tx.Bucket([]byte("meta")), "metadata", "state", m)
	})
}
