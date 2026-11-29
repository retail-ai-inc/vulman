package infrastructure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"testing"
	"time"
)

func BenchmarkSecurityEventNormalization(b *testing.B) {
	s := &Store{}
	if _, err := rand.Read(s.indexKey[:]); err != nil {
		b.Fatal(err)
	}
	event := failureEvent(b, Run{}, 1, time.Now(), 16, "actor@example.invalid", "192.0.2.45", "storage.googleapis.com")
	b.ReportAllocs()
	b.SetBytes(int64(len(event.Audit) + len(event.Resource)))
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		_ = s.normalizeGCPEvent("project", event)
	}
}

func BenchmarkEncryptedWindowPageCommit(b *testing.B) {
	key := [32]byte{}
	if _, err := rand.Read(key[:]); err != nil {
		b.Fatal(err)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		b.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		b.Fatal(err)
	}
	s, err := Open(b.TempDir(), aead, key)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })
	p, err := s.Save("", testProject())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for n := 0; n < b.N; n++ {
		b.StopTimer()
		_, cursor, err := s.begin(p.ID, false)
		if err != nil {
			b.Fatal(err)
		}
		var entries []Event
		for i := 0; i < 50; i++ {
			entries = append(entries, failureEvent(b, cursor.Run, i, cursor.From.Add(time.Minute+time.Duration(i)*time.Millisecond), 16, "actor@example.invalid", "192.0.2.45", "storage.googleapis.com"))
		}
		batch := analyzedSecurity(s, p, cursor.Run, entries...)
		b.StartTimer()
		if err := s.commit(p.ID, &cursor, Page{Next: "next", Bytes: 1000}, batch); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		cursor.Status = "complete"
		if err := s.finish(p.ID, cursor); err != nil {
			b.Fatal(err)
		}
	}
}
