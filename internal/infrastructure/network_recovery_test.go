package infrastructure

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPortScanProcessKillPreservesCommittedEvidenceAndCursor(t *testing.T) {
	if dir := os.Getenv("VULMAN_NETWORK_CRASH_DIR"); dir != "" {
		key, err := hex.DecodeString(os.Getenv("VULMAN_NETWORK_CRASH_KEY"))
		if err != nil {
			t.Fatal(err)
		}
		s, err := Open(dir, testCipher(t, key), [32]byte(key))
		if err != nil {
			t.Fatal(err)
		}

		r := readerFunc(func(ctx context.Context, _ Project, run Run, token string, _ int, _ int64) (Page, error) {
			if token == "pending-network" {
				return Page{Entries: []Event{networkEvent(t, 3, 24, run.From.Add(time.Hour+2*time.Second), "vpc_flow")}, Next: "network-committed", Bytes: 100}, nil
			}
			fmt.Println("READY")
			<-ctx.Done()
			return Page{}, ctx.Err()
		})
		e := New(s, func(context.Context, Project) (Reader, error) { return r, nil })
		if err := e.Start(os.Getenv("VULMAN_NETWORK_CRASH_PROJECT"), true); err != nil {
			t.Fatal(err)
		}
		<-e.ctx.Done()
		return
	}
	dir, key := t.TempDir(), [32]byte{}

	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}

	p := portScanProject(t, s, 3, 60)
	_, cursor, _ := s.begin(p.ID, false)
	at := cursor.From.Add(time.Hour)
	initial := []Event{networkEvent(t, 1, 22, at, "vpc_flow"), networkEvent(t, 2, 23, at.Add(time.Second), "vpc_flow")}

	if err := s.commit(p.ID, &cursor, Page{Next: "pending-network", Bytes: 100}, analyzedSecurity(s, p, cursor.Run, initial...)); err != nil {
		t.Fatal(err)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	child := exec.Command(executable, "-test.run=^TestPortScanProcessKillPreservesCommittedEvidenceAndCursor$") // #nosec G204 -- reexecutes this test binary with a fixed selector.
	child.Env = append(os.Environ(), "VULMAN_NETWORK_CRASH_DIR="+dir, "VULMAN_NETWORK_CRASH_KEY="+hex.EncodeToString(key[:]), "VULMAN_NETWORK_CRASH_PROJECT="+p.ID)
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill() })
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(output).ReadString('\n'); ready <- strings.TrimSpace(line) }()
	select {
	case line := <-ready:
		if line != "READY" {
			t.Fatal("child did not commit the network threshold page")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child did not reach the committed network cursor")
	}

	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}

	_ = child.Wait()
	s, err = Open(dir, testCipher(t, key[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	state, err := s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 0 || state.Projects[0].Run.Status != "interrupted" || state.Projects[0].Run.NetworkParsed != 3 || state.Projects[0].Run.NetworkPending != 1 {
		t.Fatal("process kill lost committed network evidence", err)
	}

	reader := readerFunc(func(_ context.Context, _ Project, run Run, token string, _ int, _ int64) (Page, error) {
		if token != "network-committed" {
			return Page{}, errors.New("restart did not use last committed network page")
		}

		entries := append(slices.Clone(initial), networkEvent(t, 3, 24, at.Add(2*time.Second), "vpc_flow"), networkEvent(t, 4, 24, at.Add(3*time.Second), "vpc_flow"))
		reply := reverseNetworkEvent(t, initial[0], 5)
		reply.Timestamp = at.Add(4 * time.Second)
		entries = append(entries, reply)
		return Page{Entries: entries, Bytes: 100}, nil
	})
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	t.Cleanup(func() { _ = e.Close() })
	if err := e.Start(p.ID, true); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	state, err = s.Snapshot("", p.ID)
	if err != nil || len(state.Findings) != 1 || state.Findings[0].Occurrences != 1 || state.Projects[0].Run.Processed != 5 || state.Projects[0].Run.NetworkParsed != 5 || state.Projects[0].Run.NetworkRequests != 4 || state.Projects[0].Run.NetworkReplies != 1 || state.Projects[0].Run.Status != "complete" {
		t.Fatal("resume inflated scan evidence or failed", err)
	}
	inspectReplayPrivacy(t, s, []string{"192.0.2.45", "10.23.45.67", "private-network-canary", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE"})
}
