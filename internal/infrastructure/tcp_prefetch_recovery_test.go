package infrastructure

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestTCPPrefetchProcessKillRecoversCommittedPage(t *testing.T) {
	if dir := os.Getenv("VULMAN_TCP_PREFETCH_CRASH_DIR"); dir != "" {
		key, err := hex.DecodeString(os.Getenv("VULMAN_TCP_PREFETCH_CRASH_KEY"))
		if err != nil {
			t.Fatal(err)
		}
		s, err := Open(dir, testCipher(t, key), [32]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		reader := prefetchTestReader{prefetch: func(ctx context.Context, _ Project, run Run, token string, _ int, _ int64) (Page, error) {
			if token == "" {
				return Page{Entries: []Event{networkEvent(t, 1, 443, run.From.Add(-time.Second), "vpc_flow")}, Next: "committed-prefetch-token", Bytes: 100}, nil
			}
			fmt.Println("READY")
			<-ctx.Done()
			return Page{}, ctx.Err()
		}, read: func(context.Context, Project, Run, string, int, int64) (Page, error) {
			t.Fatal("analysis started before prefetch completed")
			return Page{}, nil
		}}
		e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
		if err := e.Start(os.Getenv("VULMAN_TCP_PREFETCH_CRASH_PROJECT"), true); err != nil {
			t.Fatal(err)
		}
		e.wg.Wait()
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
	cursor.Status = "interrupted"
	if err := s.finish(p.ID, cursor); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestTCPPrefetchProcessKillRecoversCommittedPage$") // #nosec G204 -- reexecutes only this test binary with a fixed selector.
	child.Env = append(os.Environ(), "VULMAN_TCP_PREFETCH_CRASH_DIR="+dir, "VULMAN_TCP_PREFETCH_CRASH_KEY="+hex.EncodeToString(key[:]), "VULMAN_TCP_PREFETCH_CRASH_PROJECT="+p.ID)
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
			t.Fatal("prefetch child did not reach committed page")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("prefetch child did not reach committed page")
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
	if err != nil || state.Projects[0].Run.Status != "interrupted" || state.Projects[0].Run.TCPPrefetch.Proofs != 1 || state.Projects[0].Run.Processed != 0 || len(state.Findings) != 0 {
		t.Fatal("process kill lost staged evidence or published incomplete analysis", err)
	}
	reader := prefetchTestReader{prefetch: func(_ context.Context, _ Project, run Run, token string, _ int, _ int64) (Page, error) {
		if token != "committed-prefetch-token" || run.From != cursor.From || run.To != cursor.To {
			t.Fatal("recovery ignored committed prefetch cursor")
		}
		return Page{Entries: []Event{networkEvent(t, 1, 443, run.From.Add(-time.Second), "vpc_flow"), networkEvent(t, 2, 444, run.From.Add(-time.Second), "vpc_flow")}, Bytes: 100}, nil
	}, read: func(_ context.Context, _ Project, run Run, _ string, _ int, _ int64) (Page, error) {
		request := networkEvent(t, 1, 443, run.From.Add(time.Second), "vpc_flow")
		reply := reverseNetworkEvent(t, request, 3)
		reply.Timestamp = run.From.Add(2 * time.Second)
		return Page{Entries: []Event{withoutHandshake(t, request), reply}, Bytes: 100}, nil
	}}
	e := New(s, func(context.Context, Project) (Reader, error) { return reader, nil })
	t.Cleanup(func() { _ = e.Close() })
	if err := e.Start(p.ID, true); err != nil {
		t.Fatal(err)
	}
	e.wg.Wait()
	state, err = s.Snapshot("", p.ID)
	if err != nil {
		t.Fatal(err)
	}
	run := state.Projects[0].Run
	if run.Status != "complete" || run.Processed != 2 || run.NetworkRequests != 1 || run.NetworkReplies != 1 || run.TCPPrefetch.Proofs != 2 || run.TCPPrefetch.Pages != 2 || run.Bytes != 300 || len(state.Findings) != 0 {
		t.Fatal("process-kill recovery lost or inflated handshake evidence", run)
	}
	inspectReplayPrivacy(t, s, []string{"192.0.2.45", "10.23.45.67", "RAW_NETWORK_PAYLOAD_DO_NOT_STORE", "committed-prefetch-token"})
}
