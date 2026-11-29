package queue

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ferchd/gomta/delivery"
)

type productionCrashRouter struct {
	backend delivery.Backend
}

func (r productionCrashRouter) Route(*Envelope, string) (Route, error) {
	return Route{Key: "production-crash", Backend: r.backend}, nil
}

type productionCrashBackend struct {
	marker string
	sink   chan []byte
}

func (b productionCrashBackend) Name() string { return "production-crash" }

func (b productionCrashBackend) Deliver(ctx context.Context, m *delivery.Message) map[string]error {
	if b.marker != "" {
		if err := os.WriteFile(b.marker, []byte("in flight"), 0o600); err != nil {
			panic(err)
		}
		<-ctx.Done()
	} else {
		b.sink <- append([]byte(nil), m.Data...)
	}
	result := make(map[string]error)
	for _, rcpt := range m.To {
		result[rcpt] = ctx.Err()
	}
	return result
}

func productionWait(t *testing.T, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for production recovery condition")
}

func TestProductionCrashRecovery(t *testing.T) {
	const id = "production-crash-message"
	const body = "From: sender@example.test\r\n\r\nproduction recovery\r\n"
	if root := os.Getenv("GOMTA_TEST_CRASH_ROOT"); root != "" {
		m, err := New(Config{Dir: filepath.Join(root, "spool"), Workers: 1},
			productionCrashRouter{productionCrashBackend{marker: filepath.Join(root, "inflight")}})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = m.Start(context.Background()) }()
		productionWait(t, m.Ready)
		env := &Envelope{ID: id, From: "sender@example.test", Recipients: []Recipient{{Address: "recipient@example.test"}}}
		if err := m.Enqueue(context.Background(), env, []byte(body)); err != nil {
			t.Fatal(err)
		}
		select {}
	}

	root := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProductionCrashRecovery$")
	cmd.Env = append(os.Environ(), "GOMTA_TEST_CRASH_ROOT="+root)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	productionWait(t, func() bool {
		_, err := os.Stat(filepath.Join(root, "inflight"))
		return err == nil
	})
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("helper was expected to terminate abruptly")
	}
	spool := filepath.Join(root, "spool")
	for _, ext := range []string{".json", ".eml"} {
		if _, err := os.Stat(filepath.Join(spool, id+ext)); err != nil {
			t.Fatalf("accepted message missing after crash: %v", err)
		}
	}
	sink := make(chan []byte, 2)
	m, err := New(Config{Dir: spool, Workers: 1}, productionCrashRouter{productionCrashBackend{sink: sink}})
	if err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- m.Start(runCtx) }()
	defer func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("recovered queue did not stop")
		}
	}()
	select {
	case got := <-sink:
		if string(got) != body {
			t.Fatalf("recovered payload mismatch: %q", got)
		}
	case <-ctx.Done():
		t.Fatal("no recovered delivery")
	}
	productionWait(t, func() bool {
		_, err := os.Stat(filepath.Join(spool, id+".json"))
		return os.IsNotExist(err)
	})
}
