package queue

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestProductionSpoolWriteFailureDoesNotPublishEnvelope(t *testing.T) {
	root := t.TempDir()
	m, err := New(Config{Dir: root}, testRouter{})
	if err != nil {
		t.Fatal(err)
	}
	env := &Envelope{ID: "blocked-payload", Recipients: []Recipient{{Address: "recipient@example.test"}}}
	// A directory at the payload path deterministically makes publication
	// fail without filling or altering the host's filesystem.
	if err := os.Mkdir(filepath.Join(root, env.ID+".eml"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := m.Enqueue(context.Background(), env, []byte("test")); err == nil {
		t.Fatal("write failure incorrectly reported successful enqueue")
	}
	if _, err := os.Stat(filepath.Join(root, env.ID+".json")); !os.IsNotExist(err) {
		t.Fatalf("acceptance marker exists after failed write: %v", err)
	}
	good := &Envelope{ID: "healthy-payload", Recipients: env.Recipients}
	if err := m.Enqueue(context.Background(), good, []byte("test")); err != nil {
		t.Fatalf("unrelated message could not enqueue: %v", err)
	}
}
