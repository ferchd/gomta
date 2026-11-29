package smtpserver

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestProductionResourceBudgetSaturation(t *testing.T) {
	b := newMemoryBudget(128 * 1024)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := b.acquire(ctx, 128*1024); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		probe, stop := context.WithTimeout(ctx, 10*time.Millisecond)
		err := b.acquire(probe, 1)
		stop()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("saturated budget accepted additional bytes: %v", err)
		}
	}
	b.release(128 * 1024)
	if err := b.acquire(ctx, 128*1024); err != nil {
		t.Fatalf("capacity did not recover: %v", err)
	}
	b.release(128 * 1024)
}

func TestProductionOversizeDataReleasesCapacity(t *testing.T) {
	const limit = 32 * 1024
	b := newMemoryBudget(2 * limit)
	for i := 0; i < 8; i++ {
		_, release, err := b.readBounded(strings.NewReader(strings.Repeat("x", limit+1)), limit)
		release()
		if !errors.Is(err, errMessageTooLarge) {
			t.Fatalf("oversized DATA not rejected: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := b.acquire(ctx, 2*limit); err != nil {
		t.Fatalf("rejected transactions leaked budget: %v", err)
	}
	b.release(2 * limit)
}
