package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestUpgradeRequiresStableProcess(t *testing.T) {
	t.Run("same process", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if err := waitForStableUpgradeProbe(ctx, 15*time.Millisecond, 5*time.Millisecond, func(context.Context) (int, error) {
			return 41, nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("restart loop", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		pid := 41
		if err := waitForStableUpgradeProbe(ctx, 15*time.Millisecond, 4*time.Millisecond, func(context.Context) (int, error) {
			pid++
			return pid, nil
		}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
	})
}
