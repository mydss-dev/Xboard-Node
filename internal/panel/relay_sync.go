package panel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// A failed read must not instantly remove an existing relay profile or its
// users. Retry only transient failures within a short, bounded window. The
// caller still clears state when attempts are exhausted or auth is rejected.
const relaySyncAttempts = 3
const relaySyncAttemptTimeout = 5 * time.Second
const relaySyncRetryDelay = time.Second

type relaySyncHTTPError struct {
	operation string
	status    int
}

func (e *relaySyncHTTPError) Error() string {
	return fmt.Sprintf("%s responded with HTTP %d", e.operation, e.status)
}

func isTransientRelaySyncError(err error) bool {
	var status *relaySyncHTTPError
	if errors.As(err, &status) {
		switch status.status {
		case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
			http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		default:
			return false
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var network net.Error
	return errors.As(err, &network) && network.Timeout()
}

func retryRelaySync[T any](ctx context.Context, read func(context.Context) (T, error)) (T, error) {
	var zero T
	for i := 1; ; i++ {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		call, cancel := context.WithTimeout(ctx, relaySyncAttemptTimeout)
		value, err := read(call)
		cancel()
		if err == nil {
			return value, nil
		}
		if i >= relaySyncAttempts || !isTransientRelaySyncError(err) {
			return zero, err
		}
		timer := time.NewTimer(relaySyncRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return zero, ctx.Err()
		case <-timer.C:
		}
	}
}
