package signal

import (
	"testing"
	"time"
)

// waitClosed fails the test if ch is not closed within a few seconds.
func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()

	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s was not closed", what)
	}
}

// TestInterceptAgainAfterDone checks that once Done is closed, Intercept can
// be called again. ShutdownChannel is closed before the handler resets its
// started flag, so waiting on it alone is not enough.
func TestInterceptAgainAfterDone(t *testing.T) {
	interceptor, err := Intercept()
	if err != nil {
		t.Fatalf("first Intercept failed: %v", err)
	}

	if _, err := Intercept(); err == nil {
		t.Fatal("second Intercept accepted while the first is running")
	}

	interceptor.RequestShutdown()
	waitClosed(t, interceptor.Done(), "Done")

	next, err := Intercept()
	if err != nil {
		t.Fatalf("Intercept after Done failed: %v", err)
	}

	next.RequestShutdown()
	waitClosed(t, next.Done(), "Done of the next interceptor")
}

// TestRequestShutdownAfterShutdown checks that asking an interceptor that has
// already shut down to shut down again returns at once.
func TestRequestShutdownAfterShutdown(t *testing.T) {
	interceptor, err := Intercept()
	if err != nil {
		t.Fatalf("Intercept failed: %v", err)
	}

	interceptor.RequestShutdown()
	waitClosed(t, interceptor.Done(), "Done")

	returned := make(chan struct{})
	go func() {
		interceptor.RequestShutdown()
		close(returned)
	}()
	waitClosed(t, returned, "second RequestShutdown")
}
