//go:build mobile
// +build mobile

package lndmobile

import (
	"os"
	"strings"
	"testing"
	"time"
)

// testCallback records the result of a Start or WaitForShutdown call.
type testCallback struct {
	result chan error
}

func newTestCallback() *testCallback {
	return &testCallback{result: make(chan error, 1)}
}

func (c *testCallback) OnResponse([]byte) {
	c.result <- nil
}

func (c *testCallback) OnError(err error) {
	c.result <- err
}

func (c *testCallback) wait(t *testing.T, what string) error {
	t.Helper()

	select {
	case err := <-c.result:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not call back", what)
		return nil
	}
}

// TestStartAgainAfterConfigError checks that a Start that fails while loading
// its config leaves nothing behind: the instance is released, the signal
// interceptor can be started again and os.Args is restored, so the next Start
// gets as far as loading its own config.
func TestStartAgainAfterConfigError(t *testing.T) {
	originalArgs := append([]string(nil), os.Args...)
	args := "--lnddir=" + t.TempDir() + " --no-such-flag-for-this-test"

	for attempt := 1; attempt <= 3; attempt++ {
		started := newTestCallback()
		Start(args, started)

		err := started.wait(t, "Start")
		if err == nil {
			t.Fatalf("attempt %d: Start with an unknown flag succeeded",
				attempt)
		}
		if strings.Contains(err.Error(), "already started") {
			t.Fatalf("attempt %d: Start refused after a failed "+
				"start: %v", attempt, err)
		}

		if IsRunning() {
			t.Fatalf("attempt %d: failed instance still running",
				attempt)
		}

		stopped := newTestCallback()
		WaitForShutdown(stopped)
		if err := stopped.wait(t, "WaitForShutdown"); err != nil {
			t.Fatalf("attempt %d: WaitForShutdown: %v", attempt, err)
		}
	}

	if strings.Join(os.Args, " ") != strings.Join(originalArgs, " ") {
		t.Fatalf("os.Args = %v, want %v", os.Args, originalArgs)
	}
}
