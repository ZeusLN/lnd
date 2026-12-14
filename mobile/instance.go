package lndmobile

import (
	"os"
	"sync"
)

// instanceTracker records whether the lnd instance started through Start is
// still running, and lets callers wait until it has fully exited.
//
// lnd supports a single instance per process. An instance counts as running
// from the moment Start claims it until lnd.Main has returned and Start's
// deferred cleanup has run. A caller that waits for the exit can therefore
// call Start again without getting "lnd already started".
//
// This file has no build tag so the tracker can be unit tested without the
// generated mobile RPC stubs.
type instanceTracker struct {
	mu      sync.Mutex
	running bool

	// exited is closed once the most recently claimed instance has fully
	// exited. It starts out closed, since no instance is running.
	exited chan struct{}
}

func newInstanceTracker() *instanceTracker {
	exited := make(chan struct{})
	close(exited)

	return &instanceTracker{exited: exited}
}

// claim marks a new instance as running. It returns false if an instance is
// already running. On success the caller must call the returned release
// function once the instance has fully exited; later calls are no-ops.
func (t *instanceTracker) claim() (func(), bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.running {
		return nil, false
	}

	t.running = true
	exited := make(chan struct{})
	t.exited = exited

	var once sync.Once
	release := func() {
		once.Do(func() {
			t.mu.Lock()
			t.running = false
			t.mu.Unlock()

			close(exited)
		})
	}

	return release, true
}

// isRunning reports whether a claimed instance has not exited yet.
func (t *instanceTracker) isRunning() bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.running
}

// exitedChan returns a channel that is closed once the current instance has
// fully exited. If no instance is running, the channel is already closed.
func (t *instanceTracker) exitedChan() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.exited
}

// withExtraArgs runs fn with extraArgs appended to os.Args, and restores the
// original os.Args before it returns. os.Args is process-wide, so without the
// restore every start would add its arguments to those of the previous ones.
func withExtraArgs(extraArgs []string, fn func() error) error {
	original := os.Args
	defer func() {
		os.Args = original
	}()

	args := make([]string, 0, len(original)+len(extraArgs))
	args = append(args, original...)
	args = append(args, extraArgs...)
	os.Args = args

	return fn()
}
