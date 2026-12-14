package lndmobile

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestInstanceTrackerIdle(t *testing.T) {
	tracker := newInstanceTracker()

	if tracker.isRunning() {
		t.Fatal("new tracker reports a running instance")
	}
	if !isClosed(tracker.exitedChan()) {
		t.Fatal("waiting on an idle tracker would block")
	}
}

func TestInstanceTrackerSingleInstance(t *testing.T) {
	tracker := newInstanceTracker()

	release, ok := tracker.claim()
	if !ok {
		t.Fatal("first claim refused")
	}
	if _, ok := tracker.claim(); ok {
		t.Fatal("second claim accepted while the first is running")
	}
	if !tracker.isRunning() {
		t.Fatal("claimed instance not reported as running")
	}

	exited := tracker.exitedChan()
	if isClosed(exited) {
		t.Fatal("exit channel closed while the instance is running")
	}

	release()

	if !isClosed(exited) {
		t.Fatal("exit channel still open after release")
	}
	if tracker.isRunning() {
		t.Fatal("released instance still reported as running")
	}

	// Once the instance has exited a new one can start, and waiting on it
	// must not return early because of the previous exit.
	release2, ok := tracker.claim()
	if !ok {
		t.Fatal("claim after exit refused")
	}
	if isClosed(tracker.exitedChan()) {
		t.Fatal("new instance's exit channel already closed")
	}
	release2()
}

func TestInstanceTrackerReleaseTwice(t *testing.T) {
	tracker := newInstanceTracker()

	release, _ := tracker.claim()
	release()

	release2, ok := tracker.claim()
	if !ok {
		t.Fatal("claim after exit refused")
	}

	// A late second call to the old release must not end the new
	// instance.
	release()
	if !tracker.isRunning() {
		t.Fatal("stale release ended the new instance")
	}
	release2()
}

func TestInstanceTrackerClaimAfterExitSignal(t *testing.T) {
	tracker := newInstanceTracker()

	release, _ := tracker.claim()
	exited := tracker.exitedChan()

	var wg sync.WaitGroup
	wg.Add(1)
	claimedAfterExit := make(chan bool, 1)
	go func() {
		defer wg.Done()
		<-exited

		// Whoever sees the exit must be able to start the next
		// instance straight away.
		release2, ok := tracker.claim()
		if ok {
			release2()
		}
		claimedAfterExit <- ok
	}()

	time.Sleep(10 * time.Millisecond)
	release()
	wg.Wait()

	if !<-claimedAfterExit {
		t.Fatal("claim refused right after the exit signal")
	}
}

func TestWithExtraArgsRestoresArgs(t *testing.T) {
	original := os.Args
	t.Cleanup(func() {
		os.Args = original
	})
	os.Args = []string{"lnd"}

	for _, fnErr := range []error{nil, errors.New("config error")} {
		var seen []string
		err := withExtraArgs([]string{"--a", "--b"}, func() error {
			seen = append([]string(nil), os.Args...)
			return fnErr
		})
		if !errors.Is(err, fnErr) {
			t.Fatalf("got error %v, want %v", err, fnErr)
		}

		want := []string{"lnd", "--a", "--b"}
		if strings.Join(seen, " ") != strings.Join(want, " ") {
			t.Fatalf("os.Args during fn = %v, want %v", seen, want)
		}
		if len(os.Args) != 1 || os.Args[0] != "lnd" {
			t.Fatalf("os.Args after fn = %v, want [lnd]", os.Args)
		}
	}
}
