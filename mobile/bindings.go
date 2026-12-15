//go:build mobile
// +build mobile

package lndmobile

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	flags "github.com/jessevdk/go-flags"
	"github.com/lightningnetwork/lnd"
	"github.com/lightningnetwork/lnd/signal"
	_ "golang.org/x/mobile/bind"
	"google.golang.org/grpc"
)

// lndInstance ensures only a single lnd instance is started at once, and
// tracks when that instance has fully exited.
var lndInstance = newInstanceTracker()

// Start starts lnd in a new goroutine.
//
// extraArgs can be used to pass command line arguments to lnd that will
// override what is found in the config file. Example:
//
//	extraArgs = "--bitcoin.testnet --lnddir=\"/tmp/folder name/\" --profile=5050"
//
// The rpcReady is called lnd is ready to accept RPC calls.
//
// NOTE: On mobile platforms the '--lnddir` argument should be set to the
// current app directory in order to ensure lnd has the permissions needed to
// write to it.
func Start(extraArgs string, rpcReady Callback) {
	// We only support a single lnd instance at a time (singleton) for now,
	// so we make sure to return immediately if it has already been
	// started.
	release, ok := lndInstance.claim()
	if !ok {
		err := errors.New("lnd already started")
		rpcReady.OnError(err)
		return
	}

	// (Re-)initialize the in-mem gRPC listeners we're going to give to lnd.
	// This is required each time lnd is started, because when lnd shuts
	// down, the in-mem listeners are closed.
	RecreateListeners()

	// Split the argument string on "--" to get separated command line
	// arguments.
	var splitArgs []string
	for _, a := range strings.Split(extraArgs, "--") {
		// Trim any whitespace space, and ignore empty params.
		a := strings.TrimSpace(a)
		if a == "" {
			continue
		}

		// Finally we prefix any non-empty string with -- to mimic the
		// regular command line arguments.
		splitArgs = append(splitArgs, "--"+a)
	}

	// Hook interceptor for os signals.
	shutdownInterceptor, err := signal.Intercept()
	if err != nil {
		release()
		_, _ = fmt.Fprintln(os.Stderr, err)
		rpcReady.OnError(err)
		return
	}

	// stopInterceptor shuts the interceptor down if it is still running and
	// waits until a new one can be started. lnd.Main does not do this when
	// it fails during startup, and without it the next Start would fail
	// with "intercept already started".
	stopInterceptor := func() {
		shutdownInterceptor.RequestShutdown()
		<-shutdownInterceptor.Done()
	}

	// Load the configuration, and parse the extra arguments as command
	// line options. This function will also set up logging properly.
	// os.Args is only extended for the duration of the parsing, so the
	// arguments of one start do not carry over to the next.
	loadedConfig, err := loadConfigWithArgs(shutdownInterceptor, splitArgs)
	if err != nil {
		stopInterceptor()
		release()
		_, _ = fmt.Fprintln(os.Stderr, err)
		rpcReady.OnError(err)
		return
	}

	// Set a channel that will be notified when the RPC server is ready to
	// accept calls.
	var (
		rpcListening = make(chan struct{})
		quit         = make(chan struct{})
	)

	// We call the main method with the custom in-memory listener called by
	// the mobile APIs, such that the grpc server will use it.
	cfg := lnd.ListenerCfg{
		RPCListeners: []*lnd.ListenerWithSignal{{
			Listener: lightningLis,
			Ready:    rpcListening,
		}},
	}
	implCfg := loadedConfig.ImplementationConfig(shutdownInterceptor)

	// readyCallbackDone lets the instance wait for the goroutine that
	// reports RPC readiness, so no callback of this instance runs after it
	// counts as exited.
	var readyCallbackDone sync.WaitGroup
	readyCallbackDone.Add(1)

	// Call the "real" main in a nested manner so the defers will properly
	// be executed in the case of a graceful shutdown.
	go func() {
		err := lnd.Main(
			loadedConfig, cfg, implCfg, shutdownInterceptor,
		)

		// Only count the instance as exited once lnd.Main has returned,
		// the interceptor can be started again and the readiness
		// callback has finished. The startup error is reported after
		// that, so a caller can retry Start straight away.
		close(quit)
		stopInterceptor()
		readyCallbackDone.Wait()
		release()

		if err != nil {
			if e, ok := err.(*flags.Error); ok &&
				e.Type == flags.ErrHelp {
			} else {
				fmt.Fprintln(os.Stderr, err)
			}
			rpcReady.OnError(err)
		}
	}()

	// By default we'll apply the admin auth options, which will include
	// macaroons.
	setDefaultDialOption(
		func() ([]grpc.DialOption, error) {
			return lnd.AdminAuthOptions(loadedConfig, false)
		},
	)

	// For the WalletUnlocker and StateService, the macaroons might not be
	// available yet when called, so we use a more restricted set of
	// options that don't include them.
	setWalletUnlockerDialOption(
		func() ([]grpc.DialOption, error) {
			return lnd.AdminAuthOptions(loadedConfig, true)
		},
	)
	setStateDialOption(
		func() ([]grpc.DialOption, error) {
			return lnd.AdminAuthOptions(loadedConfig, true)
		},
	)

	// Finally we start a go routine that will call the provided callback
	// when the RPC server is ready to accept calls.
	go func() {
		defer readyCallbackDone.Done()

		select {
		case <-rpcListening:
		case <-quit:
			return
		}

		rpcReady.OnResponse([]byte{})
	}()
}

// loadConfigWithArgs runs lnd.LoadConfig with extraArgs appended to os.Args,
// and restores os.Args afterwards.
func loadConfigWithArgs(interceptor signal.Interceptor,
	extraArgs []string) (*lnd.Config, error) {

	var cfg *lnd.Config
	err := withExtraArgs(extraArgs, func() error {
		var err error
		cfg, err = lnd.LoadConfig(interceptor)
		return err
	})

	return cfg, err
}

// IsRunning reports whether the lnd instance started with Start is still
// running. It stays true after StopDaemon returns, until lnd has fully shut
// down and every callback of that instance has returned, and turns false if
// lnd exits on its own.
func IsRunning() bool {
	return lndInstance.isRunning()
}

// WaitForShutdown calls callback.OnResponse once the lnd instance that is
// running when it is called has fully shut down. If no instance is running,
// the callback is called right away. It does not request a shutdown itself;
// use StopDaemon for that.
//
// It reports the exit of that one instance only. Another caller may start the
// next instance before the callback runs, so callers that start lnd from
// several places must serialize their starts.
func WaitForShutdown(callback Callback) {
	exited := lndInstance.exitedChan()

	go func() {
		<-exited
		callback.OnResponse([]byte{})
	}()
}
