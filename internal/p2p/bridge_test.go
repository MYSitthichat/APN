package p2p

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func fastBridgeProbe(t *testing.T, netFail time.Duration) {
	t.Helper()
	old := bridgeProbe
	bridgeProbe.first, bridgeProbe.every, bridgeProbe.recheck, bridgeProbe.netFailRecycle = 10*time.Millisecond, 40*time.Millisecond, 5*time.Millisecond, netFail
	t.Cleanup(func() { bridgeProbe = old })
}

// runWatchdog runs the watchdog against baseURL for up to d and returns when it recycled the
// tunnel (or 0 if it did not).
func runWatchdog(t *testing.T, baseURL string, d time.Duration) time.Duration {
	t.Helper()
	b := newInternetBridge(slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	recycled := make(chan time.Duration, 1)
	start := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.healthWatchdog(ctx, baseURL, func() { recycled <- time.Since(start) })
	}()
	<-done
	select {
	case at := <-recycled:
		return at
	default:
		return 0
	}
}

// A tunnel URL that does not resolve or connect yet (a new hostname) is kept until the network
// errors have lasted netFailRecycle, instead of being replaced after one round (a new tunnel
// every 20 seconds).
func TestBridgeKeepsTunnelThroughNetworkErrors(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + l.Addr().String()
	l.Close() // connection refused from now on
	fastBridgeProbe(t, 400*time.Millisecond)
	at := runWatchdog(t, dead, 2*time.Second)
	if at == 0 {
		t.Fatal("never recycled a tunnel that stayed unreachable")
	}
	if at < 400*time.Millisecond {
		t.Fatalf("recycled after %v, before the network errors lasted long enough", at)
	}
}

// Cloudflare answering that the tunnel is gone (530) recycles it at once.
func TestBridgeRecyclesDeadTunnel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(530) }))
	defer srv.Close()
	fastBridgeProbe(t, time.Hour)
	if at := runWatchdog(t, srv.URL, 2*time.Second); at == 0 || at > time.Second {
		t.Fatalf("dead tunnel recycled at %v", at)
	}
}

// A healthy tunnel is never recycled.
func TestBridgeKeepsHealthyTunnel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	fastBridgeProbe(t, 10*time.Millisecond)
	if at := runWatchdog(t, srv.URL, 500*time.Millisecond); at != 0 {
		t.Fatalf("healthy tunnel recycled at %v", at)
	}
}
