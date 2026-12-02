package p2p

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relayvpn/internal/config"
	"relayvpn/internal/rendezvous"
)

func newRDVNode(t *testing.T, ctx context.Context, devID, rdvURL string, hc *http.Client) *Node {
	t.Helper()
	dir := t.TempDir()
	n, err := NewNode(&config.PeerConfig{
		DeviceID: devID, PeerID: "p" + devID, Name: "n" + devID, PairSecret: "secret-" + devID + "-1234567890",
		QUICAddr: "127.0.0.1:0", WSAddr: "127.0.0.1:0", RendezvousURL: rdvURL,
		CertFile: filepath.Join(dir, "peer.crt"), KeyFile: filepath.Join(dir, "peer.key"),
		AllowScreen: true, AllowInput: true,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	n.SetRendezvousHTTPClient(hc)
	n.relayClient = hc
	n.mu.Lock()
	n.rendezvousURL = rdvURL
	n.mu.Unlock()
	_ = ctx
	return n
}

// TestRendezvousAnswersAreSigned: the first signed answer pins the server key; afterwards an
// answer signed by another key, or not signed at all, is refused and logged.
func TestRendezvousAnswersAreSigned(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	real := rendezvous.NewServer(rendezvous.Options{RatePerMin: -1, Logger: quiet})
	var handler http.Handler = real.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := newRDVNode(t, ctx, "700100200", ts.URL, ts.Client())

	n.registerWithRendezvous(ctx)
	if st := n.Snapshot().RendezvousStatus; st != "online" {
		t.Fatalf("status = %q, want online", st)
	}
	if n.cfg.RendezvousKey == "" || !sameRDV(n.cfg.RendezvousKeyURL, ts.URL) {
		t.Fatal("the server key was not pinned on first contact")
	}

	// Someone else answers for the same URL with their own key.
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	impostor := rendezvous.NewServer(rendezvous.Options{RatePerMin: -1, Logger: quiet, SigningKey: otherKey})
	handler = impostor.Handler()
	n.registerWithRendezvous(ctx)
	if st := n.Snapshot().RendezvousStatus; st == "online" {
		t.Fatal("an answer signed with another key was accepted")
	}
	ev := n.SecurityEvents(5)
	if len(ev) == 0 || ev[0].Kind != secEventRendezvousKey {
		t.Fatalf("key change not logged: %+v", ev)
	}

	// An answer with the signature stripped.
	handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del(rendezvous.HeaderNonce)
		real.Handler().ServeHTTP(w, r)
	})
	n.registerWithRendezvous(ctx)
	if st := n.Snapshot().RendezvousStatus; st == "online" {
		t.Fatal("an unsigned answer was accepted after the key was pinned")
	}

	// After the owner resets the pin (server reinstalled), the new key is pinned.
	handler = impostor.Handler()
	if err := n.ResetRendezvousKey(); err != nil {
		t.Fatal(err)
	}
	n.registerWithRendezvous(ctx)
	if st := n.Snapshot().RendezvousStatus; st != "online" {
		t.Fatalf("after reset: status = %q", st)
	}
}

// TestRelayConnectsEndToEnd: a viewer reaches a host through the rendezvous relay; the session
// is pinned to the host certificate, the host sees only a relay label instead of an address,
// and a wrong pinned certificate is refused.
func TestRelayConnectsEndToEnd(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	rdv := rendezvous.NewServer(rendezvous.Options{RatePerMin: -1, Logger: quiet})
	ts := httptest.NewServer(rdv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host := newRDVNode(t, ctx, "700300400", ts.URL, ts.Client())
	viewer := newRDVNode(t, ctx, "700500600", ts.URL, ts.Client())
	if err := host.StartAsync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := viewer.StartAsync(ctx); err != nil {
		t.Fatal(err)
	}

	// Before the host registers, the relay refuses it.
	if status, _ := host.runRelayControl(ctx, ts.URL); status != http.StatusForbidden {
		t.Fatalf("unregistered host: status %d, want 403", status)
	}
	host.registerWithRendezvous(ctx)
	go func() { _, _ = host.runRelayControl(ctx, ts.URL) }()
	deadline := time.Now().Add(5 * time.Second)
	for rdv.RelayHostCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if ok, _ := host.RelayStatus(); !ok {
		t.Fatal("host relay control did not come up")
	}

	if _, err := viewer.dialRelayPeer(ctx, ts.URL, "700300400", host.cfg.PairSecret, "sha256:"+strings.Repeat("cd", 32), false); err == nil {
		t.Fatal("a wrong pinned certificate must be refused through the relay")
	}

	info, err := viewer.dialRelayPeer(ctx, ts.URL, "700300400", host.cfg.PairSecret, host.identity.Fingerprint, false)
	if err != nil {
		t.Fatalf("relay connect: %v", err)
	}
	if info.Transport != transportRelay {
		t.Fatalf("transport = %q", info.Transport)
	}
	var in *SecurityEvent
	for i := 0; i < 50 && in == nil; i++ {
		for _, e := range host.SecurityEvents(10) {
			if e.Kind == secEventIncoming {
				e := e
				in = &e
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if in == nil || !strings.HasPrefix(in.RemoteAddr, relayRemotePrefix) || strings.Contains(in.RemoteAddr, "127.0.0.1") {
		t.Fatalf("host should see a relay label, not the viewer's address: %+v", in)
	}
}

// TestConnectByIDFallsBackToRelay: a host that hides its IP publishes no addresses, so a
// viewer that looks it up by ID ends up on the relay, end-to-end encrypted.
func TestConnectByIDFallsBackToRelay(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	rdv := rendezvous.NewServer(rendezvous.Options{RatePerMin: -1, Logger: quiet})
	ts := httptest.NewServer(rdv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host := newRDVNode(t, ctx, "700700800", ts.URL, ts.Client())
	viewer := newRDVNode(t, ctx, "700900100", ts.URL, ts.Client())
	host.cfg.HideIP = true
	viewer.cfg.HideIP = true
	if err := host.StartAsync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := viewer.StartAsync(ctx); err != nil {
		t.Fatal(err)
	}
	host.registerWithRendezvous(ctx)
	go func() { _, _ = host.runRelayControl(ctx, ts.URL) }()
	deadline := time.Now().Add(5 * time.Second)
	for rdv.RelayHostCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	info, err := viewer.ConnectByID(ctx, "700700800", host.cfg.PairSecret)
	if err != nil {
		t.Fatalf("connect by ID in hide-IP mode: %v", err)
	}
	if info.Transport != transportRelay {
		t.Fatalf("transport = %q, want the relay", info.Transport)
	}
}

// TestHideIPPublishesNothing: in hide-IP mode no addresses are handed out and the viewer does
// not race direct UDP to internet addresses.
func TestHideIPPublishesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := newStealthNode(t, ctx, "hider")
	if len(n.candidateUDPAddrs()) == 0 {
		t.Fatal("expected addresses before hiding")
	}
	n.SetHideIP(true)
	if a := n.candidateUDPAddrs(); len(a) != 0 {
		t.Fatalf("hide-IP mode still publishes %v", a)
	}
	if got := localishOnly([]string{"203.0.113.5:443", "192.168.1.9:443", "[2001:db8::1]:443", "100.70.1.2:4433"}); len(got) != 2 {
		t.Fatalf("localishOnly = %v", got)
	}
	if _, err := n.ConnectDirect(ctx, "203.0.113.5", "x", ""); err == nil || !strings.Contains(err.Error(), "ซ่อน IP") {
		t.Fatalf("direct connect to a public IP in hide mode: %v", err)
	}
}

// TestRendezvousOutageIsNoAlarm: after the key is pinned, an unsigned gateway error page (a
// Cloudflare 502 while the server is unreachable) is refused like any unsigned answer but is not
// logged as possible interception; an unsigned 200 still is, with its HTTP status.
func TestRendezvousOutageIsNoAlarm(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	real := rendezvous.NewServer(rendezvous.Options{RatePerMin: -1, Logger: quiet})
	var handler http.Handler = real.Handler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	defer ts.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := newRDVNode(t, ctx, "700100201", ts.URL, ts.Client())
	n.registerWithRendezvous(ctx)
	if n.cfg.RendezvousKey == "" {
		t.Fatal("key not pinned")
	}
	before := len(n.SecurityEvents(50))

	handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "<html>502 Bad gateway</html>")
	})
	n.registerWithRendezvous(ctx)
	if st := n.Snapshot().RendezvousStatus; st == "online" {
		t.Fatal("a 502 page was taken as a registration")
	}
	if got := len(n.SecurityEvents(50)); got != before {
		t.Fatalf("an outage was logged as a security event: %+v", n.SecurityEvents(1))
	}

	handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del(rendezvous.HeaderNonce)
		real.Handler().ServeHTTP(w, r)
	})
	n.registerWithRendezvous(ctx)
	ev := n.SecurityEvents(1)
	if len(ev) == 0 || ev[0].Kind != secEventRendezvousSign || !strings.Contains(ev[0].Detail, "HTTP 200") {
		t.Fatalf("unsigned 200 not logged with its status: %+v", ev)
	}
}
