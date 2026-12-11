package rendezvous

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Relay.
//
// When two machines cannot reach each other directly, or one of them must not learn the other's
// IP address (hide-IP mode), they meet here:
//
//	host   --(control WebSocket, signed with its device key)-->  /api/relay/host
//	viewer --(WebSocket)-->  /api/relay/connect/{device ID}
//	server --(control message with a one-time token)-->  host
//	host   --(WebSocket)-->  /api/relay/join/{token}
//	server copies bytes between the two WebSockets.
//
// Inside, the two machines run TLS 1.3 with the host's certificate pinned by the viewer (as on
// the other paths), so this server relays ciphertext only. Each side sees only this server's
// address. The host is told a keyed hash of the viewer's address, enough to rate-limit wrong
// passwords per viewer without learning the address.

const (
	RelayAction       = "relay-host"
	relayJoinWait     = 12 * time.Second
	relayPingEvery    = 25 * time.Second
	relayCopyBuf      = 32 << 10
	defaultMaxRelay   = 64
	defaultMaxPerHost = 4

	HeaderDevice      = "X-APN-Device"
	HeaderFingerprint = "X-APN-Fingerprint"
	HeaderTs          = "X-APN-Ts"
	HeaderCert        = "X-APN-Cert"
	HeaderDeviceSig   = "X-APN-Device-Sig"
)

type relayHost struct {
	fp       string
	notify   chan relayOffer
	sessions int
}

type relayOffer struct {
	Session string `json:"session"`
	From    string `json:"from"` // keyed hash of the viewer's address
}

type relayPending struct {
	deviceID string
	hostConn chan net.Conn
}

type relayHub struct {
	mu      sync.Mutex
	hosts   map[string]*relayHost
	pending map[string]*relayPending
	active  int
	max     int
	perHost int
	salt    []byte
	// Sessions open now per viewer source, and per (host, source): one viewer cannot take all
	// of a host's relay slots, or the whole relay.
	bySource map[string]int
	byPair   map[string]int
}

const (
	maxRelayPerSource     = 8
	maxRelayPerSourceHost = 2
)

// relaySourceKey identifies a viewer by its address; an IPv6 client usually controls a whole /64.
func relaySourceKey(ip string) string {
	if p := net.ParseIP(ip); p != nil && p.To4() == nil {
		return p.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return ip
}

func newRelayHub(max, perHost int) *relayHub {
	if max == 0 {
		max = defaultMaxRelay
	}
	if perHost <= 0 {
		perHost = defaultMaxPerHost
	}
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	return &relayHub{
		hosts:    make(map[string]*relayHost),
		pending:  make(map[string]*relayPending),
		max:      max,
		perHost:  perHost,
		salt:     salt,
		bySource: make(map[string]int),
		byPair:   make(map[string]int),
	}
}

func (s *Server) relayRoutes(mux *http.ServeMux) {
	if s.relay == nil || s.relay.max < 0 {
		return
	}
	mux.HandleFunc("GET /api/relay/host", s.handleRelayHost)
	mux.HandleFunc("GET /api/relay/connect/{id}", s.handleRelayConnect)
	mux.HandleFunc("GET /api/relay/join/{token}", s.handleRelayJoin)
}

// relayHostAllowed checks the host's signed headers and that the device ID is bound to (or
// registered with) the certificate that signed.
func (s *Server) relayHostAllowed(r *http.Request) (string, string, int, string) {
	id := normalizeID(r.Header.Get(HeaderDevice))
	fp := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderFingerprint)))
	ts, _ := strconv.ParseInt(r.Header.Get(HeaderTs), 10, 64)
	if len(id) < 6 || len(id) > 16 || fp == "" {
		return "", "", http.StatusBadRequest, "missing device headers"
	}
	now := s.now()
	msg := SignedMessage(RelayAction, id, fp, ts, "", nil)
	if err := VerifySignature(r.Header.Get(HeaderCert), r.Header.Get(HeaderDeviceSig), fp, ts, msg, now); err != nil {
		return "", "", http.StatusUnauthorized, "signature rejected: " + err.Error()
	}
	nowMs := now.UnixMilli()
	sh := s.shardFor(id)
	sh.mu.Lock()
	b, e := sh.bindings[id], sh.entries[id]
	sh.mu.Unlock()
	switch {
	case b != nil && b.Until > nowMs:
		if b.FP != fp {
			return "", "", http.StatusForbidden, "device ID is bound to another key"
		}
	case e != nil && e.ExpiresAt > nowMs:
		if !strings.EqualFold(e.Fingerprint, fp) {
			return "", "", http.StatusForbidden, "device ID is registered with another key"
		}
	default:
		return "", "", http.StatusForbidden, "register the device first"
	}
	return id, fp, 0, ""
}

func (s *Server) handleRelayHost(w http.ResponseWriter, r *http.Request) {
	id, fp, status, msg := s.relayHostAllowed(r)
	if status != 0 {
		writeJSON(w, status, map[string]any{"ok": false, "error": msg})
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	h := &relayHost{fp: fp, notify: make(chan relayOffer, 8)}
	hub := s.relay
	hub.mu.Lock()
	if prev := hub.hosts[id]; prev != nil {
		close(prev.notify) // a newer control connection replaces the old one
	}
	hub.hosts[id] = h
	hub.mu.Unlock()
	defer func() {
		hub.mu.Lock()
		if hub.hosts[id] == h {
			delete(hub.hosts, id)
		}
		hub.mu.Unlock()
		_ = c.CloseNow()
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() { // the host sends nothing; reading notices when it goes away
		defer cancel()
		for {
			if _, _, err := c.Read(ctx); err != nil {
				return
			}
		}
	}()
	ping := time.NewTicker(relayPingEvery)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ping.C:
			pctx, pc := context.WithTimeout(ctx, 10*time.Second)
			err := c.Ping(pctx)
			pc()
			if err != nil {
				return
			}
		case offer, ok := <-h.notify:
			if !ok {
				return
			}
			b, _ := json.Marshal(offer)
			wctx, wc := context.WithTimeout(ctx, 10*time.Second)
			err := c.Write(wctx, websocket.MessageText, b)
			wc()
			if err != nil {
				return
			}
		}
	}
}

func (s *Server) handleRelayConnect(w http.ResponseWriter, r *http.Request) {
	id := normalizeID(r.PathValue("id"))
	hub := s.relay
	token := make([]byte, 16)
	_, _ = rand.Read(token)
	tok := hex.EncodeToString(token)
	p := &relayPending{deviceID: id, hostConn: make(chan net.Conn, 1)}

	src := relaySourceKey(clientIP(r))
	pair := id + "|" + src
	hub.mu.Lock()
	h := hub.hosts[id]
	switch {
	case h == nil:
		hub.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "device is not reachable through the relay"})
		return
	case hub.active >= hub.max || h.sessions >= hub.perHost ||
		hub.bySource[src] >= maxRelayPerSource || hub.byPair[pair] >= maxRelayPerSourceHost:
		hub.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "relay is busy"})
		return
	}
	hub.active++
	h.sessions++
	hub.bySource[src]++
	hub.byPair[pair]++
	hub.pending[tok] = p
	mac := hmac.New(sha256.New, hub.salt)
	mac.Write([]byte(pair))
	offer := relayOffer{Session: tok, From: hex.EncodeToString(mac.Sum(nil)[:8])}
	select {
	case h.notify <- offer:
	default:
	}
	hub.mu.Unlock()
	release := func() {
		hub.mu.Lock()
		delete(hub.pending, tok)
		hub.active--
		h.sessions--
		if hub.bySource[src]--; hub.bySource[src] <= 0 {
			delete(hub.bySource, src)
		}
		if hub.byPair[pair]--; hub.byPair[pair] <= 0 {
			delete(hub.byPair, pair)
		}
		hub.mu.Unlock()
	}

	var hostConn net.Conn
	select {
	case hostConn = <-p.hostConn:
	case <-time.After(relayJoinWait):
	case <-r.Context().Done():
	}
	if hostConn == nil {
		hub.mu.Lock()
		_, unclaimed := hub.pending[tok]
		hub.mu.Unlock()
		if !unclaimed { // the host joined just now: close its side
			go func() {
				select {
				case c := <-p.hostConn:
					_ = c.Close()
				case <-time.After(5 * time.Second):
				}
			}()
		}
		release()
		writeJSON(w, http.StatusGatewayTimeout, map[string]any{"ok": false, "error": "device did not answer through the relay"})
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		_ = hostConn.Close()
		release()
		return
	}
	c.SetReadLimit(-1)
	viewerConn := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
	start := time.Now()
	up, down := pipeConns(viewerConn, hostConn)
	release()
	s.logger.Info("relay session ended", "device_id", id, "seconds", int(time.Since(start).Seconds()), "viewer_to_host", up, "host_to_viewer", down)
}

func (s *Server) handleRelayJoin(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	hub := s.relay
	hub.mu.Lock()
	p := hub.pending[tok]
	if p != nil {
		delete(hub.pending, tok) // one use
	}
	hub.mu.Unlock()
	if p == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "unknown relay session"})
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	c.SetReadLimit(-1)
	conn := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
	done := make(chan struct{})
	p.hostConn <- &notifyCloseConn{Conn: conn, done: done}
	// Keep the handler (and so the hijacked connection) alive until the copy ends.
	select {
	case <-done:
	case <-r.Context().Done():
		_ = conn.Close()
	}
}

type notifyCloseConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *notifyCloseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

// pipeConns copies both ways until either side ends, then closes both.
func pipeConns(a, b net.Conn) (aToB, bToA int64) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		aToB, _ = io.CopyBuffer(b, a, make([]byte, relayCopyBuf))
		_ = b.Close()
		_ = a.Close()
	}()
	go func() {
		defer wg.Done()
		bToA, _ = io.CopyBuffer(a, b, make([]byte, relayCopyBuf))
		_ = a.Close()
		_ = b.Close()
	}()
	wg.Wait()
	return aToB, bToA
}

// RelayHostCount is how many hosts hold a relay control connection (for health checks).
func (s *Server) RelayHostCount() int {
	if s.relay == nil {
		return 0
	}
	s.relay.mu.Lock()
	defer s.relay.mu.Unlock()
	return len(s.relay.hosts)
}
