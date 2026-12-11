package p2p

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"

	"relayvpn/internal/protocol"
	"relayvpn/internal/rendezvous"
)

// Relay through the rendezvous server (rendezvous/relay.go).
//
// Every host keeps one small control WebSocket open to the rendezvous server. A viewer that
// cannot connect directly (or in hide-IP mode, must not) asks the server for the host; the
// server tells the host over the control connection, the host opens a second WebSocket, and the
// server copies bytes between the two. Inside runs TLS 1.3 with the host's certificate pinned,
// so the server sees ciphertext only, and each machine sees only the server's address.

const (
	transportRelay = "Relay (ตัวกลาง APN) + TLS 1.3 E2E"

	relayControlRetryMin = 5 * time.Second
	relayControlRetryMax = 2 * time.Minute
	relayNotSupported    = 15 * time.Minute // the server has no relay (an older rdv-server)
	relayRemotePrefix    = "relay:"
)

var errRelayUnavailable = errors.New("เครื่องปลายทางยังไม่ได้เชื่อมต่อกับตัวกลาง (relay) ของ Rendezvous Server")

type relayHostState struct {
	mu        sync.Mutex
	connected bool
	status    string
}

func (s *relayHostState) set(connected bool, status string) {
	s.mu.Lock()
	s.connected, s.status = connected, status
	s.mu.Unlock()
}

// RelayStatus reports whether this machine can be reached through the relay, for the UI.
func (n *Node) RelayStatus() (bool, string) {
	n.relay.mu.Lock()
	defer n.relay.mu.Unlock()
	return n.relay.connected, n.relay.status
}

func relayWSBase(rdvURL string) string {
	u := strings.TrimRight(rdvURL, "/")
	switch {
	case strings.HasPrefix(u, "https://"):
		return "wss://" + strings.TrimPrefix(u, "https://")
	case strings.HasPrefix(u, "http://"):
		return "ws://" + strings.TrimPrefix(u, "http://")
	}
	return u
}

// relayHTTPClient is the client for relay WebSockets: private lookups and ECH like the other
// rendezvous traffic. Tests can replace it.
func (n *Node) relayHTTPClient() *http.Client {
	n.mu.RLock()
	hc := n.relayClient
	n.mu.RUnlock()
	if hc != nil {
		return hc
	}
	return &http.Client{Transport: newSecureTransport()}
}

// relaySignedHeaders proves to the server that this machine holds the key behind its
// fingerprint (the server checks it against the device ID's binding).
func (n *Node) relaySignedHeaders() (http.Header, error) {
	key, ok := n.identity.Cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || len(n.identity.Cert.Certificate) == 0 {
		return nil, errors.New("no device key")
	}
	devID := NormalizeDeviceID(n.cfg.DeviceID)
	ts := time.Now().UnixMilli()
	msg := rendezvous.SignedMessage(rendezvous.RelayAction, devID, n.identity.Fingerprint, ts, "", nil)
	sig, err := rendezvous.SignMessage(key, msg, rand.Reader)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set(rendezvous.HeaderDevice, devID)
	h.Set(rendezvous.HeaderFingerprint, n.identity.Fingerprint)
	h.Set(rendezvous.HeaderTs, strconv.FormatInt(ts, 10))
	h.Set(rendezvous.HeaderCert, base64.StdEncoding.EncodeToString(n.identity.Cert.Certificate[0]))
	h.Set(rendezvous.HeaderDeviceSig, sig)
	return h, nil
}

// relayHostLoop keeps the control connection to the relay open while a rendezvous URL is set.
func (n *Node) relayHostLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(3 * time.Second): // after the first register, which the server checks
	}
	wait := relayControlRetryMin
	for ctx.Err() == nil {
		rdvURL := n.rendezvousURLNow()
		if rdvURL == "" {
			n.relay.set(false, "")
			if !sleepCtx(ctx, 30*time.Second) {
				return
			}
			continue
		}
		start := time.Now()
		status, err := n.runRelayControl(ctx, rdvURL)
		if ctx.Err() != nil {
			return
		}
		switch {
		case status == http.StatusNotFound:
			n.relay.set(false, "Rendezvous Server นี้ยังไม่มีตัวกลาง (เวอร์ชันเก่า)")
			wait = relayNotSupported
		case err != nil:
			n.relay.set(false, "เชื่อมต่อตัวกลางไม่ได้: "+err.Error())
			if time.Since(start) > time.Minute {
				wait = relayControlRetryMin
			}
		}
		if !sleepCtx(ctx, wait) {
			return
		}
		if status != http.StatusNotFound {
			wait = min(wait*2, relayControlRetryMax)
		} else {
			wait = relayControlRetryMin
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// runRelayControl holds one control connection until it ends. It returns the HTTP status of a
// refused upgrade, if any.
func (n *Node) runRelayControl(ctx context.Context, rdvURL string) (int, error) {
	hdr, err := n.relaySignedHeaders()
	if err != nil {
		return 0, err
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	c, resp, err := websocket.Dial(dctx, relayWSBase(rdvURL)+"/api/relay/host", &websocket.DialOptions{
		HTTPClient:      n.relayHTTPClient(),
		HTTPHeader:      hdr,
		CompressionMode: websocket.CompressionDisabled,
	})
	cancel()
	if err != nil {
		if resp != nil {
			return resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return 0, err
	}
	defer c.CloseNow()
	n.relay.set(true, "พร้อมรับการเชื่อมต่อผ่านตัวกลาง")
	n.logger.Info("relay control connection open", "rdv", rdvURL)
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			n.relay.set(false, "ตัวกลางหลุด กำลังต่อใหม่")
			return 0, err
		}
		var offer struct {
			Session string `json:"session"`
			From    string `json:"from"`
		}
		if json.Unmarshal(data, &offer) != nil || offer.Session == "" || len(offer.Session) > 64 {
			continue
		}
		go n.joinRelay(ctx, rdvURL, offer.Session, offer.From)
	}
}

// joinRelay answers a viewer that asked for this machine through the relay.
func (n *Node) joinRelay(ctx context.Context, rdvURL, session, from string) {
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	c, _, err := websocket.Dial(dctx, relayWSBase(rdvURL)+"/api/relay/join/"+session, &websocket.DialOptions{
		HTTPClient:      n.relayHTTPClient(),
		CompressionMode: websocket.CompressionDisabled,
	})
	cancel()
	if err != nil {
		n.logger.Warn("relay join failed", "err", err)
		return
	}
	c.SetReadLimit(-1)
	sessCtx := n.rootCtx
	if sessCtx == nil {
		sessCtx = context.Background()
	}
	netConn := websocket.NetConn(sessCtx, c, websocket.MessageBinary)
	tc, err := n.identity.serverTLSOverStream(sessCtx, netConn)
	if err != nil {
		_ = netConn.Close()
		return
	}
	ym, err := yamux.Server(tc, protocol.NewYamuxConfig())
	if err != nil {
		_ = tc.Close()
		return
	}
	remote := relayRemotePrefix + from
	if from == "" {
		remote = relayRemotePrefix + "unknown"
	}
	n.handleIncomingSession(WrapYamux(ym, remote, transportRelay, connPeerFingerprint(tc)))
}

// dialRelayPeer reaches devID through the relay. expectedFP must be known: the relay must not
// be able to stand in for the host.
func (n *Node) dialRelayPeer(ctx context.Context, rdvURL, devID, pairSecret, expectedFP string, tryQUICUpgrade bool) (PeerInfo, error) {
	if expectedFP == "" {
		return PeerInfo{}, errors.New("relay: ไม่รู้ลายนิ้วมือของเครื่องปลายทาง")
	}
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	c, resp, err := websocket.Dial(dctx, relayWSBase(rdvURL)+"/api/relay/connect/"+devID, &websocket.DialOptions{
		HTTPClient:      n.relayHTTPClient(),
		CompressionMode: websocket.CompressionDisabled,
	})
	cancel()
	if err != nil {
		if resp != nil {
			switch resp.StatusCode {
			case http.StatusNotFound:
				return PeerInfo{}, errRelayUnavailable
			case http.StatusServiceUnavailable:
				return PeerInfo{}, errors.New("ตัวกลาง (relay) ไม่ว่าง กรุณาลองใหม่")
			case http.StatusGatewayTimeout:
				return PeerInfo{}, errors.New("เครื่องปลายทางไม่ตอบผ่านตัวกลาง (relay)")
			}
			return PeerInfo{}, fmt.Errorf("relay HTTP %d", resp.StatusCode)
		}
		return PeerInfo{}, fmt.Errorf("relay: %w", err)
	}
	c.SetReadLimit(-1)
	sessCtx := n.rootCtx
	if sessCtx == nil {
		sessCtx = context.Background()
	}
	var netConn net.Conn = websocket.NetConn(sessCtx, c, websocket.MessageBinary)
	tc, err := n.identity.clientTLSOverStream(ctx, netConn, expectedFP)
	if err != nil {
		_ = netConn.Close()
		return PeerInfo{}, fmt.Errorf("end-to-end TLS through the relay: %w", err)
	}
	ym, err := yamux.Client(tc, protocol.NewYamuxConfig())
	if err != nil {
		_ = tc.Close()
		return PeerInfo{}, err
	}
	return n.completeOutboundHandshake(ctx, WrapYamux(ym, "relay", transportRelay, connPeerFingerprint(tc)), pairSecret, tryQUICUpgrade)
}
