package p2p

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"relayvpn/internal/config"
	"relayvpn/internal/rendezvous"
)

// Signed rendezvous answers.
//
// The directory tells a viewer which certificate a 9-digit ID has. Anyone who can impersonate
// the directory (a firewall that inspects HTTPS with its own root certificate, for instance)
// could hand out their own certificate for a device the viewer has never connected to, and
// collect the password. The self-hosted server therefore signs every answer with an Ed25519
// key: over the request (method, path, body), a fresh nonce from the client, the status and the
// answer body. The client checks it against
//
//   - the key built into this release for the default server (config.DefaultRendezvousKey), or
//   - the key the server showed on first contact, pinned in the config (trust on first use).
//
// Once a key is known, an answer without a valid signature is refused. A server that has never
// signed (an older one, or the Cloudflare Worker) keeps working until it starts signing.

const (
	rdvMaxSignedBody = 4 << 20
)

type rdvSignState struct {
	n *Node

	mu     sync.Mutex
	status string // shown in the UI
}

func newRDVSignState(n *Node) *rdvSignState { return &rdvSignState{n: n} }

// key returns the key to check answers from rdvURL against, and whether it is built in.
func (st *rdvSignState) key(rdvURL string) (ed25519.PublicKey, bool) {
	if config.DefaultRendezvousKey != "" && sameRDV(rdvURL, config.DefaultRendezvousURL) {
		if k := decodeEd25519(config.DefaultRendezvousKey); k != nil {
			return k, true
		}
	}
	st.n.mu.RLock()
	defer st.n.mu.RUnlock()
	if st.n.cfg.RendezvousKey != "" && sameRDV(rdvURL, st.n.cfg.RendezvousKeyURL) {
		return decodeEd25519(st.n.cfg.RendezvousKey), false
	}
	return nil, false
}

func (st *rdvSignState) pin(rdvURL string, k ed25519.PublicKey) {
	n := st.n
	n.mu.Lock()
	n.cfg.RendezvousKey = base64.StdEncoding.EncodeToString(k)
	n.cfg.RendezvousKeyURL = strings.TrimRight(rdvURL, "/")
	n.persistConfigLocked()
	n.mu.Unlock()
	n.logger.Info("pinned the rendezvous server's signing key", "url", rdvURL)
}

func (st *rdvSignState) setStatus(s string) {
	st.mu.Lock()
	st.status = s
	st.mu.Unlock()
}

// Status describes how rendezvous answers are checked, for the UI.
func (st *rdvSignState) Status() string {
	if st == nil {
		return ""
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.status
}

func decodeEd25519(s string) ed25519.PublicKey {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(b)
}

func sameRDV(a, b string) bool {
	a, b = strings.TrimRight(strings.TrimSpace(a), "/"), strings.TrimRight(strings.TrimSpace(b), "/")
	return a != "" && strings.EqualFold(a, b)
}

var errRDVUnsigned = errors.New("คำตอบจาก Rendezvous Server ไม่มีลายเซ็นที่ถูกต้อง: อาจมีคนดักกลางทางหรือปลอมเป็นเซิร์ฟเวอร์ จึงไม่ใช้คำตอบนี้")

// rdvVerifyTransport adds a nonce to every request to the rendezvous server and checks the
// signature on the answer. Requests to other hosts (release downloads) pass through.
type rdvVerifyTransport struct {
	base http.RoundTripper
	st   *rdvSignState
}

func (t *rdvVerifyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.st == nil {
		return t.base.RoundTrip(req)
	}
	n := t.st.n
	n.mu.RLock()
	rdvURL := n.rendezvousURL
	n.mu.RUnlock()
	ru, err := url.Parse(rdvURL)
	if rdvURL == "" || err != nil || !strings.EqualFold(ru.Host, req.URL.Host) {
		return t.base.RoundTrip(req)
	}

	var reqBody []byte
	if req.Body != nil && req.Body != http.NoBody {
		reqBody, err = io.ReadAll(io.LimitReader(req.Body, rdvMaxSignedBody))
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	nb := make([]byte, 18)
	_, _ = rand.Read(nb)
	nonce := base64.RawURLEncoding.EncodeToString(nb)

	r2 := req.Clone(req.Context())
	r2.Body = io.NopCloser(bytes.NewReader(reqBody))
	r2.ContentLength = int64(len(reqBody))
	r2.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(reqBody)), nil }
	r2.Header.Set(rendezvous.HeaderNonce, nonce)

	resp, err := t.base.RoundTrip(r2)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, rdvMaxSignedBody))
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}

	// The path the server saw: the client's path without the base path of the rendezvous URL.
	path := req.URL.Path
	if bp := strings.TrimRight(ru.Path, "/"); bp != "" {
		path = strings.TrimPrefix(path, bp)
	}
	msg := rendezvous.RespSignedMessage(req.Method, path, sha256Hex(reqBody), nonce, resp.StatusCode, sha256Hex(body))

	pinned, builtIn := t.st.key(rdvURL)
	shown := decodeEd25519(resp.Header.Get(rendezvous.HeaderKey))
	sig, _ := base64.StdEncoding.DecodeString(resp.Header.Get(rendezvous.HeaderSig))

	switch {
	case pinned != nil && len(sig) == 0 && resp.StatusCode >= 500:
		// A gateway or server error page (e.g. Cloudflare 502/520 while the origin is briefly
		// unreachable) carries no signature. It is not used either way, so it is an outage, not
		// a sign of interception: no security alarm.
		return nil, fmt.Errorf("Rendezvous Server ไม่พร้อมชั่วคราว (HTTP %d)", resp.StatusCode)
	case pinned != nil:
		if len(sig) == 0 || !ed25519.Verify(pinned, msg, sig) {
			kind := secEventRendezvousSign
			detail := fmt.Sprintf("unsigned or badly signed answer (HTTP %d, %s) for %s %s", resp.StatusCode, resp.Header.Get("Content-Type"), req.Method, path)
			if shown != nil && !shown.Equal(pinned) {
				kind, detail = secEventRendezvousKey, "the server showed a different signing key for "+req.Method+" "+path
			}
			n.recordSecurityEvent(SecurityEvent{Kind: kind, Detail: detail})
			t.st.setStatus("⚠ คำตอบล่าสุดไม่มีลายเซ็นที่ถูกต้อง (ไม่ได้ใช้)")
			return nil, errRDVUnsigned
		}
		if builtIn {
			t.st.setStatus("ตรวจลายเซ็นทุกคำตอบด้วยกุญแจที่ฝังมากับโปรแกรม")
		} else {
			t.st.setStatus("ตรวจลายเซ็นทุกคำตอบด้วยกุญแจที่บันทึกไว้ตั้งแต่ครั้งแรก")
		}
	case shown != nil && len(sig) > 0:
		if !ed25519.Verify(shown, msg, sig) {
			n.recordSecurityEvent(SecurityEvent{Kind: secEventRendezvousSign, Detail: "bad signature on first contact for " + req.Method + " " + path})
			return nil, errRDVUnsigned
		}
		t.st.pin(rdvURL, shown)
		t.st.setStatus("ตรวจลายเซ็นทุกคำตอบด้วยกุญแจที่บันทึกไว้ตั้งแต่ครั้งแรก")
	default:
		t.st.setStatus("เซิร์ฟเวอร์ยังไม่เซ็นคำตอบ (เวอร์ชันเก่า)")
	}

	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Del("Content-Length")
	return resp, nil
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ResetRendezvousKey forgets the pinned signing key of the rendezvous server (after the server
// was reinstalled and got a new key). The next answer pins the new key.
func (n *Node) ResetRendezvousKey() error {
	if config.DefaultRendezvousKey != "" && sameRDV(n.rendezvousURLNow(), config.DefaultRendezvousURL) {
		return fmt.Errorf("กุญแจของเซิร์ฟเวอร์นี้ฝังมากับโปรแกรม เปลี่ยนได้ด้วยการอัปเดตโปรแกรมเท่านั้น")
	}
	n.mu.Lock()
	n.cfg.RendezvousKey = ""
	n.cfg.RendezvousKeyURL = ""
	n.persistConfigLocked()
	n.mu.Unlock()
	n.rdvSig.setStatus("")
	return nil
}

func (n *Node) rendezvousURLNow() string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.rendezvousURL
}
