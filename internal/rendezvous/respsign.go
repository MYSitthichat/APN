package rendezvous

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Signed answers.
//
// Clients send a random nonce in HeaderNonce; the server then signs its answer with an Ed25519
// key over the request it processed and the answer it gives (RespSignedMessage), and returns
// the signature in HeaderSig and its public key in HeaderKey. Clients pin the key (built into a
// release, or on first contact), so a party that can impersonate the server's HTTPS (a firewall
// with its own root certificate) still cannot change what the directory says, such as which
// certificate a device ID has. WebSocket upgrades (the relay) are not signed; what runs inside
// them is end-to-end encrypted and pinned to the device certificate.

const (
	HeaderNonce = "X-APN-Nonce"
	HeaderSig   = "X-APN-Sig"
	HeaderKey   = "X-APN-Key"

	RespSigPrefix = "APN-RDV-RESP-v1"

	maxSignedRequest = 1 << 20
)

// RespSignedMessage is the exact byte string an answer signature covers.
func RespSignedMessage(method, path, reqBodySHA256Hex, nonce string, status int, respBodySHA256Hex string) []byte {
	return []byte(strings.Join([]string{
		RespSigPrefix,
		strings.ToUpper(method),
		path,
		reqBodySHA256Hex,
		nonce,
		strconv.Itoa(status),
		respBodySHA256Hex,
	}, "\n"))
}

// LoadOrCreateSigningKey reads the base64 Ed25519 seed in path, creating it (0600) when missing.
func LoadOrCreateSigningKey(path string) (ed25519.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("signing key file is not a base64 Ed25519 seed: " + path)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// PublicKeyString is the base64 public key clients pin (and builds embed).
func PublicKeyString(k ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
}

type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) WriteHeader(code int) {
	if b.status == 0 {
		b.status = code
	}
}
func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

func hexSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// signAnswers wraps next so that requests carrying a nonce get a signed answer.
func signAnswers(key ed25519.PrivateKey, next http.Handler) http.Handler {
	pub := PublicKeyString(key)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := r.Header.Get(HeaderNonce)
		if key == nil || nonce == "" || len(nonce) > 128 || r.Header.Get("Upgrade") != "" || strings.HasPrefix(r.URL.Path, "/api/relay/") {
			next.ServeHTTP(w, r)
			return
		}
		var reqBody []byte
		if r.Body != nil {
			var err error
			reqBody, err = io.ReadAll(io.LimitReader(r.Body, maxSignedRequest))
			_ = r.Body.Close()
			if err != nil {
				http.Error(w, "read error", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(reqBody))
		}
		buf := &bufferedResponse{header: make(http.Header)}
		next.ServeHTTP(buf, r)
		if buf.status == 0 {
			buf.status = http.StatusOK
		}
		body := buf.body.Bytes()
		msg := RespSignedMessage(r.Method, r.URL.Path, hexSHA256(reqBody), nonce, buf.status, hexSHA256(body))
		for k, v := range buf.header {
			w.Header()[k] = v
		}
		w.Header().Set(HeaderSig, base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg)))
		w.Header().Set(HeaderKey, pub)
		w.Header().Set("Cache-Control", "no-store") // a cached copy would carry another nonce's signature
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(buf.status)
		_, _ = w.Write(body)
	})
}
