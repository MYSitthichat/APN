package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Private name lookups and hidden server names.
//
// A firewall that cannot read APN's traffic can still see which servers it talks to: the DNS
// question ("rdv.example.com", "xyz.trycloudflare.com") and the server name sent in clear in the
// TLS handshake (SNI). Both are the usual way remote-access tools are spotted and blocked.
//
//   - Names are looked up over DNS-over-HTTPS first (Cloudflare 1.1.1.1, then Google 8.8.8.8,
//     reached by IP address, so the lookup itself names nothing). The system resolver is used
//     only when both are unreachable.
//   - When the name publishes an ECH key (the "ech" field of its HTTPS DNS record, which
//     Cloudflare serves for the sites it fronts), the TLS handshake uses Encrypted Client Hello:
//     the real server name is encrypted and the network sees only the provider's shared name.

const (
	dohTimeout     = 3500 * time.Millisecond
	dohCacheMin    = 60 * time.Second
	dohCacheMax    = 10 * time.Minute
	dohMaxResponse = 64 << 10
)

var dohServers = []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"}

type dohAnswer struct {
	ips     []string
	ech     []byte
	expires time.Time
}

type secureResolver struct {
	mu     sync.Mutex
	cache  map[string]dohAnswer
	client *http.Client
	// servers can be replaced in tests.
	servers []string
}

var defaultSecureResolver = newSecureResolver()

func newSecureResolver() *secureResolver {
	return &secureResolver{
		cache:   make(map[string]dohAnswer),
		servers: dohServers,
		client: &http.Client{
			Timeout: dohTimeout,
			Transport: &http.Transport{
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				ForceAttemptHTTP2:   true,
				MaxIdleConnsPerHost: 2,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

// lookup returns the addresses (IPv4 first) and ECH key of host over DNS-over-HTTPS.
func (r *secureResolver) lookup(ctx context.Context, host string) (dohAnswer, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	r.mu.Lock()
	if a, ok := r.cache[host]; ok && time.Now().Before(a.expires) {
		r.mu.Unlock()
		return a, nil
	}
	r.mu.Unlock()

	var lastErr error
	for _, srv := range r.servers {
		a, err := r.query(ctx, srv, host)
		if err != nil {
			lastErr = err
			continue
		}
		if len(a.ips) == 0 {
			lastErr = fmt.Errorf("no addresses for %s", host)
			continue
		}
		r.mu.Lock()
		r.cache[host] = a
		r.mu.Unlock()
		return a, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no DNS-over-HTTPS server")
	}
	return dohAnswer{}, lastErr
}

func (r *secureResolver) query(ctx context.Context, server, host string) (dohAnswer, error) {
	qctx, cancel := context.WithTimeout(ctx, dohTimeout)
	defer cancel()
	type res struct {
		msg *dnsmessage.Message
		err error
	}
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS}
	ch := make(chan res, len(types))
	for _, t := range types {
		go func(t dnsmessage.Type) {
			m, err := r.exchange(qctx, server, host, t)
			ch <- res{m, err}
		}(t)
	}
	var out dohAnswer
	var v4, v6 []string
	ttl := uint32(dohCacheMax / time.Second)
	var firstErr error
	for range types {
		rr := <-ch
		if rr.err != nil {
			if firstErr == nil {
				firstErr = rr.err
			}
			continue
		}
		for _, ans := range rr.msg.Answers {
			if ans.Header.TTL < ttl {
				ttl = ans.Header.TTL
			}
			switch b := ans.Body.(type) {
			case *dnsmessage.AResource:
				v4 = append(v4, net.IP(b.A[:]).String())
			case *dnsmessage.AAAAResource:
				v6 = append(v6, net.IP(b.AAAA[:]).String())
			case *dnsmessage.HTTPSResource:
				if ech, ok := b.GetParam(dnsmessage.SVCParamECH); ok && len(ech) > 0 && out.ech == nil {
					out.ech = append([]byte(nil), ech...)
				}
			}
		}
	}
	out.ips = append(v4, v6...)
	if len(out.ips) == 0 && firstErr != nil {
		return dohAnswer{}, firstErr
	}
	life := time.Duration(ttl) * time.Second
	life = max(dohCacheMin, min(life, dohCacheMax))
	out.expires = time.Now().Add(life)
	return out, nil
}

func (r *secureResolver) exchange(ctx context.Context, server, host string, t dnsmessage.Type) (*dnsmessage.Message, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, err
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(idb[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: t, Class: dnsmessage.ClassINET}},
	}
	packed, err := q.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dohMaxResponse))
	if err != nil {
		return nil, err
	}
	var m dnsmessage.Message
	if err := m.Unpack(body); err != nil {
		return nil, err
	}
	if m.Header.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DoH rcode %v", m.Header.RCode)
	}
	return &m, nil
}

// secureDialContext dials addr, looking the host name up over DNS-over-HTTPS first and over
// the system resolver (with the older public-DNS fallbacks) only if that fails.
func secureDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, _, err := secureDial(ctx, network, addr)
	return conn, err
}

func secureDial(ctx context.Context, network, addr string) (net.Conn, []byte, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil || host == "localhost" {
		d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
		c, err := d.DialContext(ctx, network, addr)
		return c, nil, err
	}
	if a, derr := defaultSecureResolver.lookup(ctx, host); derr == nil {
		d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
		var lastErr error
		for _, ip := range a.ips {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
			if err == nil {
				return c, a.ech, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return nil, nil, lastErr
			}
		}
	}
	c, err := resilientDialContext(ctx, network, addr)
	return c, nil, err
}

// secureDialTLS opens a TLS 1.3 connection to addr, with Encrypted Client Hello when the name
// publishes an ECH key.
func secureDialTLS(ctx context.Context, network, addr string, base *tls.Config) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	raw, ech, err := secureDial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg := base.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	cfg.MinVersion = tls.VersionTLS13
	if len(ech) > 0 {
		cfg.EncryptedClientHelloConfigList = ech
	}
	tc := tls.Client(raw, cfg)
	err = tc.HandshakeContext(ctx)
	if err == nil {
		return tc, nil
	}
	_ = raw.Close()
	if len(ech) == 0 || ctx.Err() != nil {
		return nil, err
	}
	// The server rotated its ECH key (it sends the current one) or the DNS copy was bad.
	var rej *tls.ECHRejectionError
	retry := base.Clone()
	if retry.ServerName == "" {
		retry.ServerName = host
	}
	retry.MinVersion = tls.VersionTLS13
	if errors.As(err, &rej) && len(rej.RetryConfigList) > 0 {
		retry.EncryptedClientHelloConfigList = rej.RetryConfigList
	} else if !strings.Contains(strings.ToLower(err.Error()), "ech") {
		return nil, err
	}
	raw2, _, err2 := secureDial(ctx, network, addr)
	if err2 != nil {
		return nil, err2
	}
	tc2 := tls.Client(raw2, retry)
	if err := tc2.HandshakeContext(ctx); err != nil {
		_ = raw2.Close()
		return nil, err
	}
	return tc2, nil
}

// newSecureTransport is an HTTP/1.1 transport that looks names up privately and hides the
// server name with ECH where it can. Used for the rendezvous server and the 443 WebSockets.
func newSecureTransport() *http.Transport {
	base := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
	return &http.Transport{
		DialContext: secureDialContext,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return secureDialTLS(ctx, network, addr, base)
		},
		ForceAttemptHTTP2:   false,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 12 * time.Second,
	}
}
