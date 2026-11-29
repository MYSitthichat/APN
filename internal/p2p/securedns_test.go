package p2p

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestDoHLookupReadsAddressesAndECH: lookups go over DNS-over-HTTPS (wire format) and pick up
// the ECH key from the HTTPS record.
func TestDoHLookupReadsAddressesAndECH(t *testing.T) {
	ech := []byte{0x00, 0x45, 0xfe, 0x0d, 0x01, 0x02, 0x03}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad type", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var q dnsmessage.Message
		if err := q.Unpack(body); err != nil || len(q.Questions) != 1 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		qq := q.Questions[0]
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: q.Header.ID, Response: true, RCode: dnsmessage.RCodeSuccess})
		_ = b.StartQuestions()
		_ = b.Question(qq)
		_ = b.StartAnswers()
		h := dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: 300}
		switch qq.Type {
		case dnsmessage.TypeA:
			_ = b.AResource(h, dnsmessage.AResource{A: [4]byte{104, 16, 1, 2}})
		case dnsmessage.TypeAAAA:
		case dnsmessage.TypeHTTPS:
			var rr dnsmessage.HTTPSResource
			rr.Priority = 1
			rr.Target = dnsmessage.MustNewName(".")
			rr.SetParam(dnsmessage.SVCParamECH, ech)
			_ = b.HTTPSResource(h, rr)
		}
		out, _ := b.Finish()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer srv.Close()

	r := newSecureResolver()
	r.client = srv.Client()
	r.servers = []string{srv.URL + "/dns-query"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := r.lookup(ctx, "rdv.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.ips) != 1 || a.ips[0] != "104.16.1.2" {
		t.Fatalf("ips = %v", a.ips)
	}
	if string(a.ech) != string(ech) {
		t.Fatalf("ech = %x, want %x", a.ech, ech)
	}
	// Cached: a second lookup does not need the server.
	srv.Close()
	if b, err := r.lookup(ctx, "RDV.example.com."); err != nil || len(b.ips) != 1 {
		t.Fatalf("cached lookup: %v %v", b.ips, err)
	}
}
