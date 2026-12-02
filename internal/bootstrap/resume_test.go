package bootstrap

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// A download that stalls halfway is aborted after downloadStallTimeout, keeps what it has, and
// the next attempt continues with a Range request instead of starting over.
func TestDownloadResumableStallThenResume(t *testing.T) {
	old := downloadStallTimeout
	downloadStallTimeout = 2 * time.Second
	defer func() { downloadStallTimeout = old }()

	data := make([]byte, 3<<20)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	var rangeSeen atomic.Value
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		rangeSeen.Store(r.Header.Get("Range"))
		if n == 1 {
			// Send the first half, then go silent.
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data[:len(data)/2])
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		http.ServeContent(w, r, "ffmpeg.tar.xz", time.Time{}, bytes.NewReader(data))
	}))
	defer srv.Close()
	defer close(release)

	path := filepath.Join(t.TempDir(), "ffmpeg.tar.xz")
	start := time.Now()
	err := downloadResumable(context.Background(), srv.URL, path, nil)
	if !errors.Is(err, errDownloadStalled) {
		t.Fatalf("first attempt: want stall error, got %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("stall detected only after %v", d)
	}
	fi, _ := os.Stat(path)
	if fi == nil || fi.Size() != int64(len(data)/2) {
		t.Fatalf("partial file not kept: %+v", fi)
	}

	var lastDone, lastTotal int64
	if err := downloadResumable(context.Background(), srv.URL, path, func(d, tot int64) { lastDone, lastTotal = d, tot }); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if got := rangeSeen.Load(); got != "bytes="+strconv.Itoa(len(data)/2)+"-" {
		t.Fatalf("resume did not ask for the rest: Range %q", got)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, data) {
		t.Fatalf("resumed file differs (%d bytes)", len(got))
	}
	if lastDone != int64(len(data)) || lastTotal != int64(len(data)) {
		t.Fatalf("progress %d/%d", lastDone, lastTotal)
	}
	// Complete already: the server answers 416 and the file is left as is.
	if err := downloadResumable(context.Background(), srv.URL, path, nil); err != nil {
		t.Fatalf("complete file: %v", err)
	}
}

// A server that ignores Range (200 with the whole file) restarts the file from zero.
func TestDownloadResumableServerWithoutRanges(t *testing.T) {
	data := bytes.Repeat([]byte("apn"), 100000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("stale partial"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := downloadResumable(context.Background(), srv.URL, path, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
		t.Fatalf("file not replaced: %d bytes", len(got))
	}
}

func TestContentRangeStart(t *testing.T) {
	for in, want := range map[string]int64{"bytes 100-199/200": 100, "bytes 0-9/10": 0, "": -1, "bytes */200": -1} {
		if got := contentRangeStart(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}
