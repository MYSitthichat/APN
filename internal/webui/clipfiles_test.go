package webui

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClaimClipTransfer(t *testing.T) {
	busy, release := claimClipTransfer("p1", "k1", "job1")
	if busy != "" || release == nil {
		t.Fatalf("first transfer refused: %q", busy)
	}
	if b, r := claimClipTransfer("p1", "k1", "job2"); b != "job1" || r != nil {
		t.Errorf("same files again: got %q, want the running job", b)
	}
	if b, _ := claimClipTransfer("p1", "k2", "job3"); b != "-" {
		t.Errorf("other files while one runs: got %q, want refused", b)
	}
	b, r := claimClipTransfer("p2", "k1", "job4")
	if b != "" {
		t.Errorf("another peer waited: %q", b)
	} else {
		r()
	}
	release()
	if b, r := claimClipTransfer("p1", "k2", "job5"); b != "" {
		t.Errorf("after the first ended: %q", b)
	} else {
		r()
	}
}

// TestClipFilesKnown: files already sent (unchanged) or fetched from the peer are not sent again
// on Ctrl+V, so copy and paste inside the remote machine keeps working.
func TestClipFilesKnown(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	f := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(f, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	defer func() {
		clipFiles.mu.Lock()
		delete(clipFiles.sent, "peer")
		delete(clipFiles.fetched, "peer")
		clipFiles.mu.Unlock()
	}()
	if clipFilesKnown(ctx, "peer", []string{f}) {
		t.Fatal("new files counted as known")
	}
	clipFiles.mu.Lock()
	clipFiles.sent["peer"] = clipSent{key: localClipKey(ctx, []string{f}), local: []string{f}, remote: []string{`C:\stage\a.txt`}, at: time.Now()}
	clipFiles.mu.Unlock()
	if !clipFilesKnown(ctx, "peer", []string{f}) {
		t.Error("files just sent counted as new")
	}
	if !sentToPeer("peer", []string{`C:\stage\a.txt`}) {
		t.Error("the peer's copies of sent files counted as new")
	}
	later := time.Now().Add(time.Hour)
	_ = os.WriteFile(f, []byte("edited"), 0o644)
	_ = os.Chtimes(f, later, later)
	if clipFilesKnown(ctx, "peer", []string{f}) {
		t.Error("an edited file counted as already sent")
	}

	g := filepath.Join(dir, "fetched.bin")
	clipFiles.mu.Lock()
	clipFiles.fetched["peer"] = clipFetched{local: []string{g}, remote: []string{"/home/u/fetched.bin"}, at: time.Now()}
	clipFiles.mu.Unlock()
	if !clipFilesKnown(ctx, "peer", []string{g}) {
		t.Error("copies fetched from the peer counted as new")
	}
}
