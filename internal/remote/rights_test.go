package remote

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relayvpn/internal/actas"
	"relayvpn/internal/protocol"
)

// fileRequest sends one request to ServeFileStream and returns its first answer.
func fileRequest(t *testing.T, req FileRequest) FileResponse {
	t.Helper()
	c, s := net.Pipe()
	defer c.Close()
	go func() { _ = ServeFileStream(s, nil, nil) }()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if err := protocol.WriteMessage(c, req); err != nil {
		t.Fatalf("%s: write request: %v", req.Action, err)
	}
	var resp FileResponse
	if err := protocol.ReadMessage(c, &resp); err != nil {
		t.Fatalf("%s: read answer: %v", req.Action, err)
	}
	return resp
}

// uploadFile sends data as name into dir; ok reports whether the host kept it.
func uploadFile(t *testing.T, dir, name string, data []byte) (FileResponse, bool) {
	t.Helper()
	c, s := net.Pipe()
	defer c.Close()
	go func() { _ = ServeFileStream(s, nil, nil) }()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if err := protocol.WriteMessage(c, FileRequest{Action: "upload", Path: dir, Name: name, Size: int64(len(data))}); err != nil {
		t.Fatalf("upload: write request: %v", err)
	}
	var ready FileResponse
	if err := protocol.ReadMessage(c, &ready); err != nil {
		t.Fatalf("upload: read answer: %v", err)
	}
	if !ready.OK {
		return ready, false
	}
	if _, err := c.Write(data); err != nil {
		t.Fatalf("upload: write data: %v", err)
	}
	var done FileResponse
	if err := protocol.ReadMessage(c, &done); err != nil {
		t.Fatalf("upload: read result: %v", err)
	}
	return done, done.OK
}

// TestSignInScreenClosesFilesAndTerminal: while nobody is signed in, a connected device gets
// neither files nor a shell (full rights there would let a standard user sign out to get them).
func TestSignInScreenClosesFilesAndTerminal(t *testing.T) {
	defer setRemoteUserForTest(func() (*actas.User, error) { return nil, ErrSignInFirst })()
	dir := t.TempDir()
	victim := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(victim, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, req := range []FileRequest{
		{Action: "list", Path: dir},
		{Action: "download", Path: victim},
		{Action: "upload", Path: dir, Name: "new.txt", Size: 1},
		{Action: "mkdir", Path: dir, Name: "sub"},
		{Action: "delete", Path: victim},
	} {
		resp := fileRequest(t, req)
		if resp.OK || resp.Error != ErrSignInFirst.Error() {
			t.Errorf("%s at the sign-in screen: got %+v, want the sign-in refusal", req.Action, resp)
		}
	}
	if _, err := os.Stat(victim); err != nil {
		t.Errorf("file deleted at the sign-in screen: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sub")); err == nil {
		t.Error("folder created at the sign-in screen")
	}

	out := runShellScript(t, "echo SHELL_RAN_MARKER\nexit\n")
	if strings.Contains(out, "SHELL_RAN_MARKER") || !strings.Contains(out, ErrSignInFirst.Error()) {
		t.Errorf("Terminal at the sign-in screen: got %q", out)
	}
}

// TestRemoteUserIsKeptBriefly: a folder copy asks once per file; the decision is reused for a
// moment instead of looking for the screen user each time.
func TestRemoteUserIsKeptBriefly(t *testing.T) {
	calls := 0
	defer setRemoteUserForTest(func() (*actas.User, error) { calls++; return nil, nil })()
	for i := 0; i < 5; i++ {
		if _, err := RemoteUser(); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Errorf("decision made %d times for 5 quick requests, want 1", calls)
	}
}
