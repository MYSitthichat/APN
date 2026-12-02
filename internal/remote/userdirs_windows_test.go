//go:build windows

package remote

import (
	"net"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"relayvpn/internal/protocol"
)

// Asking with a user's token (as the SYSTEM service worker does with the signed-in user's
// token) gives that user's folders, the same as asking as that user.
func TestKnownFoldersWithToken(t *testing.T) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE|windows.TOKEN_DUPLICATE, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	own := existingFolders(foldersForToken(0))
	viaToken := existingFolders(foldersForToken(tok))
	if len(own) == 0 || len(own) != len(viaToken) {
		t.Fatalf("own %v, via token %v", own, viaToken)
	}
	for i := range own {
		if own[i] != viaToken[i] {
			t.Errorf("%s: %q vs %q", own[i].label, own[i].path, viaToken[i].path)
		}
	}
	for _, f := range own {
		if strings.Contains(strings.ToLower(f.path), `config\systemprofile`) {
			t.Errorf("%s is the SYSTEM profile: %s", f.label, f.path)
		}
	}
}

// The service worker with nobody signed in (here: a process that may not ask for a session
// token) shows no user folders and opens on the drive list, not the SYSTEM profile.
func TestWorkerWithoutSignedInUser(t *testing.T) {
	if _, ok := sessionUserToken(); ok {
		t.Skip("running as SYSTEM with a signed-in user")
	}
	t.Setenv("APN_SERVICE_WORKER", "1")
	resetUserFolderCache()
	t.Cleanup(resetUserFolderCache)
	resp := buildListResponse("")
	if resp.Path != "__roots__" {
		t.Fatalf("start folder %q, want the drive list", resp.Path)
	}
	for _, s := range resp.Shortcuts {
		if !strings.HasPrefix(s.Label, "💾 ") {
			t.Errorf("unexpected shortcut %s %s", s.Label, s.Path)
		}
	}
	// An upload without a folder is refused instead of landing in the SYSTEM profile.
	c, s := net.Pipe()
	defer c.Close()
	go func() { _ = ServeFileStream(s, nil, nil) }()
	if err := protocol.WriteMessage(c, FileRequest{Action: "upload", Name: "x.txt", Size: 1}); err != nil {
		t.Fatal(err)
	}
	var resp2 FileResponse
	if err := protocol.ReadMessage(c, &resp2); err != nil || resp2.OK {
		t.Fatalf("upload without a folder: %+v %v", resp2, err)
	}
}
