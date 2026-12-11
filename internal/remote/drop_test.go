package remote

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"relayvpn/internal/protocol"
)

func TestFreeNameAndMkdirUnique(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "report.pdf")
	if got := freeName(p); got != p {
		t.Errorf("free name for a new file: %q", got)
	}
	_ = os.WriteFile(p, nil, 0o644)
	_ = os.WriteFile(filepath.Join(dir, "report (2).pdf"), nil, 0o644)
	if got, want := freeName(p), filepath.Join(dir, "report (3).pdf"); got != want {
		t.Errorf("taken twice: got %q, want %q", got, want)
	}
	dot := filepath.Join(dir, ".bashrc")
	_ = os.WriteFile(dot, nil, 0o644)
	if got, want := freeName(dot), filepath.Join(dir, ".bashrc (2)"); got != want {
		t.Errorf("dot file: got %q, want %q", got, want)
	}

	folder := filepath.Join(dir, "Photos")
	a, err := mkdirUnique(folder)
	if err != nil || a != folder {
		t.Fatalf("first folder: %q %v", a, err)
	}
	b, err := mkdirUnique(folder)
	if err != nil || b != filepath.Join(dir, "Photos (2)") {
		t.Fatalf("second folder: %q %v", b, err)
	}
}

// TestUploadUniqueKeepsExistingFile: a drop never replaces a file already there.
func TestUploadUniqueKeepsExistingFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	upload := func(unique bool) FileResponse {
		c, s := net.Pipe()
		defer c.Close()
		go func() { _ = ServeFileStream(s, nil, nil) }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_ = protocol.WriteMessage(c, FileRequest{Action: "upload", Path: dir, Name: "a.txt", Size: 3, Unique: unique})
		var ready, done FileResponse
		if err := protocol.ReadMessage(c, &ready); err != nil || !ready.OK {
			t.Fatalf("ready: %+v %v", ready, err)
		}
		_, _ = c.Write([]byte("new"))
		if err := protocol.ReadMessage(c, &done); err != nil || !done.OK {
			t.Fatalf("done: %+v %v", done, err)
		}
		return done
	}
	done := upload(true)
	if want := filepath.Join(dir, "a (2).txt"); done.Path != want || done.Name != "a (2).txt" {
		t.Errorf("unique upload went to %q (%q), want %q", done.Path, done.Name, want)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(b) != "old" {
		t.Errorf("existing file changed to %q", b)
	}
	// Without the flag (the file window) the file is replaced, as before.
	upload(false)
	if b, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(b) != "new" {
		t.Errorf("plain upload did not replace: %q", b)
	}

	resp := fileRequest(t, FileRequest{Action: "mkdir", Path: dir, Name: "a.txt", Unique: true})
	if !resp.OK || resp.Path != filepath.Join(dir, "a.txt (2)") {
		t.Errorf("unique mkdir next to a file: %+v", resp)
	}
}

// TestDropTargetLinux: with a desktop on the screen the files go to a fresh stage (then
// "dropfiles"); without one, to an existing user folder.
func TestDropTargetLinux(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("depends on the window under the point on this desktop")
	}
	base := t.TempDir()
	clipStageBaseOverride = base
	defer func() { clipStageBaseOverride = "" }()
	resp := fileRequest(t, FileRequest{Action: "droptarget", X: 0.5, Y: 0.5})
	switch {
	case !resp.OK:
		t.Errorf("droptarget: %+v", resp)
	case resp.Target == dropStage:
		if filepath.Dir(resp.Path) != base || !isDir(resp.Path) {
			t.Errorf("stage %q is not a new folder in %q", resp.Path, base)
		}
	case resp.Target != dropFallback || !isDir(resp.Path):
		t.Errorf("droptarget: %+v", resp)
	}
}

// TestStagedPaths: "dropfiles" hands over only what was sent into a stage.
func TestStagedPaths(t *testing.T) {
	base := t.TempDir()
	clipStageBaseOverride = base
	defer func() { clipStageBaseOverride = "" }()
	good := filepath.Join(base, "20261211-1", "photo.jpg")
	if got, err := stagedPaths([]string{good}); err != nil || len(got) != 1 {
		t.Errorf("a staged file was refused: %v", err)
	}
	for _, bad := range []string{
		filepath.Join(base, "20261211-1"),                    // the stage itself
		filepath.Join(base, "20261211-1", "..", "..", "etc"), // out of the base
		filepath.Join(filepath.Dir(base), "elsewhere", "x"),  // not in the base
		"relative/x",
	} {
		if _, err := stagedPaths([]string{good, bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if _, err := stagedPaths(nil); err == nil {
		t.Error("an empty list was accepted")
	}
}

func TestClipboardStage(t *testing.T) {
	base := t.TempDir()
	clipStageBaseOverride = base
	defer func() { clipStageBaseOverride = "" }()

	old := filepath.Join(base, "20200101-000000-aaaaaaaa")
	if err := os.MkdirAll(old, 0o755); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(old, past, past)
	recent := filepath.Join(base, "recent")
	_ = os.MkdirAll(recent, 0o755)

	resp := fileRequest(t, FileRequest{Action: "clipstage"})
	if !resp.OK || filepath.Dir(resp.Path) != base || !isDir(resp.Path) {
		t.Fatalf("clipstage: %+v", resp)
	}
	if isDir(old) {
		t.Error("a stage older than a day was kept")
	}
	if !isDir(recent) {
		t.Error("a recent stage was removed")
	}
	if again := fileRequest(t, FileRequest{Action: "clipstage"}); again.Path == resp.Path {
		t.Error("two stages share a folder")
	}
}

func TestURIListsAndClipFiles(t *testing.T) {
	got := parseURIList("copy\nfile:///home/a/My%20File.txt\r\n# comment\nhttps://example.com/x\nfile://otherhost/x\nfile:///tmp/%E0%B8%A3%E0%B8%B9%E0%B8%9B.png\n")
	want := []string{"/home/a/My File.txt", "/tmp/รูป.png"}
	if !slices.Equal(got, want) {
		t.Errorf("parseURIList: got %q, want %q", got, want)
	}
	if runtime.GOOS != "windows" {
		if back := parseURIList(fileURIs(want)[0] + "\n" + fileURIs(want)[1]); !slices.Equal(back, want) {
			t.Errorf("round trip: %q", back)
		}
	}

	abs := filepath.Join(t.TempDir(), "x")
	paths, err := decodeClipFiles(EncodeClipFiles([]string{"relative/file", abs}))
	if err != nil || !slices.Equal(paths, []string{abs}) {
		t.Errorf("decodeClipFiles kept %q (%v), want only the absolute path", paths, err)
	}
	if _, err := decodeClipFiles(EncodeClipFiles([]string{"only/relative"})); err == nil {
		t.Error("a list of relative paths was accepted")
	}
}

func TestDescribeClipFiles(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "one.bin")
	_ = os.WriteFile(f, bytes.Repeat([]byte("x"), 100), 0o644)
	sub := filepath.Join(dir, "folder")
	_ = os.MkdirAll(filepath.Join(sub, "deep"), 0o755)
	_ = os.WriteFile(filepath.Join(sub, "a"), bytes.Repeat([]byte("y"), 10), 0o644)
	_ = os.WriteFile(filepath.Join(sub, "deep", "b"), bytes.Repeat([]byte("z"), 5), 0o644)

	cf := DescribeClipFiles([]string{f, sub, filepath.Join(dir, "missing")}, nil)
	if cf.Files != 3 || cf.Bytes != 115 || cf.Partial || len(cf.Items) != 2 || cf.Items[0].IsDir || !cf.Items[1].IsDir {
		b, _ := json.Marshal(cf)
		t.Errorf("got %s, want 3 files, 115 bytes, items file+folder", b)
	}
}

// TestClipboardFilesNeedFileTransfer: with file transfer off on the host, a device can neither
// set a file list (and paste it) nor read one.
func TestClipboardFilesNeedFileTransfer(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	go func() { _ = ServeClipboardStream(s, false) }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	data := EncodeClipFiles([]string{filepath.Join(t.TempDir(), "x")})
	_ = protocol.WriteMessage(c, ClipboardRequest{Action: "set", Kind: ClipKindFiles, AutoPaste: true, Size: int64(len(data))})
	var resp ClipboardResponse
	if err := protocol.ReadMessage(c, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK {
		t.Error("file list accepted with file transfer off")
	}
}
