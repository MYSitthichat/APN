package remote

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"relayvpn/internal/actas"
	"relayvpn/internal/protocol"
)

// FileRequest is sent right after StreamOpenResponse{OK:true} on a ModeFiles stream.
type FileRequest struct {
	Action string `json:"action"`         // "list", "download", "upload", "mkdir", "delete", "droptarget", "clipstage"
	Path   string `json:"path,omitempty"` // directory or file path (empty = user home, "__roots__" = drives/root)
	Name   string `json:"name,omitempty"` // filename for upload / folder name for mkdir
	Size   int64  `json:"size,omitempty"` // byte size for upload (-1 if unknown/stream-to-EOF)
	// Unique (upload, mkdir): when the name is taken, use "name (2)" instead of replacing it, as
	// Explorer does for a drop. Older hosts ignore it.
	Unique bool `json:"unique,omitempty"`
	// X, Y (droptarget, dropfiles): the drop point on the remote screen, 0..1 across its width
	// and height.
	X float64 `json:"x,omitempty"`
	Y float64 `json:"y,omitempty"`
	// Paths (dropfiles): the files and folders sent into the stage droptarget gave.
	Paths []string `json:"paths,omitempty"`
}

// FileEntry describes a single file or directory on the remote peer.
type FileEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time,omitempty"`
}

// FileShortcut provides 1-click navigation pills (Home, Desktop, Downloads, Drives).
type FileShortcut struct {
	Label string `json:"label"`
	Path  string `json:"path"`
}

// FileResponse is the JSON header returned on a ModeFiles stream (followed by raw bytes for "download").
type FileResponse struct {
	OK        bool           `json:"ok"`
	Error     string         `json:"error,omitempty"`
	Path      string         `json:"path,omitempty"`
	Parent    string         `json:"parent,omitempty"`
	OS        string         `json:"os,omitempty"`
	Name      string         `json:"name,omitempty"`
	Size      int64          `json:"size,omitempty"`
	Bytes     int64          `json:"bytes,omitempty"`
	Entries   []FileEntry    `json:"entries,omitempty"`
	Shortcuts []FileShortcut `json:"shortcuts,omitempty"`
	// As names the standard user whose rights the remote device has on this machine ("": the
	// service's own rights). The file window shows it.
	As string `json:"as,omitempty"`
	// Target (droptarget): what is under the drop point: "folder" (an open folder window),
	// "desktop", or "fallback" (nothing that takes files: Path is Downloads).
	Target string `json:"target,omitempty"`
}

// ServeFileStream handles one encrypted P2P file operation (list, download, upload, mkdir, delete)
// with zero-RAM 256 KB streaming so multi-GB files transfer at full QUIC/LAN speed!
func ServeFileStream(stream io.ReadWriteCloser, sentCounter, recvCounter *atomic.Int64) error {
	return ServeFileStreamLogged(stream, sentCounter, recvCounter, nil)
}

// FileOp is one change or copy a remote device made through the file window, for the host's
// activity log. Listing folders is not logged.
type FileOp struct {
	Action string // download (from this machine), upload (to it), mkdir, delete
	Path   string
	Bytes  int64
	Err    string
}

// ServeFileStreamLogged is ServeFileStream reporting each operation to onOp (nil: none).
func ServeFileStreamLogged(stream io.ReadWriteCloser, sentCounter, recvCounter *atomic.Int64, onOp func(FileOp)) error {
	defer stream.Close()

	var req FileRequest
	if err := protocol.ReadMessage(stream, &req); err != nil {
		return err
	}
	if sentCounter == nil {
		sentCounter = new(atomic.Int64)
	}
	if recvCounter == nil {
		recvCounter = new(atomic.Int64)
	}
	report := func(action, path string, bytes int64, err error) {
		if onOp == nil {
			return
		}
		op := FileOp{Action: action, Path: path, Bytes: bytes}
		if err != nil {
			op.Err = err.Error()
		}
		onOp(op)
	}

	// Whose rights this operation has: the standard user signed in at the screen, or APN's own.
	as, err := RemoteUser()
	if err != nil {
		if req.Action != "list" {
			report(req.Action, req.Path, 0, errors.New("refused: "+err.Error()))
		}
		return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error(), OS: runtime.GOOS})
	}

	switch req.Action {
	case "list":
		resp := buildListResponseAs(req.Path, as.Do)
		resp.As = as.DisplayName()
		return protocol.WriteMessage(stream, resp)

	case "download":
		before := sentCounter.Load()
		err := handleRemoteDownload(stream, req.Path, sentCounter, as)
		report("download", req.Path, sentCounter.Load()-before, err)
		return err

	case "upload":
		before := recvCounter.Load()
		err := handleRemoteUpload(stream, req, recvCounter, as)
		where := strings.TrimSpace(req.Name)
		if strings.TrimSpace(req.Path) != "" {
			where = filepath.Join(req.Path, filepath.Base(where))
		}
		report("upload", where, recvCounter.Load()-before, err)
		return err

	case "mkdir":
		if strings.TrimSpace(req.Path) == "" {
			return protocol.WriteMessage(stream, FileResponse{OK: false, Error: "กรุณาระบุโฟลเดอร์ปลายทาง"})
		}
		target := req.Path
		if strings.TrimSpace(req.Name) != "" {
			target = filepath.Join(req.Path, filepath.Base(strings.TrimSpace(req.Name)))
		}
		var err error
		if req.Unique && strings.TrimSpace(req.Name) != "" {
			err = as.Do(func() (err error) { target, err = mkdirUnique(target); return err })
		} else {
			err = as.Do(func() error { return os.MkdirAll(target, 0o755) })
		}
		if err != nil {
			report("mkdir", target, 0, err)
			return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error()})
		}
		report("mkdir", target, 0, nil)
		return protocol.WriteMessage(stream, FileResponse{OK: true, Path: target})

	case "delete":
		target := filepath.Clean(strings.TrimSpace(req.Path))
		if err := deletable(target); err != nil {
			report("delete", target, 0, errors.New("refused: "+err.Error()))
			return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error()})
		}
		if err := as.Do(func() error { return os.RemoveAll(target) }); err != nil {
			report("delete", target, 0, err)
			return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error()})
		}
		report("delete", target, 0, nil)
		return protocol.WriteMessage(stream, FileResponse{OK: true, Path: target})

	case "droptarget":
		path, kind, err := dropTarget(req.X, req.Y, as)
		if err != nil {
			return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error(), OS: runtime.GOOS})
		}
		return protocol.WriteMessage(stream, FileResponse{OK: true, Path: path, Target: kind, OS: runtime.GOOS, As: as.DisplayName()})

	case "dropfiles":
		// Linux: hand the files sent into the stage to what is at the drop point.
		resp, err := dropFiles(req.X, req.Y, req.Paths, as)
		if err != nil {
			return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error(), OS: runtime.GOOS})
		}
		resp.OS = runtime.GOOS
		return protocol.WriteMessage(stream, resp)

	case "clipstage":
		// A fresh folder for files pasted from the other machine; the clipboard then lists them
		// and the app the user pastes into copies them from there.
		dir, err := NewClipboardStage(as.Do)
		if err != nil {
			return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error(), OS: runtime.GOOS})
		}
		return protocol.WriteMessage(stream, FileResponse{OK: true, Path: dir, OS: runtime.GOOS})

	default:
		return protocol.WriteMessage(stream, FileResponse{OK: false, Error: "unsupported file action"})
	}
}

// ListLocalFiles lists a local directory for the TeamViewer-style dual-pane File Transfer UI.
func ListLocalFiles(rawPath string) FileResponse {
	return buildListResponseAs(rawPath, nil)
}

// MkdirLocal creates a folder on the local machine.
func MkdirLocal(dirPath, name string) (string, error) {
	target := strings.TrimSpace(dirPath)
	if strings.TrimSpace(name) != "" {
		target = filepath.Join(target, filepath.Base(strings.TrimSpace(name)))
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return "", err
	}
	return target, nil
}

// DeleteLocal removes a file or folder on the local machine safely.
func DeleteLocal(rawPath string) error {
	target := filepath.Clean(strings.TrimSpace(rawPath))
	if err := deletable(target); err != nil {
		return err
	}
	return os.RemoveAll(target)
}

// deletable refuses a delete of a relative path (it would be resolved against APN's working
// folder, System32 for the service: "C:" and ".." are such paths) and of the root of a drive,
// share or file system ("\", "C:\", "\\server\share", "/").
func deletable(target string) error {
	if target == "" || !filepath.IsAbs(target) {
		return errors.New("ต้องระบุตำแหน่งเต็มของไฟล์หรือโฟลเดอร์ที่จะลบ")
	}
	rest := target[len(filepath.VolumeName(target)):]
	if rest == "" || rest == `\` || rest == "/" {
		return errors.New("ไม่อนุญาตให้ลบโฟลเดอร์หลักของระบบ")
	}
	return nil
}

// defaultShortcuts are the one-click folder buttons: the signed-in user's folders, then the
// drives (or / on Linux and macOS).
func defaultShortcuts() []FileShortcut {
	var out []FileShortcut
	for _, f := range signedInUserFolders() {
		out = append(out, FileShortcut{Label: f.label, Path: f.path})
	}
	return append(out, rootShortcuts()...)
}

func buildListResponse(rawPath string) FileResponse { return buildListResponseAs(rawPath, nil) }

// ListLocalFilesAs lists like ListLocalFiles, reading the folder inside as (which runs it with the
// rights of the user who asked).
func ListLocalFilesAs(rawPath string, as func(func() error) error) FileResponse {
	return buildListResponseAs(rawPath, as)
}

func buildListResponseAs(rawPath string, as func(func() error) error) FileResponse {
	if as == nil {
		as = func(fn func() error) error { return fn() }
	}
	shortcuts := defaultShortcuts()
	p := strings.TrimSpace(rawPath)

	if p == "" {
		if home := userFolderPath("home"); home != "" {
			p = home
		} else if runtime.GOOS == "windows" {
			p = "__roots__"
		} else {
			p = "/"
		}
	}

	// Windows drive root picker
	if p == "__roots__" && runtime.GOOS == "windows" {
		var drives []FileEntry
		for _, root := range driveRoots() {
			drives = append(drives, FileEntry{
				Name:  fmt.Sprintf("Drive (%s)", root[:2]),
				Path:  root,
				IsDir: true,
			})
		}
		return FileResponse{
			OK:        true,
			Path:      "__roots__",
			Parent:    "",
			OS:        runtime.GOOS,
			Entries:   drives,
			Shortcuts: shortcuts,
		}
	}

	cleanPath := filepath.Clean(p)
	var entries []FileEntry
	err := as(func() error {
		dirEntries, err := os.ReadDir(cleanPath)
		if err != nil {
			return err
		}
		entries = make([]FileEntry, 0, len(dirEntries))
		for _, de := range dirEntries {
			info, ierr := de.Info()
			var sz int64
			var mod string
			if ierr == nil && info != nil {
				sz = info.Size()
				mod = info.ModTime().UTC().Format(time.RFC3339)
			}
			entries = append(entries, FileEntry{
				Name:    de.Name(),
				Path:    filepath.Join(cleanPath, de.Name()),
				IsDir:   de.IsDir(),
				Size:    sz,
				ModTime: mod,
			})
		}
		return nil
	})
	if err != nil {
		return FileResponse{OK: false, Error: err.Error(), Path: cleanPath, OS: runtime.GOOS, Shortcuts: shortcuts}
	}
	slices.SortFunc(entries, func(a, b FileEntry) int {
		if a.IsDir != b.IsDir {
			if a.IsDir {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})

	parent := filepath.Dir(cleanPath)
	if parent == cleanPath {
		if runtime.GOOS == "windows" {
			parent = "__roots__"
		} else {
			parent = ""
		}
	}

	return FileResponse{
		OK:        true,
		Path:      cleanPath,
		Parent:    parent,
		OS:        runtime.GOOS,
		Entries:   entries,
		Shortcuts: shortcuts,
	}
}

func handleRemoteDownload(stream io.ReadWriteCloser, filePath string, sentCounter *atomic.Int64, as *actas.User) error {
	clean := filepath.Clean(strings.TrimSpace(filePath))
	var f *os.File
	err := as.Do(func() (err error) { f, err = os.Open(clean); return err })
	if err != nil {
		return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error()})
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error()})
	}
	if st.IsDir() {
		return protocol.WriteMessage(stream, FileResponse{OK: false, Error: "ไม่สามารถดาวน์โหลดโฟลเดอร์โดยตรงได้ (เลือกไฟล์ภายในโฟลเดอร์แทน)"})
	}

	if err := protocol.WriteMessage(stream, FileResponse{
		OK:   true,
		Path: clean,
		Name: st.Name(),
		Size: st.Size(),
	}); err != nil {
		return err
	}

	buf := make([]byte, 256*1024)
	n, err := io.CopyBuffer(stream, f, buf)
	if sentCounter != nil && n > 0 {
		sentCounter.Add(n)
	}
	return err
}

// uploadSeq numbers upload part files so concurrent uploads never share one (a clock-based name
// collided on Windows, whose clock can return the same value for two uploads started together).
var uploadSeq atomic.Uint64

func handleRemoteUpload(stream io.ReadWriteCloser, req FileRequest, recvCounter *atomic.Int64, as *actas.User) error {
	dir := strings.TrimSpace(req.Path)
	if dir == "" || dir == "__roots__" {
		if dir = userFolderPath("downloads"); dir == "" {
			if dir = userFolderPath("home"); dir == "" {
				return protocol.WriteMessage(stream, FileResponse{OK: false, Error: "กรุณาเปิดโฟลเดอร์ปลายทางก่อน"})
			}
		}
	}
	name := filepath.Base(strings.TrimSpace(req.Name))
	if !filepath.IsLocal(name) {
		return protocol.WriteMessage(stream, FileResponse{OK: false, Error: "ชื่อไฟล์ไม่ถูกต้อง"})
	}
	if err := as.Do(func() error { return os.MkdirAll(dir, 0o755) }); err != nil {
		return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error()})
	}

	finalPath := filepath.Join(dir, name)
	// A unique part name: two uploads of the same file at once (a double click) used to write
	// into one .apnpart and corrupt each other.
	// O_EXCL: the part file must be new. With a guessable name and O_TRUNC, someone on this
	// machine could plant a link there and have APN (SYSTEM/root) overwrite the file it points to.
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmpPath := fmt.Sprintf("%s.%d%x.apnpart", finalPath, uploadSeq.Add(1), rnd)
	var out *os.File
	err := as.Do(func() (err error) {
		out, err = os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		return err
	})
	if err != nil {
		return protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error()})
	}
	removeTmp := func() { _ = as.Do(func() error { return os.Remove(tmpPath) }) }

	// Signal ready-to-receive so client begins streaming raw file bytes!
	if err := protocol.WriteMessage(stream, FileResponse{OK: true, Path: finalPath, Name: name}); err != nil {
		_ = out.Close()
		removeTmp()
		return err
	}

	buf := make([]byte, 256*1024)
	var written int64
	var copyErr error
	if req.Size >= 0 {
		written, copyErr = io.CopyBuffer(out, io.LimitReader(stream, req.Size), buf)
	} else {
		written, copyErr = io.CopyBuffer(out, stream, buf)
	}
	if recvCounter != nil && written > 0 {
		recvCounter.Add(written)
	}
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil || (req.Size >= 0 && written != req.Size) {
		removeTmp()
		if copyErr == nil && closeErr != nil {
			copyErr = closeErr
		}
		if copyErr == nil {
			copyErr = fmt.Errorf("incomplete upload: received %d of %d bytes", written, req.Size)
		}
		_ = protocol.WriteMessage(stream, FileResponse{OK: false, Error: copyErr.Error()})
		return copyErr
	}

	if err := as.Do(func() error {
		if req.Unique {
			finalPath = freeName(finalPath)
		}
		return os.Rename(tmpPath, finalPath)
	}); err != nil {
		removeTmp()
		_ = protocol.WriteMessage(stream, FileResponse{OK: false, Error: err.Error()})
		return err
	}
	return protocol.WriteMessage(stream, FileResponse{OK: true, Path: finalPath, Name: filepath.Base(finalPath), Bytes: written})
}
