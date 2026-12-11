package webui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"relayvpn/internal/p2p"
	"relayvpn/internal/protocol"
	"relayvpn/internal/remote"
)

// Files through the clipboard and files dropped on the remote screen.
//
// Ctrl+V on the remote screen with files copied here: they are sent into a fresh folder there
// (the host's "clipstage"), its clipboard is set to those copies and Ctrl+V pastes them, so the
// app there copies them where the user pastes. Ctrl+C there with files: they are fetched into a
// fresh folder here and this machine's clipboard lists them, ready for Ctrl+V here.
//
// clipFiles remembers what went each way per peer, so pressing Ctrl+V again pastes the copies
// already there instead of sending them again, and files fetched from a peer are never sent back
// to it (it gets its own paths back).

const (
	clipFilesReuse      = 30 * time.Minute // copies stay usable this long for another paste
	clipAutoPasteWithin = 10 * time.Second // longer transfers wait for another Ctrl+V
)

type clipSent struct {
	key    string   // what was copied here (paths, sizes, times)
	local  []string // the paths copied here
	remote []string // their copies on the peer
	at     time.Time
}

type clipFetched struct {
	key    string   // what was copied on the peer (paths, total size)
	remote []string // the paths copied there
	local  []string // their copies here
	at     time.Time
}

var clipFiles = struct {
	mu      sync.Mutex
	sent    map[string]clipSent
	fetched map[string]clipFetched
	busy    map[string]clipBusy // peer -> transfer in progress
}{sent: map[string]clipSent{}, fetched: map[string]clipFetched{}, busy: map[string]clipBusy{}}

type clipBusy struct {
	key   string
	jobID string
}

func hashLines(lines []string) string {
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// localClipKey identifies copied local files by path, size and time, so an edited file with
// the same name is sent again.
func localClipKey(ctx context.Context, paths []string) string {
	lines := make([]string, 0, len(paths))
	for _, p := range paths {
		line := p
		if st, err := statAs(ctx, p); err == nil {
			line += "|" + strconv.FormatInt(st.Size(), 10) + "|" + strconv.FormatInt(st.ModTime().UnixNano(), 10)
		}
		lines = append(lines, line)
	}
	slices.Sort(lines)
	return hashLines(lines)
}

func remoteClipKey(items []fileJobItem, bytes int64) string {
	lines := make([]string, 0, len(items)+1)
	for _, it := range items {
		lines = append(lines, it.Path)
	}
	slices.Sort(lines)
	return hashLines(append(lines, strconv.FormatInt(bytes, 10)))
}

func samePaths(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

func allExist(paths []string) bool {
	for _, p := range paths {
		if _, err := os.Lstat(p); err != nil {
			return false
		}
	}
	return len(paths) > 0
}

// claimClipTransfer marks a transfer for peer as running; a running one with the same key is
// returned instead (busyJob), so a second Ctrl+V or a copy notice does not start it twice.
func claimClipTransfer(peerID, key, jobID string) (busyJob string, release func()) {
	clipFiles.mu.Lock()
	defer clipFiles.mu.Unlock()
	if b, ok := clipFiles.busy[peerID]; ok {
		if b.key == key {
			return b.jobID, nil
		}
		return "-", nil // another transfer through the clipboard is still running
	}
	clipFiles.busy[peerID] = clipBusy{key: key, jobID: jobID}
	return "", func() {
		clipFiles.mu.Lock()
		delete(clipFiles.busy, peerID)
		clipFiles.mu.Unlock()
	}
}

func peerFileOpener(peer *p2p.Node, peerID string) fileStreamOpener {
	return func(ctx context.Context) (io.ReadWriteCloser, error) {
		st, _, err := peer.OpenPeerStream(ctx, peerID, protocol.StreamOpenRequest{Mode: protocol.ModeFiles})
		if err != nil {
			return nil, errors.New(friendlyFileStreamErr(err))
		}
		return st, nil
	}
}

// fileRequest runs one request on its own file stream.
func fileRequest(ctx context.Context, open fileStreamOpener, req remote.FileRequest) (remote.FileResponse, error) {
	st, err := open(ctx)
	if err != nil {
		return remote.FileResponse{}, err
	}
	defer st.Close()
	if err := protocol.WriteMessage(st, req); err != nil {
		return remote.FileResponse{}, err
	}
	var resp remote.FileResponse
	if err := protocol.ReadMessage(st, &resp); err != nil {
		return remote.FileResponse{}, err
	}
	return resp, nil
}

func oldHost(resp remote.FileResponse) bool {
	return !resp.OK && resp.Error == "unsupported file action"
}

const errHostTooOld = "เครื่องปลายทางต้องอัปเดต APN ก่อนจึงจะวางไฟล์ผ่านคลิปบอร์ดได้"

func registerClipFileRoutes(mux *http.ServeMux, peer *p2p.Node) {
	// Where files dropped at (x, y) on the remote screen go.
	mux.HandleFunc("GET /api/peer/files/droptarget", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		peerID := strings.TrimSpace(q.Get("peer_id"))
		x, _ := strconv.ParseFloat(q.Get("x"), 64)
		y, _ := strconv.ParseFloat(q.Get("y"), 64)
		if peerID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "peer_id is required"})
			return
		}
		resp, err := fileRequest(r.Context(), peerFileOpener(peer, peerID), remote.FileRequest{Action: "droptarget", X: x, Y: y})
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if oldHost(resp) {
			// An older host: its own default (Downloads) takes the files.
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": "", "target": "fallback", "old_host": true})
			return
		}
		if !resp.OK {
			writeJSON(w, http.StatusBadRequest, resp)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	// Linux host: hand files just sent into the stage to what is at (x, y) there.
	mux.HandleFunc("POST /api/peer/files/dropfiles", requireSameOrigin(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PeerID string   `json:"peer_id"`
			X      float64  `json:"x"`
			Y      float64  `json:"y"`
			Paths  []string `json:"paths"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil || len(body.Paths) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		resp, err := fileRequest(r.Context(), peerFileOpener(peer, strings.TrimSpace(body.PeerID)),
			remote.FileRequest{Action: "dropfiles", X: body.X, Y: body.Y, Paths: body.Paths})
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if !resp.OK {
			writeJSON(w, http.StatusBadRequest, resp)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}))

	// Put a file list that is already on the peer on its clipboard (after a drop that landed
	// in Downloads, so Ctrl+V there pastes it into any app).
	mux.HandleFunc("POST /api/peer/clipboard/setfiles", requireSameOrigin(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PeerID string   `json:"peer_id"`
			Paths  []string `json:"paths"`
			Paste  bool     `json:"paste"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil || len(body.Paths) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if status, msg := pushClipboardToPeer(r.Context(), peer, strings.TrimSpace(body.PeerID), remote.ClipKindFiles, remote.EncodeClipFiles(body.Paths), body.Paste); status != 0 {
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))

	// Ctrl+V on the remote screen with files copied on this machine.
	mux.HandleFunc("POST /api/peer/clipboard/files/push", requireSameOrigin(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PeerID string `json:"peer_id"`
			JobID  string `json:"job_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		peerID := strings.TrimSpace(body.PeerID)
		paths, err := remote.ReadClipboardFiles()
		if err != nil || len(paths) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "คลิปบอร์ดเครื่องนี้ไม่มีไฟล์"})
			return
		}
		seq := remote.ClipboardSeq()
		paste := func(remotePaths []string, now bool) bool {
			status, msg := pushClipboardToPeer(r.Context(), peer, peerID, remote.ClipKindFiles, remote.EncodeClipFiles(remotePaths), now)
			if status != 0 {
				writeJSON(w, status, map[string]string{"error": msg})
				return false
			}
			// Sent: until something new is copied here, Ctrl+V there pastes the peer's own
			// clipboard (these copies, or what was copied there since).
			clipSync.rememberSeq(peerID, seq)
			return true
		}

		// Copies fetched from this peer: it gets its own files back.
		clipFiles.mu.Lock()
		f, ok := clipFiles.fetched[peerID]
		clipFiles.mu.Unlock()
		if ok && samePaths(f.local, paths) {
			if paste(f.remote, true) {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pasted": true, "count": len(paths), "reused": true})
			}
			return
		}
		key := localClipKey(r.Context(), paths)
		clipFiles.mu.Lock()
		s, ok := clipFiles.sent[peerID]
		clipFiles.mu.Unlock()
		if ok && s.key == key && time.Since(s.at) < clipFilesReuse {
			if paste(s.remote, true) {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pasted": true, "count": len(paths), "reused": true})
			}
			return
		}

		jobID := strings.TrimSpace(body.JobID)
		if jobID == "" {
			jobID = newFileJobID()
		}
		busy, release := claimClipTransfer(peerID, key, jobID)
		if busy != "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "busy": true, "job_id": busy})
			return
		}
		defer release()

		open := peerFileOpener(peer, peerID)
		stage, err := fileRequest(r.Context(), open, remote.FileRequest{Action: "clipstage"})
		switch {
		case err != nil:
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		case oldHost(stage):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": errHostTooOld})
			return
		case !stage.OK:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": stage.Error})
			return
		}
		items := make([]fileJobItem, 0, len(paths))
		remotePaths := make([]string, 0, len(paths))
		for _, p := range paths {
			st, err := statAs(r.Context(), p)
			if err != nil {
				continue
			}
			items = append(items, fileJobItem{Path: p, IsDir: st.IsDir()})
			remotePaths = append(remotePaths, joinRemotePath(stage.Path, filepath.Base(p)))
		}
		if len(items) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "เปิดไฟล์ในคลิปบอร์ดไม่ได้"})
			return
		}

		ctx, cancel := context.WithCancel(withLimitedUser(context.Background(), limitedUser(r.Context())))
		defer cancel()
		job := registerFileJob(jobID, "push", cancel)
		started := time.Now()
		err = runFileJob(ctx, job, open, items, stage.Path)
		st := job.status()
		if err != nil || st.Failed > 0 {
			msg := st.Error
			if err != nil {
				msg = err.Error()
			}
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "ส่งไฟล์ไม่ครบ: " + msg, "status": st})
			return
		}
		now := time.Since(started) <= clipAutoPasteWithin
		if !paste(remotePaths, now) {
			return
		}
		clipFiles.mu.Lock()
		clipFiles.sent[peerID] = clipSent{key: key, local: paths, remote: remotePaths, at: time.Now()}
		clipFiles.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pasted": now, "count": len(items), "status": st})
	}))

	// Fetch the files copied on the peer (its clipboard answered kind 4) onto this clipboard.
	mux.HandleFunc("POST /api/peer/clipboard/files/pull", requireSameOrigin(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PeerID string        `json:"peer_id"`
			JobID  string        `json:"job_id"`
			Items  []fileJobItem `json:"items"`
			Bytes  int64         `json:"bytes"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&body); err != nil || len(body.Items) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ไม่มีไฟล์ที่จะดึง"})
			return
		}
		peerID := strings.TrimSpace(body.PeerID)
		remotePaths := make([]string, 0, len(body.Items))
		for _, it := range body.Items {
			remotePaths = append(remotePaths, it.Path)
		}
		setLocal := func(local []string) bool {
			if err := remote.ApplyClipboardPayload(remote.ClipKindFiles, remote.EncodeClipFiles(local)); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return false
			}
			// The next focus sync must not send this list back as something new.
			clipSync.rememberSeq(peerID, remote.ClipboardSeq())
			return true
		}

		// The peer's copies of files sent from here: the originals are on this clipboard's side.
		clipFiles.mu.Lock()
		s, sentOK := clipFiles.sent[peerID]
		f, fetchedOK := clipFiles.fetched[peerID]
		clipFiles.mu.Unlock()
		if sentOK && samePaths(s.remote, remotePaths) && allExist(s.local) {
			if setLocal(s.local) {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": len(s.local), "reused": true})
			}
			return
		}
		key := remoteClipKey(body.Items, body.Bytes)
		if fetchedOK && f.key == key && time.Since(f.at) < clipFilesReuse && allExist(f.local) {
			if setLocal(f.local) {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": len(f.local), "reused": true})
			}
			return
		}

		jobID := strings.TrimSpace(body.JobID)
		if jobID == "" {
			jobID = newFileJobID()
		}
		busy, release := claimClipTransfer(peerID, key, jobID)
		if busy != "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "busy": true, "job_id": busy})
			return
		}
		defer release()

		stage, err := remote.NewClipboardStage(limitedUser(r.Context()).Do)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		local := make([]string, 0, len(body.Items))
		for _, it := range body.Items {
			name := remoteBaseName(it.Path)
			if !safeName(name) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("ชื่อไม่ถูกต้อง: %s", it.Path)})
				return
			}
			local = append(local, filepath.Join(stage, name))
		}
		ctx, cancel := context.WithCancel(withLimitedUser(context.Background(), limitedUser(r.Context())))
		defer cancel()
		job := registerFileJob(jobID, "pull", cancel)
		err = runFileJob(ctx, job, peerFileOpener(peer, peerID), body.Items, stage)
		st := job.status()
		if err != nil || st.Failed > 0 {
			msg := st.Error
			if err != nil {
				msg = err.Error()
			}
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "ดึงไฟล์ไม่ครบ: " + msg, "status": st})
			return
		}
		if !setLocal(local) {
			return
		}
		clipFiles.mu.Lock()
		clipFiles.fetched[peerID] = clipFetched{key: key, remote: remotePaths, local: local, at: time.Now()}
		clipFiles.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": len(local), "status": st})
	}))
}

// clipFilesKnown reports whether the files copied here were sent to the peer already (unchanged)
// or are this machine's copies of the peer's own files: either way the peer has them.
func clipFilesKnown(ctx context.Context, peerID string, paths []string) bool {
	clipFiles.mu.Lock()
	s, sentOK := clipFiles.sent[peerID]
	f, fetchedOK := clipFiles.fetched[peerID]
	clipFiles.mu.Unlock()
	if fetchedOK && samePaths(f.local, paths) {
		return true
	}
	return sentOK && samePaths(s.local, paths) && s.key == localClipKey(ctx, paths)
}

// sentToPeer reports whether paths are the peer's copies of files sent from here (a copy the
// peer announces right after a paste is not new).
func sentToPeer(peerID string, paths []string) bool {
	clipFiles.mu.Lock()
	defer clipFiles.mu.Unlock()
	s, ok := clipFiles.sent[peerID]
	return ok && samePaths(s.remote, paths)
}
