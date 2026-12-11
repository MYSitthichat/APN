package remote

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Copying files between machines through the clipboard.
//
// The clipboard of each machine holds a list of file paths (Windows CF_HDROP; Linux
// text/uri-list and x-special/gnome-copied-files). Paths are not portable, so the viewer copies
// the files over first: into a fresh folder on the other machine (NewClipboardStage), and then
// puts that folder's copies on its clipboard. Pasting copies them from there, as with any copy.

// Clipboard payload kinds 4 and 5: a file list (5: and paste it at once). 0-3 are text/PNG.
const (
	ClipKindFiles      byte = 4
	ClipKindFilesPaste byte = 5
)

// ClipFiles is the payload of kinds 4 and 5. "set" sends Paths; "get" answers Items with the
// total size, so the viewer can ask before fetching a lot.
type ClipFiles struct {
	Paths   []string       `json:"paths,omitempty"`
	Items   []ClipFileItem `json:"items,omitempty"`
	Bytes   int64          `json:"bytes,omitempty"`
	Files   int            `json:"files,omitempty"`
	Partial bool           `json:"partial,omitempty"` // too many files to count them all
}

// ClipFileItem is one copied file or folder.
type ClipFileItem struct {
	Path  string `json:"path"`
	IsDir bool   `json:"is_dir"`
}

const (
	clipDescribeMaxEntries = 50_000
	clipDescribeMaxTime    = 3 * time.Second
	clipMaxPaths           = 10_000
)

// DescribeClipFiles measures the copied files and folders (folders are walked, within limits)
// with the rights as gives.
func DescribeClipFiles(paths []string, as func(func() error) error) ClipFiles {
	if as == nil {
		as = func(fn func() error) error { return fn() }
	}
	var out ClipFiles
	deadline := time.Now().Add(clipDescribeMaxTime)
	entries := 0
	_ = as(func() error {
		for _, p := range paths {
			st, err := os.Stat(p)
			if err != nil {
				continue
			}
			out.Items = append(out.Items, ClipFileItem{Path: p, IsDir: st.IsDir()})
			if !st.IsDir() {
				out.Files++
				out.Bytes += st.Size()
				continue
			}
			_ = filepath.WalkDir(p, func(_ string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if entries++; entries > clipDescribeMaxEntries || time.Now().After(deadline) {
					out.Partial = true
					return filepath.SkipAll
				}
				if d.Type().IsRegular() {
					if info, err := d.Info(); err == nil {
						out.Files++
						out.Bytes += info.Size()
					}
				}
				return nil
			})
		}
		return nil
	})
	return out
}

// decodeClipFiles reads a kind 4/5 payload: absolute paths only.
func decodeClipFiles(data []byte) ([]string, error) {
	var cf ClipFiles
	if err := json.Unmarshal(data, &cf); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range cf.Paths {
		if filepath.IsAbs(p) && !strings.ContainsRune(p, 0) {
			out = append(out, filepath.Clean(p))
		}
		if len(out) >= clipMaxPaths {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("ไม่มีไฟล์ในรายการคลิปบอร์ด")
	}
	return out, nil
}

// EncodeClipFiles makes a kind 4/5 payload.
func EncodeClipFiles(paths []string) []byte {
	b, _ := json.Marshal(ClipFiles{Paths: paths})
	return b
}

// parseURIList reads file paths from text/uri-list or x-special/gnome-copied-files ("copy" or
// "cut" first, then the URIs). Only local file:// URIs count.
func parseURIList(data string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(data, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || line == "copy" || line == "cut" {
			continue
		}
		u, err := url.Parse(line)
		if err != nil || u.Scheme != "file" || (u.Host != "" && u.Host != "localhost") {
			continue
		}
		if p := u.Path; strings.HasPrefix(p, "/") {
			out = append(out, p)
		}
		if len(out) >= clipMaxPaths {
			break
		}
	}
	return out
}

// fileURIs turns paths into file:// URIs.
func fileURIs(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, (&url.URL{Scheme: "file", Path: filepath.ToSlash(p)}).String())
	}
	return out
}
