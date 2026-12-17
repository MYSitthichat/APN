package tray

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Edge's scareware blocker (on by default since Edge 142) screenshots any page that goes full
// screen and blocks it when an on-device model thinks it looks like a fake-desktop scam. A remote
// desktop shown full screen with the keyboard locked is exactly that picture, so Edge blocks the
// APN viewer at 127.0.0.1 with "Microsoft Edge blocked the site".
//
// Edge keeps the blocker's trusted hosts in the Local State file of each user-data dir, under
// the same key that Microsoft's ScarewareBlockerAllowListDomains policy fills. APN's window runs in
// its own user-data dir, so listing APN's hosts there exempts only APN's own pages: the user's
// normal Edge profile, and every other site in it, keep the full protection, and no machine-wide
// policy ("managed by your organization") is involved.

const (
	edgeLocalStateFile = "Local State"
	// Local State is normally tens of KB; refuse anything absurd rather than load it into memory.
	maxLocalStateSize = 32 << 20
)

// scarewareAllowPath is where Edge stores the allow list inside Local State.
var scarewareAllowPath = []string{"edge", "techscam_detection", "allow_list_domains"}

// appWindowHosts lists the hosts APN's window may show: the loopback names plus the host of
// the URL being opened, lower-cased, without port, without duplicates.
func appWindowHosts(rawURL string) []string {
	hosts := []string{"127.0.0.1", "localhost"}
	u, err := url.Parse(rawURL)
	if err != nil {
		return hosts
	}
	h := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if h == "" {
		return hosts
	}
	for _, have := range hosts {
		if have == h {
			return hosts
		}
	}
	return append(hosts, h)
}

// isEdgeBinary reports whether bin is Microsoft Edge (only Edge has the scareware blocker).
// Both separators are accepted so the answer does not depend on the OS the check runs on.
func isEdgeBinary(bin string) bool {
	base := bin[strings.LastIndexAny(bin, `/\`)+1:]
	return strings.EqualFold(base, "msedge.exe") || strings.EqualFold(base, "microsoft-edge")
}

// allowScarewareHosts makes sure every host is on the scareware blocker's allow list in the
// Local State of userDataDir, creating the file for a first launch. It leaves the file untouched
// when nothing is missing, keeps every other setting exactly as Edge wrote it, and replaces the
// file atomically. A Local State it cannot parse is left alone for Edge to repair.
func allowScarewareHosts(userDataDir string, hosts []string) error {
	if strings.TrimSpace(userDataDir) == "" || len(hosts) == 0 {
		return nil
	}
	path := filepath.Join(userDataDir, edgeLocalStateFile)

	root := map[string]any{}
	data, err := readLimited(path, maxLocalStateSize)
	switch {
	case errors.Is(err, os.ErrNotExist):
		// First launch: Edge fills in the rest of Local State around our key.
	case err != nil:
		return err
	default:
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber() // keep Edge's numbers byte-exact instead of rounding them through float64
		if err := dec.Decode(&root); err != nil {
			return fmt.Errorf("edge local state: %w", err)
		}
		if root == nil { // the file held JSON null
			root = map[string]any{}
		}
	}

	parent := root
	for _, key := range scarewareAllowPath[:len(scarewareAllowPath)-1] {
		child, exists := parent[key]
		if !exists || child == nil {
			m := map[string]any{}
			parent[key] = m
			parent = m
			continue
		}
		m, ok := child.(map[string]any)
		if !ok {
			return fmt.Errorf("edge local state: %q is %T, not an object", key, child)
		}
		parent = m
	}
	leaf := scarewareAllowPath[len(scarewareAllowPath)-1]

	var list []any
	if cur, exists := parent[leaf]; exists && cur != nil {
		l, ok := cur.([]any)
		if !ok {
			return fmt.Errorf("edge local state: %q is %T, not a list", leaf, cur)
		}
		list = l
	}
	have := make(map[string]bool, len(list)+len(hosts))
	for _, v := range list {
		if s, ok := v.(string); ok {
			have[strings.ToLower(s)] = true
		}
	}
	added := false
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || have[h] {
			continue
		}
		have[h] = true
		list = append(list, h)
		added = true
	}
	if !added {
		return nil
	}
	parent[leaf] = list

	out, err := json.Marshal(root)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(userDataDir, 0o700); err != nil {
		return err
	}
	return replaceFile(path, out)
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// replaceFile writes data next to path and renames it over path, so Edge never reads a
// half-written Local State.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".apn-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
