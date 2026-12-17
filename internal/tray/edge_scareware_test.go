package tray

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func readAllowList(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, edgeLocalStateFile))
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Edge struct {
			Techscam struct {
				Allow []string `json:"allow_list_domains"`
			} `json:"techscam_detection"`
		} `json:"edge"`
	}
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatalf("Local State is not valid JSON: %v\n%s", err, data)
	}
	return st.Edge.Techscam.Allow
}

func TestAllowScarewareHostsCreatesLocalStateOnFirstLaunch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "APN", "AppProfile") // does not exist yet
	if err := allowScarewareHosts(dir, appWindowHosts("http://127.0.0.1:8080/")); err != nil {
		t.Fatal(err)
	}
	if got, want := readAllowList(t, dir), []string{"127.0.0.1", "localhost"}; !slices.Equal(got, want) {
		t.Fatalf("allow list = %v, want %v", got, want)
	}
}

func TestAllowScarewareHostsKeepsEdgeSettingsExactly(t *testing.T) {
	dir := t.TempDir()
	orig := `{"breadcrumbs":{"enabled":true,"enabled_time":"13441994195762334"},` +
		`"browser":{"recent_theme_color_list":[4293914607.0,4293914607.0]},` +
		`"telemetry_client":{"sample_id":89588048,"big":12345678901234567890},` +
		`"edge":{"app_user_model_id":"MSEdge","techscam_detection":{"allow_list_domains":["Example.com","LOCALHOST"],"enabled":true}}}`
	path := filepath.Join(dir, edgeLocalStateFile)
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := allowScarewareHosts(dir, []string{"127.0.0.1", "localhost"}); err != nil {
		t.Fatal(err)
	}
	if got, want := readAllowList(t, dir), []string{"Example.com", "LOCALHOST", "127.0.0.1"}; !slices.Equal(got, want) {
		t.Fatalf("allow list = %v, want %v (existing entries kept, localhost not duplicated)", got, want)
	}
	data, _ := os.ReadFile(path)
	for _, keep := range []string{`"13441994195762334"`, `4293914607.0`, `89588048`, `12345678901234567890`, `"MSEdge"`, `"enabled":true`} {
		if !strings.Contains(string(data), keep) {
			t.Fatalf("Edge setting %s changed or lost:\n%s", keep, data)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.apn-*")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

func TestAllowScarewareHostsDoesNotRewriteWhenListed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, edgeLocalStateFile)
	orig := "{ \"edge\": { \"techscam_detection\": { \"allow_list_domains\": [ \"127.0.0.1\", \"localhost\" ] } } }\n"
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := allowScarewareHosts(dir, []string{"localhost", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data) != orig {
		t.Fatalf("file was rewritten although nothing was missing:\n%s", data)
	}
}

func TestAllowScarewareHostsLeavesUnreadableStateAlone(t *testing.T) {
	for name, orig := range map[string]string{
		"corrupt":         `{"edge":{"techscam_detection":`,
		"edge not object": `{"edge":"oops"}`,
		"list not list":   `{"edge":{"techscam_detection":{"allow_list_domains":"127.0.0.1"}}}`,
		"root not object": `[1,2,3]`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, edgeLocalStateFile)
			if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := allowScarewareHosts(dir, []string{"127.0.0.1"}); err == nil {
				t.Fatal("expected an error")
			}
			if data, _ := os.ReadFile(path); string(data) != orig {
				t.Fatalf("file changed: %s", data)
			}
		})
	}
}

func TestAllowScarewareHostsNullAndEmptyInputs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, edgeLocalStateFile), []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := allowScarewareHosts(dir, []string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if got := readAllowList(t, dir); !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Fatalf("allow list = %v", got)
	}
	if err := allowScarewareHosts("", []string{"127.0.0.1"}); err != nil {
		t.Fatalf("empty dir must be a no-op, got %v", err)
	}
	if err := allowScarewareHosts(t.TempDir(), nil); err != nil {
		t.Fatalf("no hosts must be a no-op, got %v", err)
	}
}

func TestReadLimitedRejectsOversize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readLimited(path, 9); err == nil {
		t.Fatal("expected oversize error")
	}
	if data, err := readLimited(path, 10); err != nil || len(data) != 10 {
		t.Fatalf("readLimited at the limit = %q, %v", data, err)
	}
}

func TestAppWindowHosts(t *testing.T) {
	for in, want := range map[string][]string{
		"http://127.0.0.1:8080/":          {"127.0.0.1", "localhost"},
		"http://LOCALHOST:9/x":            {"127.0.0.1", "localhost"},
		"http://192.168.1.20:8080/#/view": {"127.0.0.1", "localhost", "192.168.1.20"},
		"http://[::1]:8080/":              {"127.0.0.1", "localhost", "::1"},
		"::not a url":                     {"127.0.0.1", "localhost"},
		"":                                {"127.0.0.1", "localhost"},
	} {
		if got := appWindowHosts(in); !slices.Equal(got, want) {
			t.Errorf("appWindowHosts(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIsEdgeBinary(t *testing.T) {
	for bin, want := range map[string]bool{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`: true,
		`C:\X\MSEDGE.EXE`:         true,
		`/usr/bin/microsoft-edge`: true,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`: false,
		``: false,
	} {
		if got := isEdgeBinary(bin); got != want {
			t.Errorf("isEdgeBinary(%q) = %v, want %v", bin, got, want)
		}
	}
}

// BenchmarkAllowScarewareHostsAlreadyListed measures the cost added to every window launch once
// the hosts are in place (the common case): read and parse a realistic Local State, no write.
func BenchmarkAllowScarewareHostsAlreadyListed(b *testing.B) {
	dir := b.TempDir()
	var sb strings.Builder
	sb.WriteString(`{"edge":{"techscam_detection":{"allow_list_domains":["127.0.0.1","localhost"]}},"filler":{`)
	for i := range 1500 { // ~60 KB, larger than a typical APN Local State
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `"key_%d":{"value":"13441994195762334","n":%d}`, i, i)
	}
	sb.WriteString("}}")
	if err := os.WriteFile(filepath.Join(dir, edgeLocalStateFile), []byte(sb.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	hosts := appWindowHosts("http://127.0.0.1:8080/")
	b.ReportAllocs()
	for b.Loop() {
		if err := allowScarewareHosts(dir, hosts); err != nil {
			b.Fatal(err)
		}
	}
}
