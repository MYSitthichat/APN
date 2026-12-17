//go:build linux

package remote

import (
	"strings"
	"testing"
)

func TestGstDetail(t *testing.T) {
	if got := gstDetail(""); got != "" {
		t.Fatalf("silent GStreamer: %q", got)
	}
	if got := gstDetail("Setting pipeline to PAUSED ...\nPipeline is live and does not need PREROLL ...\n"); got != "" {
		t.Fatalf("progress lines only: %q", got)
	}
	got := gstDetail("Setting pipeline to PAUSED ...\nERROR: from element /GstPipeline:pipeline0/GstPipeWireSrc:pipewiresrc0: stream error: no more input formats\nAdditional debug info:\n../src/gst/gstpipewiresrc.c(812): on_state_changed\nmore\n")
	if !strings.HasPrefix(got, " (GStreamer: ERROR: from element") || !strings.Contains(got, "no more input formats") {
		t.Fatalf("error line: %q", got)
	}
	if strings.Contains(got, "more\n") || strings.Count(got, " / ") != 2 {
		t.Fatalf("keeps the first three lines: %q", got)
	}
	if long := gstDetail(strings.Repeat("x", 900)); len(long) > 440 {
		t.Fatalf("not shortened: %d bytes", len(long))
	}
}
