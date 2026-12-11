package protocol

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// Frames come straight from the network, before and after login. A malformed one must give an
// error, never a panic or an allocation beyond the frame limits.

func FuzzReadMessage(f *testing.F) {
	var ok bytes.Buffer
	_ = WriteMessage(&ok, StreamOpenRequest{Mode: ModeFiles})
	f.Add(ok.Bytes())
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, '{'})
	f.Add([]byte{0, 0, 0, 2, '{', '}'})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= 4 && binary.BigEndian.Uint32(b) > maxControlFrameBytes {
			// Must be refused before the payload is allocated.
			var req StreamOpenRequest
			if err := ReadMessage(bytes.NewReader(b), &req); err == nil {
				t.Fatal("oversized frame accepted")
			}
			return
		}
		var req StreamOpenRequest
		_ = ReadMessage(bytes.NewReader(b), &req)
		var resp StreamOpenResponse
		_ = ReadMessage(bytes.NewReader(b), &resp)
	})
}

func FuzzReadTypedFrame(f *testing.F) {
	var ok bytes.Buffer
	_ = WriteTypedFrame(&ok, 1, []byte("hello"))
	f.Add(ok.Bytes())
	f.Add([]byte{1, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{1, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		typ, payload, err := ReadTypedFrame(bytes.NewReader(b))
		if err != nil {
			return
		}
		if len(payload) > maxBinaryFrameBytes {
			t.Fatalf("payload of %d bytes accepted", len(payload))
		}
		// What was read writes back to the same bytes.
		var out bytes.Buffer
		if err := WriteTypedFrame(&out, typ, payload); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out.Bytes(), b[:5+len(payload)]) {
			t.Fatal("frame does not round-trip")
		}
	})
}
