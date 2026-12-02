package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// downloadStallTimeout aborts a download that has received nothing for this long. There is no
// limit on the whole download: a 150 MB FFmpeg over a slow link to GitHub took longer than the
// old 10-minute client timeout, failed, and started again from zero.
var downloadStallTimeout = 60 * time.Second

// errDownloadStalled reports a download aborted by downloadStallTimeout.
var errDownloadStalled = errors.New("ดาวน์โหลดหยุดนิ่ง ไม่มีข้อมูลเข้ามา (ครั้งหน้าจะดาวน์โหลดต่อจากที่ค้างไว้)")

// downloadResumable downloads url into path. A partial file left by an earlier attempt is
// continued with an HTTP Range request; a server that answers the whole file starts it over.
// progress, when set, gets the bytes on disk and the full size (-1 if unknown).
func downloadResumable(ctx context.Context, url, path string, progress func(done, total int64)) error {
	var have int64
	if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
		have = fi.Size()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "APN-Bootstrap/1.3")
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var f *os.File
	total := int64(-1)
	switch {
	case resp.StatusCode == http.StatusPartialContent && contentRangeStart(resp.Header.Get("Content-Range")) == have:
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
		if resp.ContentLength >= 0 {
			total = have + resp.ContentLength
		}
	case resp.StatusCode == http.StatusOK:
		have = 0
		f, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		total = resp.ContentLength
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && have > 0:
		return nil // already complete; the caller checks the hash
	default:
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err != nil {
		return err
	}

	var lastData atomic.Int64
	lastData.Store(time.Now().UnixNano())
	var stalled atomic.Bool
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if time.Since(time.Unix(0, lastData.Load())) > downloadStallTimeout {
					stalled.Store(true)
					cancel()
					return
				}
			}
		}
	}()

	buf := make([]byte, 64*1024)
	lastUI := time.Time{}
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			lastData.Store(time.Now().UnixNano())
			if _, werr := f.Write(buf[:n]); werr != nil {
				_ = f.Close()
				return werr
			}
			have += int64(n)
			if progress != nil && time.Since(lastUI) >= 150*time.Millisecond {
				lastUI = time.Now()
				progress(have, total)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = f.Close()
			if stalled.Load() {
				return errDownloadStalled
			}
			return rerr
		}
	}
	if progress != nil {
		progress(have, total)
	}
	return f.Close()
}

// contentRangeStart returns the first byte of "bytes 100-199/200", or -1.
func contentRangeStart(v string) int64 {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "bytes"))
	dash := strings.IndexByte(v, '-')
	if dash <= 0 {
		return -1
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v[:dash]), 10, 64)
	if err != nil {
		return -1
	}
	return n
}
