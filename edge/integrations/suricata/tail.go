//go:build suricata

package suricata

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"

	"nginxions/edge/internal/alerts"
)

const defaultMaxLineBytes = 1 << 20

// Tailer follows Suricata's EVE JSON file and invokes OnAlert for every complete alert line. It starts at the end
// of an existing file (old alerts are not replayed), waits for the file to appear if missing, and reopens from the
// beginning on rotation or truncation. Oversized lines are skipped without buffering them.
type Tailer struct {
	Path         string
	OnAlert      func(alerts.Alert)
	PollInterval time.Duration
	MaxLineBytes int
	Now          func() time.Time
}

func (t *Tailer) Run(ctx context.Context) error {
	if t.Path == "" {
		return errors.New("ids tailer: empty path")
	}
	interval := t.PollInterval
	if interval <= 0 {
		interval = 200 * time.Millisecond
	}
	maxLine := t.MaxLineBytes
	if maxLine <= 0 {
		maxLine = defaultMaxLineBytes
	}
	now := t.Now
	if now == nil {
		now = time.Now
	}
	var f *os.File
	var offset int64
	var lastMod time.Time
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	// Open an existing file at its end so alerts written before this daemon started are not replayed.
	if st, err := os.Stat(t.Path); err == nil && st.Mode().IsRegular() {
		if opened, err := os.Open(t.Path); err == nil {
			f = opened
			offset, _ = f.Seek(0, io.SeekEnd)
			lastMod = st.ModTime()
		}
	}
	var pending []byte
	skipping := false
	buf := make([]byte, 64*1024)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
		if f == nil {
			if opened, err := os.Open(t.Path); err == nil {
				f = opened
				offset = 0
				pending = pending[:0]
				skipping = false
				if st, err := f.Stat(); err == nil {
					lastMod = st.ModTime()
				}
			}
		}
		if f != nil {
			pathStat, pathErr := os.Stat(t.Path)
			fileStat, fileErr := f.Stat()
			switch {
			case pathErr != nil || fileErr != nil || !os.SameFile(fileStat, pathStat) || pathStat.Size() < offset ||
				(pathStat.Size() == offset && pathStat.ModTime().After(lastMod)):
				// Rotated/truncated/rewritten in place: reopen from the beginning on the next tick.
				_ = f.Close()
				f = nil
				pending = pending[:0]
				skipping = false
				lastMod = time.Time{}
			default:
				for {
					n, err := f.Read(buf)
					if n > 0 {
						offset += int64(n)
						if st, statErr := f.Stat(); statErr == nil {
							lastMod = st.ModTime()
						}
						chunk := buf[:n]
						for len(chunk) > 0 {
							if skipping {
								i := bytes.IndexByte(chunk, '\n')
								if i < 0 {
									break
								}
								skipping = false
								chunk = chunk[i+1:]
								continue
							}
							i := bytes.IndexByte(chunk, '\n')
							if i < 0 {
								if len(pending)+len(chunk) > maxLine {
									pending = pending[:0]
									skipping = true
								} else {
									pending = append(pending, chunk...)
								}
								break
							}
							line := append(pending, chunk[:i]...)
							pending = pending[:0]
							chunk = chunk[i+1:]
							if len(line) == 0 {
								continue
							}
							if alert, ok := ParseEVE(line); ok {
								if alert.Time.IsZero() {
									alert.Time = now().UTC()
								}
								if t.OnAlert != nil {
									t.OnAlert(alert)
								}
							}
						}
					}
					if err != nil {
						if !errors.Is(err, io.EOF) {
							_ = f.Close()
							f = nil
							pending = pending[:0]
							skipping = false
						}
						break
					}
					if n == 0 {
						break
					}
				}
			}
		}
		timer.Reset(interval)
	}
}
