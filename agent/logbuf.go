package agent

import (
	"bytes"
	"os"
	"strings"
	"sync"

	"github.com/qixishunzi/Mahiru-Agent/internal/redact"
)

// lineBuffer is an io.Writer for slog that keeps recent lines for the panel.
type lineBuffer struct {
	mu      sync.Mutex
	lines   []string
	pending []string
	max     int
	partial bytes.Buffer
}

// NewLogBuffer creates the agent log buffer.
func NewLogBuffer() *lineBuffer { return &lineBuffer{max: 2000} }

func (b *lineBuffer) Write(p []byte) (int, error) {
	os.Stderr.Write(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.partial.Write(p)
	for {
		s := b.partial.String()
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			break
		}
		line := redact.String(s[:i])
		b.partial.Next(i + 1)
		b.lines = append(b.lines, line)
		if len(b.lines) > b.max {
			b.lines = b.lines[len(b.lines)-b.max:]
		}
		if len(b.pending) < 500 {
			b.pending = append(b.pending, line)
		}
	}
	return len(p), nil
}

func (b *lineBuffer) last(n int) []string {
	if n <= 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > len(b.lines) {
		n = len(b.lines)
	}
	return append([]string(nil), b.lines[len(b.lines)-n:]...)
}

// Tail returns up to the last n buffered log lines (nil when n <= 0).
func (b *lineBuffer) Tail(n int) []string { return b.last(n) }

func (b *lineBuffer) drain() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.pending
	b.pending = nil
	return out
}
