package console

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

type LogEntry struct {
	Time    time.Time
	Level   string
	Message string
	Attrs   string
}

type LogBuffer struct {
	mu    sync.Mutex
	max   int
	items []LogEntry
}

func NewLogBuffer(max int) *LogBuffer {
	if max <= 0 {
		max = 1000
	}
	return &LogBuffer{max: max}
}

func (b *LogBuffer) Add(e LogEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.items = append(b.items, e)
	if len(b.items) > b.max {
		b.items = b.items[len(b.items)-b.max:]
	}
}

func (b *LogBuffer) Entries() []LogEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]LogEntry, len(b.items))
	for i := range b.items {
		out[i] = b.items[len(b.items)-1-i]
	}
	return out
}

type bufferedLogHandler struct {
	inner  slog.Handler
	buffer *LogBuffer
	prefix string
}

func newBufferedLogHandler(inner slog.Handler, buffer *LogBuffer) slog.Handler {
	if inner == nil {
		inner = slog.Default().Handler()
	}
	return &bufferedLogHandler{inner: inner, buffer: buffer}
}

func (h *bufferedLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func formatLogAttrs(prefix string, attrs []slog.Attr) string {
	var parts []string
	if prefix != "" {
		parts = append(parts, prefix)
	}
	for _, a := range attrs {
		if a.Equal(slog.Attr{}) {
			continue
		}
		val := a.Value.Resolve()
		if val.Kind() == slog.KindGroup {
			parts = append(parts, formatLogAttrs("", val.Group()))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%v", a.Key, val.Any()))
	}
	return strings.Join(parts, " ")
}

func (h *bufferedLogHandler) Handle(ctx context.Context, r slog.Record) error {
	attrs := make([]slog.Attr, 0, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs = append(attrs, a)
		return true
	})
	level := "info"
	switch {
	case r.Level >= slog.LevelError:
		level = "error"
	case r.Level >= slog.LevelWarn:
		level = "warning"
	case r.Level <= slog.LevelDebug:
		level = "debug"
	}
	h.buffer.Add(LogEntry{Time: r.Time.UTC(), Level: level, Message: r.Message, Attrs: formatLogAttrs(h.prefix, attrs)})
	return h.inner.Handle(ctx, r)
}

func (h *bufferedLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := formatLogAttrs(h.prefix, attrs)
	return &bufferedLogHandler{inner: h.inner.WithAttrs(attrs), buffer: h.buffer, prefix: next}
}

func (h *bufferedLogHandler) WithGroup(name string) slog.Handler {
	return &bufferedLogHandler{inner: h.inner.WithGroup(name), buffer: h.buffer, prefix: strings.TrimSpace(h.prefix + " " + name)}
}
