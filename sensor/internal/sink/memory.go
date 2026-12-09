package sink

import (
	"context"
	"sync"

	"stratus-mini/sensor/internal/event"
)

// Memory keeps the most recent alerts in a ring buffer, each with a
// sequence number, so API clients (the attack harness, later a dashboard)
// can ask "what is new since N" without reading files.
type Memory struct {
	mu   sync.Mutex
	buf  []Numbered
	next uint64
	cap  int
}

// Numbered is an alert with its position in the stream (1, 2, 3, ...).
type Numbered struct {
	Seq uint64 `json:"seq"`
	event.Alert
}

// NewMemory keeps up to capacity alerts.
func NewMemory(capacity int) *Memory { return &Memory{cap: capacity, next: 1} }

// Name implements Sink.
func (m *Memory) Name() string { return "memory" }

// WriteAlert implements Sink.
func (m *Memory) WriteAlert(_ context.Context, a event.Alert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.buf = append(m.buf, Numbered{Seq: m.next, Alert: a})
	m.next++
	if len(m.buf) > m.cap {
		m.buf = append(m.buf[:0], m.buf[len(m.buf)-m.cap:]...)
	}
	return nil
}

// WriteDeadLetter implements Sink (dead letters are not kept in memory).
func (m *Memory) WriteDeadLetter(context.Context, event.DeadLetter) error { return nil }

// Close implements Sink.
func (m *Memory) Close() error { return nil }

// After returns alerts with a sequence number greater than after, and the
// highest sequence number so far (pass it back next time).
func (m *Memory) After(after uint64) ([]Numbered, uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Numbered{}
	for _, a := range m.buf {
		if a.Seq > after {
			out = append(out, a)
		}
	}
	return out, m.next - 1
}
