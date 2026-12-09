// Package notify tells a human, now. A Sink records alerts for later
// (file, MISP, metrics); a Notifier pushes them to an operator. Today there is
// one implementation, a log line; a chat webhook would be another.
package notify

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"

	"stratus-mini/sensor/internal/event"
)

// Notifier delivers an alert to a human.
type Notifier interface {
	Notify(ctx context.Context, a event.Alert) error
}

// Writer prints one ALERT line per alert.
type Writer struct {
	mu sync.Mutex
	W  io.Writer
}

// Notify implements Notifier.
func (w *Writer) Notify(_ context.Context, a event.Alert) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := fmt.Fprintln(w.W, "ALERT "+Format(a))
	return err
}

// Format renders an alert on one line.
func Format(a event.Alert) string {
	return fmt.Sprintf("[%s] %s sysid=%d src=%s:%d msg=%s mitre=%s",
		strings.ToUpper(a.Severity), a.RuleID, a.SysID, a.SrcIP, a.SrcPort, a.Msg, strings.Join(a.Mitre, ","))
}
