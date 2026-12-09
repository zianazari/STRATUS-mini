// Package sink is the last filter: where alerts (and undecodable datagrams)
// are recorded or forwarded. Every destination implements Sink, so the file
// sink, the in-memory sink behind GET /alerts and the MISP sink
// (internal/misp) are interchangeable and can be combined with Multi.
// Prometheus metrics are not a sink: they watch the pipeline through
// pipeline.Observer and are read at scrape time.
package sink

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"stratus-mini/sensor/internal/event"
)

// Sink receives alerts and dead letters.
type Sink interface {
	Name() string
	WriteAlert(ctx context.Context, a event.Alert) error
	WriteDeadLetter(ctx context.Context, dl event.DeadLetter) error
	Close() error
}

// File writes JSON Lines: alerts.jsonl and deadletter.jsonl in a directory.
type File struct {
	mu                 sync.Mutex
	alerts, deadletter *os.File
}

// NewFile opens (appending) both files in dir.
func NewFile(dir string) (*File, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	open := func(name string) (*os.File, error) {
		return os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	}
	f := &File{}
	var err error
	if f.alerts, err = open("alerts.jsonl"); err != nil {
		return nil, err
	}
	if f.deadletter, err = open("deadletter.jsonl"); err != nil {
		f.alerts.Close()
		return nil, err
	}
	return f, nil
}

// Name implements Sink.
func (f *File) Name() string { return "file" }

func (f *File) write(file *os.File, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err = file.Write(append(b, '\n'))
	return err
}

// WriteAlert implements Sink.
func (f *File) WriteAlert(_ context.Context, a event.Alert) error { return f.write(f.alerts, a) }

// WriteDeadLetter implements Sink.
func (f *File) WriteDeadLetter(_ context.Context, dl event.DeadLetter) error {
	return f.write(f.deadletter, dl)
}

// Close implements Sink.
func (f *File) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return errors.Join(f.alerts.Close(), f.deadletter.Close())
}

// Multi fans out to several sinks. One failing sink does not stop the others;
// the errors are joined.
type Multi []Sink

// Name implements Sink.
func (m Multi) Name() string { return "multi" }

// WriteAlert implements Sink.
func (m Multi) WriteAlert(ctx context.Context, a event.Alert) error {
	var errs []error
	for _, s := range m {
		if err := s.WriteAlert(ctx, a); err != nil {
			errs = append(errs, errors.New(s.Name()+": "+err.Error()))
		}
	}
	return errors.Join(errs...)
}

// WriteDeadLetter implements Sink.
func (m Multi) WriteDeadLetter(ctx context.Context, dl event.DeadLetter) error {
	var errs []error
	for _, s := range m {
		if err := s.WriteDeadLetter(ctx, dl); err != nil {
			errs = append(errs, errors.New(s.Name()+": "+err.Error()))
		}
	}
	return errors.Join(errs...)
}

// Close implements Sink.
func (m Multi) Close() error {
	var errs []error
	for _, s := range m {
		errs = append(errs, s.Close())
	}
	return errors.Join(errs...)
}
