package sink

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"stratus-mini/sensor/internal/event"
)

func TestFileSink(t *testing.T) {
	dir := t.TempDir()
	f, err := NewFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, id := range []string{"a", "b"} {
		if err := f.WriteAlert(ctx, event.Alert{ID: id, RuleID: "r", SysID: 3}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.WriteDeadLetter(ctx, event.DeadLetter{Error: "bad crc"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	file, _ := os.Open(filepath.Join(dir, "alerts.jsonl"))
	defer file.Close()
	var ids []string
	sc := bufio.NewScanner(file)
	for sc.Scan() {
		var a event.Alert
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, a.ID)
	}
	if len(ids) != 2 || ids[0] != "a" || ids[1] != "b" {
		t.Fatalf("ids = %v", ids)
	}
}

type failing struct{ calls int }

func (f *failing) Name() string { return "broken" }
func (f *failing) WriteAlert(context.Context, event.Alert) error {
	f.calls++
	return errors.New("down")
}
func (f *failing) WriteDeadLetter(context.Context, event.DeadLetter) error { return nil }
func (f *failing) Close() error                                            { return nil }

func TestMultiKeepsGoing(t *testing.T) {
	bad := &failing{}
	good, err := NewFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := Multi{bad, good}
	err = m.WriteAlert(context.Background(), event.Alert{ID: "x"})
	if err == nil || bad.calls != 1 {
		t.Fatalf("err=%v calls=%d", err, bad.calls)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryRing(t *testing.T) {
	m := NewMemory(3)
	for i := range 5 {
		_ = m.WriteAlert(context.Background(), event.Alert{ID: string(rune('a' + i))})
	}
	all, last := m.After(0)
	if last != 5 || len(all) != 3 || all[0].Seq != 3 || all[0].ID != "c" {
		t.Fatalf("last=%d all=%+v", last, all)
	}
	newer, _ := m.After(4)
	if len(newer) != 1 || newer[0].ID != "e" {
		t.Fatalf("after 4: %+v", newer)
	}
}
