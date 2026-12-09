package detect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stratus-mini/sensor/internal/event"
)

func writeRule(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "r.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const header = "id: test-rule\ntitle: T\ndescription: D\nseverity: high\nmitre: [T1692.002]\n"

func TestOperators(t *testing.T) {
	ev := event.Event{SysID: 3, Msg: "GLOBAL_POSITION_INT", Src: &event.Source{Role: "swarm"},
		Kin: &event.Kinematics{ImpliedSpeed: 42.5, DriftM: 3}, Fields: map[string]any{"command": "MAV_CMD_NAV_LAND"}}
	cases := map[string]bool{
		"field: kin.implied_speed_mps\n    gt: 30":    true,
		"field: kin.implied_speed_mps\n    gt: 42.5":  false,
		"field: kin.implied_speed_mps\n    gte: 42.5": true,
		"field: kin.drift_m\n    lt: 10":              true,
		"field: kin.drift_m\n    lte: 2":              false,
		"field: src.role\n    gt: 1":                  false, // strings never compare numerically
		"field: sysid\n    equals: 3":                 true,
		"field: sysid\n    in: [1, 2]":                false,
		"field: fields.command\n    regex: '_LAND$'":  true,
		"field: kin.nope\n    exists: false":          true,
	}
	for cond, want := range cases {
		r, err := LoadFile(writeRule(t, header+"match:\n  all:\n  - "+cond+"\n"))
		if err != nil {
			t.Fatalf("%s: %v", cond, err)
		}
		got, _ := Matches(r, ev)
		if got != want {
			t.Errorf("%q: got %v want %v", cond, got, want)
		}
	}
}

func TestValidation(t *testing.T) {
	bad := map[string]string{
		"typo key":      header + "match:\n  field: msg\n  equal: X\n",
		"two operators": header + "match:\n  field: sysid\n  gt: 1\n  lt: 5\n",
		"bad mitre":     strings.Replace(header, "T1692.002", "T856", 1) + "match:\n  field: msg\n  equals: X\n",
		"bad suppress":  header + "suppress: soon\nmatch:\n  field: msg\n  equals: X\n",
		"bad severity":  strings.Replace(header, "high", "urgent", 1) + "match:\n  field: msg\n  equals: X\n",
		"empty all":     header + "match:\n  all: []\n",
		"missing match": header,
	}
	for name, body := range bad {
		if _, err := LoadFile(writeRule(t, body)); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
}

func TestSuppressionPerDrone(t *testing.T) {
	r, err := LoadFile(writeRule(t, header+"suppress: 10s\nmatch:\n  field: msg\n  equals: COMMAND_LONG\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine([]*Rule{r})
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	fire := func(sysid int, after time.Duration) int {
		a, err := e.Evaluate(event.Event{SysID: sysid, Msg: "COMMAND_LONG", TS: t0.Add(after)}, t0)
		if err != nil {
			t.Fatal(err)
		}
		return len(a)
	}
	steps := []struct {
		sysid int
		at    time.Duration
		want  int
	}{
		{66, 0, 1},
		{66, 5 * time.Second, 0},  // suppressed
		{67, 6 * time.Second, 1},  // other sender: own window
		{66, 11 * time.Second, 1}, // window over
	}
	for i, s := range steps {
		if got := fire(s.sysid, s.at); got != s.want {
			t.Fatalf("step %d: %d alerts, want %d", i, got, s.want)
		}
	}
	if e.Suppressed("test-rule") != 1 {
		t.Fatalf("suppressed = %d", e.Suppressed("test-rule"))
	}
}

func TestGroupBy(t *testing.T) {
	r, err := LoadFile(writeRule(t, header+"suppress: 10s\ngroup_by: [sysid, fields.target_system]\nmatch:\n  field: msg\n  equals: COMMAND_LONG\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine([]*Rule{r})
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	n := 0
	for i, target := range []int{2, 2, 4, 2} {
		a, _ := e.Evaluate(event.Event{SysID: 66, Msg: "COMMAND_LONG", TS: t0.Add(time.Duration(i) * time.Second),
			Fields: map[string]any{"target_system": target}}, t0)
		n += len(a)
	}
	if n != 2 { // target 2 once, target 4 once
		t.Fatalf("alerts = %d, want 2", n)
	}
	e.Reset()
	if a, _ := e.Evaluate(event.Event{SysID: 66, Msg: "COMMAND_LONG", TS: t0.Add(5 * time.Second),
		Fields: map[string]any{"target_system": 2}}, t0); len(a) != 1 {
		t.Fatal("reset should clear suppression")
	}
}
