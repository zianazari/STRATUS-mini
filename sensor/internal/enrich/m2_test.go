package enrich

import (
	"testing"
	"time"

	"stratus-mini/sensor/internal/config"
	"stratus-mini/sensor/internal/event"
)

func TestFenceConcave(t *testing.T) {
	// An L-shaped area (concave), 0.001 deg ~ 111 m north, ~55 m east at 60 N.
	g := &config.Geofence{Polygon: []config.LatLon{
		{Lat: 60, Lon: 22}, {Lat: 60.002, Lon: 22}, {Lat: 60.002, Lon: 22.002},
		{Lat: 60.001, Lon: 22.002}, {Lat: 60.001, Lon: 22.004}, {Lat: 60, Lon: 22.004},
	}}
	f := newFence(g)
	cases := []struct {
		lat, lon float64
		inside   bool
	}{
		{60.0005, 22.001, true},  // lower-left
		{60.0015, 22.001, true},  // upper arm
		{60.0005, 22.003, true},  // lower arm
		{60.0015, 22.003, false}, // the notch of the L
		{60.003, 22.001, false},  // north of everything
	}
	for _, c := range cases {
		n, e := offset(f.origin, sample{lat: c.lat, lon: c.lon})
		if got := f.inside(e, n); got != c.inside {
			t.Errorf("(%v,%v): inside=%v want %v", c.lat, c.lon, got, c.inside)
		}
	}
	// The notch point is ~55 m from the nearest edge in both directions.
	n, e := offset(f.origin, sample{lat: 60.0015, lon: 22.003})
	if d := f.edgeDistance(e, n); d < 50 || d > 60 {
		t.Fatalf("edge distance %.1f", d)
	}
}

func TestSequenceClassification(t *testing.T) {
	e := New(mission())
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	steps := []struct {
		seq   int
		after time.Duration
		want  string
		delta int
	}{
		{254, 0, "first", 0},
		{255, 100 * time.Millisecond, "ok", 1},
		{0, 200 * time.Millisecond, "ok", 1}, // wraps
		{4, 300 * time.Millisecond, "gap", 4},
		{4, 400 * time.Millisecond, "duplicate", 0},
		{250, 500 * time.Millisecond, "backward", -10},
		{5, 600 * time.Millisecond, "ok", 1}, // the baseline did not move to 250
		{0, 5 * time.Second, "resync", 0},    // silence, then a reboot
	}
	for i, s := range steps {
		ev := &event.Event{SysID: 2, CompID: 1, Seq: s.seq, Msg: "SYS_STATUS", TS: t0.Add(s.after)}
		e.Enrich(ev)
		if ev.Link.SeqStatus != s.want || ev.Link.SeqDelta != s.delta {
			t.Fatalf("step %d: %s/%d, want %s/%d", i, ev.Link.SeqStatus, ev.Link.SeqDelta, s.want, s.delta)
		}
	}
}

func TestResetForgets(t *testing.T) {
	e := New(mission())
	t0 := time.Now()
	e.Enrich(&event.Event{SysID: 2, CompID: 1, Seq: 10, Msg: "HEARTBEAT", TS: t0})
	e.Reset()
	ev := &event.Event{SysID: 2, CompID: 1, Seq: 3, Msg: "HEARTBEAT", TS: t0.Add(time.Millisecond)}
	e.Enrich(ev)
	if ev.Link.SeqStatus != "first" || ev.Rate.HeartbeatSysID != 0.5 {
		t.Fatalf("after reset: %+v %+v", ev.Link, ev.Rate)
	}
}

func TestMedian(t *testing.T) {
	if median([]float64{5, 1, 100}) != 5 || median([]float64{1, 3}) != 2 {
		t.Fatal("median")
	}
}
